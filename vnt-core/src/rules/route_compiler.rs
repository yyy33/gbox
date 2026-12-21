use std::net::Ipv4Addr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::Serialize;

use super::{RuleAction, RuleItem, RuleMatcher, extract_android_vpn_bypass_packages};

/// 由 Rust 规则编译器根据当前生效方案推导出的 Android VPN 接管路由与绕过名单（单一真相源）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CompiledVpnRoutes {
    pub routes_v4: Vec<String>,
    pub routes_v6: Vec<String>,
    pub bypass_packages: Vec<String>,
    pub needs_proxy_capture: bool,
}

const PRIVATE_V4_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

fn ipv4_range(net: Ipv4Net) -> (u32, u32) {
    let start = u32::from(net.network());
    let end = u32::from(net.broadcast());
    (start, end)
}

/// 从 `0.0.0.0/0` 中减去 `excluded` 区间集合，再将 `forced` 区间集合并回，输出规范化 CIDR 列表。
fn compile_v4_complement(excluded: &[Ipv4Net], forced: &[Ipv4Net]) -> Vec<Ipv4Net> {
    let ex_ranges: Vec<(u32, u32)> = excluded.iter().copied().map(ipv4_range).collect();
    let forced_ranges: Vec<(u32, u32)> = forced.iter().copied().map(ipv4_range).collect();
    let mut out = Vec::new();

    fn walk(
        net: u32,
        prefix: u8,
        ex_ranges: &[(u32, u32)],
        forced_ranges: &[(u32, u32)],
        out: &mut Vec<Ipv4Net>,
    ) {
        let size: u64 = 1u64 << (32 - prefix);
        let end = (net as u64 + size - 1) as u32;

        // 若被上方规则强制保留进 TUN，直接整段接管
        if forced_ranges.iter().any(|&(fs, fe)| fs <= net && end <= fe) {
            out.push(Ipv4Net::new_assert(Ipv4Addr::from(net), prefix));
            return;
        }

        let overlaps_forced = forced_ranges.iter().any(|&(fs, fe)| fs <= end && net <= fe);
        let fully_excluded = ex_ranges.iter().any(|&(es, ee)| es <= net && end <= ee);
        let overlaps_excluded = ex_ranges.iter().any(|&(es, ee)| es <= end && net <= ee);

        if fully_excluded && !overlaps_forced {
            return;
        }
        if !overlaps_excluded && !overlaps_forced {
            out.push(Ipv4Net::new_assert(Ipv4Addr::from(net), prefix));
            return;
        }
        if prefix < 32 {
            let half = 1u32 << (31 - prefix);
            walk(net, prefix + 1, ex_ranges, forced_ranges, out);
            walk(
                net.wrapping_add(half),
                prefix + 1,
                ex_ranges,
                forced_ranges,
                out,
            );
        }
    }

    walk(0, 0, &ex_ranges, &forced_ranges, &mut out);
    out
}

/// 自上而下扫描当前生效方案的 `rules`，统一推导 Android `VpnService` 应注册的接管路由。
pub fn compile_vpn_routes(
    rules: &[RuleItem],
    mesh_v4: &[Ipv4Net],
    mesh_v6: &[Ipv6Net],
    fakeip_v4: Option<Ipv4Net>,
    fakeip_v6: Option<Ipv6Net>,
) -> CompiledVpnRoutes {
    let bypass_packages = extract_android_vpn_bypass_packages(rules);
    let has_mesh_rule = rules.iter().any(|r| r.action == RuleAction::Mesh);
    let needs_proxy_capture = rules.iter().any(|r| {
        !matches!(
            r.action,
            RuleAction::Direct | RuleAction::Bypass | RuleAction::Mesh
        )
    });

    let mut routes_v4: Vec<String> = Vec::new();
    let mut routes_v6: Vec<String> = Vec::new();

    if has_mesh_rule {
        for net in mesh_v4 {
            let s = net.trunc().to_string();
            if !routes_v4.contains(&s) {
                routes_v4.push(s);
            }
        }
        for net in mesh_v6 {
            let s = net.trunc().to_string();
            if !routes_v6.contains(&s) {
                routes_v6.push(s);
            }
        }
    }

    if needs_proxy_capture {
        let mut excluded_v4: Vec<Ipv4Net> = Vec::new();
        let mut forced_v4: Vec<Ipv4Net> = Vec::new();
        let mut exclude_private_v6 = false;

        for rule in rules {
            if rule.is_bypass() || rule.action == RuleAction::Mesh {
                continue;
            }
            if rule.is_multi_condition() {
                break;
            }
            match (&rule.matcher, &rule.action) {
                (RuleMatcher::RuleSet(id), RuleAction::Direct) if id == "builtin:private" => {
                    for cidr in PRIVATE_V4_CIDRS {
                        if let Ok(n) = cidr.parse::<Ipv4Net>() {
                            excluded_v4.push(n);
                        }
                    }
                    exclude_private_v6 = true;
                }
                (RuleMatcher::IpCidr(IpNet::V4(n)), RuleAction::Direct) => {
                    excluded_v4.push(n.trunc());
                }
                (RuleMatcher::IpCidr(IpNet::V4(n)), _) => {
                    forced_v4.push(n.trunc());
                }
                (RuleMatcher::IpCidr(IpNet::V6(_)), _) => {
                    // IPv6 细粒度覆盖时保守交由用户态
                    break;
                }
                _ => {
                    // 遇到域名 / UID / 外部规则集 / match 等非静态规则，停止向下静态卸载
                    break;
                }
            }
        }

        if excluded_v4.is_empty() {
            routes_v4.push("0.0.0.0/0".to_string());
        } else {
            for net in compile_v4_complement(&excluded_v4, &forced_v4) {
                let s = net.to_string();
                if !routes_v4.contains(&s) {
                    routes_v4.push(s);
                }
            }
        }

        if exclude_private_v6 {
            routes_v6.push("2000::/3".to_string());
        } else {
            routes_v6.push("::/0".to_string());
        }

        if let Some(fp4) = fakeip_v4 {
            let s = fp4.trunc().to_string();
            if !routes_v4.contains(&s) {
                routes_v4.push(s);
            }
        }
        if let Some(fp6) = fakeip_v6 {
            let s = fp6.trunc().to_string();
            if !routes_v6.contains(&s) {
                routes_v6.push(s);
            }
        }
    }

    CompiledVpnRoutes {
        routes_v4,
        routes_v6,
        bypass_packages,
        needs_proxy_capture,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contains_v4(routes: &[String], ip: Ipv4Addr) -> bool {
        routes
            .iter()
            .filter_map(|s| s.parse::<Ipv4Net>().ok())
            .any(|n| n.contains(&ip))
    }

    #[test]
    fn default_profile_excludes_private_lan_and_keeps_mesh_and_public() {
        let rules = vec![
            RuleItem::from_config("rule-set", Some("builtin:mesh"), "MESH").unwrap(),
            RuleItem::from_config("rule-set", Some("builtin:private"), "DIRECT").unwrap(),
            RuleItem::from_config("rule-set", Some("builtin:cn-core"), "DIRECT").unwrap(),
            RuleItem::from_config("match", None, "PROXY").unwrap(),
        ];
        let mesh_v4 = vec!["100.64.51.0/24".parse().unwrap()];
        let fp4 = Some("198.18.0.0/15".parse().unwrap());
        let compiled = compile_vpn_routes(&rules, &mesh_v4, &[], fp4, None);

        assert!(compiled.needs_proxy_capture);
        // 物理局域网与无线 ADB 必须绕过 VPN
        assert!(!contains_v4(
            &compiled.routes_v4,
            Ipv4Addr::new(10, 10, 10, 190)
        ));
        assert!(!contains_v4(
            &compiled.routes_v4,
            Ipv4Addr::new(192, 168, 1, 1)
        ));
        assert!(!contains_v4(
            &compiled.routes_v4,
            Ipv4Addr::new(172, 16, 0, 1)
        ));
        // 虚拟网、FakeIP 与公网必须接管
        assert!(contains_v4(
            &compiled.routes_v4,
            Ipv4Addr::new(100, 64, 51, 20)
        ));
        assert!(contains_v4(
            &compiled.routes_v4,
            Ipv4Addr::new(198, 18, 0, 2)
        ));
        assert!(contains_v4(&compiled.routes_v4, Ipv4Addr::new(1, 1, 1, 1)));
        assert!(compiled.routes_v6.contains(&"2000::/3".to_string()));
    }

    #[test]
    fn explicit_private_rule_above_builtin_private_is_preserved_in_capture() {
        let rules = vec![
            RuleItem::from_config("rule-set", Some("builtin:mesh"), "MESH").unwrap(),
            RuleItem::from_config("ip-cidr", Some("10.99.99.99/32"), "REJECT").unwrap(),
            RuleItem::from_config("rule-set", Some("builtin:private"), "DIRECT").unwrap(),
            RuleItem::from_config("match", None, "PROXY").unwrap(),
        ];
        let compiled = compile_vpn_routes(&rules, &[], &[], None, None);

        // 显式拦截的小段必须保留进 TUN，其余 10.10.10.x 仍排除
        assert!(contains_v4(
            &compiled.routes_v4,
            Ipv4Addr::new(10, 99, 99, 99)
        ));
        assert!(!contains_v4(
            &compiled.routes_v4,
            Ipv4Addr::new(10, 10, 10, 117)
        ));
    }

    #[test]
    fn direct_only_profile_declares_zero_public_routes() {
        let rules = vec![RuleItem::from_config("rule-set", Some("builtin:mesh"), "MESH").unwrap()];
        let mesh_v4 = vec!["100.64.51.0/24".parse().unwrap()];
        let compiled = compile_vpn_routes(
            &rules,
            &mesh_v4,
            &[],
            Some("198.18.0.0/15".parse().unwrap()),
            None,
        );

        assert!(!compiled.needs_proxy_capture);
        assert_eq!(compiled.routes_v4, vec!["100.64.51.0/24".to_string()]);
        assert!(compiled.routes_v6.is_empty());
    }

    #[test]
    fn deleting_builtin_private_captures_all_ipv4() {
        let rules = vec![
            RuleItem::from_config("rule-set", Some("builtin:mesh"), "MESH").unwrap(),
            RuleItem::from_config("match", None, "PROXY").unwrap(),
        ];
        let compiled = compile_vpn_routes(&rules, &[], &[], None, None);

        assert!(compiled.needs_proxy_capture);
        assert!(compiled.routes_v4.contains(&"0.0.0.0/0".to_string()));
        assert!(compiled.routes_v6.contains(&"::/0".to_string()));
    }
}
