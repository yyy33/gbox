use anyhow::{anyhow, bail};
use serde::Deserialize;

const ATOMIC_CAPABILITIES: [&str; 5] = [
    "public_egress",
    "l3_mesh",
    "subnet_export",
    "anchor_relay",
    "remote_dns",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OverrideOp {
    Set,
    Append,
    Remove,
}

#[derive(Debug, Clone)]
struct ParsedOverride {
    segments: Vec<String>,
    op: OverrideOp,
    value: toml::Value,
}

#[derive(Deserialize)]
struct RhsHolder {
    v: toml::Value,
}

/// 将全部 `-o / --override` 表达式按顺序应用到内存中的 TOML 文档，绝不触碰磁盘原文件。
pub fn apply_overrides(root: &mut toml::Value, overrides: &[String]) -> anyhow::Result<()> {
    for raw in overrides {
        let parsed = parse_override_expr(raw)?;
        apply_single_override(root, &parsed)?;
    }
    Ok(())
}

fn parse_override_expr(raw: &str) -> anyhow::Result<ParsedOverride> {
    let eq_pos = raw.find('=').ok_or_else(|| {
        anyhow!("invalid override '{raw}', expected PATH=VAL / PATH+=VAL / PATH-=VAL")
    })?;
    if eq_pos == 0 {
        bail!("invalid override '{raw}': missing path before '='");
    }

    let bytes = raw.as_bytes();
    let (op, raw_path) = match bytes[eq_pos - 1] {
        b'+' => (OverrideOp::Append, &raw[..eq_pos - 1]),
        b'-' => (OverrideOp::Remove, &raw[..eq_pos - 1]),
        _ => (OverrideOp::Set, &raw[..eq_pos]),
    };

    let raw_path = raw_path.trim();
    if raw_path.is_empty() {
        bail!("invalid override '{raw}': empty path");
    }
    let mut segments = Vec::new();
    for seg in raw_path.split('.') {
        let seg = seg.trim();
        if seg.is_empty() {
            bail!("invalid override path '{raw_path}': empty path segment");
        }
        segments.push(seg.to_string());
    }

    let raw_val = &raw[eq_pos + 1..];
    let value = parse_rhs_value(raw_val, &segments, op)?;
    Ok(ParsedOverride {
        segments,
        op,
        value,
    })
}

fn parse_rhs_value(
    raw_val: &str,
    segments: &[String],
    op: OverrideOp,
) -> anyhow::Result<toml::Value> {
    let trimmed = raw_val.trim();
    if trimmed.is_empty() {
        bail!("override '{}' has empty value", segments.join("."));
    }

    let looks_like_toml_container_or_quote = (trimmed.starts_with('[') && trimmed.ends_with(']'))
        || (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2);

    let snippet = format!("v = {trimmed}");
    match toml::from_str::<RhsHolder>(&snippet) {
        Ok(holder) => Ok(holder.v),
        Err(err) => {
            if looks_like_toml_container_or_quote {
                bail!(
                    "invalid TOML literal for '{}': {trimmed} ({err})",
                    segments.join(".")
                );
            }
            if op == OverrideOp::Set && trimmed.contains(',') && !trimmed.contains("://") {
                // `target,turn_ip` / `mapped,actual` 等本身包含逗号的单条规则字符串保留为单值 String
                Ok(toml::Value::String(trimmed.to_string()))
            } else {
                Ok(toml::Value::String(trimmed.to_string()))
            }
        }
    }
}

fn apply_single_override(root: &mut toml::Value, op: &ParsedOverride) -> anyhow::Result<()> {
    let mut current = root;
    for seg in &op.segments[..op.segments.len() - 1] {
        current = navigate_intermediate(current, seg)?;
    }

    let leaf = op
        .segments
        .last()
        .expect("override segments validated non-empty");
    let table = current.as_table_mut().ok_or_else(|| {
        anyhow!(
            "cannot assign '{}' on a non-table TOML node",
            op.segments.join(".")
        )
    })?;

    match op.op {
        OverrideOp::Set => {
            table.insert(leaf.clone(), op.value.clone());
        }
        OverrideOp::Append => {
            if !table.contains_key(leaf) {
                let baseline = default_array_baseline(&op.segments);
                table.insert(leaf.clone(), toml::Value::Array(baseline));
            }
            let target = table
                .get_mut(leaf)
                .and_then(toml::Value::as_array_mut)
                .ok_or_else(|| {
                    anyhow!(
                        "override '+=' on '{}' requires an array target",
                        op.segments.join(".")
                    )
                })?;
            let items = flatten_array_items(&op.value);
            for item in items {
                if !target.contains(&item) {
                    target.push(item);
                }
            }
        }
        OverrideOp::Remove => {
            if !table.contains_key(leaf) {
                let baseline = default_array_baseline(&op.segments);
                table.insert(leaf.clone(), toml::Value::Array(baseline));
            }
            let target = table
                .get_mut(leaf)
                .and_then(toml::Value::as_array_mut)
                .ok_or_else(|| {
                    anyhow!(
                        "override '-=' on '{}' requires an array target",
                        op.segments.join(".")
                    )
                })?;
            let items = flatten_array_items(&op.value);
            let is_caps = is_capabilities_field(&op.segments);
            if is_caps {
                subtract_capabilities(target, &items);
            } else {
                target.retain(|existing| !items.contains(existing));
            }
        }
    }
    Ok(())
}

fn navigate_intermediate<'a>(
    node: &'a mut toml::Value,
    segment: &str,
) -> anyhow::Result<&'a mut toml::Value> {
    match node {
        toml::Value::Table(map) => {
            let entry = map
                .entry(segment.to_string())
                .or_insert_with(|| toml::Value::Table(toml::Table::new()));
            Ok(entry)
        }
        toml::Value::Array(arr) => {
            let found = arr.iter_mut().find(|item| {
                item.as_table()
                    .and_then(|t| t.get("name"))
                    .and_then(toml::Value::as_str)
                    == Some(segment)
            });
            found.ok_or_else(|| anyhow!("entry '{segment}' not found in TOML array"))
        }
        _ => Err(anyhow!(
            "cannot traverse segment '{segment}' on non-container TOML value"
        )),
    }
}

fn flatten_array_items(val: &toml::Value) -> Vec<toml::Value> {
    match val {
        toml::Value::Array(items) => items.clone(),
        other => vec![other.clone()],
    }
}

fn is_capabilities_field(segments: &[String]) -> bool {
    segments.len() == 4
        && segments[0] == "networks"
        && segments[2] == "capabilities"
        && (segments[3] == "offer" || segments[3] == "accept")
}

fn default_array_baseline(segments: &[String]) -> Vec<toml::Value> {
    if segments.len() == 4 && segments[0] == "networks" && segments[2] == "capabilities" {
        match segments[3].as_str() {
            "offer" => return vec![toml::Value::String("l3_mesh".to_string())],
            "accept" => return vec![toml::Value::String("all".to_string())],
            _ => {}
        }
    }
    Vec::new()
}

fn subtract_capabilities(target: &mut Vec<toml::Value>, removals: &[toml::Value]) {
    let has_all = target.iter().any(|v| {
        v.as_str()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("all"))
    });
    if has_all {
        let mut expanded: Vec<toml::Value> = ATOMIC_CAPABILITIES
            .iter()
            .map(|cap| toml::Value::String((*cap).to_string()))
            .collect();
        for existing in target.iter() {
            let Some(name) = existing.as_str() else {
                expanded.push(existing.clone());
                continue;
            };
            if name.trim().eq_ignore_ascii_case("all") {
                continue;
            }
            if !expanded
                .iter()
                .any(|e| e.as_str().is_some_and(|s| s.eq_ignore_ascii_case(name)))
            {
                expanded.push(existing.clone());
            }
        }
        *target = expanded;
    }

    let remove_all = removals.iter().any(|v| {
        v.as_str()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("all"))
    });
    if remove_all {
        target.clear();
        return;
    }

    target.retain(|existing| {
        let Some(existing_str) = existing.as_str() else {
            return !removals.contains(existing);
        };
        !removals.iter().any(|rem| {
            rem.as_str()
                .is_some_and(|r| r.trim().eq_ignore_ascii_case(existing_str.trim()))
        })
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_doc() -> toml::Value {
        toml::from_str(
            r#"
[device]
name = "node-a"

[tun]
name = "gbox0"
mtu = 1380

[[networks]]
name = "home"
invite = "gbox://join?v=2&p=old"

[networks.p2p]
peers = ["udp://1.1.1.1:29873"]
fec = false

[[networks]]
name = "work"
invite = "gbox://join?v=2&p=work"
"#,
        )
        .unwrap()
    }

    #[test]
    fn overrides_scalar_values_and_values_containing_equals() {
        let mut doc = sample_doc();
        apply_overrides(
            &mut doc,
            &[
                "tun.mtu=1400".into(),
                "dns.listen=off".into(),
                "device.name=\"123\"".into(),
                "networks.home.p2p.fec=true".into(),
                "networks.home.invite=gbox://join?v=2&p=new=val".into(),
                "p2p.tunnel_addr+=[::]:29873".into(),
            ],
        )
        .unwrap();

        assert_eq!(doc["tun"]["mtu"].as_integer(), Some(1400));
        assert_eq!(doc["dns"]["listen"].as_str(), Some("off"));
        assert_eq!(doc["device"]["name"].as_str(), Some("123"));
        assert_eq!(doc["networks"][0]["p2p"]["fec"].as_bool(), Some(true));
        assert_eq!(
            doc["networks"][0]["invite"].as_str(),
            Some("gbox://join?v=2&p=new=val")
        );
        assert_eq!(
            doc["p2p"]["tunnel_addr"].as_array().unwrap(),
            &vec![toml::Value::String("[::]:29873".into())]
        );
    }

    #[test]
    fn supports_array_set_append_dedup_and_remove() {
        let mut doc = sample_doc();
        apply_overrides(
            &mut doc,
            &[
                "networks.home.p2p.peers+=udp://1.1.1.1:29873".into(),
                "networks.home.p2p.peers+=tcp://2.2.2.2:29873".into(),
                "networks.home.p2p.peers-=udp://1.1.1.1:29873".into(),
                "networks.home.subnet.export+=[\"192.168.10.0/24\",\"10.0.0.0/8\"]".into(),
            ],
        )
        .unwrap();

        assert_eq!(
            doc["networks"][0]["p2p"]["peers"].as_array().unwrap(),
            &vec![toml::Value::String("tcp://2.2.2.2:29873".into())]
        );
        assert_eq!(
            doc["networks"][0]["subnet"]["export"].as_array().unwrap(),
            &vec![
                toml::Value::String("192.168.10.0/24".into()),
                toml::Value::String("10.0.0.0/8".into()),
            ]
        );

        apply_overrides(&mut doc, &["networks.home.subnet.export=[]".into()]).unwrap();
        assert!(
            doc["networks"][0]["subnet"]["export"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn capabilities_subtract_expands_all_and_preserves_offer_default() {
        let mut doc = sample_doc();
        apply_overrides(
            &mut doc,
            &[
                "networks.home.capabilities.accept-=public_egress".into(),
                "networks.home.capabilities.offer+=remote_dns".into(),
            ],
        )
        .unwrap();

        assert_eq!(
            doc["networks"][0]["capabilities"]["accept"]
                .as_array()
                .unwrap(),
            &vec![
                toml::Value::String("l3_mesh".into()),
                toml::Value::String("subnet_export".into()),
                toml::Value::String("anchor_relay".into()),
                toml::Value::String("remote_dns".into()),
            ]
        );
        assert_eq!(
            doc["networks"][0]["capabilities"]["offer"]
                .as_array()
                .unwrap(),
            &vec![
                toml::Value::String("l3_mesh".into()),
                toml::Value::String("remote_dns".into()),
            ]
        );

        // 显式写入 ["all"] 时再减项同样先展开全集
        let mut doc2 = sample_doc();
        apply_overrides(
            &mut doc2,
            &[
                "networks.work.capabilities.offer=[\"all\"]".into(),
                "networks.work.capabilities.offer-=anchor_relay".into(),
                "networks.work.capabilities.accept-=all".into(),
            ],
        )
        .unwrap();
        assert_eq!(
            doc2["networks"][1]["capabilities"]["offer"]
                .as_array()
                .unwrap(),
            &vec![
                toml::Value::String("public_egress".into()),
                toml::Value::String("l3_mesh".into()),
                toml::Value::String("subnet_export".into()),
                toml::Value::String("remote_dns".into()),
            ]
        );
        assert!(
            doc2["networks"][1]["capabilities"]["accept"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn rejects_missing_network_name_and_type_mismatch() {
        let mut doc = sample_doc();
        assert!(apply_overrides(&mut doc, &["networks.missing.p2p.fec=true".into()]).is_err());
        assert!(apply_overrides(&mut doc, &["tun.mtu+=10".into()]).is_err());
        assert!(apply_overrides(&mut doc, &["tun.mtu-=10".into()]).is_err());
        assert!(apply_overrides(&mut doc, &["=bad".into()]).is_err());
    }

    #[test]
    fn overrides_stage3_named_arrays_and_nested_dns() {
        let mut doc: toml::Value = toml::from_str(
            r#"
active_profile = "rule"

[dns.fakeip]
enabled = true
cidr = "198.18.0.0/15"

[[node_groups]]
name = "PROXY"
strategy = "url_test"
members = ["node-a"]
tolerance_ms = 50

[[subscriptions]]
name = "airport"
url = "https://example.com/sub"
auto_tags = true
"#,
        )
        .unwrap();

        apply_overrides(
            &mut doc,
            &[
                "active_profile=global".into(),
                "dns.fakeip.enabled=false".into(),
                "node_groups.PROXY.tolerance_ms=100".into(),
                "node_groups.PROXY.members+=node-b".into(),
                "subscriptions.airport.auto_tags=false".into(),
            ],
        )
        .unwrap();

        assert_eq!(doc["active_profile"].as_str(), Some("global"));
        assert_eq!(doc["dns"]["fakeip"]["enabled"].as_bool(), Some(false));
        let groups = doc["node_groups"].as_array().unwrap();
        assert_eq!(groups[0]["tolerance_ms"].as_integer(), Some(100));
        assert_eq!(
            groups[0]["members"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|v| v.as_str())
                .collect::<Vec<_>>(),
            vec!["node-a", "node-b"]
        );
        let subs = doc["subscriptions"].as_array().unwrap();
        assert_eq!(subs[0]["auto_tags"].as_bool(), Some(false));
    }
}
