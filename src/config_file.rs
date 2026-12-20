use crate::override_engine::apply_overrides;
use anyhow::{Context, bail};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use vnt_core::context::config::{DEFAULT_CONTROL_LISTEN, DEFAULT_DNS_LISTEN};
use vnt_core::utils::paths;

pub use vnt_core::config_toml::*;

/// 按规范解析目标配置文件路径：`-c/--conf` > `GBOX_CONF`（由 clap 注入） > 固定默认路径。
pub fn resolve_config_path(cli_or_env_conf: Option<&Path>) -> anyhow::Result<PathBuf> {
    if let Some(p) = cli_or_env_conf {
        return Ok(p.to_path_buf());
    }
    paths::default_config_path()
}

/// 读取现有配置文件并应用纯内存 `-o` 覆盖（绝不触碰磁盘原文件）；文件缺失时清晰报错且绝不静默新建。
pub fn load_file_with_overrides(
    conf_path: &Path,
    overrides: &[String],
) -> anyhow::Result<(GboxFileConfig, PathBuf)> {
    if !conf_path.exists() {
        bail!(
            "配置文件不存在: {}（请先运行 'gbox config init' 创建配置，或通过 -c/--conf / GBOX_CONF 指定路径）",
            conf_path.display()
        );
    }
    let conf_dir = paths::config_base_dir(conf_path)?;
    let raw = std::fs::read_to_string(conf_path)
        .with_context(|| format!("读取配置文件 {} 失败", conf_path.display()))?;
    let mut doc: toml::Value = toml::from_str(&raw)
        .with_context(|| format!("解析 TOML 配置文件 {} 失败", conf_path.display()))?;
    apply_overrides(&mut doc, overrides)?;
    let file_cfg: GboxFileConfig = doc.try_into().with_context(|| {
        format!(
            "校验配置文件 {} 失败（严格 0 向下兼容）",
            conf_path.display()
        )
    })?;
    Ok((file_cfg, conf_dir))
}

/// 解析冷启动 / 配置存在的 `identity_file` 路径，遵循 `-c > GBOX_CONF > 固定默认路径` 与 `-o device.identity_file=...`。
pub fn resolve_identity_file_for_key_cmd(
    cli_or_env_conf: Option<&Path>,
    overrides: &[String],
) -> anyhow::Result<(PathBuf, PathBuf)> {
    let conf_path = resolve_config_path(cli_or_env_conf)?;
    let conf_dir = paths::config_base_dir(&conf_path)?;
    let file_cfg = if conf_path.exists() {
        load_file_with_overrides(&conf_path, overrides)?.0
    } else {
        let mut doc = toml::Value::Table(toml::Table::new());
        apply_overrides(&mut doc, overrides)?;
        doc.try_into::<GboxFileConfig>()
            .context("应用 -o 覆盖参数失败")?
    };
    let id_path = file_cfg
        .device
        .identity_file
        .map(|p| paths::resolve_relative_to(&conf_dir, &p))
        .unwrap_or_else(|| conf_dir.join("node.key"));
    Ok((conf_path, id_path))
}

/// 解析本地控制接口监听地址、配置中 `dns_listen` 与本地 `node.key` 路径（冷启动或无 `gbox.toml` 时自动退化为默认端口）。
pub fn resolve_local_control_endpoint(
    cli_conf: Option<&Path>,
    overrides: &[String],
) -> anyhow::Result<(SocketAddr, Option<SocketAddr>, PathBuf)> {
    let conf_path = resolve_config_path(cli_conf)?;
    let conf_dir = paths::config_base_dir(&conf_path)?;
    let default_ctrl: SocketAddr = DEFAULT_CONTROL_LISTEN.parse().expect("valid control addr");
    let default_dns: SocketAddr = DEFAULT_DNS_LISTEN.parse().expect("valid dns addr");
    if !conf_path.exists() {
        let mut doc = toml::Value::Table(toml::Table::new());
        apply_overrides(&mut doc, overrides)?;
        let file_cfg: GboxFileConfig = doc.try_into()?;
        let id_path = file_cfg
            .device
            .identity_file
            .map(|p| paths::resolve_relative_to(&conf_dir, &p))
            .unwrap_or_else(|| conf_dir.join("node.key"));
        let ctrl_addr = file_cfg
            .control
            .listen
            .as_ref()
            .and_then(|v| v.first().copied())
            .unwrap_or(default_ctrl);
        return Ok((ctrl_addr, Some(default_dns), id_path));
    }

    let (file_cfg, conf_dir) = load_file_with_overrides(&conf_path, overrides)?;
    let id_path = file_cfg
        .device
        .identity_file
        .map(|p| paths::resolve_relative_to(&conf_dir, &p))
        .unwrap_or_else(|| conf_dir.join("node.key"));
    let ctrl_addr = file_cfg
        .control
        .listen
        .as_ref()
        .and_then(|v| v.first().copied())
        .unwrap_or(default_ctrl);
    let dns_addr = match file_cfg.dns.listen.as_deref() {
        None => Some(default_dns),
        Some(raw) => parse_dns_listen(raw)?,
    };
    Ok((ctrl_addr, dns_addr, id_path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use vnt_core::capabilities::CapabilitySet;
    use vnt_core::context::config::{DeviceMode, LogLevel};
    use vnt_core::identity::NetworkRootFile;
    use vnt_core::rules::RuleAction;

    #[test]
    fn resolves_relative_paths_against_config_dir_and_applies_memory_overrides() {
        let temp = std::env::temp_dir().join(format!(
            "gbox-stage25-cfg-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).unwrap();
        let conf_path = temp.join("gbox.toml");

        let root_home = NetworkRootFile::generate("home", None).unwrap();
        let root_path = temp.join("home.root.json");
        root_home.save(&root_path).unwrap();

        let original_toml = r#"
[device]
name = "edge-box"
identity_file = "./keys/node.key"
governance_dir = "gov"
log_level = "warn"

[tun]
name = "gbox0"
mtu = 1380

[p2p]
tunnel_addr = ["0.0.0.0:29873"]

[dns]
listen = "127.0.0.1:53530"

[[networks]]
name = "home"
root_key_file = "./home.root.json"
device_mode = "tap"
tap_name = "gboxtap-custom"
tap_mtu = 1420

[networks.p2p]
peers = ["udp://1.2.3.4:29873"]
fec = false

[networks.capabilities]
offer = ["l3_mesh"]
accept = ["all"]

[networks.subnet]
export = ["192.168.1.0/24"]
auto_sync = true

[networks.dns]
private_suffixes = ["home.lan"]
lan_hosts = { NAS = "192.168.1.50" }

[[profiles]]
name = "default"
rules = [{ type = "match", action = "DIRECT" }]
"#;
        std::fs::write(&conf_path, original_toml).unwrap();

        let overrides = vec![
            "tun.mtu=1400".into(),
            "networks.home.p2p.fec=true".into(),
            "networks.home.capabilities.offer+=remote_dns".into(),
            "networks.home.capabilities.accept-=public_egress".into(),
            "networks.home.subnet.export+=10.10.0.0/16".into(),
        ];
        let (file_cfg, conf_dir) = load_file_with_overrides(&conf_path, &overrides).unwrap();
        let resolved = resolve_and_validate(&file_cfg, &conf_path, &conf_dir, false).unwrap();

        // 磁盘原文件绝不被 -o 修改
        assert_eq!(std::fs::read_to_string(&conf_path).unwrap(), original_toml);

        assert_eq!(resolved.kernel_config.global.mtu, Some(1400));
        assert_eq!(
            resolved.kernel_config.global.identity_file,
            Some(temp.join("./keys/node.key"))
        );
        assert_eq!(
            resolved.kernel_config.global.governance_dir,
            Some(temp.join("gov"))
        );
        assert_eq!(resolved.kernel_config.global.log_level, LogLevel::Warn);

        let net = &resolved.kernel_config.networks[0];
        assert_eq!(net.device_mode, DeviceMode::Tap);
        assert_eq!(net.tun_name.as_deref(), Some("gboxtap-custom"));
        assert_eq!(net.mtu, Some(1420));
        assert!(net.fec);
        assert!(net.auto_sync_subnet);
        assert_eq!(
            net.offer_capabilities,
            CapabilitySet::L3_MESH.union(CapabilitySet::REMOTE_DNS)
        );
        assert!(
            !net.accept_capabilities
                .contains(CapabilitySet::PUBLIC_EGRESS)
        );
        assert!(net.accept_capabilities.contains(CapabilitySet::L3_MESH));
        assert_eq!(net.output.len(), 2);
        assert_eq!(
            net.lan_hosts.get("nas"),
            Some(&Ipv4Addr::new(192, 168, 1, 50))
        );

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn missing_config_path_fails_without_writing_any_file() {
        let temp = std::env::temp_dir().join(format!(
            "gbox-stage25-missing-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let missing = temp.join("nonexistent/gbox.toml");
        assert!(load_file_with_overrides(&missing, &[]).is_err());
        assert!(!missing.exists());
        assert!(!temp.exists());
    }

    #[test]
    fn stage3_proxy_dns_profile_and_missing_feature_checks() {
        let temp = std::env::temp_dir().join(format!(
            "gbox-stage3-cfg-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).unwrap();
        let conf_path = temp.join("gbox.toml");
        let toml_body = r#"
active_profile = "rule"

[device]
name = "stage3-node"

[dns]
listen = "127.0.0.1:53530"

[dns.direct]
upstreams = ["udp://223.5.5.5:53"]

[dns.fakeip]
enabled = true
ipv4_cidr = "198.18.0.0/15"
ipv6_cidr = "fc00::/18"

[dns.sniffing]
tls = true
http = true
override_dest = true

[[subscriptions]]
name = "main-sub"
url = "https://example.com/sub"
auto_tags = true

[[nodes]]
name = "ss-hk"
type = "ss"
server = "1.2.3.4"
port = 8388
cipher = "2022-blake3-aes-128-gcm"
password = "aaaaaaaaaaaaaaaaaaaaaa=="

[[node_groups]]
name = "PROXY"
strategy = "url_test"
members = ["ss-hk"]
tolerance_ms = 50

[[rules]]
type = "domain-suffix"
value = "cn"
action = "DIRECT"

[[profiles]]
name = "rule"
"#;
        std::fs::write(&conf_path, toml_body).unwrap();
        let (file_cfg, conf_dir) = load_file_with_overrides(&conf_path, &[]).unwrap();
        let resolved = resolve_and_validate(&file_cfg, &conf_path, &conf_dir, false).unwrap();
        assert!(resolved.kernel_config.proxy.dns_fakeip.enabled);
        assert_eq!(resolved.kernel_config.proxy.nodes.len(), 1);
        assert_eq!(resolved.kernel_config.proxy.groups.len(), 1);
        assert_eq!(resolved.kernel_config.proxy.subscriptions.len(), 1);
        assert_eq!(resolved.kernel_config.proxy.rules.len(), 1);
        assert_eq!(
            resolved.kernel_config.proxy.default_rule_action,
            RuleAction::Direct
        );

        // 旧字段 rules_mode / default_group 必须被 deny_unknown_fields 拒绝
        for bad_profile in [
            "[[profiles]]\nname = \"rule\"\nrules_mode = \"builtin\"\n",
            "[[profiles]]\nname = \"rule\"\ndefault_group = \"PROXY\"\n",
        ] {
            assert!(
                toml::from_str::<GboxFileConfig>(bad_profile).is_err(),
                "must reject legacy profile field: {bad_profile}"
            );
        }

        // deny_unknown_fields on Stage 3 section
        let bad_conf = temp.join("bad.toml");
        std::fs::write(
            &bad_conf,
            format!("{toml_body}\n[dns.unknown_block]\nfoo = 1\n"),
        )
        .unwrap();
        assert!(load_file_with_overrides(&bad_conf, &[]).is_err());

        // Missing feature check for router-lite (without transport-tls)
        #[cfg(not(feature = "transport-tls"))]
        {
            let trojan_no_tls = NodeSection {
                name: "tr-test".into(),
                kind: Some("trojan".into()),
                server: Some("1.2.3.4".into()),
                port: Some(443),
                password: Some("secret".into()),
                udp: Some(true),
                ..Default::default()
            };
            let err = node_section_to_config(&trojan_no_tls).unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                msg.contains("transport-tls"),
                "expected missing feature error mentioning transport-tls, got: {msg}"
            );
        }

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn stage4_control_section_validation_overrides_and_disabled_networks() {
        let temp = std::env::temp_dir().join(format!(
            "gbox-stage4-cfg-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).unwrap();
        let conf_path = temp.join("gbox.toml");
        let admin1 = vnt_core::identity::NodeKeypair::generate().unwrap();
        let admin2 = vnt_core::identity::NodeKeypair::generate().unwrap();
        let net_root = vnt_core::identity::NetworkRootFile::generate("lab", None).unwrap();
        let invite_uri = net_root.to_invite(vec![]).unwrap().to_uri().unwrap();

        let body = format!(
            r#"
[device]
name = "s4-node"

[control]
enabled = true
listen = ["127.0.0.1:53531"]
admin_peers = ["{}"]
rollback_timeout_sec = 30

[[networks]]
name = "lab"
enabled = false
invite = "{invite_uri}"

[[profiles]]
name = "default"
rules = [
    {{ type = "rule-set", value = "builtin:cn-core", action = "DIRECT" }},
    {{ type = "match", action = "PROXY" }},
]
"#,
            admin1.public_id().to_b64()
        );
        std::fs::write(&conf_path, &body).unwrap();

        let (file_cfg, conf_dir) = load_file_with_overrides(&conf_path, &[]).unwrap();
        let resolved = resolve_and_validate(&file_cfg, &conf_path, &conf_dir, false).unwrap();
        assert_eq!(resolved.kernel_config.networks.len(), 0);
        assert_eq!(resolved.kernel_config.disabled_networks.len(), 1);
        assert_eq!(resolved.kernel_config.global.control.admin_peers.len(), 1);
        assert_eq!(
            resolved.kernel_config.global.control.rollback_timeout_sec,
            30
        );

        // -o 内存覆盖 rollback_timeout_sec 与 admin_peers+=
        let ovr = vec![
            "control.rollback_timeout_sec=45".to_string(),
            format!("control.admin_peers+={}", admin2.public_id().to_b64()),
        ];
        let (file_cfg2, _) = load_file_with_overrides(&conf_path, &ovr).unwrap();
        let resolved2 = resolve_and_validate(&file_cfg2, &conf_path, &conf_dir, false).unwrap();
        assert_eq!(
            resolved2.kernel_config.global.control.rollback_timeout_sec,
            45
        );
        assert_eq!(resolved2.kernel_config.global.control.admin_peers.len(), 2);
        assert_eq!(std::fs::read_to_string(&conf_path).unwrap(), body);

        // 未知字段拒绝
        let bad_unknown = format!("{body}\n[control]\nbogus_key = true\n");
        assert!(validate_toml_str(&bad_unknown, &conf_path, &conf_dir, false).is_err());

        // 公网 / 通配监听拒绝 & 越界回滚超时拒绝
        for bad_listen in [
            "[\"0.0.0.0:53531\"]",
            "[\"[::]:53531\"]",
            "[\"8.8.8.8:53531\"]",
            "[\"192.168.1.1:53531\"]",
        ] {
            let bad = format!("[control]\nlisten = {bad_listen}\n");
            assert!(
                validate_toml_str(&bad, &conf_path, &conf_dir, false).is_err(),
                "must reject {bad_listen}"
            );
        }
        for bad_to in [0, 4, 601] {
            let bad = format!("[control]\nrollback_timeout_sec = {bad_to}\n");
            assert!(
                validate_toml_str(&bad, &conf_path, &conf_dir, false).is_err(),
                "must reject timeout {bad_to}"
            );
        }

        let _ = std::fs::remove_dir_all(&temp);
    }
}
