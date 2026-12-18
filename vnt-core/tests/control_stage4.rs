use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use vnt_core::context::config::{
    ControlConfig, DEFAULT_CONTROL_LISTEN, DEFAULT_CONTROL_ROLLBACK_TIMEOUT_SEC, DeviceMode,
    KernelConfig, KernelGlobalConfig, validate_control_listen_addr,
};
use vnt_core::control::{
    CONTROL_REPLAY_WINDOW_MS, ControlClient, ControlConfigBridge, ControlRpcError,
    MAX_CONTROL_FRAME_BYTES, NonceReplayCache, now_unix_ms, read_frame, sign_control_request,
    verify_signed_request,
};
use vnt_core::core::kernel_hub::KernelHub;
use vnt_core::identity::NodeKeypair;
use vnt_core::log_manager::LogManager;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vnt-stage4-{label}-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_loopback_port() -> u16 {
    let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    sock.local_addr().unwrap().port()
}

/// 轻量测试用 ConfigBridge：用极简 `device_name=...` / `rollback_timeout=...` 行文本映射 KernelConfig，
/// 同时模拟原子落盘并在特定关键字 `FORCE_APPLY_ERROR` 时生成会触发 `apply_runtime_config` 失败的全局配置（或正常映射）。
struct MockDiskBridge {
    conf_path: PathBuf,
    id_path: PathBuf,
    gov_dir: PathBuf,
    ctrl_addr: SocketAddr,
    admin_pub: vnt_core::identity::NodePublicId,
}

impl MockDiskBridge {
    fn base_kernel(
        &self,
        device_name: &str,
        timeout_sec: u64,
        _force_bad_tun: bool,
    ) -> KernelConfig {
        let mock_node = vnt_core::proxy::uri::parse_proxy_uri(
            "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:65530#mock-vless",
            Some("mock-vless"),
        )
        .unwrap();
        let disabled_root = vnt_core::identity::NetworkRootFile::generate("labdown", None).unwrap();
        let disabled_net = vnt_core::context::config::Config {
            device_mode: DeviceMode::Tun,
            network_name: "labdown".into(),
            root_pub: Some(disabled_root.root_pub),
            network_psk: Some(disabled_root.network_psk().unwrap()),
            ip: Some(
                vnt_core::context::config::VirtualIp::new(
                    std::net::Ipv4Addr::new(100, 64, 88, 1),
                    24,
                )
                .unwrap(),
            ),
            ula_prefix: Some(disabled_root.ula_prefix_v6),
            identity_file: Some(self.id_path.clone()),
            governance_dir: Some(self.gov_dir.clone()),
            device_id: format!("dev-{device_name}"),
            device_name: device_name.to_string(),
            ..Default::default()
        };
        KernelConfig {
            global: KernelGlobalConfig {
                device_name: device_name.to_string(),
                identity_file: Some(self.id_path.clone()),
                governance_dir: Some(self.gov_dir.clone()),
                tunnel_addr: vec![SocketAddr::from(([127, 0, 0, 1], free_loopback_port()))],
                dns_listen: None,
                control: ControlConfig {
                    enabled: true,
                    listen: vec![self.ctrl_addr],
                    admin_peers: vec![self.admin_pub],
                    rollback_timeout_sec: timeout_sec,
                },
                ..KernelGlobalConfig::default()
            },
            disabled_networks: vec![disabled_net],
            proxy: vnt_core::context::config::KernelProxyConfig {
                nodes: vec![mock_node],
                ..Default::default()
            },
            ..KernelConfig::default()
        }
    }
}

impl ControlConfigBridge for MockDiskBridge {
    fn validate_toml(&self, raw_toml: &str) -> anyhow::Result<KernelConfig> {
        let mut device_name = None;
        let mut timeout_sec = 30u64;
        let mut force_bad_apply = false;
        for line in raw_toml.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                match k.trim() {
                    "device_name" => device_name = Some(v.trim().to_string()),
                    "rollback_timeout_sec" => {
                        timeout_sec = v.trim().parse().context("invalid rollback_timeout_sec")?;
                    }
                    "force_bad_apply" => {
                        force_bad_apply = v.trim() == "true";
                    }
                    other => bail!("未知测试配置字段 '{other}'"),
                }
            } else {
                bail!("非法配置行: {line}");
            }
        }
        let name = device_name.ok_or_else(|| anyhow::anyhow!("缺少 device_name"))?;
        let mut cfg = self.base_kernel(&name, timeout_sec, false);
        if force_bad_apply {
            let root = vnt_core::identity::NetworkRootFile::generate("badapply", None).unwrap();
            let mut bad_net = vnt_core::context::config::Config {
                device_mode: DeviceMode::Tap,
                network_name: "badapply".into(),
                root_pub: Some(root.root_pub),
                network_psk: Some(root.network_psk().unwrap()),
                ip: Some(
                    vnt_core::context::config::VirtualIp::new(
                        std::net::Ipv4Addr::new(100, 64, 99, 1),
                        24,
                    )
                    .unwrap(),
                ),
                ula_prefix: Some(root.ula_prefix_v6),
                tun_name: Some("bad/ifname/way/too/long/xxxxxxxxxxxxxxxx".into()),
                identity_file: Some(self.id_path.clone()),
                governance_dir: Some(self.gov_dir.clone()),
                device_id: format!("dev-{name}"),
                device_name: name,
                ..Default::default()
            };
            bad_net.network_name = "badapply".into();
            cfg.networks.push(bad_net);
        }
        Ok(cfg)
    }

    fn read_disk_toml(&self) -> anyhow::Result<String> {
        std::fs::read_to_string(&self.conf_path).context("read mock config")
    }

    fn commit_toml_atomic(&self, raw_toml: &str) -> anyhow::Result<()> {
        let tmp = self.conf_path.with_extension("toml.tmp");
        std::fs::write(&tmp, raw_toml)?;
        std::fs::rename(&tmp, &self.conf_path)?;
        Ok(())
    }

    fn render_with_active_profile(&self, raw_toml: &str, profile: &str) -> anyhow::Result<String> {
        Ok(format!("{raw_toml}\n# active_profile={profile}\n"))
    }

    fn config_path_display(&self) -> String {
        self.conf_path.display().to_string()
    }
}

#[test]
fn control_auth_allows_self_and_admin_rejects_ordinary_expired_tampered_and_replay() {
    let self_kp = NodeKeypair::generate().unwrap();
    let admin_kp = NodeKeypair::generate().unwrap();
    let peer_kp = NodeKeypair::generate().unwrap();
    let cache = NonceReplayCache::default();
    let now = now_unix_ms();

    // 1. 本机 self_pub 放行（即使 admin_peers 为空）
    let req_self = sign_control_request(&self_kp, "daemon.status", "{}".into(), now, [1u8; 16]);
    let (caller, _) =
        verify_signed_request(&req_self, self_kp.public_id(), &[], &cache, now).unwrap();
    assert_eq!(caller, self_kp.public_id());

    // 2. admin_peers 白名单成员放行
    let req_admin =
        sign_control_request(&admin_kp, "net.list", r#"{"a":1}"#.into(), now, [2u8; 16]);
    let (caller, val) = verify_signed_request(
        &req_admin,
        self_kp.public_id(),
        &[admin_kp.public_id()],
        &cache,
        now,
    )
    .unwrap();
    assert_eq!(caller, admin_kp.public_id());
    assert_eq!(val["a"], 1);

    // 3. 同一 (caller, nonce) 再次提交必须触发防重放拒收 (401)
    let (code, _) = verify_signed_request(
        &req_admin,
        self_kp.public_id(),
        &[admin_kp.public_id()],
        &cache,
        now,
    )
    .unwrap_err();
    assert_eq!(code, 401);

    // 4. 同网普通节点不在 admin_peers -> 严格 403 拒绝
    let req_peer = sign_control_request(&peer_kp, "daemon.status", "{}".into(), now, [3u8; 16]);
    let (code, _) = verify_signed_request(
        &req_peer,
        self_kp.public_id(),
        &[admin_kp.public_id()],
        &cache,
        now,
    )
    .unwrap_err();
    assert_eq!(code, 403);

    // 5. 篡改原始线上传输参数 params_raw（甚至改成非 JSON），在反序列化前即验签拒绝 401
    let mut tampered = sign_control_request(
        &admin_kp,
        "config.push",
        r#"{"x":1}"#.into(),
        now,
        [4u8; 16],
    );
    tampered.params_raw = "not-json-tampered".into();
    let (code, _) = verify_signed_request(
        &tampered,
        self_kp.public_id(),
        &[admin_kp.public_id()],
        &cache,
        now,
    )
    .unwrap_err();
    assert_eq!(code, 401);

    // 6. 超出 ±120s 时间窗拒收 401
    let expired = sign_control_request(
        &admin_kp,
        "daemon.status",
        "{}".into(),
        now - CONTROL_REPLAY_WINDOW_MS - 1_000,
        [5u8; 16],
    );
    let (code, _) = verify_signed_request(
        &expired,
        self_kp.public_id(),
        &[admin_kp.public_id()],
        &cache,
        now,
    )
    .unwrap_err();
    assert_eq!(code, 401);
}

#[test]
fn control_listen_validator_enforces_zero_public_exposure() {
    assert_eq!(DEFAULT_CONTROL_LISTEN, "127.0.0.1:53531");
    assert_eq!(DEFAULT_CONTROL_ROLLBACK_TIMEOUT_SEC, 30);
    for ok in [
        "127.0.0.1:53531",
        "[::1]:53531",
        "100.64.0.1:53531",
        "100.127.255.254:53531",
        "[fd12:3456:789a::1]:53531",
    ] {
        validate_control_listen_addr(ok.parse().unwrap())
            .unwrap_or_else(|e| panic!("expected ok for {ok}: {e}"));
    }
    for bad in [
        "0.0.0.0:53531",
        "[::]:53531",
        "8.8.8.8:53531",
        "192.168.1.1:53531",
        "10.0.0.1:53531",
    ] {
        assert!(
            validate_control_listen_addr(bad.parse().unwrap()).is_err(),
            "must reject {bad}"
        );
    }
}

#[tokio::test]
async fn control_frame_rejects_oversized_length_before_allocating() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        let (mut s, _) = listener.accept().await.unwrap();
        let bad_len = (MAX_CONTROL_FRAME_BYTES as u32) + 1;
        let _ = s.write_all(&bad_len.to_be_bytes()).await;
    });
    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let err = read_frame(&mut client).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn control_server_loopback_e2e_auth_push_confirm_rollback_and_auto_rollback() {
    let dir = temp_dir("e2e");
    let conf_path = dir.join("gbox.toml");
    let id_path = dir.join("node.key");
    let gov_dir = dir.join("governance");
    let self_kp = NodeKeypair::load_or_generate(&id_path).unwrap();
    let admin_kp = NodeKeypair::generate().unwrap();
    let peer_kp = NodeKeypair::generate().unwrap();

    let initial_toml = "device_name = init-node\nrollback_timeout_sec = 30\n";
    std::fs::write(&conf_path, initial_toml).unwrap();

    let ctrl_port = free_loopback_port();
    let ctrl_addr = SocketAddr::from(([127, 0, 0, 1], ctrl_port));

    let bridge = Arc::new(MockDiskBridge {
        conf_path: conf_path.clone(),
        id_path: id_path.clone(),
        gov_dir: gov_dir.clone(),
        ctrl_addr,
        admin_pub: admin_kp.public_id(),
    });
    let cfg = bridge.base_kernel("init-node", 30, false);

    let dyn_bridge: Arc<dyn ControlConfigBridge> = bridge.clone();
    let hub = KernelHub::start_with_control_bridge(
        cfg,
        Arc::new(LogManager::new()),
        Some(dyn_bridge.clone()),
    )
    .await
    .expect("start hub without tun nets");

    let bound = hub.control_bound_addrs().await;
    assert!(bound.contains(&ctrl_addr), "bound addrs: {bound:?}");

    // 1. 本机与 admin_peers 可正常查询 daemon.status / net.list / rule.list / dns.status
    let status = ControlClient::call(ctrl_addr, &self_kp, "daemon.status", json!({}))
        .await
        .unwrap();
    assert_eq!(status["device_name"], "init-node");

    let status_admin = ControlClient::call(ctrl_addr, &admin_kp, "daemon.status", json!({}))
        .await
        .unwrap();
    assert_eq!(status_admin["device_name"], "init-node");

    // 2. 同网非管理员节点访问严格返回 403
    let err = ControlClient::call(ctrl_addr, &peer_kp, "daemon.status", json!({}))
        .await
        .unwrap_err();
    let rpc_err = err
        .downcast_ref::<ControlRpcError>()
        .expect("ControlRpcError");
    assert_eq!(rpc_err.status, 403);

    // 3. 推送非法配置前置拦截，不触发 PendingConfirm
    let bad_push = ControlClient::call(
        ctrl_addr,
        &admin_kp,
        "config.push",
        json!({ "toml": "unknown_field = 123\n" }),
    )
    .await
    .unwrap_err();
    assert!(bad_push.to_string().contains("未知测试配置字段"));
    assert!(!hub.control_rollback_manager().status().pending);

    // 4. config.push + config.confirm：窗口期内磁盘文件 100% 零改动，confirm 后原子落盘
    let pushed_toml = "device_name = pushed-node\nrollback_timeout_sec = 45\n";
    let push_res = ControlClient::call(
        ctrl_addr,
        &admin_kp,
        "config.push",
        json!({ "toml": pushed_toml }),
    )
    .await
    .unwrap();
    assert_eq!(push_res["status"], "pending_confirm");
    assert_eq!(push_res["rollback_timeout_sec"], 45);
    assert!(hub.control_rollback_manager().status().pending);
    assert_eq!(
        std::fs::read_to_string(&conf_path).unwrap(),
        initial_toml,
        "窗口期内严禁修改磁盘原配置"
    );

    let st2 = ControlClient::call(ctrl_addr, &admin_kp, "daemon.status", json!({}))
        .await
        .unwrap();
    assert_eq!(st2["device_name"], "pushed-node");
    assert_eq!(st2["rollback"]["pending"], true);

    ControlClient::call(ctrl_addr, &admin_kp, "config.confirm", json!({}))
        .await
        .unwrap();
    assert!(!hub.control_rollback_manager().status().pending);
    assert_eq!(std::fs::read_to_string(&conf_path).unwrap(), pushed_toml);

    // 5. config.push + 显式 config.rollback 立即恢复上一正常配置
    ControlClient::call(
        ctrl_addr,
        &admin_kp,
        "config.push",
        json!({ "toml": "device_name = temp-node\nrollback_timeout_sec = 30\n" }),
    )
    .await
    .unwrap();
    let st3 = ControlClient::call(ctrl_addr, &admin_kp, "daemon.status", json!({}))
        .await
        .unwrap();
    assert_eq!(st3["device_name"], "temp-node");

    ControlClient::call(ctrl_addr, &admin_kp, "config.rollback", json!({}))
        .await
        .unwrap();
    let st4 = ControlClient::call(ctrl_addr, &admin_kp, "daemon.status", json!({}))
        .await
        .unwrap();
    assert_eq!(st4["device_name"], "pushed-node");
    assert!(!hub.control_rollback_manager().status().pending);

    // 6. 短超时（150ms）模拟失联自动防变砖回滚
    hub.control_rollback_manager()
        .push(
            &hub,
            &dyn_bridge,
            "device_name = isolated-node\nrollback_timeout_sec = 30\n".into(),
            Some(Duration::from_millis(150)),
        )
        .await
        .unwrap();
    assert_eq!(
        ControlClient::call(ctrl_addr, &self_kp, "daemon.status", json!({}))
            .await
            .unwrap()["device_name"],
        "isolated-node"
    );
    tokio::time::sleep(Duration::from_millis(380)).await;
    let st5 = ControlClient::call(ctrl_addr, &self_kp, "daemon.status", json!({}))
        .await
        .unwrap();
    assert_eq!(st5["device_name"], "pushed-node");
    assert!(!hub.control_rollback_manager().status().pending);
    assert_eq!(std::fs::read_to_string(&conf_path).unwrap(), pushed_toml);

    // 6.5. apply_runtime_config 中途失败时立即自愈回退到上一正常配置，绝不进入 PendingConfirm
    let apply_fail = ControlClient::call(
        ctrl_addr,
        &admin_kp,
        "config.push",
        json!({ "toml": "device_name = broken-midway\nforce_bad_apply = true\n" }),
    )
    .await
    .unwrap_err();
    let apply_err_msg = format!("{apply_fail:#}");
    assert!(!apply_err_msg.is_empty());
    assert!(!hub.control_rollback_manager().status().pending);
    assert_eq!(
        ControlClient::call(ctrl_addr, &self_kp, "daemon.status", json!({}))
            .await
            .unwrap()["device_name"],
        "pushed-node"
    );

    // 7. 覆盖其余只读控制面 RPC
    let nets_val: Value = ControlClient::call(ctrl_addr, &self_kp, "net.list", json!({}))
        .await
        .unwrap();
    assert_eq!(nets_val["networks"][0]["name"], "labdown");
    assert_eq!(nets_val["networks"][0]["state"], "down");
    let _: Value = ControlClient::call(ctrl_addr, &self_kp, "rule.list", json!({}))
        .await
        .unwrap();
    let _: Value = ControlClient::call(
        ctrl_addr,
        &self_kp,
        "rule.test",
        json!({ "host_or_ip": "127.0.0.1", "port": 443 }),
    )
    .await
    .unwrap();
    let _: Value = ControlClient::call(ctrl_addr, &self_kp, "dns.status", json!({}))
        .await
        .unwrap();
    let _: Value = ControlClient::call(ctrl_addr, &self_kp, "dns.flush", json!({}))
        .await
        .unwrap();
    let _: Value = ControlClient::call(ctrl_addr, &self_kp, "daemon.conn", json!({ "limit": 10 }))
        .await
        .unwrap();
    let _: Value = ControlClient::call(ctrl_addr, &self_kp, "daemon.log", json!({ "limit": 10 }))
        .await
        .unwrap();

    hub.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[allow(dead_code)]
fn _keep_path_import_clean(p: &Path) -> bool {
    p.exists()
}
