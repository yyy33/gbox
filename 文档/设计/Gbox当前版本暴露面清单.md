---
项目名称: gbox
版本: V0.5.0（阶段 5：Android 12+ 单 VPN 客户端、`vnt-jni` 全面切向 `KernelHub` 与 `GboxNative`、共享 `config_toml` 与远程图形化闭环）
状态: 现行
---

# Gbox 当前版本暴露面清单（阶段 5）

> 本文档完整记录 `gbox` 在阶段 4.5 交付后的真实外部暴露面：固定配置与缓存路径、按需编译特性与预设、两级 CLI 子命令与 `-t/--target` 跨网寻址、TOML 配置契约（`gbox.toml`），以及进程级控制/数据/DNS 监听与本地缓存暴露面。

---

## 1. 固定配置路径、配置/缓存目录分离与特性裁剪规范

### 1.1 路径规范
* **配置文件查找顺序**：`-c / --conf <PATH>` > 环境变量 `GBOX_CONF` > 固定默认路径：
  * Linux `root`（`uid == 0`）或 OpenWrt 路由器：`/etc/gbox/gbox.toml`
  * 普通用户：`$XDG_CONFIG_HOME/gbox/gbox.toml`（回退 `~/.config/gbox/gbox.toml`）
  * 注：除 `gbox config init`、`gbox key init`、`gbox net create`、`gbox net join` 外，若目标 `gbox.toml` 不存在直接报错提示初始化，绝不静默在当前工作目录或可执行文件同级目录落盘。
* **相对路径解析基准**：`gbox.toml` 内所有相对路径统一以 **`gbox.toml` 所在目录** 为基准。
* **配置目录 vs 缓存目录分离**：
  * 配置/身份目录（与 `gbox.toml` 同目录）：存放 `node.key`（Ed25519 私钥，强制 `0600`）、`<net>.root.json`（网络根密钥，强制 `0600`）、`governance/<root_pub>.gov.json`。
  * 缓存目录（订阅缓存 `subs/` 与外置 `.grs` 规则集缓存 `rules/`）：Linux `root` `/var/lib/gbox/`、普通用户 `~/.cache/gbox/`、OpenWrt 固定 `/tmp/gbox/cache/`（避免擦写路由器闪存）。

### 1.2 细粒度按需编译 Cargo Features 与预设
* **组合预设**：
  * `default = ["full"]`：Linux / Android 全特性（含 QUIC / `dynamic-http` / `rolling-logs` / 全部 L4 代理协议与传输层）。
  * `router-lite`（别名 **`k2p`**）：`route-manager` + `fec` + `proxy-ss` + `proxy-vless` + `proxy-trojan` + `transport-ws` + `transport-reality`（默认关闭 `transport-tls`、`transport-quic`、`proxy-hy2`、`quic`、`dynamic-http`、`rolling-logs`，兼顾 OpenWrt 小闪存体积红线与真实机场节点常用协议）。
  * `router-tls = ["router-lite", "transport-tls"]`：大闪存路由器可选预设（启用完整 `rustls` TLS 支持 `trojan://` 与 `tls://`）。
* **启动与配置检查门禁**：若 `gbox.toml` 配置了当前二进制未编译进来的协议（如无 `proxy-hy2` 时配置 `hy2://`）、传输（如无 `transport-tls` 时配置默认需 TLS 的 `trojan://` 或 `tls://`）或 HTTPS 订阅/DoH（无 `dynamic-http` 时配置 `https://`），在 `config check`、`config push` 与 `run` 前置校验阶段即直接报错并精确提示缺失的 Cargo feature 名称。

---

## 2. CLI 根选项与两级 `<名词> <动词>` 子命令体系

### 2.1 根选项（仅 4 个，全局前置/后置均可）
* `-c, --conf <PATH>`：指定配置文件路径（环境变量 `GBOX_CONF`）。
* `-o, --override <PATH=VAL>`：纯内存运行时覆盖（可重复；支持标量 `PATH=VAL`、列表 `PATH=a,b` / `PATH+=a` / `PATH-=a`；数组表按 `name` 索引如 `networks.home.p2p.fec=true`、`node_groups.PROXY.tolerance_ms=100`；`capabilities` 执行 `-=` 时自动展开 `"all"`）。绝不修改磁盘原配置文件。
* `-t, --target <NODE_OR_ADDR>`：跨虚拟内网远程操控目标（省略操控本机回环控制端 `127.0.0.1:53531`）：
  * 支持 `<IP>:<PORT>`、`<IP>`（自动拼接配置默认控制端口）、或虚网节点别名 / `*.vnt` / `*.<net>.vnt` 域名；
  * 域名/别名优先经本机守护进程控制面 `control.resolve_target` 解析活跃虚网 IP，本机控制端口不可达时自动回退查询本地 `dns.listen`；多网同名冲突时报错提示使用 `<device>.<net>.vnt` 全限定名消歧；
  * 纯离线配置/密钥/根密钥治理命令（`run`、`key *`、`config init|check|show`、`net create|invite|join|grant|revoke`、`node add|remove`、`sub list|add|remove`）明确禁止传入 `-t`。
* `--json`：以结构化 JSON 输出命令结果。
* 无子命令直接执行 `gbox` 等价于 `gbox run`。

### 2.2 两级子命令清单（`gbox <名词> <动词>`）

| 领域 | 子命令 | 作用与行为 | 是否支持 `-t` / 线上控制面 |
| :--- | :--- | :--- | :---: |
| **`run`** | `gbox [run]` | 前台启动单内核多虚拟网络、三层 DNS 与 L4 代理守护进程（拉起统一控制面服务端） | 否（仅本机宿主） |
| **`config`** | `init` / `check` / `show` | 初始化标准模板 / 校验语法与特性约束 / 输出合并默认值与 `-o` 后的最终配置 | 否（本机文件操作） |
| **`config`** | `push <FILE>` | 推送新 `gbox.toml` 至本机或远端控制面（前置校验 → 内存快照 → 热重载 → 启动 `rollback_timeout_sec` 默认 30s 倒计时，窗口期零磁盘写入） | **是（全控制面）** |
| **`config`** | `confirm` | 在倒计时窗口内确认新配置正常，取消自动回滚并原子（临时文件 + `rename`）落盘 | **是（全控制面）** |
| **`config`** | `rollback` | 立即显式回滚待确认配置至上一份正常配置并取消倒计时 | **是（全控制面）** |
| **`key`** | `init` / `show` | 生成或查看本机 Ed25519 节点身份密钥与公钥（支持冷启动及 `-o device.identity_file`） | 否（本机密钥文件） |
| **`net`** | `create <NAME> [IP_PREFIX]` | 生成网络根密钥（`0600`）与邀请 URI 并写入 `gbox.toml` | 否 |
| **`net`** | `invite <NAME>` | 使用本地 `<net>.root.json` 签发最新 `gbox://join?...` 邀请链接 | 否 |
| **`net`** | `join <URI>` | 零附加 Flag 校验签名后整洁落盘新 `[[networks]]` | 否 |
| **`net`** | `grant <NAME> <NODE_PUB> <CAPS>` | 签发能力授权记录并写入治理目录；若本机守护进程在线自动通知其热重加载经 Gossip 全网广播 | 否（本地根密钥签发） |
| **`net`** | `revoke <NAME> <NODE_PUB> [REASON]` | 签发节点永久吊销记录（Fail-Closed）；若本机守护进程在线自动通知其热重加载同步 | 否（本地根密钥签发） |
| **`net`** | `list` / `up <NAME>` / `down <NAME>` / `peers <NAME>` | 查询全部网络运行/离线状态与统计、运行时按网动态拉起/下线（释放对应虚网控制监听）、查看在线对端/路径/RTT/有效能力 | **是（全控制面）** |
| **`node`** | `list` / `add <NAME> <URI>` / `remove <NAME>` / `test [NAME] [PROBE_URL]` | `list`/`test` 优先走控制面读取运行时延迟/熔断状态并探测（离线时降级读取配置）；`add`/`remove` 编辑本机配置 | `list`/`test` **是** |
| **`group`** | `list` / `select <GROUP> <MEMBER>` | 查看节点组状态与活跃选路；守护进程在线或指定 `-t` 时 `select` 实时切流，离线时修改 `gbox.toml` | **是（优先控制面）** |
| **`sub`** | `list` / `add <NAME> <URL>` / `remove <NAME>` / `update [NAME]` | 查看/增删订阅源；`update` 在守护进程在线或 `-t` 时触发控制面即时更新并热重载节点池（离线时更新本地缓存） | `update` **是** |
| **`rule`** | `[--profile <NAME>] list` / `test <HOST_OR_IP> [PORT] [--uid <UID>]` / `update [NAME]` | 查看指定或激活方案的规则明细（含 `stage`、`has_uid_rules`、`bypass_rules_count`、多条件 `conditions`）与 `.grs` 统计；支持 `--uid` 演练命中阶段（不修改 `active_profile`）；更新外置 `.grs` 缓存 | **是（优先控制面）** |
| **`dns`** | `status` / `resolve <DOMAIN> [QTYPE]` / `flush` | 查看三层 DNS 状态、发起诊断解析、`flush` 清空直连 DNS 缓存与 FakeIP 分配表 | **是（`flush` 仅控制面）** |
| **`profile`** | `list` / `use <NAME>` / `add <NAME> [--template blank\|default\|direct\|global]` / `remove <NAME>` / `reset` | 全部方案一律平等，支持列表/切换/按模板新建/删除（仅拦截删除最后一个，删当前激活自动切剩余首个）/恢复默认 3 个预设（保留自定义方案）；在线或 `-t` 时热切换生效并原子落盘，离线时写入配置 | **是（优先控制面）** |
| **`daemon`** | `status` / `conn [LIMIT]` / `log [LIMIT]` | 查看守护进程运行时长/公钥/监听端/防变砖倒计时、近期代理连接流表（最多 128 条，展示 `PROTO`/`DEST`/`STAGE`/`ACTION`/`OUTBOUND`(`resolved_via`)/`UID`/`RULE`(`matched_rule`)）、内存缓冲日志 | **是（全控制面）** |

---

## 3. TOML 配置文件契约（`gbox.toml`，严格 `deny_unknown_fields`）

```toml
active_profile = "default"              # 可选，匹配 [[profiles]].name（缺省取 [[profiles]] 首项）

[device]
name = "my-node"                        # 默认取系统 hostname
# id = ""                               # 可选设备去重 ID
# identity_file = "node.key"            # 相对 gbox.toml 所在目录
# governance_dir = "governance"         # 治理记录存储目录
# outbound_interface = "eth0"           # 绑定对外物理出口网卡（缺省时 Dialer 也会自动探测物理出口防回环）
# event_script = "./on_up.sh"           # 虚拟网卡就绪回调脚本
# log_level = "info"                    # trace | debug | info | warn | error

[control]
enabled = true                          # 开启统一控制面服务端
listen = ["127.0.0.1:53531"]            # 公网零暴露校验：仅允许回环与虚拟网段（100.64.0.0/10 / ULA），严禁 0.0.0.0 / :: / 公网 IP
admin_peers = [                         # 除本机自身 node_pub 外，额外允许跨网远程管理的管理员 node_pub 白名单
  # "base64url-of-admin-node-pub",
]
rollback_timeout_sec = 30               # 两阶段 config push 未 confirm 自动回滚倒计时（允许范围 5..=600）

[tun]
name = "gbox0"                          # 全局共享 TUN 网卡名
mtu = 1420                              # 1280..=1500

[p2p]
tunnel_addr = ["0.0.0.0:29873"]         # 多网共享 P2P 传输监听端点
# udp_stun = ["stun.miwifi.com:3478"]
# tcp_stun = ["stun.nextcloud.com:443"]

[dns]
listen = "127.0.0.1:53530"              # 避开 mDNS 5353 冲突；"off" 关闭
hijack_tun_53 = true                    # 透明劫持进入共享 TUN 的 53 端口请求

[dns.direct]
upstreams = ["https://dns.alidns.com/dns-query", "udp://223.5.5.5:53"]
bootstrap_dns = ["223.5.5.5:53"]
failover_threshold = 3
recovery_probe_sec = 60
timeout_ms = 3000

[dns.fakeip]
enabled = true
ipv4_cidr = "198.18.0.0/15"
ipv6_cidr = "fc00::/18"
pool_size = 4096
exclude_suffixes = []                   # 默认为空；私有域名统一由 builtin:mesh / builtin:private 规则直连处理

[dns.sniffing]
tls = true
http = true
override_dest = true
timeout_ms = 150

[[subscriptions]]
name = "airport"
url = "https://example.com/sub"
interval_sec = 43200
auto_tags = true
tags = ["airport"]

[[nodes]]
name = "hk1"
uri = "vless://uuid@example.com:443?security=reality&sni=www.apple.com&pbk=...&sid=...#hk1"
# 或结构化字段：type ("ss"|"vless"|"trojan"|"hy2") / server / port / password / uuid / cipher / udp / transport / tls / sni / reality_public_key / reality_short_id / ws_path / ws_host / tags / interface

[[node_groups]]
name = "PROXY"
strategy = "url_test"                   # "url_test" | "select" | "fallback"
members = ["hk1", "tag:airport", "sub:airport", "net:home"]
probe_url = "http://www.gstatic.com/generate_204"
interval_sec = 300
tolerance_ms = 50

[[rule_providers]]
name = "cn-cidr"
url = "https://example.com/cn.grs"
# path = "rules/cn.grs"
format = "mrs-compat"
interval_sec = 86400

[[rules]]
type = "domain-suffix"                  # domain | domain-suffix | domain-keyword | ip-cidr | rule-set | geoip | geosite | port | uid | match（或用 conditions 多条件 AND，不可与 type/value 混用）
value = "cn"
action = "DIRECT"                       # BYPASS（硬绕过，优先级严格高于普通规则）| MESH（虚拟网 L3 直通）| DIRECT | REJECT | net:<net_name> | node:<node_name> | <group_name>

# 多条件 AND 组合示例（不可同时设置顶层 type / value；conditions 必须非空）：
# [[rules]]
# conditions = [{ type = "uid", value = "1000" }, { type = "domain-suffix", value = "internal.test" }]
# action = "BYPASS"

# 所有分流方案一律平等（已废除 rules_mode 与 default_group；至少保留 1 个方案）
# 省略 rules 时继承顶层 [[rules]]；无命中且无末尾 match 规则时隐式放行 DIRECT
# Android 端 VPN 接管路由由 Rust 内核根据当前生效方案规则自上而下编译推导（零客户端硬编码）
[[profiles]]
name = "default"
rules = [
  { type = "rule-set", value = "builtin:mesh", action = "MESH" },
  { type = "rule-set", value = "builtin:private", action = "DIRECT" },
  { type = "rule-set", value = "builtin:cn-core", action = "DIRECT" },
  { type = "match", action = "PROXY" },
]

[[networks]]
name = "home"
enabled = true                          # 设为 false 时可由 gbox net up home 运行时拉起
invite = "gbox://join?..."
# 含 [networks.p2p] / [networks.capabilities] / [networks.subnet] / [networks.port_mapping] / [networks.dns]
# 以及 TAP 模式专属 tap_name / tap_mtu
```

---

## 4. 进程监听、控制面安全协议与本地暴露面

* **统一控制面端口（TCP）**：默认绑定 `[control].listen`（缺省 `127.0.0.1:53531`），并在每个激活虚拟网络的虚拟 IP（IPv4 `100.64.0.0/10` 及 IPv6 ULA）就绪后自动绑定 `<local_virtual_ip>:<port>`；`net down` 或热重载移除网络时立即停止并释放该虚网控制监听。
* **控制面帧与 Ed25519 防重放鉴权**：
  * 帧格式：4 字节大端长度前缀（前置硬上限 `2 MiB` 且 10s 单连接读写超时，超限未分配即拒绝防 OOM）+ JSON 信封 `SignedControlRequest` / `ControlResponse`；
  * 鉴权：严格校验 `caller == self_pub || admin_peers.contains(&caller)`（普通同网成员一律 `403` 拒绝）；对 `"GBOX-CTRL-V1\0" || timestamp_ms_be || nonce_16B || method || "\0" || SHA256(params_raw)` 验证 Ed25519 签名（先验签后反序列化 `params_raw`），并校验 `±120s` 时间窗与 `NonceReplayCache` 去重防重放。
* **两阶段防变砖机制**：`config.push` 在 `PendingConfirm` 窗口期仅在内存完成备份与热重载（零闪存写入，也不落盘 `.rollback` 备份文件）；若热重载中途失败立即自愈还原不进倒计时；仅收到 `config.confirm` 后才原子替换 `gbox.toml`；超时或 `config.rollback` 时自动还原上一份正常配置。
* **P2P 隧道端口**：全局 `P2pTransportHub`（默认 `0.0.0.0:29873` UDP + TCP）。
* **本地三层 DNS 端口**：默认绑定 `127.0.0.1:53530`（UDP），同时 TUN 侧截获 `dst_port == 53` 数据包统一送入三层解析引擎。
* **虚拟网卡与路由**：
  * TUN 模式共享单一三层虚拟网卡（默认 `gbox0`），对各网络远端子网及 `100.124.0.0/14` 冲突映射网段下发路由时显式绑定 `pref_src`；
  * TAP 模式按网络各自独占独立二层网卡；
  * FakeIP 默认拦截 `198.18.0.0/15`（及可选 `fc00::/18`）并在 `SharedTunHost` 注入 `tcp_ip` + `ProxyStack` 零拷贝分流。
* **缓存目录**：订阅与规则 `.grs` 缓存统一托管于 `default_cache_dir()`（Linux `root` `/var/lib/gbox/`、普通用户 `~/.cache/gbox/`、OpenWrt `/tmp/gbox/cache/`）。
* **控制面 RPC 阶段 4.5 增补**：
  * `rule.list`：支持可选 `profile`（纯内存临时校验演练，不改 `active_profile`、不写盘）；返回 `profile`、`mode`、`default_action`、`has_uid_rules`、`bypass_rules_count`、`rules`（每条含 `stage`、`has_uid`，多条件规则以 `conditions` 数组输出）及 `providers`。
  * `rule.test`：支持可选 `profile` 与非负 `u32` `uid`（非法类型返回 `400`）；返回 `profile`、`target`、`port`、`uid`、`action`、`stage`（`layer0`/`bypass`/`normal`/`default`）、`matched_rule`、`layer0`。
  * `profile.add` / `profile.remove` / `profile.reset`：复用 `serde_json::Value` 实时变更并原子落盘 `gbox.toml`。
  * `daemon.conn`：每条 `ConnRecord` 返回 `proto`、`src`、`dest`、`matched_rule`、`stage`、`uid`（命中/反查时输出）、`action`、`resolved_via`、`timestamp_unix`。
* **连接稳健性与惰性 UID 反查（`vnt-core`）**：
  * TCP 转发（`DIRECT`/`BYPASS`、`L4` 代理、`L3` 转发）传递半关闭 `shutdown()` 并受 5s 超时保护；出站 TCP 开启 `SO_KEEPALIVE` + `TcpKeepalive`；UDP NAT 由独立定时器（30s 周期）主动清理并基于 32 位单调秒数 `AtomicU32` 双向刷新活跃时间。
  * 新增 `vnt-core::uid::UidResolver` 抽象 trait（默认 Linux `ProcfsUidResolver` 读 `/proc/net/{tcp,tcp6,udp,udp6}`，非 Linux `NoopUidResolver`）；规则表不含任何 `uid` 规则时完全跳过反查，零运行时开销。

* **控制面 RPC 阶段 5 增补**：
  * `config.pull`：受 `admin_peers` 与 Ed25519 鉴权保护，返回当前磁盘 `gbox.toml` 原文与路径，供 Android 图形化读取修改后衔接 `config.push` → `config.confirm` 30 秒防变砖闭环。
  * `daemon.capabilities`：返回当前二进制编译启用的代理协议/传输层特性列表（`daemon.status` 同步返回 `capabilities` 与共享 TUN 无锁流量统计 `traffic: { up_bytes, down_bytes, active_connections }`）。
  * `net.invite`：若本机持有目标网络的根密钥文件，签发并返回最新 `gbox://join?...` 邀请链接。
  * `rule.list` 对 Android 包名规则（`type = "uid", value = "pkg:<packageName>"`）附加 `android_only: true`；非 Android 宿主演练与匹配时自动忽略并输出一次 `warn` 日志。

---

## 5. Android 客户端与 `vnt-jni` 暴露面（阶段 5）
* **包名与 SDK**：`com.gbox.android`，`minSdk = 31`（Android 12），`compileSdk = 35`，`targetSdk = 35`。
* **统一 `vnt-jni` 导出符号**（彻底移除旧 `Java_com_vnt_*`，统一为 `Java_com_gbox_android_nativebridge_GboxNative_*`，开启 `vnt-core` `full` 特性并启用 16KB ELF 页对齐 `-z max-page-size=16384`）：
  * `nativeInit(deConfigDir, cacheDir, callback)` / `nativeDestroy()`
  * `nativeStartKernel(tomlStr, tunFd)` / `nativeRebindTunFd(tunFd)` / `nativeStopKernel()`
  * `nativeOnNetworkChanged()`
  * `nativeLocalRpc(method, paramsJson)` / `nativeRemoteRpc(target, method, paramsJson)`（远端通过 `SharedTunHost` + `tcp_ip` 用户态虚拟通道直连）
  * `nativeConfigAction(actionJson)`（`key_show`、`default_toml`、`toml_to_json`、`json_to_toml`、`extract_vpn_plan`、`apply_local_toml`、`net_create`、`net_join`、`net_invite`、`net_grant`、`net_revoke`、`profile_mutate`）
* **Android 系统回调与存储隔离**：
  * `GboxCallback` 桥接 `ConnectivityManager.getConnectionOwnerUid()` 与 `PackageManager.getApplicationInfo().uid`；
  * Direct Boot 设备加密存储（DE）仅存放冷启动必需的 `gbox.toml`、`node.key`、`*.root.json`、`governance/` 与本地偏好（`auto_start`、`keep_alive_reachable`、`theme_mode`）；订阅与 `.grs` 缓存置于 `cacheDir`。
  * `GboxVpnService` 将自身包名与所有单条件 `uid(pkg) + BYPASS` 应用传入 `VpnService.Builder.addDisallowedApplication()`，兼容系统 Always-on VPN、Quick Settings Tile 与 `ACTION_LOCKED_BOOT_COMPLETED`。
