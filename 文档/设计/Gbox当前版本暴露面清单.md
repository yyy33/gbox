---
项目名称: gbox
版本: V0.2（阶段 2：单内核多虚拟网络、无服务器密码学身份、5 项原子能力与冲突治理）
状态: 已实现（0 向下兼容，废弃阶段 1 扁平配置与 network_code）
对应包名: gbox (`0.1.0`) / `vnt-core` / `vnt-jni`
---

# Gbox 当前版本暴露面清单（阶段 2）

本文档精确记录 `gbox` 在阶段 2 完成后的**对外暴露面**：CLI 子命令与直启参数、多虚拟网络 TOML 配置文件格式、运行期进程监听与状态文件、以及 Android JNI 契约。

> **零兼容策略**：阶段 1 扁平配置与 `--network-code` / `-n`、`fd76:6e74::/96` 已被彻底删除（`serde(deny_unknown_fields)` 与 Clap 强拒绝）。阶段 2 严禁新增本机 Unix Socket 控制协议与终端 ASCII 二维码生成库。

---

## 1. CLI 子命令（`gbox <subcommand>`）

| 子命令 | 用途 | 关键参数 | 产出 / 行为 |
| :--- | :--- | :--- | :--- |
| `gbox init` | 初始化本机 Ed25519 节点身份密钥 | `--identity-file <path>`（默认可执行文件同级 `node.key`） | 生成 PKCS#8 密钥对并输出 `node_pub`（hex & base64url） |
| `gbox create` | 创建新虚拟网络根密钥并生成邀请链接 | `--name <alias>`、`--ip-prefix <cidr>`（可选）、`--peer-address <addr>`、`--root-key <path>`（默认 `<name>.root.json`）、`--save-conf <toml>` | 保存 `NetworkRootFile`，输出 `root_pub`、确定性 IPv4/ULA_v6 前缀与 `gbox://join?v=2&p=...` URI（不渲染二维码） |
| `gbox invite` | 从既有根密钥签发邀请链接 | `--root-key <path>`、`--peer-address <addr>`（可重复） | 输出 `gbox://join?v=2&p=...` URI |
| `gbox join` | 解析 `gbox://join?...` 链接并入网或追加至配置文件 | `<INVITE_URI>`、`--conf <toml>`、`--save-only`、`--ip`、`--device-name`、`--device-mode`、`--tun-name`、`--tunnel-addr`、`--dns-listen`、`--offer-capabilities`、`--accept-capabilities`、`--auto-sync-subnet`、`--output`、`--private-dns-suffix`、`--lan-host` | `--save-only` 时追加 `[[networks]]` 到配置文件；否则立即启动单网守护实例 |
| `gbox revoke` | 离线签发节点吊销记录 | `--root-key <path>`、`--target <node_pub_hex_or_b64>`、`--governance-dir <dir>`、`--reason <text>` | 单调递增 `seq` 写入 `<governance_dir>/<root_pub_hex>.gov.json`；守护进程 1s 内或收到 `SIGHUP` 自动踢人并断开所有路由 |
| `gbox grant` | 离线签发节点 5 项原子能力授权 | `--root-key <path>`、`--target <node_pub_hex_or_b64>`、`--caps <list>`（可重复/逗号分隔，支持 `all`/`none`）、`--governance-dir <dir>` | 写入 `.gov.json`，守护进程秒级更新生效能力并触发 Gossip 同步 |

---

## 2. 守护进程启动入口与全局/单网命令行选项

### 2.1 多网络启动（推荐）
* `gbox --conf <config.toml>`：加载 `[global]` + `[[networks]]` 并启动单内核 `KernelHub`。
* `gbox --conf-example [--conf <out.toml>]`：输出多网络示例 TOML 并可选写入文件。

### 2.2 `[global]` CLI 覆盖参数
| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--identity-file <path>` | 可执行文件同级 `node.key` | 本机唯一 Ed25519 节点身份密钥 |
| `--governance-dir <dir>` | 可执行文件同级 `governance/` | 存放 `<root_pub_hex>.gov.json` 的治理目录 |
| `--dns-listen <addr\|off>` | `127.0.0.1:53530` | 本机权威 `*.vnt` 与私有后缀转解析监听口；传入 `off` / `none` 关闭 |
| `--tun-name <name>` | 系统默认 | TUN 模式下全内核所有虚拟网络共享的唯一三层虚拟网卡名 |
| `--outbound-interface <iface>` | 不绑定 | P2P 对外通信物理出口网卡 |
| `--mtu <u16>` | `1400` / 平台默认 | 全局共享 MTU |
| `--tunnel-addr <SocketAddr>` | 随机双栈端口 | 多网络共享同一套 UDP+TCP 端口对（同端口绑定最多一个 IPv4 与一个 IPv6 地址） |
| `--udp-stun <SERVER>` / `--tcp-stun <SERVER>` | 无 | 共享 STUN 服务器列表 |

### 2.3 单网络直启参数（不传 `--conf` 时生效）
* **身份与入网**：`--invite <uri>`、`--root-key-file <path>`、`--root-pub <hex|b64>`、`--network-psk <hex|b64>`、`--network-name`（别名 `--name`）、`--password`（可选二次 HKDF 口令混淆）。
* **地址与能力**：`--ip <ip_or_cidr>`（省略时按 `root_pub + node_pub` 在 `100.64.0.0~100.123.255.255` 派生 `/24` 并支持较大 `node_pub` 探针顺延）、`--ula-prefix <cidr>`（默认独立 `/64` RFC 4193 ULA）、`--offer-capabilities`（默认 `l3_mesh`）、`--accept-capabilities`（默认 `all`）。
* **冲突治理与本地 DNS**：`--no-conflict-nat`（默认开启物理子网冲突自动在 `100.124.0.0/14` 映射）、`--private-dns-suffix <suffix>`、`--lan-host <host=ipv4>`、`--dns <ipv4>`（接口主备 DNS）。
* **传输、打洞与子网转发**：`--peer-address`、`--turn`、`--punch-model`、`--no-punch`、`--no-broadcast`、`--compress`/`-z`、`--rtx`（需 `quic`）、`--fec`（需 `fec`）、`--input`/`-i`、`--subnet-mapping`、`--output`/`-o`、`--auto-sync-subnet`、`--no-nat`、`--device-mode`（`tun`/`tap`/`no`）、`--port-mapping`、`--allow-mapping`、`--device-name`、`--device-id`、`--event-script`。

---

## 3. TOML 配置文件格式（`[global]` + `[[networks]]`）

```toml
[global]
identity_file = "./node.key"
governance_dir = "./governance"
tun_name = "gbox0"
dns_listen = "127.0.0.1:53530" # 设 "off" 关闭
tunnel_addr = ["0.0.0.0:29873", "[::]:29873"]
# outbound_interface = "eth0"
# mtu = 1400
# udp_stun = ["stun.chat.bilibili.com"]
# tcp_stun = ["stun.nextcloud.com:443"]

[[networks]]
network_name = "home"
invite = "gbox://join?v=2&p=..." # 或 root_key_file / (root_pub + network_psk)
device_name = "laptop"
device_mode = "tun"                # TUN 共用 global.tun_name；TAP 每个网络独立网卡（默认 gboxtap-<short>）
# ip = "100.64.x.y/24"             # 省略时确定性派生
# ula_prefix = "fdxx:xxxx:xxxx:xxxx::/64"
offer_capabilities = ["l3_mesh"]   # 5 项：public_egress, l3_mesh, subnet_export, anchor_relay, remote_dns
accept_capabilities = ["all"]
auto_conflict_nat = true
auto_sync_subnet = true
private_dns_suffixes = ["home.lan"]
lan_hosts = { nas = "192.168.1.50" }
# output = ["192.168.1.0/24"]
# peer_address = ["1.2.3.4:29873"]

[[networks]]
network_name = "office"
invite = "gbox://join?v=2&p=..."
device_name = "laptop-office"
device_mode = "tap"                # Linux/OpenWrt 自动创建独立 TAP 接口保二层广播隔离
```

> 校验约束：同内核严禁挂载相同 `root_pub`；旧版顶层键（如 `network_code`、`server_addr`、`tunnel_port`）直接报错拒绝。

---

## 4. 进程监听、本地文件与系统资源暴露面

| 类别 | 标识 / 路径 | 语义与权限约束 |
| :--- | :--- | :--- |
| **P2P 复用端口** | `global.tunnel_addr`（UDP + TCP 同端口，默认双栈随机端口） | 数据面 AEAD 包头（24B）绑定 8 字节 `network_tag`，打洞/握手使用 16 字节 domain-separated `network_punch_hash` |
| **本地权威 DNS** | `global.dns_listen`（默认 `127.0.0.1:53530` UDP） | 本机自研无上游泄漏响应器：权威直答 `<device>.vnt` / `<device>.<network_alias>.vnt`（A+AAAA），若命中冲突映射则自动返回 `100.124.0.0/14` 映射地址；未知 `.vnt` 必返 `NXDOMAIN`；命中 `private_dns_suffixes` 经具备 `REMOTE_DNS` 能力的对等节点隧道转发 |
| **单实例守护锁** | 基于 `SHA-256(device_id + "\0" + "gbox-daemon")` 派生的 `vnt-<16hex>`（Linux 抽象命名空间 Unix Socket / 其它 Unix 临时目录 `flock` 锁文件） | 全局进程级互斥（同一内核统一承载所有网络，禁止双实例争抢同一隧道口与网卡） |
| **身份与根密钥** | `node.key`（PKCS#8 Ed25519）/ `*.root.json` | Unix 上创建时强制 `0600` 权限 |
| **去中心化治理文件** | `<governance_dir>/<root_pub_hex>.gov.json` | 仅包含经 `root_pub` 签名的 `RevocationRecord` 与 `CapabilityGrantRecord`；守护进程支持 **1s mtime 轮询热加载**、**`SIGHUP` 立即重载** 及 **Gossip 广播同步** |
| **虚拟网卡与路由** | 唯一共享 TUN（`global.tun_name`）+ 每网独立 TAP（`gboxtap-<short>`） | TUN 上同时配置所有并发网络的 IPv4 与 ULA `/64` 地址；`SystemRouteReconciler` 下发远端子网与 `100.124.0.0/14` 冲突映射路由时显式绑定 `pref_src = local_v4`，防多网选源错位 |

---

## 5. Android JNI (`vnt-jni`) 暴露面变化

* **输入配置 JSON (`VntConfig.toJson()`)**：全面采用 `#[serde(deny_unknown_fields)]`，移除 `network_code`，支持 `invite` / `root_key_file` / `root_pub` + `network_psk`、`network_name`、`identity_file`、`governance_dir`、`ula_prefix`、`offer_capabilities`、`accept_capabilities`、`auto_conflict_nat`、`private_dns_suffixes`、`lan_hosts`。
* **输出状态 JSON (`nativeGetNetwork` / `nativeGetNetworkInfo`)**：`virtual_ipv6`、`virtual_ipv6_prefix_len`（64）、`virtual_ipv6_route`（`<ula>::/64`）由 `vnt-core` 真实 ULA 状态直接下发（移除 Java 侧静态 `fd76:6e74::/96` 计算类 `VirtualIpv6.java`）。
* **运行期事件 (`nativeNextEvent` -> `RuntimeChange`)**：`change.config` 字段替换为 `network_name` 与 `root_pub`（移除 `network_code`）。
