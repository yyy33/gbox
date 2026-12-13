# 原版 VNT (v2.0.13 基底) 暴露面清单

> **分析基线**：Git 提交 `4a300b07`（`init: V2 product & architecture spec, MVP roadmap, and VNT v2.0.13 baseline`）  
> **盘点范围**：聚焦原版 `vnt2_cli` 与 `vnt2_ctrl` 两个 CLI 相关二进制对外暴露面（不含 `vnt2_web`、`vnt-desktop`、`vnt-jni` 导出方法）。

---

## 第 1 项：二进制入口与命令行选项（CLI Flags）

### 1.1 二进制与源码入口映射

| 二进制名称 | 构建 Feature 要求 | 源码入口 | 核心职责与说明 |
| :--- | :--- | :--- | :--- |
| `vnt2_cli` | `vnt-ipc` | `vnt/src/main_cli.rs` | 命令行组网客户端主进程，同时启动本地 IPC 控制服务端 |
| `vnt2_ctrl` | `vnt-ipc` | `vnt/src/main_ctrl.rs` | 本地控制客户端，通过 TCP/Protobuf 与运行中的 `vnt2_cli` IPC 端口通信 |

> **默认特性（`default`）**：`rolling-logs`、`quic`、`wss`、`dynamic-http`、`route-manager`、`fec`；`vnt2_cli` 与 `vnt2_ctrl` 构建时需启用 `vnt-ipc`。

---

### 1.2 `vnt2_cli` 命令行选项（`vnt/src/args_config.rs`）

除 Clap 自动生成的 `-h, --help`、`--version`（`vnt2 2.0.13`）外，共暴露 **40 个命令行选项**（含 2 个隐藏兼容参数 `hide = true`）。

#### A. 网络接入与中心服务端

| 选项（短参/长参/别名） | 值类型 / 格式 | 必填 / 默认值 | 描述与约束 |
| :--- | :--- | :--- | :--- |
| `-s, --server <SERVER>` | `Vec<ProtocolAddress>`（可重复） | 非订阅模式下默认至少需要 1 个（除非指定 `--ip` 走无服务器模式） | 中心服务端地址；支持 `tcp://`、`quic://`（需 `quic`）、`wss://`（需 `wss`）、`dynamic://域名`（DNS TXT），启用 `dynamic-http` 时额外支持 `dynamic://http(s)://...` |
| `--peer-address <PEER_ADDRESS>` | `Vec<PeerAddress>`（可重复） | 可选，默认空 | 直连/种子锚点节点地址；支持 `ip:port`、`tcp://`、`udp://`、`dynamic://域名`（`dynamic-http` 下支持 `dynamic://http(s)://...`） |
| `-n, --network-code <NETWORK_CODE>` | `String` | 必填（无订阅时必传，可用 `-k` 替代） | 虚拟局域网编号，同编号节点接入同一逻辑网络 |
| `-k, --token <TOKEN>` | `String` | 隐藏兼容参数（`hide = true`） | `--network-code` 的历史兼容别名，当 `network_code` 未传入时回退读取 `--token` |
| `--ip <IP>` | `VirtualIp`（如 `10.26.0.2` 或 `10.26.0.2/24`） | 无 `--server` 或多 `--server` 时必填 | 固定虚拟 IP/CIDR（省略掩码时默认 `/24`）；填写后本地立即激活网络，服务端后台连接 |
| `-p, --password <PASSWORD>` | `String` | 可选，默认不加密 | 组网对称加密密码 |
| `--cert-mode <CERT_MODE>` | `CertValidationMode` | 默认跳过验证（`InsecureSkipVerification`） | 服务端 TLS 证书验证模式，如 `skip` / `standard` / `finger:<hex>` |
| `--sub <LINK>` | `String` | 可选 | 服务端签发的订阅链接（`vnt2://...`），优先级高于 TOML 中的 `subscription`；托管模式下本地身份字段让位给订阅信封 |

#### B. P2P 打洞、传输优化与加密控制

| 选项（短参/长参/别名） | 值类型 / 格式 | 默认值 | 描述与约束 |
| :--- | :--- | :--- | :--- |
| `--turn <TURN>` | `Vec<TurnRule>`（可重复） | 空 | 指定目标 IP/网段的优先中转节点，格式 `target,turn_ip`（如 `10.26.0.0/24,10.26.0.2`） |
| `--punch-model <PUNCH_MODEL>` | `Vec<PunchRule>`（可重复） | 空 | 指定目标 IP/网段允许的打洞方式，格式 `target,mode[,mode...]`（`IPv4Tcp`/`IPv4Udp`/`IPv6Tcp`/`IPv6Udp`） |
| `--no-punch` | `bool` 开关 | `false` | 关闭自动 P2P 打洞；显式配置 `--peer-address` 的直连仍生效 |
| `--udp-stun <SERVER>` | `Option<Vec<String>>`（可重复） | 使用内置默认 STUN | UDP 打洞 STUN 服务器列表，未指定端口的域名自动补全 `:3478` |
| `--tcp-stun <SERVER>` | `Option<Vec<String>>`（可重复） | 使用内置默认 STUN | TCP 打洞 STUN 服务器列表，未指定端口的域名自动补全 `:3478` |
| `--rtx` | `bool` 开关 | `false` | 启用基于 QUIC 的优化重传传输 |
| `-z, --compress` | `bool` 开关 | `false` | 启用 LZ4 报文压缩 |
| `--fec` | `bool` 开关 | `false` | 启用 FEC 前向纠错（消耗冗余带宽换取丢包恢复能力，需编译开启 `fec` 特性） |
| `--no-broadcast` | `bool` 开关 | `false` | 关闭虚拟网络内的 IPv4 广播与组播转发 |

#### C. 兼容层与服务端代理（V2 计划减法项）

| 选项（短参/长参/别名） | 值类型 / 格式 | 默认值 | 描述与约束 |
| :--- | :--- | :--- | :--- |
| `--allow-ikev2` | `bool` 开关 | `false` | 允许与 IKEv2/IPsec 客户端通信，并信任服务端注入的明文 IPv4 包 |
| `--allow-wireguard` | `bool` 开关 | `false` | 允许与 WireGuard 客户端通信，并信任服务端注入的明文 IPv4 包 |
| `--allow-reverse-proxy` | `bool` 开关 | `false` | 允许当前接入的 VNT 服务端通过本机反代 TCP 和 UDP 流量 |

#### D. 虚拟网卡、路由、子网与端口映射

| 选项（短参/长参/别名） | 值类型 / 格式 | 默认值 | 描述与约束 |
| :--- | :--- | :--- | :--- |
| `--device-mode <DEVICE_MODE>` | `no` \| `tun` \| `tap` | `tun` | 虚拟网卡模式：`no`（无网卡，启用内置用户态 NAT）、`tun`（三层网卡）、`tap`（二层网卡） |
| `--tun-name <TUN_NAME>` | `String` | 系统/库默认分配 | 指定创建的虚拟网卡接口名称 |
| `--mtu <MTU>` | `u16` | `1380`（下限 `1280`） | 设置虚拟网卡与隧道 MTU |
| `--dns <DNS>` | `Vec<String>`（可重复） | 空（使用系统 DNS） | 隧道 DNS 服务器列表，严格要求 IPv4 地址；第 1 条为主用，其余为备用（桌面端仅 Windows 生效） |
| `-i, --input <INPUT>` | `Vec<NetInput>`（可重复） | 空 | 入栈监听网段路由（点对网），格式 `<cidr>,<target_ip>` |
| `-o, --output <OUTPUT>` | `Vec<Ipv4Net>`（可重复） | 空 | 出栈允许转发网段（本地出口子网暴露白名单） |
| `--subnet-mapping <SUBNET_MAPPING>` | `Vec<SubnetMapping>`（可重复） | 空 | 出栈网段映射，格式 `mapped_cidr,actual_cidr`（两侧掩码须一致，`actual_cidr` 须被 `--output` 覆盖） |
| `--auto-sync-subnet` | `bool` 开关 | `false` | 自动获取并应用其他在线节点上报的出口子网路由 |
| `--no-nat` | `bool` 开关 | `false` | 关闭内置子网 NAT，改由宿主操作系统网卡转发处理点对网流量 |
| `--port-mapping <PORT_MAPPING>` | `Vec<PortMapping>`（可重复） | 空 | 端口映射规则，格式 `<协议>://<本地监听>-<目标虚拟IP>-<目标地址>` |
| `--allow-mapping` | `bool` 开关 | `false` | 允许本机作为端口映射出口跳板 |

#### E. 设备标识、监听绑定、脚本与配置控制

| 选项（短参/长参/别名） | 值类型 / 格式 | 默认值 | 描述与约束 |
| :--- | :--- | :--- | :--- |
| `--device-name <DEVICE_NAME>`（别名 `--name`） | `String` | 本机 `hostname` | 自定义当前节点显示名称 |
| `--device-id <DEVICE_ID>`（别名 `--id`） | `String` | 系统/兜底生成 | 设备唯一 ID，用于同一网络内去重与会话互斥 |
| `--outbound-interface <OUTBOUND_INTERFACE>` | `String` | 自动选路 | 绑定对外通信 Socket 使用的物理出口网卡名（Windows 支持友好描述名） |
| `--tunnel-addr <TUNNEL_ADDR>` | `Vec<SocketAddr>`（可重复） | 通配地址 + 随机端口 | P2P 隧道监听地址（IPv4/IPv6 最多各 1 个且端口须一致）；不可与 `--tunnel-port` 混用 |
| `--tunnel-port <TUNNEL_PORT>` | `u16` | 隐藏兼容参数（`hide = true`） | 旧版隧道监听端口参数；与 `--tunnel-addr` 互斥 |
| `--ctrl-port <CTRL_PORT>` | `u16` | `11233` | 本地 IPC 控制服务 TCP 端口；设为 `0` 时禁用本地控制服务 |
| `--event-script <EVENT_SCRIPT>` | `String` | 无 | 外部事件脚本路径/命令；在网卡创建、掉线、重连、IP 变化时异步调用 |
| `--conf <CONF>` | `PathBuf` | 无 | 指定读取的 TOML 配置文件路径（命令行参数优先覆盖同名 TOML 字段） |
| `--conf-example` | `bool` 开关 | `false` | 打印示例配置并在当前目录写出 `example_config.toml` 后直接退出 |

---

### 1.3 `vnt2_ctrl` 命令行子命令与环境变量（`vnt/src/main_ctrl.rs` & `vnt-ipc`）

`vnt2_ctrl` 用于查询或停止本机运行中的 `vnt2_cli` 实例。

| 类型 | 名称 / 格式 | 必填 / 默认 | 描述与说明 |
| :--- | :--- | :--- | :--- |
| 全局选项 | `-p, --port <PORT>` | 可选（默认读取 `PORT` 文件，缺失则用 `11233`） | 指定目标 `vnt2_cli` 实例监听的本地 IPC TCP 端口（`127.0.0.1:<PORT>`） |
| 子命令 | `info` | - | 输出当前实例信息（连接的服务端状态/RTT、设备名、ID、版本、虚拟 IP、网段、NAT 类型等） |
| 子命令 | `ips` | - | 输出虚拟网络内客户端 IP 在线列表 |
| 子命令 | `clients`（别名 `list`） | - | 输出客户端详细信息列表（名称、版本、客户端类型、连接方式、加密密钥一致性、RTT 等） |
| 子命令 | `route` | - | 输出当前节点路由表明细 |
| 子命令 | `stop` | - | 请求正常停止运行中的 `vnt2_cli` 实例；要求发送端与服务端环境变量均配置有效令牌 |
| 环境变量 | `VNT_IPC_STOP_TOKEN` | 仅 `stop` 子命令校验；须 `>= 16` 字节 UTF-8 | 防止未授权本机进程恶意关停 `vnt2_cli` 的控制令牌；未配置或过短时拒绝 `stop` |

---

---

## 第 2 项：`vnt2_cli` 配置文件格式与合并契约

### 2.1 TOML 主配置文件格式（`FileConfig`，`vnt/src/args_config.rs`）

通过 `--conf <PATH>` 加载，采用 TOML 表格格式；`FileConfig` 结构体共定义 **38 个键**（包含 1 个已废弃拦截键 `no_tun`）。

#### A. 网络接入、订阅与服务端配置键

| TOML 键名 | 类型 / 格式 | 必填 / 默认值 | 描述与校验规则 |
| :--- | :--- | :--- | :--- |
| `subscription` | `String` | 可选 | 服务端签发的订阅链接，格式 `vnt2://join/2/<base64url>`；优先级低于 CLI `--sub` |
| `network_code` | `String` | 非订阅模式下必填（除非 CLI `-n`/`-k` 传入） | 网络编号；托管（订阅）模式下本机字段会被剥除并由订阅信封下发覆盖 |
| `server` | `Array<String>` | 非托管且未指定 `ip` 时至少 1 项 | 中心服务端地址列表，支持 `tcp://`、`quic://`、`wss://`、`dynamic://...` |
| `peer_address` | `Array<String>` | `[]` | 直连/种子锚点节点地址列表，支持 `ip:port`、`tcp://`、`udp://`、`dynamic://...` |
| `ip` | `String`（`VirtualIp`） | 无 `server` 或多 `server` 时必填 | 固定虚拟 IP/CIDR（如 `"10.26.0.2/24"`，省略掩码默认 `/24`，不能是网络地址或广播地址） |
| `password` | `String` | `None`（不加密） | 组网加密密码 |
| `cert_mode` | `String` | `"skip"` | 服务端证书校验：`skip`、`standard` 或 `finger:<64位SHA-256十六进制>` |

#### B. 策略、兼容层、路由与端口映射配置键

| TOML 键名 | 类型 / 格式 | 默认值 | 描述与校验规则 |
| :--- | :--- | :--- | :--- |
| `turn` | `Array<String>` | `[]` | 优先中转规则，格式 `"target_ip_or_cidr,turn_ip"`；同目标多条冲突会报错 |
| `punch_model` | `Array<String>` | `[]` | 允许打洞模式，格式 `"target,mode[,mode...]"`（`IPv4Tcp`/`IPv4Udp`/`IPv6Tcp`/`IPv6Udp`） |
| `no_punch` | `bool` | `false` | 禁用自动 P2P 打洞 |
| `no_broadcast` | `bool` | `false` | 禁用虚拟网内 IPv4 广播与组播转发 |
| `allow_ikev2` | `bool` | `false` | 允许与服务端 IKEv2 客户端互通并接收明文 IPv4 注入 |
| `allow_wireguard` | `bool` | `false` | 允许与服务端 WireGuard 客户端互通并接收明文 IPv4 注入 |
| `allow_reverse_proxy` | `bool` | `false` | 允许接入的服务端通过本机反代 TCP/UDP |
| `rtx` | `bool` | `false` | 启用 QUIC 优化传输 |
| `compress` | `bool` | `false` | 启用 LZ4 压缩 |
| `fec` | `bool` | `false` | 启用 FEC 前向纠错（需编译开启 `fec` 特性） |
| `input` | `Array<String>` | `[]` | 入栈路由表，格式 `"192.168.0.0/24,10.26.0.2"` |
| `subnet_mapping` | `Array<String>` | `[]` | 出栈网段映射，格式 `"mapped_cidr,actual_cidr"`；两侧掩码须相同且真实网段须被 `output` 覆盖 |
| `output` | `Array<String>` | `[]` | 出栈允许转发网段 CIDR 列表（如 `["0.0.0.0/0"]`） |
| `auto_sync_subnet` | `bool` | `false` | 自动同步并应用对端上报的出口子网 |
| `no_nat` | `bool` | `false` | 关闭内置用户态子网 NAT |
| `port_mapping` | `Array<String>` | `[]` | 端口映射规则，格式 `"协议://本地监听-目标虚拟IP-目标映射地址"` |
| `allow_mapping` | `bool` | `false` | 允许本机作为端口映射出口跳板（对应核心 `Config.allow_port_mapping`） |
| `udp_stun` | `Array<String>` | `[]`（回退默认 STUN） | UDP STUN 服务器列表，无端口域名自动补 `:3478` |
| `tcp_stun` | `Array<String>` | `[]`（回退默认 STUN） | TCP STUN 服务器列表，无端口域名自动补 `:3478` |

#### C. 网卡、设备、控制端口与生命周期配置键

| TOML 键名 | 类型 / 格式 | 默认值 | 描述与校验规则 |
| :--- | :--- | :--- | :--- |
| `device_mode` | `String` | `"tun"` | `"no"` \| `"tun"` \| `"tap"`（大小写不敏感） |
| `no_tun` | `bool`（`skip_serializing`） | 仅兼容检查 | **已移除的历史键**：若设为 `true` 将直接报错退出，提示改用 `device_mode` |
| `mtu` | `u16` | `1380` | 虚拟网卡 MTU（不得低于 `1280`） |
| `dns` | `Array<String>` | `[]` | 隧道 IPv4 DNS 列表，主备顺序（空字符串跳过，非法 IP 报错） |
| `device_name` | `String` | 本机 `hostname` | 节点显示名称（托管模式下由订阅信封接管） |
| `device_id` | `String` | 自动获取/生成 | 设备 ID（托管模式下由订阅信封接管） |
| `tun_name` | `String` | 默认自动分配 | 虚拟网卡设备名称 |
| `outbound_interface` | `String` | 自动选路 | 绑定对外 Socket 的出口物理网卡名 |
| `tunnel_addr` | `Array<String>` | `[]` | 本地 P2P 监听 `SocketAddr` 列表；IPv4/IPv6 至多各 1 个且端口须相同 |
| `tunnel_port` | `u16` | `None` | 旧版兼容单端口键；不可与 `tunnel_addr` 同时使用 |
| `ctrl_port` | `u16` | `11233` | 本地 IPC 控制端口；`0` 表示禁用 |
| `event_script` | `String` | `None` | 外部事件回调脚本路径/命令 |

---

### 2.2 订阅链接格式（`vnt2://`）与远程信封契约

当 CLI `--sub` 或 TOML `subscription` 非空时进入托管（订阅）模式（`vnt-core/src/managed_config.rs`）：

1. **链接编码格式**：`vnt2://join/2/<URL-safe Base64 (no pad)>`
2. **Base64 解码后 JSON 载荷**：
   - `v` (`u8`)：版本字段（当前 `v2`）
   - `server` (`String`)：配置中心服务端地址
   - `cert_mode` (`String`)：证书验证方式
   - `join_id` (`String`)：设备唯一订阅接入 ID（长度上限 `64`）
   - `credential_key` (`String`)：Base64 编码的认证密钥材料
3. **身份让渡规则（`vnt/src/main_cli.rs::resolve_configuration`）**：
   - `managed = true` 时，本地 TOML 与 CLI 传入的 `network_code`、`device_id`、`ip`、`device_name` **全部被剥除**，以服务端下发的订阅信封（`SubscriptionConfigEnvelope`）中下发的受管身份为准；其它策略/设备类字段则通过本地高于远端信封进行逐字段覆盖（`FileConfig::overlay` 与 `RuntimeChangeManager` 合并逻辑）。

---

### 2.3 配置优先级与 `--conf-example` 模板结构

- **配置合并优先级（非数组 / 数组）**：
  - 本地运行优先级：**CLI 命令行参数 > TOML 配置文件 > 默认值**（其中布尔开关在 `build_from_args_and_file` 中呈 OR 叠加：`args.flag || file.flag.unwrap_or(false)`；列表类字段如 `server`、`peer_address`、`turn`、`punch_model`、`input`、`output`、`subnet_mapping`、`port_mapping`、`dns`、`tunnel_addr`、`udp_stun`、`tcp_stun` 在 CLI 非空时整体替换 TOML 对应列表）。
  - 托管模式优先级：**身份字段（`network_code`/`device_id`/`ip`/`device_name`）强制由服务端信封覆盖**；非身份字段支持本地 TOML 覆盖订阅下发 TOML（显式 `false` 或空数组 `[]` 会覆盖远端非空值）。
- **`--conf-example` 产出模板**（节选核心默认结构）：
  - 默认生成包含 `network_code = "your_network_code"`、`server = ["quic://1.2.3.4:29872"]`（未编入 `quic` 特性时为 `tcp://...`）以及其余全量注释占位项的示例文件。

---

---

## 第 3 项：文件、目录路径与本地持久化暴露面

### 3.1 配置、日志与持久化文件路径

| 类别 | 路径 / 命名 | 锚定基准 | 读/写时机与行为说明 |
| :--- | :--- | :--- | :--- |
| 配置文件 | `--conf <PATH>` 指定 | 用户传入（支持相对/绝对路径） | 启动时通过 `FileConfig::load` 只读加载 |
| 示例配置 | `./example_config.toml` | **当前工作目录（CWD）** | 执行 `vnt2_cli --conf-example` 时直接写出/覆盖到当前目录 |
| 日志目录与配置 | `logs/`、`logs/log4rs.yaml`、`logs/vnt2.log`、`logs/vnt2.{}.log` | **当前工作目录（CWD）** | 启用 `rolling-logs` 且未启用 `mini` 时：自动创建 `logs/`，若 `log4rs.yaml` 不存在则写入默认配置（单文件 128 KB 滚动，保留 2 份）；启用 `mini` 或关闭 `rolling-logs` 时退化为仅向 `stderr` 输出，不创建文件 |
| 兜底 `device_id` | `<exe_dir>/device_id`（回退 `./device_id`） | **可执行文件所在目录** | 当配置未指定 `device_id` 且 `machine_uid::get()` 失败时读取或生成 UUID v4 写入（`vnt-core/src/utils/device_id.rs`） |
| IPC 端口文件 | `<exe_dir>/PORT`（回退 `./PORT`） | **可执行文件所在目录** | `vnt2_cli` 默认使用 `11233` 且绑定成功时写入端口号（显式 `--ctrl-port` 或冲突退避随机端口时不写）；`vnt2_ctrl` 未传 `-p` 时优先读取该文件，不存在则回退 `11233` |
| Wintun 驱动（仅 Windows） | `<exe_dir>/wintun.dll`（回退 `./wintun.dll`） | **可执行文件所在目录** | `vnt2_cli` 在 Windows 启动时对比内嵌 DLL（`vnt/dll/{amd64,x86,arm64,arm}/wintun.dll`），缺失/损坏/版本不一致时覆盖释放 |

### 3.2 Desktop 探针只读路径（抢锁失败回退诊断）

当 `vnt2_cli` 启动抢单实例锁失败且本机 IPC（`127.0.0.1`）不可达时，会按平台顺序探测 VNT Desktop 内核留下的配置文件（`vnt/src/instance_probe.rs`）：

| 平台 | 探测路径候选（按顺序读取 `web_access.toml`） | 用途 |
| :--- | :--- | :--- |
| Windows | `%APPDATA%\com.vnt.desktop\web_access.toml`、`%LOCALAPPDATA%\com.vnt.desktop\web_access.toml` | 解析 `listen_address`、`port`（默认 `19099`）、`token`，向本机 Desktop HTTP API `/api/instances` 发起诊断查询 |
| Linux / Unix | `$XDG_CONFIG_HOME/com.vnt.desktop/web_access.toml`、`$HOME/.config/com.vnt.desktop/web_access.toml` | 同上 |
| macOS | `$HOME/Library/Application Support/com.vnt.desktop/web_access.toml`（及上述 `$HOME/.config/...`） | 同上 |

### 3.3 跨进程单实例锁暴露面（`vnt-core/src/utils/instance_lock.rs`）

锁名称计算规则：`vnt-<sha256(device_id + "\0" + network_code)[..8 bytes hex]>`（例如 `vnt-0123456789abcdef`）。

| 平台 | 底层锁载体与路径/命名规则 | 生命周期与特点 |
| :--- | :--- | :--- |
| Linux | 抽象命名空间 Unix Domain Socket：`@vnt-<16位hex>`（`sun_path[0] == '\0'`） | 不落盘，进程退出/崩溃由内核自动回收 |
| macOS / 其它非 Linux Unix | `$TMPDIR/vnt-<16位hex>.lock`（`std::env::temp_dir()`），使用 `flock(LOCK_EX \| LOCK_NB)` | 写打开遇 `EACCES` 时自动降级为只读 fd 再 `flock`；进程退出自动释放锁 |
| Windows | 内核命名互斥体 `vnt-<16位hex>`（`CreateMutexW`） | 注：源码注释提及 `Global\vnt-<hash>`，实际传给 `CreateMutexW` 的名称即 `vnt-<16位hex>`；进程退出内核自动释放 |

### 3.4 外部进程与事件脚本调用面

| 调用场景 | 外部可执行路径/命令 | 传入参数格式与说明 |
| :--- | :--- | :--- |
| 虚拟网卡设备 | Linux `/dev/net/tun`（经 `tun-rs` 创建 `tun`/`tap` 接口）；Windows 依赖 `<exe_dir>/wintun.dll` 或预先安装的 `tap-windows (tap0901)` 驱动 | 受 `device_mode`、`tun_name`、`mtu`、`ip` 约束；Linux TAP/TUN 自动设置路由与地址 |
| 系统子网路由（仅 Linux） | `ip`（`PATH` 中查找，env `LC_ALL=C`） | `vnt-core/src/system_subnet_routes/ip_command.rs` 调用 `ip -4 route ...` / `ip -6 route ...` 同步策略路由 |
| 接口 DNS 更新（仅 Windows） | `netsh`、`ipconfig`（`PATH` 中查找） | `vnt-core/src/tun/general.rs` 调用 `netsh interface ip set/add dns ...` 与 `ipconfig /flushdns` |
| 事件回调脚本 (`event_script`) | 用户配置的脚本/命令字符串（异步 `Command::spawn`，stdin/stdout/stderr 均重定向 `/dev/null`；Windows 下设置 `CREATE_NO_WINDOW` `0x0800_0000`） | 第 1 参数为事件名，后续为 `--<key> <value>`：<br>1. `device_applied`: `--ip` `--prefix-length` `--gateway` `--broadcast` `--mtu`（可选 `--tun-name`）<br>2. `reconnected`: `--server`（已建网时附带 `--ip` `--prefix-length` `--gateway` `--broadcast`）<br>3. `disconnected`: `--server` |

---

---

## 第 4 项：进程监听与网络 / IPC 通道暴露面

### 4.1 宿主监听端口与本地 IPC 服务

| 监听通道 | 协议 / 绑定地址与端口 | 触发条件与认证/校验机制 | 源码出处 |
| :--- | :--- | :--- | :--- |
| **本地控制 IPC 服务** | TCP `127.0.0.1:11233`（可通过 `--ctrl-port <PORT>` 改绑，冲突且未显式指定时回退随机端口 `127.0.0.1:0`；`--ctrl-port 0` 时完全关闭） | `vnt2_cli` 默认启动；采用 4 字节大端长度前缀（`LengthDelimitedCodec`）+ Protobuf（`IpcRequest` / `IpcResponse`，`vnt-ipc/proto/local_ipc.proto`），读请求超时 10s。无鉴权可调用 `AppInfo`/`ClientIps`/`ClientList`/`AllRoute`；`Stop` 命令使用 `subtle::ConstantTimeEq` 校验环境变量 `VNT_IPC_STOP_TOKEN`（>= 16 字节 UTF-8） | `vnt/vnt-ipc/src/server.rs` |
| **P2P 隧道端点** | UDP + TCP 复用同一端口（默认通配地址 + 系统随机分配端口 `:0`；可通过 `tunnel_addr` 指定最多各 1 个 IPv4/IPv6 地址且同端口，或旧版 `tunnel_port` 指定端口） | `vnt2_cli` 启动必开；基于 `rustp2p_core::endpoint::TunnelIncoming`，TCP 使用 `LengthPrefixedInitCodec`，允许最多 82 个辅助打洞 Socket、UDP 最大数据报 4096 字节 | `vnt/vnt-core/src/tunnel_core/p2p/transport/task.rs` |
| **端口映射本地监听**（需 `quic` 特性） | 按 `port_mapping` 规则指定的 `src_addr`（TCP `TcpListener::bind` / UDP `UdpSocket::bind`） | 仅在配置非空 `port_mapping` 时开启，将到达本地监听端口的流量通过虚拟网络 QUIC 通道转发至目标虚拟 IP 的指定端口/主机 | `vnt/vnt-core/src/port_mapping/mod.rs` |
| **内嵌 QUIC 端点**（需 `quic` 特性） | 运行在虚拟网络抽象 Socket 之上（`quinn::Endpoint::new_with_abstract_socket`，不额外占用宿主机物理 UDP 端口） | 默认创建并在后台常驻；TLS 证书基于 `password` 确定性生成并互相校验证书 SHA-256 指纹（`FingerprintVerifier`）；传输层启用 BBR 拥塞控制，keep-alive 5s / idle timeout 10s | `vnt/vnt-core/src/enhanced_tunnel/quic_over/boot.rs` |
| **用户态子网 NAT** | Raw ICMPv4 Socket + 基于 `tcp_ip::IpStack` 的内存虚拟 TCP/UDP 监听（不绑定宿主机外网端口） | 在入站分流及 `device_mode = "no"` 时接管出向流量 | `vnt/vnt-core/src/nat/internal_nat/mod.rs` |

### 4.2 主动出站探测与外部依赖通道

| 出站类型 | 目标地址与协议 | 触发条件与周期 / 行为 | 源码出处 |
| :--- | :--- | :--- | :--- |
| **中心服务端与订阅控制连接** | `--server` / `--sub` 指向地址（支持 `tcp://`、`quic://`、`wss://`、`dynamic://...`） | 启动及运行期持续连接、注册、心跳与信封同步；`dynamic://` 域名查询 DNS TXT，启用 `dynamic-http` 时支持 HTTP(S) 拉取换行分隔地址列表 | `vnt/vnt-core/src/tunnel_core/server/`、`vnt/vnt-core/src/managed_config.rs` |
| **P2P 种子锚点 & STUN 探测** | `--peer-address`（`ip:port`/`tcp://`/`udp://`/`dynamic://`，动态列表每 60s 刷新）；<br>默认 UDP STUN：`stun.miwifi.com:3478`、`stun.chat.bilibili.com:3478`、`stun.l.google.com:19302`；<br>默认 TCP STUN：`stun.flashdance.cx:3478`、`stun.sipnet.net:3478`、`stun.nextcloud.com:443` | 未启用 `--no-punch` 时每 30 分钟探测本机 NAT 类型与公网映射（STUN）；P2P 节点定期（25~35s 随机）通过直连与 Gossip 泛洪节点列表与出口子网 | `vnt/vnt-core/src/tunnel_core/p2p/transport/nat_test.rs`、`task.rs` |
| **`vnt2_ctrl` 本地控制出站** | TCP `127.0.0.1:<port>`（取 `-p` > `<exe_dir>/PORT` > `11233`） | 发送 Protobuf `IpcRequest`，连接超时 3s，读响应超时 5s | `vnt/vnt-ipc/src/client.rs` |
| **VNT Desktop HTTP 探针出站** | HTTP/1.1 `GET /api/instances` -> `127.0.0.1:19099`（或 `web_access.toml` 中指定地址端口，带 `Authorization: Bearer <token>`） | 仅在 `vnt2_cli` 抢单实例锁失败且本地 IPC 查询失败时触发（连接超时 1.2s，读超时 1.5s，响应上限 64 KB） | `vnt/src/instance_probe.rs` |
