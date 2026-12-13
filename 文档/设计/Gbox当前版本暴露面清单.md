# Gbox 当前版本（阶段 1 收敛后）暴露面清单

> **分析基线**：Git `main` 分支最新提交 `52aaee4`（阶段 1 基底精简、CLI 收敛与三目标 CI 完成状态）  
> **盘点范围**：当前工作空间内 `gbox` 单一 CLI 二进制、三端构建特性差异、配置文件契约、运行时路径及进程监听/出站通道（按约定不含 `vnt-jni` 导出符号列表）。

---

## 第 1 项：二进制入口、构建特性差异与 CLI 命令行选项

### 1.1 工作空间产物与三端构建矩阵

阶段 1 已移除原版 `vnt2_ctrl`、`vnt2_web`、`vnt-ipc`、`vnt-desktop` 及 Windows 专有目标，命令行入口收敛为根目录单一可执行文件 `gbox`（`version = "0.1.0"`）：

| 目标平台 | Triple | 产物与源码入口 | 启用 Cargo 特性 | 对外能力/暴露面差异 |
| :--- | :--- | :--- | :--- | :--- |
| **Linux PC / 服务端** | `x86_64-unknown-linux-musl` | 二进制 `gbox`（[src/main.rs](file:///home/yyy/局域网/src/main.rs)） | 默认全特性：`rolling-logs`、`quic`、`dynamic-http`、`route-manager`、`fec` | 全量功能（含 QUIC `--rtx`/端口映射、`dynamic://https://...`、滚动日志） |
| **斐讯 K2P OpenWrt** | `mipsel-unknown-linux-musl` | 二进制 `gbox`（[src/main.rs](file:///home/yyy/局域网/src/main.rs)） | `--no-default-features --features route-manager,fec` | 关闭 `quic`、`dynamic-http`、`rolling-logs`：配置 `--rtx` / `--port-mapping` / `--allow-mapping` 或 `dynamic://http(s)://` 会在校验阶段直接报错；日志仅走 `stderr` |
| **Android** | `aarch64-linux-android` | 动态库 `libvnt_jni.so`（[vnt-jni](file:///home/yyy/局域网/vnt-jni/Cargo.toml)） | `vnt-core` 启用 `quic`、`dynamic-http`、`fec` | 无 CLI 二进制，也不启用 `route-manager`（路由由 Android `VpnService.Builder.addRoute` 应用）；不接入旧版服务端或订阅逻辑 |

---

### 1.2 `gbox` 命令行选项全量清单（[src/args_config.rs](file:///home/yyy/局域网/src/args_config.rs)）

`gbox` 二进制除 Clap 自动提供的 `-h, --help`、`-V, --version`（`gbox 0.1.0`）外，共暴露 **31 个命令行选项**（相比原版 `vnt2_cli` 的 40 个选项，已彻底删去 `--server`、`-k/--token`、`--sub`、`--cert-mode`、`--allow-ikev2`、`--allow-wireguard`、`--allow-reverse-proxy`、`--ctrl-port`、`--tunnel-port`）。

#### A. 网络加入、种子锚点与身份认证（无中心服务端）

| 选项（短参/长参） | 值类型 / 格式 | 必填 / 默认值 | 描述与校验约束 |
| :--- | :--- | :--- | :--- |
| `-n, --network-code <NETWORK_CODE>` | `String` | **必填**（非 `--conf-example` 时必须通过 CLI 或 TOML 提供） | 虚拟网络编号，长度上限 `32` 字符（`MAX_NETWORK_CODE_LEN`） |
| `--ip <IP>` | `VirtualIp`（如 `10.26.0.2` 或 `10.26.0.2/24`） | **必填**（非 `--conf-example` 时必须提供） | 本节点固定虚拟 IP/CIDR（纯 IP 默认 `/24`，前缀范围 `0..=30`，不可为网段地址或广播地址） |
| `--peer-address <PEER_ADDRESS>` | `Vec<PeerAddress>`（可重复） | 可选，默认空 | 直连/种子锚点节点地址；支持 `ip:port`、`tcp://`、`udp://`、`dynamic://域名`；启用 `dynamic-http` 时支持 `dynamic://http(s)://...`（K2P 禁用 `dynamic-http` 时使用 HTTP/HTTPS URL 报错） |
| `-p, --password <PASSWORD>` | `String` | 可选，默认不加密 | 虚拟网络端到端对称加密密码 |

#### B. P2P 穿透、传输优化与广播策略

| 选项（短参/长参） | 值类型 / 格式 | 默认值 | 描述与校验约束 |
| :--- | :--- | :--- | :--- |
| `--turn <TURN>` | `Vec<TurnRule>`（可重复） | 空 | 指定目标虚拟 IP/网段的优先中转节点，格式 `target,turn_ip`（冲突目标会在校验阶段报错） |
| `--punch-model <PUNCH_MODEL>` | `Vec<PunchRule>`（可重复） | 空 | 指定目标虚拟 IP/网段允许的打洞方式，格式 `target,mode[,mode...]`（`IPv4Tcp`/`IPv4Udp`/`IPv6Tcp`/`IPv6Udp`） |
| `--no-punch` | `bool` 开关 | `false` | 关闭自动 P2P NAT 打洞；显式指定的 `--peer-address` 仍可直连 |
| `--udp-stun <SERVER>` | `Option<Vec<String>>`（可重复） | 使用内置默认 STUN | UDP NAT 类型探测与打洞 STUN 服务器列表，未带端口自动补全 `:3478` |
| `--tcp-stun <SERVER>` | `Option<Vec<String>>`（可重复） | 使用内置默认 STUN | TCP 打洞公网映射探测 STUN 服务器列表，未带端口自动补全 `:3478` |
| `--rtx` | `bool` 开关 | `false` | 启用 QUIC 优化传输；**K2P 无 `quic` 特性构建时传 `true` 会被直接拦截报错** |
| `-z, --compress` | `bool` 开关 | `false` | 启用 LZ4 报文压缩 |
| `--fec` | `bool` 开关 | `false` | 启用 Reed-Solomon FEC 前向纠错（未启用 `fec` 特性构建时传 `true` 会报错） |
| `--no-broadcast` | `bool` 开关 | `false` | 关闭虚拟网络内的 IPv4 广播与组播转发 |

#### C. 虚拟网卡、路由、子网映射与端口映射

| 选项（短参/长参） | 值类型 / 格式 | 默认值 | 描述与校验约束 |
| :--- | :--- | :--- | :--- |
| `--device-mode <DEVICE_MODE>` | `no` \| `tun` \| `tap` | `tun` | 虚拟网卡模式：`no`（无网卡，纯用户态 NAT）、`tun`（L3 网卡）、`tap`（L2 以太网网卡，移动平台不支持 `tap`） |
| `--tun-name <TUN_NAME>` | `String` | 系统默认分配 | 自定义虚拟网卡名称（Linux/FreeBSD 支持热改名） |
| `--mtu <MTU>` | `u16` | `1380` | 虚拟网卡及隧道 MTU，有效范围 **`1280` ~ `1500`**（`MIN_MTU` ~ `MAX_MTU`） |
| `--dns <DNS>` | `Vec<String>`（可重复） | 空（使用系统 DNS） | 隧道 DNS IPv4 列表；当前已删除 Windows netsh 逻辑，桌面非 Windows 平台设置接口 DNS 仅作保留检查、跳过实际写入 |
| `-i, --input <INPUT>` | `Vec<NetInput>`（可重复） | 空 | 入栈监听转发网段，格式 `<cidr>,<target_ip>` |
| `-o, --output <OUTPUT>` | `Vec<Ipv4Net>`（可重复） | 空 | 本机允许转发/暴露的出口网段 CIDR 列表 |
| `--subnet-mapping <SUBNET_MAPPING>` | `Vec<SubnetMapping>`（可重复） | 空 | 出栈网段映射规则，格式 `mapped_cidr,actual_cidr`（两侧前缀长度须一致，且 `actual_cidr` 须由 `--output` 覆盖） |
| `--auto-sync-subnet` | `bool` 开关 | `false` | 自动获取并应用其他在线节点通过 Gossip 上报的出口子网路由 |
| `--no-nat` | `bool` 开关 | `false` | 关闭内置子网 NAT，改由宿主操作系统内核转发处理 |
| `--port-mapping <PORT_MAPPING>` | `Vec<PortMapping>`（可重复） | 空 | 端口映射规则，格式 `<协议>://<本地监听>-<目标虚拟IP>-<目标地址>`；**K2P 无 `quic` 特性构建时非空会报错** |
| `--allow-mapping` | `bool` 开关 | `false` | 允许本机作为端口映射出口跳板；**K2P 无 `quic` 特性构建时传 `true` 会报错** |

#### D. 设备标识、物理接口绑定与配置辅助

| 选项（短参/长参/别名） | 值类型 / 格式 | 默认值 | 描述与校验约束 |
| :--- | :--- | :--- | :--- |
| `--device-name <DEVICE_NAME>`（别名 `--name`） | `String` | 本机 `hostname` | 当前节点显示名称，长度上限 `128` 字符（`MAX_NAME_LEN`） |
| `--device-id <DEVICE_ID>`（别名 `--id`） | `String` | 系统机器码/兜底 UUID | 设备唯一标识，长度上限 `64` 字符（`MAX_DEVICE_ID_LEN`） |
| `--outbound-interface <OUTBOUND_INTERFACE>` | `String` | 自动选路 | 绑定对外 Socket 的出口物理网卡名（`SO_BINDTODEVICE` / 索引校验，已移除 Windows 友好描述名匹配） |
| `--tunnel-addr <TUNNEL_ADDR>` | `Vec<SocketAddr>`（可重复） | 通配地址 + `:0` | P2P 隧道本地监听地址；IPv4 与 IPv6 至多各 1 个且**必须使用同一端口** |
| `--event-script <EVENT_SCRIPT>` | `String` | 无 | 虚拟网卡应用事件外部脚本路径/命令（当前仅保留 `device_applied` 一种事件） |
| `--conf <CONF>` | `PathBuf` | 无 | 指定读取的 TOML 配置文件路径 |
| `--conf-example` | `bool` 开关 | `false` | 打印 `gbox` 示例配置并在当前目录写入 `example_config.toml` 后直接退出 |

> **相较原版 VNT 的 CLI 收敛统计**：共删去 `vnt2_ctrl` 整个二进制工具以及 `vnt2_cli` 的 **9 个命令行参数**；剩余 **31 个参数**全部面向去中心化组网、P2P/Gossip 通信与子网暴露能力。

---

---

## 第 2 项：配置文件格式与配置合并契约

### 2.1 TOML 主配置文件格式（`FileConfig`，[src/args_config.rs](file:///home/yyy/局域网/src/args_config.rs)）

通过 `gbox --conf <PATH>` 加载（内部使用 `FileConfig::load`，基于 `toml` 反序列化）；共定义 **29 个 TOML 键**（相比原版 38 个键，已完全删去 `subscription`、`server`、`cert_mode`、`allow_ikev2`、`allow_wireguard`、`allow_reverse_proxy`、`ctrl_port`、`tunnel_port` 以及历史废弃键 `no_tun`；未声明的未知键按 Serde 默认策略忽略）。

#### A. 网络身份、锚点与加密配置键

| TOML 键名 | 类型 / 格式 | 必填 / 默认值 | 描述与校验 rules |
| :--- | :--- | :--- | :--- |
| `network_code` | `String` | **必填**（若 CLI `-n` 未传则必须提供） | 虚拟网络编号，上限 `32` 字符 |
| `ip` | `String`（`VirtualIp`） | **必填**（若 CLI `--ip` 未传则必须提供） | 本机固定虚拟 IP/CIDR（如 `"10.26.0.2/24"`，纯 IP 默认 `/24`，前缀 `0..=30`，不可为网络号/广播地址） |
| `peer_address` | `Array<String>` | `[]` | 直连/种子锚点节点地址，支持 `ip:port`、`tcp://`、`udp://`、`dynamic://域名`（默认启用 `dynamic-http` 时支持 `dynamic://http(s)://...`，K2P 禁用该特性时会报错） |
| `password` | `String` | `None`（不加密） | 端到端对称加密密码 |

#### B. 路由、P2P 策略与传输配置键

| TOML 键名 | 类型 / 格式 | 默认值 | 描述与校验规则 |
| :--- | :--- | :--- | :--- |
| `turn` | `Array<String>` | `[]` | 优先中转规则，格式 `"target_ip_or_cidr,turn_ip"`（同目标不同中转 IP 冲突会报错） |
| `punch_model` | `Array<String>` | `[]` | 允许的打洞方式，格式 `"target,mode[,mode...]"`（`IPv4Tcp`/`IPv4Udp`/`IPv6Tcp`/`IPv6Udp`） |
| `no_punch` | `bool` | `false` | 关闭自动 P2P 打洞 |
| `no_broadcast` | `bool` | `false` | 关闭虚拟网内 IPv4 广播与组播转发 |
| `rtx` | `bool` | `false` | 启用 QUIC 优化传输（K2P 无 `quic` 特性开启即报错） |
| `compress` | `bool` | `false` | 启用 LZ4 报文压缩 |
| `fec` | `bool` | `false` | 启用 FEC 前向纠错（未编入 `fec` 开启即报错） |
| `input` | `Array<String>` | `[]` | 入栈监听网段，格式 `"192.168.0.0/24,10.26.0.2"` |
| `subnet_mapping` | `Array<String>` | `[]` | 出栈网段映射，格式 `"mapped_cidr,actual_cidr"`（同掩码长度，且 `actual_cidr` 须被 `output` 覆盖） |
| `output` | `Array<String>` | `[]` | 出栈允许转发/暴露网段 CIDR 列表 |
| `auto_sync_subnet` | `bool` | `false` | 自动获取并应用其他在线节点上报的出口子网 |
| `no_nat` | `bool` | `false` | 关闭内置子网 NAT |
| `port_mapping` | `Array<String>` | `[]` | 端口映射规则，格式 `"tcp://0.0.0.0:81-10.0.0.2-10.0.0.2:80"`（K2P 无 `quic` 非空即报错） |
| `allow_mapping` | `bool` | `false` | 允许本机作为端口映射出口（对应核心 `Config.allow_port_mapping`；K2P 无 `quic` 开启即报错） |
| `udp_stun` | `Array<String>` | `[]` | UDP 打洞 STUN 服务器列表，无端口域名自动补 `:3478` |
| `tcp_stun` | `Array<String>` | `[]` | TCP 打洞 STUN 服务器列表，无端口域名自动补 `:3478` |

#### C. 网卡、设备绑定与生命周期配置键

| TOML 键名 | 类型 / 格式 | 默认值 | 描述与校验规则 |
| :--- | :--- | :--- | :--- |
| `device_mode` | `String` | `"tun"` | `"no"` \| `"tun"` \| `"tap"` |
| `mtu` | `u16` | `1380` | 虚拟网卡 MTU，不得低于 `1280` 且不得大于 `1500` |
| `dns` | `Array<String>` | `[]` | 隧道 DNS IPv4 列表（跳过空项，非法 IPv4 直接报错） |
| `device_name` | `String` | 本机 `hostname` | 节点显示名称（上限 `128` 字符） |
| `device_id` | `String` | 系统/兜底 UUID | 设备唯一 ID（上限 `64` 字符） |
| `tun_name` | `String` | 默认分配 | 虚拟网卡名称 |
| `outbound_interface` | `String` | 自动选路 | 绑定对外 Socket 的出口物理网卡名 |
| `tunnel_addr` | `Array<String>` | `[]` | 本地 P2P 监听 `SocketAddr` 列表（IPv4/IPv6 至多各 1 个且端口须一致） |
| `event_script` | `String` | `None` | 外部事件回调脚本路径/命令 |

---

### 2.2 命令行与 TOML 合并优先级 & `--conf-example` 模板

- **合并优先级（[build_from_args_and_file](file:///home/yyy/局域网/src/args_config.rs#L228-L329)）**：
  - 标量字段（`network_code`、`ip`、`device_id`、`device_name`、`tun_name`、`outbound_interface`、`password`、`device_mode`、`mtu`、`event_script`）：**CLI > TOML > 默认值**。
  - 列表字段（`peer_address`、`turn`、`punch_model`、`port_mapping`、`tunnel_addr`、`input`、`output`、`subnet_mapping`、`dns`）：CLI 传参非空时整体替换 TOML 同名数组；`udp_stun`/`tcp_stun` 通过 `Option` 判断，只要 CLI 指定了即整体替换 TOML 数组。
  - 布尔开关（`no_punch`、`no_broadcast`、`rtx`、`compress`、`fec`、`auto_sync_subnet`、`no_nat`、`allow_mapping`）：`args.flag || file.flag.unwrap_or(false)`（任一处为 `true` 即开启）。
- **`--conf-example` 输出模板核心默认项**：
  ```toml
  # gbox 配置文件示例（程序版本 v0.1.0）
  network_code = "your_network_code"
  ip = "10.26.0.2/24"
  # 其余 27 个可选项均以注释示例给出（不含任何 server / subscription / cert_mode / tunnel_port / ctrl_port）
  ```

---

### 2.3 Android 宿主 JSON 配置输入契约（[vnt-jni/src/lib.rs](file:///home/yyy/局域网/vnt-jni/src/lib.rs#L1166-L1365)）

Android 端（`VntConfig` -> JSON 字符串传给底层配置解析器 `parse_config_from_json`）接收结构化 JSON 对象，与桌面端 `FileConfig` 保持 **同一组 29 个键名**：

- **字段集合**：`network_code`、`ip`、`peer_address`、`turn`、`punch_model`、`device_id`、`device_name`、`tun_name`、`outbound_interface`、`password`、`no_punch`、`no_broadcast`、`compress`、`rtx`、`fec`、`input`、`subnet_mapping`、`output`、`auto_sync_subnet`、`no_nat`、`device_mode`、`mtu`、`dns`、`port_mapping`、`allow_mapping`、`udp_stun`、`tcp_stun`、`tunnel_addr`、`event_script`。
- **Android 平台特有输入适配**：
  1. 缺失 `device_id` 时触发核心 `get_device_id()`（详见第 3 项路径说明：Android 禁用 `machine_uid`，直接走可执行目录 `device_id` 兜底文件或需要宿主显式传入）。
  2. `device_mode` 字段经 `deserialize_device_mode` 解析：在 `target_os = "android"` 下，仅 `"no"`（忽略大小写及首尾空格）映射为 `DeviceMode::No`，其余字符串（含 `"tap"`）统一收敛映射为 `DeviceMode::Tun`（同时 `Config::check()` 亦禁止移动平台使用 `Tap`）。
  3. 当前 `java_example` 中的 [VntConfig.java](file:///home/yyy/局域网/vnt-jni/java_example/com/vnt/VntConfig.java) 已同步删除 `server`/`certMode`/`subscription*`/`allowIkev2`/`allowWireguard`/`allowReverseProxy`，并在 `Builder.build()` 阶段强校验 `ip` 与 `networkCode` 必填。

---

---

## 第 3 项：文件、目录路径、单实例锁与外部命令调用面

### 3.1 配置、日志与本地文件路径

相比原版 VNT，已完全移除 `<exe_dir>/PORT`、`<exe_dir>/wintun.dll` 释放逻辑以及 VNT Desktop `web_access.toml` 诊断路径探测。

| 类别 | 路径 / 命名规则 | 锚定基准 | 平台/特性差异与说明 |
| :--- | :--- | :--- | :--- |
| 配置文件 | `--conf <PATH>` 指定 | 用户传入（支持相对/绝对路径） | 启动时通过 `FileConfig::load` 只读加载 |
| 示例配置 | `./example_config.toml` | **当前工作目录（CWD）** | 执行 `gbox --conf-example` 时生成并覆盖写入当前目录 |
| 日志目录与文件 | `logs/`、`logs/log4rs.yaml`、`logs/gbox.log`、`logs/gbox.{}.log` | **当前工作目录（CWD）** | **Linux 默认构建**（含 `rolling-logs`）：日志文件前缀由 `vnt2` 变更为 `gbox`，单文件 `128 kb` 滚动保留 2 份；<br>**K2P 精简构建**（禁用 `rolling-logs`）或启用 `mini`：仅向 `stderr` 打印，**不创建 `logs/` 目录或文件** |
| 兜底 `device_id` | `<exe_dir>/device_id`（回退 `./device_id`） | **可执行文件所在目录** | 非 Android 优先调用 `machine_uid::get()`，失败时读写该文件；Android 跳过 `machine_uid` 直接访问该路径（因 Android 原生库目录通常只读，建议宿主在 JSON 中显式传入 `device_id`） |

---

### 3.2 跨进程单实例锁暴露面（[instance_lock.rs](file:///home/yyy/局域网/vnt-core/src/utils/instance_lock.rs)）

锁名算法保持 `vnt-<sha256(device_id + "\0" + network_code)[..8 bytes hex]>`（例如 `vnt-0123456789abcdef`）；已彻底删除原版 Windows `CreateMutexW` 逻辑。

| 平台 | 锁载体与路径 / 命名规则 | 释放与异常行为 |
| :--- | :--- | :--- |
| **Linux / OpenWrt (K2P)** | 抽象命名空间 Unix Domain Socket：`@vnt-<16位hex>`（`sun_path[0] == '\0'`） | 不落盘，进程退出或崩溃后内核自动释放；冲突时 `gbox` 打印占用锁名后退出 |
| **其它非 Linux Unix（如 macOS）** | `$TMPDIR/vnt-<16位hex>.lock`（`std::env::temp_dir()`），`flock(LOCK_EX \| LOCK_NB)` | 写打开遇权限不足自动退回只读 fd 加锁；进程退出自动释放 |
| **Android / iOS** | 无系统级锁文件/Socket（`PlatformLock` 空实现直接放行） | 由移动宿主 VPN 进程模型保证单实例 |

---

### 3.3 外部命令、设备接口与事件脚本调用面

相比原版已删除 `netsh` / `ipconfig`（DNS）、`CREATE_NO_WINDOW` 标志以及事件脚本中的 `disconnected` / `reconnected` 事件与 `--server` 参数。

| 调用场景 | 外部接口 / 可执行命令 | 传入参数与实际行为 |
| :--- | :--- | :--- |
| 虚拟网卡设备 | Linux/OpenWrt 使用 `/dev/net/tun`（`tun-rs` 创建 `tun`/`tap`）；Android 使用宿主传入的 TUN `fd` | `--dns` 在当前已清理 Windows 路径的桌面端仅保留校验并跳过接口写入（[tun/general.rs](file:///home/yyy/局域网/vnt-core/src/tun/general.rs#L375-L378)） |
| 系统子网路由（Linux/OpenWrt） | `ip`（`PATH` 中查找，设 `LC_ALL=C`，[ip_command.rs](file:///home/yyy/局域网/vnt-core/src/system_subnet_routes/ip_command.rs)） | 同步入站子网路由（`ip -4 route ...` / `ip -6 route ...`）；Android 构建禁用 `route-manager` |
| 事件回调脚本（`event_script`） | 用户配置的命令字符串（`Command::spawn`，标准输入/输出/错误均重定向 `/dev/null`，[event_script.rs](file:///home/yyy/局域网/vnt-core/src/event_script.rs)） | **仅保留 `device_applied` 单一事件**，参数格式：<br>`<script> device_applied --ip <ip> --prefix-length <len> --gateway - --broadcast <bcast> --mtu <mtu> [--tun-name <name>]` |

---

---

## 第 4 项：进程监听、信号处理与网络出站通道暴露面

### 4.1 宿主监听端口与虚拟通道

阶段 1 已**彻底移除**原版 `vnt-ipc` 本地 TCP 控制端口（`127.0.0.1:11233`）、VNT Desktop HTTP 探针（`127.0.0.1:19099`）、中心服务端通道及 IKEv2/WireGuard/反代协议报文。当前进程仅保留纯 P2P/组网所需监听：

| 监听通道 | 协议 / 绑定地址与端口 | 触发条件与构建特性差异 | 源码出处 |
| :--- | :--- | :--- | :--- |
| **P2P 隧道端点** | UDP + TCP 复用同一端口（默认通配地址 `:0` 随机端口；仅接受 `tunnel_addr` 绑定最多各 1 个 IPv4/IPv6 地址且须同端口） | 进程启动必开；基于 `rustp2p_core::endpoint::TunnelIncoming`（TCP 采用 `LengthPrefixedInitCodec`，最多 82 个辅助 Socket，UDP 最大包 4096 字节）；停止时同步回收固定端口 | [task.rs](file:///home/yyy/局域网/vnt-core/src/tunnel_core/p2p/transport/task.rs#L41-L97) |
| **端口映射本地监听** | 按 `port_mapping` 中的 `src_addr` 绑定宿主 `TcpListener` / `UdpSocket` | 仅在开启 `quic` 特性且配置非空 `port_mapping` 时开启；**K2P 构建未启用 `quic`，此监听面完全不存在** | [port_mapping/mod.rs](file:///home/yyy/局域网/vnt-core/src/port_mapping/mod.rs#L15-L23) |
| **内嵌 QUIC 抽象端点** | `quinn::Endpoint` 运行在虚拟网络抽象 Socket 之上（不占宿主机额外物理端口） | 需 `quic` 特性（Linux / Android 开启，**K2P 关闭**）；基于 `password` 确定性生成证书并使用 `FingerprintVerifier` 互验 SHA-256 指纹 | [boot.rs](file:///home/yyy/局域网/vnt-core/src/enhanced_tunnel/quic_over/boot.rs#L50-L150) |
| **用户态子网 NAT** | 内存虚拟 IP 栈 `tcp_ip::IpStack` TCP/UDP 监听 + Raw ICMPv4 Socket（仅非 Android 平台；不监听宿主机外网端口） | 在入栈分流及 `device_mode = "no"` 时启用 | [internal_nat/mod.rs](file:///home/yyy/局域网/vnt-core/src/nat/internal_nat/mod.rs#L35-L75) |

---

### 4.2 进程生命周期与系统信号交互

| 交互信号 / 事件 | 行为说明 | 源码出处 |
| :--- | :--- | :--- |
| `SIGINT` (`Ctrl+C`) / Unix `SIGTERM` | 取消全局 `CancellationToken`，触发 `manager.stop().await` 同步停止所有内部任务、卸载虚拟网卡并释放固定 `tunnel_addr` 端口后以 exit code `0` 退出 | [src/main.rs](file:///home/yyy/局域网/src/main.rs#L106-L127) |
| 单实例锁冲突退出 | 同网络内已有实例运行时打印占有锁名并直接返回（不再探测本机 IPC 或 VNT Desktop HTTP API） | [src/main.rs](file:///home/yyy/局域网/src/main.rs#L12-L18) |

---

### 4.3 主动出站探测与外部网络访问

| 出站类型 | 目标地址与协议 | 触发条件、周期与特性差异 | 源码出处 |
| :--- | :--- | :--- | :--- |
| **种子锚点与节点互连** | `peer_address` 列表（`ip:port` / `tcp://` / `udp://` / `dynamic://域名`；动态地址每 `60s` 刷新一次） | `dynamic://http(s)://...` 依赖 `dynamic-http` 特性（Linux / Android 支持，**K2P 禁用**）；节点在线后每 `25~35s` 随机周期向直连与 Gossip 邻居交换节点信息与出口子网 | [task.rs](file:///home/yyy/局域网/vnt-core/src/tunnel_core/p2p/transport/task.rs#L31) |
| **UDP STUN NAT 探测** | 未配置 `udp_stun` 时使用内置默认：`stun.miwifi.com:3478`、`stun.chat.bilibili.com:3478`、`stun.l.google.com:19302` | 未设置 `--no-punch` 时每 30 分钟探测一次 NAT 类型与公网映射 | [nat_test.rs](file:///home/yyy/局域网/vnt-core/src/tunnel_core/p2p/transport/nat_test.rs#L13-L58) |
| **TCP STUN 映射探测** | 未配置 `tcp_stun` 时使用内置默认：`stun.flashdance.cx:3478`、`stun.sipnet.net:3478`、`stun.nextcloud.com:443` | 未设置 `--no-punch` 时建链探测并按 `10~15s` 随机间隔保活 | [nat_test.rs](file:///home/yyy/局域网/vnt-core/src/tunnel_core/p2p/transport/nat_test.rs#L221-L243) |

---

### 4.4 相对原版 VNT (`4a300b07`) 暴露面收敛总览

| 维度 | 原版 VNT (`4a300b07`) | 当前 Gbox (`52aaee4`) | 收敛说明 |
| :--- | :--- | :--- | :--- |
| CLI 二进制入口 | `vnt2_cli` + `vnt2_ctrl` | 单一 `gbox` | 删除 `vnt2_ctrl` 与本地 IPC |
| CLI 命令行选项 | 40 个选项 | 31 个选项 | 删除中心服务端、订阅、IKEv2/WG/反代、控制端口、`tunnel_port` |
| TOML 配置键 | 38 个键（含废弃拦截键 `no_tun`） | 29 个键 | 彻底去兼容残留；`network_code` 与 `ip` 为双必填 |
| 本地监听面 | P2P + IPC (`11233`) + 端口映射 | P2P + 端口映射（K2P 仅 P2P） | 移除本地明文 TCP 控制面与 Desktop 探针 |
| 事件脚本事件类型 | `device_applied` / `reconnected` / `disconnected` | 仅 `device_applied` | 去除服务端连接事件与 `--server` 参数 |
| 运行时落地文件 | `logs/vnt2.log`、`PORT`、`wintun.dll`、`device_id`、`example_config.toml` | `logs/gbox.log`（K2P 无日志目录）、`device_id`、`example_config.toml` | 去除 Windows DLL 释放与 IPC `PORT` 文件 |

