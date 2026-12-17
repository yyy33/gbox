---
项目名称: gbox
版本: V0.2.5（阶段 2.5：统一 gbox.toml 配置契约、两级 CLI、-o 内存覆盖与配置/缓存分离）
状态: 已实现（0 向下兼容，废弃 [global] 与单网 40+ 平铺 Flag）
对应包名: gbox (`0.1.0`) / `vnt-core` / `vnt-jni`
---

# Gbox 当前版本暴露面清单（阶段 2.5）

本文档精确记录 `gbox` 在阶段 2.5 完成后的**对外暴露面**：统一配置文件查找与目录规范、两级 `<名词> <动词>` CLI、`-o` 纯内存覆盖引擎、`gbox.toml` 五大底座区块契约、运行期进程监听面，以及 Android JNI 契约。

> **零兼容策略**：阶段 1 扁平配置、阶段 2 过渡 `[global]`、根命令 40+ 个平铺单网 Flag、`net join` 散装参数、`networks[].dns`（Windows `netsh` 残余）以及 `[[networks]]` 中重复的 8 个全局字段（`identity_file` / `governance_dir` / `device_id` / `outbound_interface` / `tunnel_addr` / `udp_stun` / `tcp_stun` / `event_script`）已被全部删除并由 `#[serde(deny_unknown_fields)]` 与 Clap 严格拒绝。所有相对路径统一以 `gbox.toml` 所在目录为基准，彻底废除旧版“可执行文件同级目录”写入逻辑。

---

## 1. 固定配置路径、配置/缓存目录分离规范

| 类别 | 查找 / 解析规则 |
| :--- | :--- |
| **配置文件查找顺序** | `-c / --conf <PATH>` > 环境变量 `GBOX_CONF` > 固定默认路径（`root` 为 `/etc/gbox/gbox.toml`；普通用户为 `$XDG_CONFIG_HOME/gbox/gbox.toml` 或 `~/.config/gbox/gbox.toml`）。默认路径缺失时清晰报错提示先初始化，绝不静默写入文件 |
| **相对路径基准** | `gbox.toml` 内所有相对路径（如 `identity_file`、`governance_dir`、`event_script`、`root_key_file`）统一以 `gbox.toml` 所在目录为基准 |
| **统一缓存目录（供日志与阶段 3 订阅/规则缓存）** | OpenWrt 固定 `/tmp/gbox/cache/`（防反复擦写闪存）；Linux `root` 为 `/var/lib/gbox/`；普通用户为 `$XDG_CACHE_HOME/gbox/` 或 `~/.cache/gbox/` |

---

## 2. CLI 根选项与两级 `<名词> <动词>` 子命令体系

### 2.1 根选项（仅 4 个，全局前置/后置均可）
| 选项 | 语义 |
| :--- | :--- |
| `-c, --conf <PATH>` | 显式指定 `gbox.toml` 路径（优先于 `GBOX_CONF` 与默认路径） |
| `-o, --override <PATH=VAL>` | 可重复的**纯内存运行时覆盖**（与 `gbox.toml` 点分路径 1:1 对齐，数组表按 `name` 索引如 `networks.home.p2p.fec=true`；数组支持 `=` / `+=` / `-=`，对 `capabilities` 执行 `-=` 若含 `all` 会先展开 5 项全集再减除）；优先级严格为 **`-o > 配置文件 > 默认值`**，绝不修改磁盘原文件 |
| `-t, --target <NODE_OR_ADDR>` | 跨虚拟内网远程操控目标（本阶段为占位参数，传入时明确报错“远程控制面将在阶段 4 开放”） |
| `--json` | 以结构化 JSON 输出管理命令结果 |

> 直接运行 `gbox`（无子命令）等价于 `gbox run`。

### 2.2 两级子命令清单（`gbox <名词> <动词>`）
| 命令 | 参数 | 行为与说明 |
| :--- | :--- | :--- |
| `gbox run` | 无额外位置参数 | 加载配置（含 `-o`），要求至少存在 1 个 `enabled = true` 的 `[[networks]]`，前台启动单内核 `KernelHub` |
| `gbox config init` | 无 | 在目标配置路径创建 `gbox.toml` 初始模板；若文件已存在则报错拒绝覆盖 |
| `gbox config check` | 无 | 校验配置文件、`-o` 覆盖项、`deny_unknown_fields`、`mtu`（`1280..=1500`）与身份源合法性 |
| `gbox config show` | 无 | 打印合并默认值、配置文件与 `-o` 覆盖后的最终生效配置（支持 `--json`），绝不写盘 |
| `gbox key init` | 无 | 初始化本机 Ed25519 `node.key`（0600 权限）并输出 `node_pub`；支持尚未存在 `gbox.toml` 的冷启动回退至目标配置目录 `node.key` 及 `-o device.identity_file=...` |
| `gbox key show` | 无 | 只读查看 `node.key` 公钥指纹（同上支持冷启动目录与 `-o` 覆盖）；密钥文件缺失时严格报错 |
| `gbox net create <NAME> [IP_PREFIX]` | `<NAME>`、可选 `[IP_PREFIX]` | 在配置目录生成 `<name>.root.json`（已存在则防覆盖报错），追加 `[[networks]]` 到 `gbox.toml` 并输出 `invite_uri` |
| `gbox net invite <NAME>` | `<NAME>` | 按 `gbox.toml`（含 `-o`）中 `<NAME>` 对应的 `root_key_file` 与 `p2p.peers` 签发 `gbox://join?v=2&p=...` URI |
| `gbox net join <URI>` | `<URI>`（零附加 Flag） | 解析 `gbox://join?...` 并校验查重后写入 `gbox.toml` 的 `[[networks]]`（若配置文件未初始化则连带创建底座配置） |
| `gbox net grant <NAME> <PUB> <CAPS>` | `<NAME>`、`<PUB>`、`<CAPS>` | 读取 `<NAME>` 的 `root_key_file` 与 `governance_dir`，签发 5 项原子能力授权至 `.gov.json` |
| `gbox net revoke <NAME> <PUB> [REASON]` | `<NAME>`、`<PUB>`、可选 `[REASON]` | 读取 `<NAME>` 的 `root_key_file` 与 `governance_dir`，签发节点吊销记录至 `.gov.json` |

---

## 3. TOML 配置文件契约（`gbox.toml`，严格 `deny_unknown_fields`）

```toml
[device]
name = "k2p-home"                       # 默认取系统 hostname
# id = ""                               # 可选设备去重 ID
identity_file = "./node.key"            # 默认为配置目录 node.key（0600）
governance_dir = "./governance"         # 默认为配置目录 governance/
# outbound_interface = "eth0"           # 绑定对外物理出口网卡
# event_script = "./on_up.sh"           # 虚拟网卡就绪回调脚本
log_level = "info"                      # trace | debug | info | warn | error（K2P 仅输出 stderr）

[tun]
name = "gbox0"                          # 所有 TUN 网络共享的唯一三层网卡名
mtu = 1380                              # 范围 1280..=1500

[p2p]
tunnel_addr = ["0.0.0.0:29873", "[::]:29873"]
# udp_stun = ["stun.miwifi.com:3478"]
# tcp_stun = ["stun.nextcloud.com:443"]

[dns]
listen = "127.0.0.1:53530"              # 本地权威 *.vnt DNS；设 "off" / "none" 关闭

[[networks]]
name = "home"                           # 网络别名（不可重复；用于 *.<name>.vnt 与 -o 索引）
enabled = true
# device_name = "home-router"           # 可选覆盖 [device].name
invite = "gbox://join?v=2&p=..."        # 接入凭证：invite / root_key_file / (root_pub + network_psk)
# root_key_file = "./home.root.json"
# root_pub = "..."
# network_psk = "..."
# password = ""                         # 可选二次 HKDF 混淆口令
# ip = "100.64.x.y/24"                  # 省略时确定性派生并支持探针顺延
# ula_prefix = "fdxx:xxxx:xxxx:xxxx::/64"
device_mode = "tun"                     # "tun" | "tap" | "no"
# tap_name = "gboxtap-home"             # 仅 device_mode = "tap" 生效
# tap_mtu = 1380                        # 仅 device_mode = "tap" 生效（1280..=1500）

[networks.p2p]
peers = ["udp://203.0.113.10:29873"]
# turn = []
# punch_model = []
no_punch = false
no_broadcast = false
compress = false
fec = false
rtx = false                             # 需 quic 特性；K2P 禁用 quic，开启即报错

[networks.capabilities]
offer = ["l3_mesh"]                     # 默认 ["l3_mesh"]
accept = ["all"]                        # 默认 ["all"]

[networks.subnet]
export = ["192.168.10.0/24"]
# import = []
auto_sync = false
auto_conflict_nat = true
# manual_mapping = []
no_nat = false

[networks.port_mapping]
allow_export = false                    # 需 quic 特性；K2P 禁用 quic，开启即报错
# rules = []

[networks.dns]
private_suffixes = ["home.lan"]
lan_hosts = { nas = "192.168.10.50" }
```

---

## 4. 进程监听、本地文件与系统资源暴露面

| 类别 | 标识 / 路径 | 语义与权限约束 |
| :--- | :--- | :--- |
| **P2P 复用端口** | `p2p.tunnel_addr`（UDP + TCP 同端口，默认双栈随机端口） | 数据面 AEAD 包头（24B）绑定 8 字节 `network_tag`，打洞/握手使用 16 字节 `network_punch_hash` |
| **本地权威 DNS** | `dns.listen`（默认 `127.0.0.1:53530` UDP） | 权威直答 `<device>.vnt` / `<device>.<network_alias>.vnt`（A+AAAA），命中冲突映射返回 `100.124.0.0/14` 地址；未知 `.vnt` 必返 `NXDOMAIN`；命中 `networks[].dns.private_suffixes` 经具备 `REMOTE_DNS` 能力的对等节点隧道转发 |
| **单实例守护锁** | 基于 `SHA-256(device_id + "\0" + "gbox-daemon")` 派生的 `vnt-<16hex>` | 全局进程级互斥（禁止双实例争抢同一隧道口与网卡） |
| **身份与根密钥** | `node.key`（PKCS#8 Ed25519）/ `*.root.json` | 归位至配置目录，Unix 创建强制 `0600` 权限 |
| **去中心化治理文件** | `<governance_dir>/<root_pub_hex>.gov.json` | 支持 **1s mtime 轮询热加载**、**`SIGHUP` 立即重载** 与 **Gossip 广播同步** |
| **日志目录** | `<cache_dir>/logs/`（K2P 仅输出 `stderr`） | `rolling-logs` 启用端写入统一缓存目录，绝不污染当前工作目录 `./logs` |

---

## 5. Android JNI (`vnt-jni`) 暴露面变化

* **清理废弃 `dns` 残余**：移除 `ConfigJson` 的 `dns` 输入字段以及 `nativeNextEvent` (`RuntimeChange`) 中的 `change.config.dns` 输出字段，与 `vnt-core` `Config` 模型保持 1:1 对齐。
* **保持既有能力**：继续保留 `invite` / `root_key_file` / `root_pub` + `network_psk`、`network_name`、`ula_prefix`、`offer_capabilities`、`accept_capabilities`、`auto_conflict_nat`、`private_dns_suffixes`、`lan_hosts` 与内核直传 IPv6 ULA `/64` 状态输出。
