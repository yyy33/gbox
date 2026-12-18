---
项目名称: gbox
版本: V0.3.0（阶段 3：统一零拷贝流量路由器、三层 DNS/FakeIP 与正交 L4 代理出口引擎）
状态: 已实现（0 向下兼容，全配置严格 deny_unknown_fields）
对应包名: gbox (`0.1.0`) / `vnt-core` / `vnt-jni`
---

# Gbox 当前版本暴露面清单（阶段 3）

本文档精确记录 `gbox` 在阶段 3 完成后的**对外暴露面**：细粒度可裁剪 Cargo features 与构建预设、固定配置/缓存路径、两级 `<名词> <动词>` CLI、`-o` 纯内存覆盖引擎、`gbox.toml` 完整配置契约、三层 DNS/FakeIP、统一零拷贝流量路由与运行期进程暴露面，以及 Android JNI 契约。

> **零兼容策略**：阶段 1 扁平配置、阶段 2 过渡 `[global]`、根命令 40+ 个平铺单网 Flag、`net join` 散装参数、`networks[].dns`（Windows `netsh` 残余）以及 `[[networks]]` 中重复的 8 个全局字段（`identity_file` / `governance_dir` / `device_id` / `outbound_interface` / `tunnel_addr` / `udp_stun` / `tcp_stun` / `event_script`）已被全部删除并由 `#[serde(deny_unknown_fields)]` 与 Clap 严格拒绝。所有相对路径统一以 `gbox.toml` 所在目录为基准，彻底废除旧版“可执行文件同级目录”写入逻辑。

---

## 1. 固定配置路径、配置/缓存目录分离与特性裁剪规范

### 1.1 路径规范
| 类别 | 查找 / 解析规则 |
| :--- | :--- |
| **配置文件查找顺序** | `-c / --conf <PATH>` > 环境变量 `GBOX_CONF` > 固定默认路径（`root` 为 `/etc/gbox/gbox.toml`；普通用户为 `$XDG_CONFIG_HOME/gbox/gbox.toml` 或 `~/.config/gbox/gbox.toml`）。默认路径缺失时清晰报错提示先初始化，绝不静默写入文件 |
| **相对路径基准** | `gbox.toml` 内所有相对路径（如 `identity_file`、`governance_dir`、`event_script`、`root_key_file`、`rule_providers[].path`）统一以 `gbox.toml` 所在目录为基准 |
| **统一缓存目录（日志 / 订阅 / `.grs` 规则）** | OpenWrt 固定 `/tmp/gbox/cache/`（防反复擦写闪存）；Linux `root` 为 `/var/lib/gbox/`；普通用户为 `$XDG_CACHE_HOME/gbox/` 或 `~/.cache/gbox/` |

### 1.2 细粒度按需编译 Cargo Features 与预设
| 名称 | 类型 | 包含特性与说明 |
| :--- | :--- | :--- |
| `default` (`full`) | 组合预设 | 面向桌面/手机全特性：`quic`、`dynamic-http`、`route-manager`、`fec`、`rolling-logs` + 全部 `proxy-*`（`ss`/`vless`/`trojan`/`hy2`）与 `transport-*`（`tls`/`ws`/`reality`/`quic`） |
| `router-lite`（别名 `k2p`） | 组合预设 | 面向小闪存路由器（`<= 3.5 MiB`）：启用 `route-manager`、`fec`、`proxy-ss`、`proxy-vless`、`proxy-trojan`、`transport-ws`、`transport-reality`（纯 `ring` TLS 1.3，零 `rustls` 证书表开销）；默认排除 `transport-tls`、`quic`、`transport-quic`、`proxy-hy2`、`dynamic-http`、`rolling-logs` |
| `router-tls` | 组合预设 | 在 `router-lite` 基础上额外开启 `transport-tls`（供大闪存路由器直连 `tls://` / TLS `trojan://`） |
| 缺失特性拦截 | 运行前校验 | 若 `gbox.toml` 配置了当前二进制未编译进来的协议或传输（如在 `k2p` 下配置 TLS `trojan://`、`hy2://`、`https://` 或 `tls://`），`gbox config check` / `gbox run` / `gbox node add` 会直接报错并明确指出缺失的 Cargo feature 名 |
| `[profile.tiny]` | 编译 Profile | 封装 `opt-level = "z"`、`lto = "fat"`、`codegen-units = 1`、`panic = "abort"`、`strip = true`，配合 `.cargo/config.toml` 的 `build-k2p` / `check-k2p` / `test-k2p` 别名一键使用 |

---

## 2. CLI 根选项与两级 `<名词> <动词>` 子命令体系

### 2.1 根选项（仅 4 个，全局前置/后置均可）
| 选项 | 语义 |
| :--- | :--- |
| `-c, --conf <PATH>` | 显式指定 `gbox.toml` 路径（优先于 `GBOX_CONF` 与默认路径） |
| `-o, --override <PATH=VAL>` | 可重复的**纯内存运行时覆盖**（与 `gbox.toml` 点分路径 1:1 对齐，数组表按 `name` 索引如 `networks.home.p2p.fec=true`、`node_groups.PROXY.tolerance_ms=100`；数组支持 `=` / `+=` / `-=`，对 `capabilities` 执行 `-=` 若含 `all` 会先展开 5 项全集再减除）；优先级严格为 **`-o > 配置文件 > 默认值`**，绝不修改磁盘原文件 |
| `-t, --target <NODE_OR_ADDR>` | 跨虚拟内网远程操控目标（本阶段为占位参数，传入时明确报错“远程控制面将在阶段 4 开放”） |
| `--json` | 以结构化 JSON 输出管理命令结果 |

> 直接运行 `gbox`（无子命令）等价于 `gbox run`。

### 2.2 两级子命令清单（`gbox <名词> <动词>`）
| 命令 | 参数 | 行为与说明 |
| :--- | :--- | :--- |
| `gbox run` | 无额外位置参数 | 加载配置（含 `-o`），校验特性与身份，要求至少存在 1 个启用中的 `[[networks]]` 或已启用的代理出口配置，前台启动单内核 `KernelHub` |
| `gbox config init \| check \| show` | 无 | `init` 创建模板（防覆盖）；`check` 执行配置、特性与字段严格校验；`show` 输出合并 `-o` 后生效配置 |
| `gbox key init \| show` | 无 | 管理本机 Ed25519 `node.key`（0600 权限，支持未初始化 `gbox.toml` 时的冷启动路径解析） |
| `gbox net create <NAME> [IP_PREFIX]` | `<NAME>`、可选 `[IP_PREFIX]` | 创建 `<name>.root.json`、注册至 `gbox.toml` 并输出 `gbox://join` 邀请链接 |
| `gbox net invite \| join \| grant \| revoke` | 见参数 | 签发邀请、无参数极简入网（`net join <URI>`）与创建者离线签发 `.gov.json` 授权/吊销记录 |
| `gbox node list \| add <NAME> <URI> \| remove <NAME> \| test [NAME]` | `[--url <URL>]` | 列出显式及缓存订阅节点；添加 `ss://` / `vless://` / `trojan://` / `hy2://` 节点；移除节点；按配置传输栈对节点发起真机单 URL 测速 |
| `gbox group list \| select <GROUP> <MEMBER>` | `<GROUP>`、`<MEMBER>` | 展示节点组（含 L4 节点、`tag:*`、`sub:*`、`net:<name>` L3 出口）与活跃候选；手动将策略组切换为 `select` 并锁定目标成员 |
| `gbox sub list \| add <NAME> <URL> \| remove <NAME> \| update [NAME]` | `<NAME>`、`<URL>` | 管理纯 L4 订阅源；防环路拨号拉取 Clash YAML / sing-box JSON / Base64 URI（自动剥离外部规则与 DNS，写入 `<cache_dir>/subs/sub_<name>.json`；失败保留旧缓存） |
| `gbox rule test <HOST_OR_IP> [PORT] \| update [NAME]` | `<HOST_OR_IP>`、`[PORT]` | 演练四级层序规则命中情况（第 0 层防环路 > 自定义规则/`provider:*` > `builtin:private` / `builtin:cn-core` > 兜底策略）；下载并编译紧凑 `.grs` 二进制缓存 |
| `gbox dns status \| resolve <DOMAIN> [QTYPE]` | `<DOMAIN>`、`[QTYPE]` | 查看三层 DNS / FakeIP / 嗅探状态；执行 `A` / `AAAA` / `HTTPS` 等查询演练（展示 Layer 2 加密解析或 Layer 3 FakeIP 分配结果） |
| `gbox profile list \| use <NAME>` | `<NAME>` | 列出 `[[profiles]]` 及当前 `active_profile`；切换并落盘激活预设 |

---

## 3. TOML 配置文件契约（`gbox.toml`，严格 `deny_unknown_fields`）

```toml
active_profile = "cn-first"             # 可选激活 [[profiles]].name

[device]
name = "k2p-home"                       # 默认取系统 hostname
# id = ""                               # 可选设备去重 ID
identity_file = "./node.key"            # 默认为配置目录 node.key（0600）
governance_dir = "./governance"         # 默认为配置目录 governance/
# outbound_interface = "eth0"           # 绑定对外物理出口网卡（缺省时 Dialer 也会自动探测物理出口防进 gbox0）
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
listen = "127.0.0.1:53530"              # 本地统一三层 DNS；设 "off" / "none" 关闭
hijack_tun_53 = true                    # TUN UDP/TCP 53 端口透明劫持防泄漏

[dns.direct]
upstreams = ["https://dns.alidns.com/dns-query", "udp://223.5.5.5:53"]
bootstrap_dns = ["223.5.5.5", "119.29.29.29"]
failover_threshold = 2
recovery_probe_sec = 300
timeout_ms = 2500

[dns.fakeip]
enabled = true
ipv4_cidr = "198.18.0.0/15"
ipv6_cidr = "fc00::/18"
pool_size = 65536
exclude_suffixes = ["*.local", "*.lan", "*.internal", "*.vnt"]

[dns.sniffing]
tls = true
http = true
override_dest = true
timeout_ms = 80

[[subscriptions]]
name = "my-sub"
url = "https://example.com/sub"
interval_sec = 43200
auto_tags = true
tags = ["main"]

[[nodes]]
name = "hk-reality"
uri = "vless://uuid@1.2.3.4:443?type=tcp&security=reality&pbk=...&sid=01ab&sni=www.apple.com"
udp = true
tags = ["hk"]

[[node_groups]]
name = "PROXY"
strategy = "url-test"                   # "select" | "url-test" | "fallback"
members = ["hk-reality", "tag:jp", "sub:my-sub", "net:home"]
probe_url = "http://www.gstatic.com/generate_204"
interval_sec = 300
tolerance_ms = 80

[[rule_providers]]
name = "gfw"
url = "https://..."
format = "grs"

[[rules]]
type = "domain-suffix"                  # domain / domain-suffix / domain-keyword / ip-cidr / rule-set / geoip / geosite / port / final
value = "internal.corp"
action = "DIRECT"                       # "DIRECT" | "REJECT" | "<组/节点名>" | "net:<虚网别名>"

[[profiles]]
name = "cn-first"
rules_mode = "builtin"                  # "builtin" (25KB内置CN与私网) | "provider" (按[[rules]]匹配)
default_group = "PROXY"

[[networks]]
name = "home"
enabled = true
invite = "gbox://join?v=2&p=..."
device_mode = "tun"
# 含 [networks.p2p] / [networks.capabilities] / [networks.subnet] / [networks.port_mapping] / [networks.dns]
```

---

## 4. 进程监听、数据面与本地缓存暴露面

| 类别 | 标识 / 路径 | 语义与权限约束 |
| :--- | :--- | :--- |
| **P2P 复用端口** | `p2p.tunnel_addr`（UDP + TCP 同端口） | 数据面 AEAD 包头（24B）绑定 8B `network_tag`；Fail-Closed 拦截未知/已吊销节点 `Ping`/`Turn`/`Broadcast`/`DnsQuery`；接收端强制校验 `PUBLIC_EGRESS` 双向能力并隔离物理内网私网段 |
| **三层统一 DNS** | `dns.listen`（默认 `127.0.0.1:53530`）与 TUN UDP/TCP `:53` 劫持 | 第 1 层 `*.vnt` 权威直答 + `private_suffixes` 转 `REMOTE_DNS`；第 2 层直连加密 DNS（DoH/DoT/UDP）故障自动切备与空闲零功耗探测回切；第 3 层正交 `198.18.0.0/15` / `fc00::/18` FakeIP 池 + `HTTPS`/`SVCB` 返回空 Answer+SOA 防泄漏 |
| **零拷贝统一路由与防队头阻塞** | `SharedTunHost` + `UnifiedRouter` + `ProxyStack` (`tcp_ip`) | 虚网/暴露子网/冲突映射 (`100.124/14`) 与 L3 `net:<name>` 出口流量经各网络独立有界队列（512 包容量，`try_send` 满队尾丢弃）零解包直通，彻底消除跨网队头阻塞；代理规则与 FakeIP 流量进入用户态 `tcp_ip` 协议栈，叠加 TLS SNI / HTTP Host 首包嗅探并正交连接 SS (AEAD/2022) / VLESS / Trojan / Hysteria2 + TCP/TLS/WS/REALITY (纯 `ring`)/QUIC 出口 |
| **防环路出口拨号** | `OutboundDialer` | 第 0 层阻断 `100.64/10`、`198.18/15`、`fc00::/18` 及活跃虚网路由；未显式配置 `outbound_interface` 时自动探测非 `gbox*` 物理出口，防止代理连接/DoH/DoT/订阅回环进入 `gbox0` |
| **单实例守护锁** | 基于 `SHA-256(device_id + "\0" + "gbox-daemon")` 派生的 `vnt-<16hex>` | 全局进程级互斥 |
| **缓存目录产物** | `<cache_dir>/logs/`、`<cache_dir>/subs/sub_<name>.json`、`<cache_dir>/rules/<name>.grs` | 日志、纯 L4 订阅缓存与紧凑二进制 `.grs` 规则库统一落盘缓存目录；远端拉取失败保留旧缓存并平滑降级 |

---

## 5. Android JNI (`vnt-jni`) 暴露面保持不变

* 继续与 `vnt-core` 保持 1:1 对齐，零破坏编译通过（`ConfigJson` / `RuntimeChange` 接口无破坏性变更）。
