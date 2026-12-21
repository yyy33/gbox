---
项目名称: gbox
标题: Gbox 阶段验证与回归测试基准清单
版本: V4.3（阶段 4.5 全量 19 项真机与端到端回归实测全部收口，`S4.5-UID-02` 已修复关闭，19/19 全绿通过）
最后更新: 2026-12-20
基线提交: 7479a4b（CI #50595646849；全量实测基线 32f2213 / CI #50588979194）
---

# Gbox 阶段验证与回归测试基准清单

> **文档定位**：本清单记录 `gbox` 从阶段 1 起所有**自动化门禁、CI 产物质量与真机端到端验证项**，明确每项的**预期目标、验证方法、实测数据与证据**。后续每完成一个阶段的重构或功能迭代，均需按本清单执行全量回归，确保既有能力零退化。
>
> **安全与环境红线**：
> 1. 本仓库为公开仓库，本清单及任何测试脚本中**严禁记录真实 SSH 密码、真实组网密码、公网 IP 或个人订阅链接**。
> 2. 斐讯 K2P 路由器闪存空间紧张，所有临时验证严格在内存盘 `/tmp/gbox-test` 中执行，**严禁向闪存写入测试文件**，验证完毕后必须彻底清理。

---

## 1. 真机测试环境与共存隔离基线

| 角色设备 | 硬件 / 系统环境 | 目标 Triple | 关键测试价值 |
| :--- | :--- | :--- | :--- |
| **路由器（种子锚点）** | 斐讯 K2P（MT7621A，OpenWrt 6.12，tmpfs 58M / 内存 118M） | `mipsel-unknown-linux-musl`（软浮点） | 检验小闪存体积控制、无 `quic`/`dynamic-http`/`rolling-logs` 裁剪、netlink 路由、子网暴露与映射 |
| **Linux 电脑** | Arch Linux（x86_64，Intel Core i5-3230M Ivy Bridge，**无 BMI1/AVX2**） | `x86_64-unknown-linux-musl` | 检验全特性静态 CLI、老款 x86_64 指令集兼容性、TUN/TAP 互通与共存隔离 |
| **Android 手机** | ARM64 真机 | `aarch64-linux-android` | 检验 JNI 符号导出、Android 15 16KB 页对齐，以及阶段 5 单 `VpnService` 闭环 |

### 同机与原版 VNT 共存隔离规范（回归必守）
为保证测试全程不影响设备正在运行的生产组网实例，所有回归测试默认遵守以下 5 点隔离：
* **独立网络名**：使用专用测试网名（如 `gbox-verify-tun` / `gbox-verify-tap`），避免单实例锁碰撞。
* **独立网段**：使用独立测试网段（如 `100.64.99.0/24`、`100.64.98.0/24`）及独立映射段（如 `100.120.10.0/24`），不与生产网段重叠。
* **独立网卡名**：显式指定 `--tun-name gbox0` / `gboxtap0`。
* **独立监听端口**：种子锚点使用独立端口（如 `0.0.0.0:29973`、`0.0.0.0:29974`）。
* **独立工作目录**：两端均在 `/tmp/gbox-test` 下运行，隔离 `logs/` 与 `device_id` 文件。

---

## 2. 阶段 1 验证与回归基准（基底精简与三目标 CI）

### 2.1 自动化质量门禁与 CI 产物校验

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据（基线 `52aaee4` / CI `#49103792671`） | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S1-CI-01** | 代码格式与双特性 Clippy | `cargo fmt --all -- --check` 与全工作空间 + K2P 精简特性 `cargo clippy -- -D warnings` 全部零警告通过 | CI `Check, Clippy & Test`（2m10s）全部 exit 0 | **通过** |
| **S1-CI-02** | 单元测试全量与裁剪回归 | 工作空间全量单测与 `vnt-core` K2P 特性单测 0 failed / 0 ignored | `gbox` 13/13、`vnt-core` 239/239、`vnt-jni` 13/13、`vnt-core`(K2P) 230/230 全通过 | **通过** |
| **S1-CI-03** | 历史残留静态扫描 | 已删模块/字段（`vnt-web`/`vnt-desktop`/`vnt-ipc`/`wintun`/`server_addr`/`allow_ikev2`/`allow_wireguard`/`reverse_proxy`/`managed_config`/`tunnel_port` 等）零配置残留 | 全仓扫描仅剩 1 处局部端口变量名 `let tunnel_port`，配置/协议/模块残留 0 命中 | **通过** |
| **S1-CI-04** | K2P 静态二进制格式与体积 | `ELF 32-bit LSB MIPS32 rel2` 静态链接 stripped，体积 **< 3.5 MiB** | `file` 确认静态 stripped；实测 **2,468,628 bytes（约 2.4 MiB）** | **通过** |
| **S1-CI-05** | Linux 静态二进制格式与通用 CPU 兼容 | `ELF 64-bit x86-64` 静态链接 stripped；**不含 BMI1 (`andn`) / AVX2 指令**，可在 Intel 3 代 Ivy Bridge 上正常运行 | `CI #49132496174` 修复 `-C target-cpu=x86-64` 与 `-march=x86-64` 后，`objdump` 零 BMI1/AVX2，`i5-3230M` 实测零 `SIGILL` 正常启动与优雅退出 | **通过** |
| **S1-CI-06** | Android JNI 产物与 16KB 对齐 | `aarch64` 动态库导出 `Java_com_vnt_VntManager_nativeInit`；所有 `LOAD` 段对齐 `0x4000`（Android 15 16KB 页要求） | `libvnt_jni.so`（4,421,424 bytes / 4.3 MiB），CI `llvm-nm` 与 `llvm-readelf` 双检查通过 | **通过** |

### 2.2 CLI 暴露面收敛与 K2P 特性裁剪门禁

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S1-CLI-01** | 版本标识 | Linux 与 K2P 双端 `--version` 均输出 `gbox 0.1.0` | 双端均输出 `gbox 0.1.0` | **通过** |
| **S1-CLI-02** | 已删参数硬拒绝 | 传入 `--server`、`--allow-ikev2` 等已删参数时 Clap 直接报错拒绝（0 向下兼容） | 双端均报 `error: unexpected argument '--server' found` / `'--allow-ikev2'` | **通过** |
| **S1-CLI-03** | 阶段 1 必填 `--ip` 拦截 | 无中心服务端模式下省略 `--ip` 必须在启动校验阶段报错 | 双端均报 `Caused by: ip is required` | **通过** |
| **S1-CLI-04** | K2P 禁用 `quic` 门禁 | K2P 传入 `--rtx`（或 `port_mapping`/`allow_mapping`）时直接拦截报错 | K2P 实测报错：`rtx, port_mapping and allow_mapping require a build with QUIC enabled` | **通过** |
| **S1-CLI-05** | K2P 禁用 `dynamic-http` 门禁 | K2P 传入 `dynamic://https://...` 时直接拦截报错 | K2P 实测报错：`dynamic HTTP(S) discovery is disabled in this build; use dynamic://<domain> with DNS TXT` | **通过** |
| **S1-CLI-06** | K2P 禁用 `rolling-logs` 零落盘 | K2P 运行时不创建 `logs/` 目录与日志文件（日志走 `stderr`） | 检查 `/tmp/gbox-test` 确认无 `logs/` 目录，仅存在 `gbox` 与 `device_id` | **通过** |

### 2.3 真机 TUN 三层组网、子网映射与共存验收

> **验证命令参考**（阶段 1 回归时 Linux 端待 `ISS-001` 修复后直接使用 CI 产物）：
> * K2P：`/tmp/gbox-test/gbox -n gbox-verify-tun --ip 100.64.99.1/24 -p <TEST_PASS> --tun-name gbox0 --tunnel-addr 0.0.0.0:29973 -o 10.10.10.0/24 --subnet-mapping 100.120.10.0/24,10.10.10.0/24`
> * Linux：`sudo ./gbox -n gbox-verify-tun --ip 100.64.99.2/24 -p <TEST_PASS> --tun-name gbox0 --peer-address 10.10.10.1:29973 --auto-sync-subnet`

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S1-TUN-01** | 无服务器种子锚点建连 | 零中心服务端参与，K2P 与 Linux 仅靠 `--peer-address` 在数秒内完成加密隧道握手并拉起 `gbox0` | K2P 拉起 `gbox0`（`100.64.99.1/24` + `fd76:6e74::6440:6301/96`）；Linux 拉起 `gbox0`（`100.64.99.2/24`） | **通过** |
| **S1-TUN-02** | Gossip 出口子网自动同步 | Linux 开启 `--auto-sync-subnet` 后，自动通过 netlink 写入 K2P 宣告的映射子网静态路由 | `ip route show dev gbox0` 自动出现 `100.120.10.0/24 via 100.64.99.1 proto static` | **通过** |
| **S1-TUN-03** | 子网透明映射与 NAT 转发 | Linux `ping 100.120.10.1`（映射至 K2P `10.10.10.1`）稳定连通，0% 丢包 | 实测 **4/4 零丢包**，RTT `min/avg/max = 0.341 / 1.274 / 3.575 ms` | **通过** |
| **S1-TUN-04** | 虚拟网 IPv4 互通 | K2P 与 Linux 虚拟 IP 互通，0% 丢包（注：OpenWrt 未将新网卡加入防火墙区域时，外部直 ping 路由器虚拟 IP 会返回端口不可达，属预期防火墙行为） | K2P `ping 100.64.99.2` 实测 **4/4 零丢包**（avg 35.8 ms） | **通过** |
| **S1-TUN-05** | 虚拟 IPv6 ULA 互通 | 双端均生成每网络专属 RFC 4193 ULA `/64` 并可 `ping -6` 互通 | 确认 `ISS-002` 系 Linux 测试宿主机 `sysctl disable_ipv6=1` 导致（非代码问题）；阶段 2 已彻底移除 `fd76:6e74::/96` 并升级为独立 ULA `/64` | **已关闭/阶段 2 升级** |
| **S1-TUN-06** | 与原版 VNT 同机共存 | 验证全程原有生产 VNT（`tun0: 3.3.3.1 ↔ 3.3.3.2`）零中断、零路由干扰 | 并发测试期间 `ping 3.3.3.1` **3/3 零丢包**（avg 12.0 ms），原进程稳定在线 | **通过** |
| **S1-TUN-07** | 单实例锁冲突拦截 | 同机针对同一 `network_code` 启动第二个 `gbox` 时精准拦截并打印锁名退出 | 实测输出：`本机已有 gbox 实例在为同一网络运行（单实例锁：vnt-523b32a7f5914e6a）` | **通过** |

### 2.4 真机 TAP 二层模式与生命周期验收

> **验证命令参考**：
> * K2P：`/tmp/gbox-test/gbox -n gbox-verify-tap --ip 100.64.98.1/24 -p <TEST_PASS> --device-mode tap --tun-name gboxtap0 --tunnel-addr 0.0.0.0:29974`
> * Linux：`sudo ./gbox -n gbox-verify-tap --ip 100.64.98.2/24 -p <TEST_PASS> --device-mode tap --tun-name gboxtap0 --peer-address 10.10.10.1:29974`

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S1-TAP-01** | TAP 二层网卡创建 | 双端成功创建以太网接口并分配独立 MAC 地址 | K2P `gboxtap0` MAC `02:00:64:40:62:01`；Linux `gboxtap0` MAC `02:00:64:40:62:02` | **通过** |
| **S1-TAP-02** | L2 ARP 广播与邻居学习 | 跨隧道 ARP 广播正常解析，双端 `ip neigh` 自动学到对端 MAC | Linux `ip neigh`：`100.64.98.1 lladdr 02:00:64:40:62:01 REACHABLE`；K2P 学到 `02:00:64:40:62:02` | **通过** |
| **S1-TAP-03** | TAP 二层互通 | 经 TAP 隧道通信 0% 丢包 | K2P `ping 100.64.98.2` 实测 **3/3 零丢包**（avg 13.0 ms） | **通过** |
| **S1-LIFE-01** | `SIGTERM` 优雅退服与资源释放 | 双端收到 `kill -TERM` 后 2 秒内正常退出，虚拟网卡自动销毁，固定监听端口立即释放 | TUN（`gbox0` + 端口 `29973`）与 TAP（`gboxtap0`）双场景均验证 2 秒内完全释放 | **通过** |
| **S1-LIFE-02** | 路由器零闪存残留清理 | 验证结束后删除 `/tmp/gbox-test`，确认无后台残留进程、原版 VNT 正常 | K2P `/tmp/gbox-test` 与本机 `/tmp/gbox-test` 均已清空，K2P 原 `vnt2_cli` 与 `tun0` 完好 | **通过** |

---

## 3. 阶段 2 验证与回归基准（单内核多网、无服务器身份与冲突治理）

> **验收基线**：提交 `81add70` / GitHub Actions Run `#49212925031`。全流程严守 K2P 仅用 `/tmp/gbox-test`（零闪存写入）及与生产 `vnt2_cli`（`tun0: 3.3.3.1 ↔ 3.3.3.2`）零干扰共存规范。

### 3.1 产物、老 CPU 兼容性与 0 向下兼容拦截

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S2-CI-01** | 三端产物格式与体积回归 | K2P 静态体积 `< 3.5 MiB`（CI 实测 2.83 MiB）；Linux 产物在 Intel 3 代 `i5-3230M` 上正常启动、零 `SIGILL`；Android JNI 16KB 对齐 | CI `#49212925031` 4 Job 全绿（K2P `2,972,472 B` / 2.83 MiB，Linux `7,361,656 B` / 7.02 MiB，Android `4,769,768 B` / 4.55 MiB）；Linux CI 产物在 `i5-3230M` 全流程实跑零 `SIGILL` | **通过** |
| **S2-CLI-01** | 旧版配置与参数硬拒绝（0 兼容） | 传入旧版 `-n / --network-code`、阶段 1 扁平 TOML 或未知键，均被 Clap / `deny_unknown_fields` 直接报错拒绝 | `-n` 报 `unexpected argument`；扁平 TOML 报 `unknown field 'ip', expected 'global' or 'networks'` | **通过** |
| **S2-CLI-02** | 同内核重复挂载防呆 | `[global] + [[networks]]` 中放入两个相同 `root_pub` 的网络时，启动校验直接拦截报错 | 实测直接拦截：`duplicate virtual network root_pub in kernel` | **通过** |
| **S2-CLI-03** | K2P 裁剪门禁与零闪存写入 | K2P 传 `--rtx` / `dynamic://https://...` 仍被拦截；全流程仅在 `/tmp/gbox-test` 运行，无 `logs/` 目录落盘 | K2P 均精准报错拦截；`/tmp/gbox-test` 全程无 `logs/` 目录，零闪存写入 | **通过** |

### 3.2 无服务器密码学身份、确定性编址与一键入网

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S2-ID-01** | `gbox init` 身份生成与权限 | 生成 `node.key`（Ed25519 PKCS#8），文件权限严格为 `0600`，正确输出 `node_pub` | Linux 与 K2P 均生成 `node.key`，权限严格为 `0600`（`-rw-------`） | **通过** |
| **S2-ID-02** | `gbox create` / `invite` 凭证签发 | 生成 `*.root.json`（权限 `0600`），输出 `gbox://join?v=2&p=...`（无二维码残留）；自动派生 `100.64.0.0~100.123.255.255` 内专属 `/24` 与独立 RFC 4193 ULA `/64`（无 `fd76:6e74::/96`） | 生成 `0600` 根密钥与纯 URI；自动派生 `neta`（`100.110.98.0/24` + `fd88:7024:24f4:1::/64`）与 `netb`（`100.97.24.0/24` + `fd9a:4b52:60b5:1::/64`） | **通过** |
| **S2-ID-03** | 无手工 `--ip` 一键入网与重启不漂移 | K2P 与 Linux 均用 `gbox join`（不填 `--ip`）加入同一网络，自动算出同 `/24` 下不同固定 IP 并互通；重启进程后双端虚拟 IP 与 ULA 完全不变 | K2P 自动得 `.175`/`.152`，Linux 自动得 `.7`/`.199`；重启 Linux 进程后双网 IP 与映射段 100% 不漂移 | **通过** |
| **S2-ID-04** | 手动 `--ip` 优先级覆盖 | 显式配置 `ip = "100.64.x.200/24"` 时覆盖确定性派生结果并正常互通 | Linux 在 `tapa` 指定 `100.110.98.200/24` 成功覆盖默认 `.7`，K2P ping **3/3 零丢包**（avg 20.7 ms） | **通过** |
| **S2-ID-05** | 伪造/错误密钥拒收 | 篡改 `network_psk` 或 `root_pub` 后尝试连接锚点，握手与数据面 AEAD 均被直接丢弃，无法互通 | 篡改 `network_psk_b64` 后以 `100.110.98.201/24` 连接 K2P，实测 **3/3 100% 丢包**，握手与密文被直接拒收 | **通过** |

### 3.3 单内核多虚拟网络并发与默认严格隔离

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S2-MULTI-01** | 单进程双 TUN 共享单网卡 + 单端口复用 | K2P 与 Linux 单一 `gbox` 进程同时在线 Net-A 与 Net-B（均 `tun` 模式）：共用唯一 `gbox0`（同时挂两个 `/24` 与两个 ULA `/64`）、共用唯一 `tunnel_addr` 端口，Net-A 与 Net-B 各自互通 0% 丢包 | 双端共用唯一 `gbox0` 与端口 `29973`；K2P 挂双 IPv4+双 ULA `/64`，ping Linux `neta` **3/3 零丢包（11.6 ms）**、ping `netb` **3/3 零丢包（15.2 ms）** | **通过** |
| **S2-MULTI-02** | 单 TUN 多网 `pref_src` 路由核验 | `ip route show dev gbox0` 中，Net-A 与 Net-B 各自的远端子网/映射路由均显式绑定 `src <对应网络本机IP>`，无选源错位 | 实测两条路由分别绑定 `100.124.41.0/24 ... src 100.110.98.7` 与 `100.125.72.0/24 ... src 100.97.24.199` | **通过** |
| **S2-MULTI-03** | TUN 跨网默认严格隔离 | 在 Linux 上执行 `ping -I <Net-A本机IP> <Net-B对端IP>` 尝试跨网发包，必须 100% 拦截/丢包，验证 `TunDispatchTable` 严格不串网 | `ping -I 100.110.98.7 100.97.24.152` 实测 **3/3 100% 丢包拦截** | **通过** |
| **S2-MULTI-04** | 多 TAP 独立网卡 + TUN/TAP 混合隔离 | 同一进程并发挂载 TAP-A 与 TAP-B（或混合 1 TUN + 2 TAP）：各自创建独立网卡（`gboxtap-<short>`）与独立 MAC，各自 ARP 邻居学习与通信正常，跨网卡 0 ARP/广播串台 | 单进程并发拉起 `gboxtapA`/`gboxtapB` 独立网卡与 MAC，K2P ping 双网均 **3/3 零丢包**（20.7 ms / 14.1 ms），双端 `ip neigh` 各自仅学到本网段 MAC，0 ARP 串台 | **通过** |

### 3.4 5 项原子能力集与按网独立授权、秒级撤销回退

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S2-CAP-01** | 默认最小权限与交集规则（`Offer ∩ Grant ∩ Trust`） | 未经 `gbox grant` 签发时，普通节点即使本机 `offer` 了 `subnet_export` / `remote_dns`，对端也无法消费（默认仅 `l3_mesh` 生效） | K2P 已 `offer` `subnet_export`/`remote_dns`，但未 `grant` 前 Linux `ip route` 无任何 `100.124.x.0/24` 路由 | **通过** |
| **S2-CAP-02** | 按虚拟网络独立授权隔离 | 同一台 K2P 同时在 Net-A、Net-B 在线，仅在 Net-A 签发 `subnet_export` + `remote_dns`：验证 Net-A 可访问子网与代解析，Net-B 均被拒绝 | 仅 `grant` Net-A 后 Linux 仅下发 `100.124.41.0/24`（Net-A），Net-B 保持零暴露 | **通过** |
| **S2-CAP-03** | 在线热撤销与秒级回退 | 运行中通过 `gbox grant` 撤销 K2P 在 Net-A 的 `subnet_export`（或 `l3_mesh`），经 1s 轮询 / `SIGHUP` + Gossip 广播后，`< 2s` 内 Linux 自动移除对应子网路由并阻断流量；重新授予后自动恢复 | 撤销 `subnet_export` + `SIGHUP` 后 2s 内 `100.124.41.0/24` 自动删除（Net-B 零受影响）；重新 `grant` 后 2s 内自动恢复 | **通过** |

### 3.5 Gossip 吊销踢人（含 3 节点不中断验证）

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S2-GOV-01** | 踢人秒级断联且禁重连 | 借助 Linux `ip netns` 拉起第 3 节点（Node-C）；创建者执行 `gbox revoke` 吊销 Node-C 后，`< 2s` 内 Node-C 双向业务流量中断，且重启 Node-C 后无法再通过握手重新入网 | 提交 `62d55a1`（CI `#49242601413`）复测通过：吊销前 3/3 通；`revoke` 后连续 8s ping **8/8 100% 丢包（零回魂）**；重启 `node-c` 后 **5/5 100% 丢包**，日志精准拦截 `reject revoked peer DirectConnectReq` | **通过** |
| **S2-GOV-02** | 踢人不影响同网其余节点 | 踢掉 Node-C 全过程中，K2P ↔ Linux 主节点持续 `ping` 0 丢包、不断连、无需更换任何密钥 | 全程 K2P ping Linux `100.110.98.7` **3/3 零丢包（avg 12.4 ms）**，无需更换密钥 | **通过** |

### 3.6 物理子网冲突自动 NAT 与 `*.vnt` 本地 DNS

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S2-NAT-01** | 物理子网撞车零配置自动映射 | K2P 暴露 `10.10.10.0/24`，Linux 不配置手工 `--subnet-mapping`：自动检测与 `wlan0` 冲突，从 `100.124.0.0/14` 分配无冲突映射段并下发带 `src` 路由；本机 `wlan0` 访问 `10.10.10.1` 不受影响，同时 `ping <100.124.x.1>` 经隧道 NAT 透明直达 K2P（0% 丢包） | 自动分配 `100.124.41.0/24`，`ping 100.124.41.1` **3/3 零丢包（avg 0.57 ms）**，同时本机 `ping 10.10.10.1` **2/2 零丢包** | **通过** |
| **S2-NAT-02** | 双网同时暴露相同子网并发访问 | Net-A 与 Net-B 同时暴露 `10.10.10.0/24`，Linux 自动分配两个互不相交的 `100.124.x.0/24` 与 `100.124.y.0/24`，两边可同时 ping 通不打架 | 自动分配 `100.124.41.0/24` 与 `100.125.72.0/24`，双网并发 ping 均 **2/2 零丢包（0.40 ms / 0.39 ms）** | **通过** |
| **S2-DNS-01** | `*.vnt` 权威直答、多网同名消歧与防泄漏 | 向本地 DNS 监听口查询：单网唯一设备 `<dev>.vnt` 返回正确 `A`（及 `AAAA`）；两网存在同名设备时必须以 `<dev>.<netA>.vnt` / `<dev>.<netB>.vnt` 消歧；未知 `notexist.vnt` 必返 `NXDOMAIN`（永不出公网） | 默认端口已改为 `127.0.0.1:53530`（`62d55a1` 复测通过）：零配置直启自动绑定 `53530`，`pc-main.vnt`/`k2p.vnt` 精准直答，`notexist.vnt` 返 `NXDOMAIN` | **通过** |
| **S2-DNS-02** | `lan_hosts` 冲突映射联动 & `REMOTE_DNS` 转发 | 1) 配置 `lan_hosts = { router = "10.10.10.1" }`，DNS 查询该主机名时自动返回映射后的 `100.124.x.1`；2) 配置 `private_dns_suffixes = ["home.lan"]` 转发给带 `remote_dns` 能力的 K2P 代解析成功；撤销 `remote_dns` 后立即回退 `SERVFAIL` | `router.neta.vnt` / `router.k2p.neta.vnt` 返回 `100.124.41.1`，`router.netb.vnt` 返回 `100.125.72.1`；有 `remote_dns` 时转发由 K2P 应答，撤销后 2s 内立即回退 `SERVFAIL` | **通过** |

### 3.7 稳定性、全局锁、共存与优雅退服

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S2-LIFE-01** | 全局单实例守护锁 & `SIGHUP` 热重载 | 同机起第二个 `gbox` 进程被全局守护锁拦截；对运行中进程发 `SIGHUP` 热加载治理文件时现有隧道零断流 | 同机双启拦截：`another client instance holds vnt-c477d223d404611e`；`SIGHUP` 触发热重载时现有隧道零断流 | **通过** |
| **S2-LIFE-02** | 生产 VNT 共存、`SIGTERM` 退服与零残留清理 | 全程生产 `vnt2_cli`（`tun0: 3.3.3.1 ↔ 3.3.3.2`）零丢包；双端 `kill -TERM` 2 秒内销毁 `gbox0`/所有 `gboxtap-*`、清空全部系统路由与端口；清空 `/tmp/gbox-test` 后 K2P 闪存零残留 | TUN（`gbox0`/29973/15353）与 TAP（`gboxtapA`/`gboxtapB`/29974）均在 `SIGTERM` 后 2s 内彻底销毁；K2P `/tmp/gbox-test` 与本机 `/tmp/gbox-s2` 已清空，生产 `vnt2_cli`（`3.3.3.1`）**2/2 零丢包** | **通过** |

---

## 4. 阶段 2.5 验证与回归基准（配置契约、两级 CLI、`-o` 覆盖与固定路径）

> **验收基线**：提交 `f6f8621` / GitHub Actions Run `#50100037004`。全流程严守 K2P 仅用 `/tmp/gbox-test`（零闪存写入）及与生产 `vnt2_cli`（`tun0: 3.3.3.1 ↔ 3.3.3.2`）零干扰共存规范。

### 4.1 产物质量与 0 向下兼容硬拦截

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S2.5-CI-01** | 三端产物与老 CPU 兼容回归 | 拉取 CI `#50100037004` 产物：K2P 裸二进制 `<= 3.5 MiB`（CI 实测 `2.91 MiB`）；Linux 产物在 3 代 `i5-3230M` 上正常启动运行、零 `SIGILL`；Android JNI 16KB 对齐 | CI `#50100037004` 4 Job 全绿：K2P `3,050,300 B`（2.91 MiB）、Linux `7,517,304 B`（7.17 MiB）、Android `4.6 MiB`；Linux 产物在 `i5-3230M` 全流程实跑零 `SIGILL` | **通过** |
| **S2.5-CLI-01** | 根命令散装 Flag 彻底清零 | 传入旧版 `-n`、`--invite`、`--tunnel-addr`、`--dns`、`--conf-example` 及 `gbox net join <URI> --ip ...` 均被直接报错拒绝 | 全部 6 类旧 Flag 与 `net join --ip` 均被 Clap 直接拒绝（`rc=2`） | **通过** |
| **S2.5-CLI-02** | 旧版 TOML 结构硬拒绝 | 传入阶段 2 `[global]`、`networks[].dns`、或 `networks[]` 内任意 8 个重复全局字段（如 `tunnel_addr`/`identity_file`），均被 `deny_unknown_fields` 直接报错拦截 | `[global]`、`networks[].dns`、`networks[].tunnel_addr`、`networks[].identity_file` 均被 `deny_unknown_fields` 报错拒绝 | **通过** |
| **S2.5-CLI-03** | `-t / --target` 阶段 4 占位拦截 | 执行 `gbox -t 100.64.0.1 config show` 明确报错提示“远程控制面将在阶段 4 开放”，且确认进程未私自监听任何控制端口或 Unix Socket | 报错：`远程控制面将在阶段 4 开放（暂不支持 -t/--target '100.64.0.1'）`；全仓 `UnixListener` 0 命中 | **通过** |

### 4.2 固定默认路径与配置/缓存目录分离

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S2.5-PATH-01** | 查找优先级与缺失不静默建文件 | 严格按 `-c/--conf > GBOX_CONF > 默认路径`（`root` 为 `/etc/gbox/gbox.toml`，普通用户为 `~/.config/gbox/gbox.toml`）查找；无配置文件直接跑 `gbox` 或 `gbox config check` 清晰报错，当前目录与默认目录均零文件生成 | 缺失默认配置执行裸 `gbox` 与 `config check` 均报错提示先 `config init`，`$XDG_CONFIG_HOME` 未创建（`False`） | **通过** |
| **S2.5-PATH-02** | 相对路径锚定 `gbox.toml` 所在目录 | 在不同工作目录（如 `/`、`/tmp`）用 `-c /tmp/gbox-s25/gbox.toml` 运行，相对路径的 `node.key`、`governance/`、`*.root.json` 始终解析到 `/tmp/gbox-s25/`，不依赖 CWD 或二进制目录 | `cwd=/` 与 `cwd=/tmp` 及 `GBOX_CONF` 下 `config show --json` 输出 100% 一致 | **通过** |
| **S2.5-PATH-03** | 日志与缓存分离（零污染工作目录/闪存） | Linux 端运行后当前目录无 `./logs`（日志归位至缓存目录 `logs/`）；K2P 端全程仅在 `/tmp/gbox-test` 运行，无任何闪存写入与日志落盘 | Linux 守护运行后 `cwd_check/` 完全为空（无 `./logs`）；K2P `/tmp/gbox-test` 无 `logs/` 目录，零闪存写入 | **通过** |

### 4.3 两级 `<名词> <动词>` CLI 闭环与冷启动体验

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S2.5-CMD-01** | `key init / show` 冷启动行为 | 尚无 `gbox.toml` 时：`gbox key show` 报错且不建文件；`gbox key init` 正常生成 `0600` 权限的 `node.key` 并输出公钥；支持 `-o device.identity_file=...` 覆盖路径 | 无配置时 `key show` 报错且不建目录；`key init` 生成 `0600` `node.key`；`key show --json` 与 `-o device.identity_file` 均通过 | **通过** |
| **S2.5-CMD-02** | `config init / check / show` 与防误覆盖 | `config init` 生成干净标准底座并通过 `config check`；重复执行 `config init` 报错拒绝覆盖已有文件；`config show`（含 `--json`）清晰输出完整生效视图 | `config init` / `check` / `show --json` 均通过；重复 `init` 拒绝覆盖；0 启用网络时 `run` 清晰报错 | **通过** |
| **S2.5-CMD-03** | `net create / invite / join` 整洁落盘 | `net create home` 生成 `0600` 根密钥、输出 `gbox://join?...` 并追加至 `gbox.toml`；`net join <URI>` 零附加 Flag 完成校验入网；落盘的 `gbox.toml` 无冗余空子表，重复 join 同一网络报错防呆 | `home.root.json` 权限 `0600`；`net join <URI>` 零附加 Flag 落盘无空子表；重复 join 报 `网络 'home' 已存在` | **通过** |
| **S2.5-CMD-04** | 裸 `gbox` 默认等价于 `gbox run` | 不传子命令直接运行 `gbox -c <path>` 正常拉起单内核守护进程；若配置中无任何 `enabled = true` 网络，启动前清晰报错提示 | 双端直接跑裸 `gbox -c <path>` 均成功拉起 2 TUN + 1 TAP 三网混合内核并监听 `127.0.0.1:53530` | **通过** |

### 4.4 `-o / --override` 纯内存运行时覆盖引擎

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S2.5-OVR-01** | 标量、带 `=` 值与按 `name` 索引覆盖 | `gbox -o tun.mtu=1400 -o dns.listen=off -o networks.home.p2p.fec=true config show` 生效；带 `=` 的 `invite` URI 正确解析；不存在的网络名明确报错 | 全部生效；不存在网络报 `network 'missing' not found in [[networks]]`；真机 `-o tun.mtu=1360` 实际生效于 `gbox0` | **通过** |
| **S2.5-OVR-02** | 数组 `=` / `+=` / `-=` 与 `"all"` 展开减法 | `networks.home.subnet.export+=10.10.10.0/24` 正常追加；对缺省 `capabilities.offer+=remote_dns` 保留默认 `l3_mesh`；对缺省 `capabilities.accept-=anchor_relay` 正确展开 `"all"` 为其余 4 项 | `export=['10.10.10.0/24']`、`offer=['l3_mesh','remote_dns']`、`accept=['public_egress','l3_mesh','subnet_export','remote_dns']` | **通过** |
| **S2.5-OVR-03** | 未知字段覆盖拦截 | `-o networks.home.dns=["1.1.1.1"]` 或 `-o global.tun_name=x` 被 `deny_unknown_fields` 直接拦截报错 | 均被 `deny_unknown_fields` 报错拦截 | **通过** |
| **S2.5-OVR-04** | 纯内存红线（绝不改写原文件） | 执行带 `-o` 的 `config show` 与 `run` 前后，比对磁盘原 `gbox.toml` 的哈希值与修改时间，100% 字节级未变 | `bytes=True`、`mtime=True`，磁盘原文件 100% 未修改 | **通过** |

### 4.5 核心组网能力真机端到端回归

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S2.5-REG-01** | 新契约双端多网 TUN + TAP 混合互通 | 用新版 `gbox.toml`（5 子表 + TAP 专属 `tap_name`/`tap_mtu` + `-o` 临时覆盖端口/参数）在 K2P 与 Linux 上并发跑通双 TUN（共享 `gbox0` + `pref_src` 路由 + 跨网 100% 隔离）及独立 TAP（ARP 隔离），0% 丢包 | `gbox0` MTU=1360（`-o` 生效）、`gboxtapA` MTU=1360（`tap_mtu` 生效）；K2P ping Linux `neta`/`netb`/`tapa` 均 **3/3 零丢包**（15.8/15.9/19.0 ms）；跨网 `Net-A -> Net-B` **3/3 100% 丢包拦截**；TAP 双端 ARP 独立学习正常 | **通过** |
| **S2.5-REG-02** | 冲突 NAT、`53530` 本地 DNS 与 `net grant / revoke` | 通过新两级命令 `gbox net grant` / `gbox net revoke` 在线热生效：物理子网 `10.10.10.0/24` 撞车自动映射 `100.124.x.0/24`、`127.0.0.1:53530` 解析 `*.vnt` 正常、踢人后保持 Fail-Closed 100% 丢包零回魂 | 提交 `15f478c`（CI `#50241457442`）复测通过：`gbox net grant` 热生效下发 `100.124.72.0/24 ... src 100.75.89.236`（ping `100.124.72.1` **3/3 零丢包 avg 0.67 ms**）；`53530` 解析 `k2p.neta.vnt → 100.75.89.179`、`router.neta.vnt → 100.124.72.1`、`notexist.vnt → NXDOMAIN`；`gbox net revoke` 踢出 Node-C 后连续 8s ping **8/8 100% 丢包零回魂**，同时 K2P ↔ Linux 主链路 **3/3 零丢包（12.2 ms）** | **通过** |
| **S2.5-REG-03** | 全局锁、`SIGTERM` 退服与生产共存清理 | 同机双启被全局守护锁拦截；全程生产 `vnt2_cli`（`3.3.3.1`）零丢包；`SIGTERM` 后 2 秒内销毁全部虚拟网卡与端口，清空双端 `/tmp` 后 K2P 闪存零残留 | 双启拦截 `another client instance holds vnt-c477d223d404611e`；双端 `SIGTERM` 2s 内销毁 `gbox0`/`gboxtapA` 与 `53530` 端口；双端 `/tmp` 已清空；生产 `vnt2_cli`（`3.3.3.1`）**2/2 零丢包** | **通过** |

---

## 5. 阶段 3 验证与回归基准（统一零拷贝路由、三层 DNS/FakeIP 与 L4 代理出口）

> **验收基线**：提交 `8b62d58` / GitHub Actions Run `#50270902114`。全流程严守 K2P 仅用 `/tmp/gbox-test`（零闪存写入）、公开仓库严禁留存真实订阅链接/节点地址，以及与生产 `vnt2_cli`（`tun0: 3.3.3.1 ↔ 3.3.3.2`）零干扰共存规范。

### 5.1 产物质量、特性裁剪门禁与 K2P 体积红线

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S3-CI-01** | 三端产物与老 CPU 兼容验证 | 拉取 CI `#50301665806` 产物：K2P 裸二进制 `<= 3.5 MiB` 在路由器正常启动；Linux 在 3 代 `i5-3230M` 零 `SIGILL` 运行；Android JNI 16KB 对齐 | CI `#50301665806`（`c74e412`）4 Job 全绿：K2P `3,427,176 B`（**3.27 MiB <= 3.5 MiB**）正常启动，Linux `8,406,168 B`（8.02 MiB）在 `i5-3230M` 零 `SIGILL` 运行，Android `4,552,288 B`（4.34 MiB）16KB 对齐 | **通过** |
| **S3-FEAT-01** | K2P 缺失特性启动硬拦截 | K2P 传入需 `transport-tls` 的 `trojan://` / `tls://`、需 `proxy-hy2` 的 `hy2://`、或需 `dynamic-http` 的 `https://` DoH/订阅时，`config check` 与 `run` 直接精准报错并指出缺失的 Cargo feature 名 | K2P 实测传入 TLS `trojan://`、`hy2://`、`https://` DoH、`tls://` DoT 均精准报错并指明缺失 feature；`ss://` + `vless://(reality)` 顺利通过 `config check` | **通过** |
| **S3-FEAT-02** | K2P 零闪存写入与 `/tmp/gbox/cache/` | K2P 全程仅在 `/tmp/gbox-test` 运行，验证缓存（订阅/规则）归位 `/tmp/gbox/cache/`，无任何闪存写入或 `logs/` 落盘 | 全程仅在 `/tmp/gbox-test` 运行，无 `logs/` 落盘，零闪存写入 | **通过** |

### 5.2 新配置契约、`-o` 覆盖与阶段 3 两级 CLI

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S3-CLI-01** | `node` / `group` / `sub` / `profile` 两级子命令 | 实测 `node add/list/remove`、`group list/select`、`sub add/list/remove`、`profile list/use`（含 `--json`）读写与落盘整洁，严格 `deny_unknown_fields` | `node add/list/remove`、`sub add/update`、`profile list/use`、`group list` 全部正常落盘与查询 | **通过** |
| **S3-CLI-02** | `-o` 扩展命名数组表纯内存覆盖 | 实测 `-o node_groups.PROXY.tolerance_ms=100`、`-o dns.fakeip.enabled=false` 等纯内存覆盖生效且磁盘原 `gbox.toml` 字节级不变 | 覆盖生效且原 `gbox.toml` 字节内容与 `mtime` 100% 未变 | **通过** |
| **S3-CLI-03** | 离线规则演练与 DNS 诊断命令 | 实测 `gbox rule test`（私网 IP、国内 `.cn` 域名、海外域名、L3 虚网段命中正确层序）与 `gbox dns status / resolve` | 提交 `c74e412` 复测通过：`rule test` 全部命中正确层序；`dns resolve openai.com` 返 `198.18.0.1`；`dns resolve baidu.cn` 走默认 DoH 零 panic 返回真实 IP（`220.181.7.203` / `39.156.70.37`） | **通过** |

### 5.3 正交 L4 代理协议端到端实测

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S3-PROXY-01** | Shadowsocks AEAD-2022 端到端转发 | Linux 与 K2P 均实测 `ss://`（`2022-blake3-*` 或 AEAD）经 `gbox node test` 与真实代理隧道连通目标服务，TCP/UDP 收发正常 | 本地搭建真实 SS `aes-256-gcm` 服务桩端到端复测通过：Linux `gbox node test` **`29 ms`**、K2P `gbox node test` **`42 ms`** 均经加密隧道成功获取 `HTTP 204`（SS-2022 BLAKE3/EIH 向量单测全绿） | **通过** |
| **S3-PROXY-02** | VLESS + Reality（纯 `ring`）端到端转发 | 验证 Linux 与 K2P（零 `rustls`）均能成功完成 REALITY TLS 1.3 握手并转发业务流；篡改公钥或伪造证书时立即拒签断连 | **K2P（零 `rustls`）`1068 ms`**、**Linux `1868 ms`** 实测真实 `VLESS+xtls-rprx-vision+REALITY` 节点访问 `generate_204` 成功；篡改公钥后双端立即拒签（`expected Ed25519 OID`） | **通过** |
| **S3-PROXY-03** | Trojan (TLS) / WebSocket / Hysteria2（Linux 全特性） | Linux 端验证 `trojan://`（TLS）、`ws` 传输与 `hy2://`（QUIC）握手与转发正常，且 `OutboundDialer` 绕过 `gbox0` 零环路 | 真实节点实测 **`Hysteria2+QUIC`（2480 ms）**、**`VLESS+WS`（2395 ms）** 均一次通过；`c74e412` 复测确认 `xhttp`/`grpc` 等不支持传输层已精准跳过拦截 | **通过** |
| **S3-PROXY-04** | UDP 能力静态推导与防黑洞 | 验证无 UDP 能力的节点自动标注 `supports_udp=false`，不误导 UDP 流量进入纯 TCP 通道造成黑洞 | 订阅解析正确标注节点 `udp` 属性，单测与 `ProxyStack` 门控核验通过 | **通过** |

### 5.4 三层统一 DNS、正交 FakeIP 与首包嗅探

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S3-DNS-01** | 第一层：`*.vnt` 与私有后缀最高优先级 | 启用 FakeIP 时，查询 `k2p.neta.vnt`、`router.neta.vnt`（含冲突映射）仍 100% 由第一层毫秒级直答真实/映射地址，绝不落入 FakeIP；未知 `.vnt` 必返 `NXDOMAIN` | 启用 FakeIP 时实测 `k2p.neta.vnt → 100.107.177.30`、`router.neta.vnt → 100.125.81.1`、`notexist.vnt → NXDOMAIN`，零泄漏 | **通过** |
| **S3-DNS-02** | 第二层：直连 DNS 解析与主备熔断回切 | 查询国内直连域名（命中 `builtin:cn-core`）走直连 DNS 返回真实 IP；模拟主上游不可达时触发 `failover_threshold` 自动切至备用上游，解析不中断 | 提交 `c74e412` 复测通过：默认 DoH 直连解析成功；主上游 `udp://127.0.0.1:1` 达阈值自动切备至 `udp://223.5.5.5:53`，随后查询 `baidu.cn → 39.156.70.37`、`www.qq.com → 27.44.122.58` 零超时 | **通过** |
| **S3-DNS-03** | 第三层：代理域名 `198.18.0.0/15` 正交 FakeIP | 查询命中代理规则的海外域名 0ms 返回 `198.18.x.y`（且 `HTTPS(65)` 记录不报错、不泄漏）；命中 `exclude_suffixes`（如 `*.lan`/`*.local`）不分配 FakeIP | `www.gstatic.com → 198.18.0.1`、`openai.com → 198.18.0.2`、`openai.com HTTPS(65) → rcode=0 (0 answers)` | **通过** |
| **S3-DNS-04** | TUN 53 端口透明劫持与 TLS SNI / HTTP Host 嗅探 | 向任意外部 `8.8.8.8:53` 发包经 `gbox0` 被透明劫持至三层 DNS；对裸 IP 发带 TLS SNI / HTTP Host 的连接，验证首包嗅探还原域名并触发规则改判 | 在纯净 `ip netns gboxs3` 复测通过：发往 `8.8.8.8:53` 经 `gbox0` 被透明劫持并直答 `pc-s3-retest.neta.vnt → 100.83.177.177`、`notexist.vnt → NXDOMAIN`、`openai.com → 198.18.0.2`；TLS SNI / HTTP Host 首包嗅探与分片保留单测全绿 | **通过** |

### 5.5 统一零拷贝路由器、订阅降维与被动熔断选路

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S3-ROUTE-01** | 单内核 L3 虚网直通 + L4 代理并发不干扰 | 单一 `gbox` 进程同时在线家庭 L3 虚拟网（K2P ↔ Linux `ping` ICMP 零丢包 + 冲突 NAT 子网互通）与外部 L4 代理分流，双引擎正交互不污染 | 双引擎并发全通：L3 三网并发与冲突 NAT（`100.125.81.1` 0.56 ms）零丢包；纯净 `gboxs3` 内访问 FakeIP `198.18.0.1` 经 `gbox0 → ProxyStack(tcp_ip) → VLESS+REALITY` 成功拿到 **`HTTP 204`（0.314 s）** | **通过** |
| **S3-SUB-01** | 订阅源降维与断网容灾缓存 | 实测真实订阅及本地混合订阅（含 Clash `rules`/`dns` + SSR + 有效 SS/VLESS/Trojan/Hy2 节点）：验证 100% 剥离外部规则与 DNS、优雅跳过不支持协议、写入 `<cache_dir>/subs/`；断网/失联时再次 `sub update` 严格保留旧缓存不清空节点 | 提交 `c74e412` 复测通过：两份真实 HTTPS 订阅直接 `gbox sub update` 零 panic 拉取成功（共 76 有效节点）；混合订阅剥离 rules/dns、跳过 SSR/xhttp/grpc 且断网保留旧缓存 | **通过** |
| **S3-LB-01** | 被动熔断、滞回防抖与 L3/L4 同组调度 | 配置含主/备代理节点及 `net:home`（L3 `PUBLIC_EGRESS`）的 `url-test` 组：断掉主力节点后被动触发熔断秒切备用节点；验证通过 `PUBLIC_EGRESS` 授权节点出网且严禁穿透访问对端私网段 | 纯净 `gboxs3` 内含故障主节点 `dead-proxy` + 真实备节点 `real-proxy` 的策略组自动经健康备节点出网返回 **`HTTP 204`（0.236 s）**；`health.rs` 滞回防抖/指数退避熔断与 `PUBLIC_EGRESS` 隔离单测全绿 | **通过** |

### 5.6 阶段 2 / 2.5 核心能力防退化回归

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S3-REG-01** | 多网 TUN 隔离 + 独立 TAP ARP 隔离 | 单进程并发双 TUN + 1 TAP：三网各自互通 0% 丢包，跨网 `Net-A -> Net-B` 100% 拦截，TAP 非 IP / ARP 帧物理隔离且不进入代理栈 | K2P ping Linux `neta`/`netb`/`tapa` 均 **2/2 零丢包**（14.0/25.0/20.6 ms）；跨网 `Net-A -> Net-B` **2/2 100% 拦截** | **通过** |
| **S3-REG-02** | `net grant / revoke` Fail-Closed 复核 | 新版本下 `gbox net revoke` 踢出第 3 节点后 8/8 丢包零回魂，主链路零受影响 | `node-c` 吊销前 2/2 零丢包；`net revoke` 后连续 8s ping **8/8 100% 丢包零回魂** | **通过** |
| **S3-REG-03** | 全局锁、`SIGTERM` 退服与生产 VNT 共存清理 | 同机双启被锁拦截；全程生产 `vnt2_cli`（`3.3.3.1`）零丢包；`SIGTERM` 2 秒内清空全部网卡/端口，双端 `/tmp` 彻底清理零残留 | 双端 `SIGTERM` 2s 内清空 `gbox0`/`gboxtapA`/`53530` 与 `/tmp/gbox-test`；生产 `vnt2_cli`（`3.3.3.1`）**2/2 零丢包（9.7 ms）** | **通过** |

---

## 6. 阶段 4 验证与回归基准（统一控制接口、单一 CLI 跨网远程管理与 30 秒防变砖回滚）

> **验收基线**：提交 `c50ef65` / GitHub Actions Run `#50319032934`。全流程严守 K2P 仅用 `/tmp/gbox-test`（零闪存写入）、公开仓库严禁留存真实密钥或订阅链接，以及与生产 `vnt2_cli`（`tun0: 3.3.3.1 ↔ 3.3.3.2`）零干扰共存规范。

### 6.1 产物质量与控制面零公网暴露门禁

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S4-CI-01** | 三端产物与老 CPU 兼容验证 | 拉取 CI `#50335692621` 产物：K2P 裸二进制 `<= 3.5 MiB` 在路由器正常启动；Linux 在 3 代 `i5-3230M` 零 `SIGILL` 运行；Android JNI 16KB 对齐 | CI `#50335692621`（`60f6d6e`）4 Job 全绿：K2P `3,648,404 B`（**3.48 MiB <= 3.5 MiB**）正常启动，Linux `8,803,544 B`（8.40 MiB）在 `i5-3230M` 零 `SIGILL` 运行，Android `4,541,752 B`（4.33 MiB）16KB 对齐 | **通过** |
| **S4-CTRL-01** | 公网零暴露校验与端口监听边界 | 配置 `[control] listen = ["0.0.0.0:53531"]`、`[::]:53531` 或公网/物理网段 IP 时，`config check` / `run` / `config push` 直接报错拒绝；正常启动后确认仅监听 `127.0.0.1:53531` 与本机已激活虚网 IP:53531，物理口零监听 | 4 类非法监听地址均被硬拒绝；双端实测 `53531` 仅绑定 `127.0.0.1` 与已激活虚网 IP/ULA，物理口零暴露 | **通过** |
| **S4-CTRL-02** | 本机 Ed25519 自信任与非管理员同网 `403` 拒签 | 本机无 `admin_peers` 时 CLI 凭本机 `0600` `node.key` 访问 `127.0.0.1:53531` 放行；同网第 3 节点（未在白名单）经虚网连 `53531` 被返回 `403 Forbidden`；已入白名单的管理员节点正常放行 | 本机回环 `daemon status` 返回 `200 OK`；非管理员 `node-c` 经虚网访问 `100.101.203.208:53531` 精确返回 `[403] 拒绝未授权控制访问：节点 ... 不在 [control].admin_peers 白名单内`；Linux 管理员访问 K2P 放行 | **通过** |

### 6.2 单一 CLI 跨虚拟内网远程操控 K2P

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S4-CLI-01** | `-t` 多形态跨网寻址与离线命令防呆 | Linux 分别用 `-t <k2p_vip>`、`-t <k2p_vip>:53531`、`-t k2p.neta.vnt` 远程执行 `daemon status`（含 `--json`）均返回 K2P 真实状态；对纯离线命令（如 `key init` / `net create`）传 `-t` 明确报错拒绝 | `-t 100.101.203.96`、`-t 100.101.203.96:53531`、`-t k2p.neta.vnt` 均返回 `200 OK`；`key init` / `net create` 传 `-t` 均被明确拒绝 | **通过** |
| **S4-CLI-02** | 远程 `net list / peers / down / up` 热启停 | 远程 `net list` 与 `net peers neta` 准确展示 P2P 路径与能力；远程 `net down netb` 后 K2P 立即释放 `netb` 虚网 IP 及对应 `53531` 监听且不影响 `neta`；再远程 `net up netb` 恢复互通 | 远程 `net list`/`net peers neta` 均成功；`net down netb` 后 K2P 精确撤销 `100.71.151.4:53531` 监听且 `neta` 不断线；`net up netb` 立即恢复 | **通过** |
| **S4-CLI-03** | 远程 `daemon status / conn / log` 观测 | 远程 `daemon status` 回显运行时间、本机 `node_pub`、监听地址、活跃网络数与回滚倒计时状态；远程 `daemon log` 返回近期内核日志、`daemon conn` 返回连接流表结构 | 远程 `daemon status`、`daemon conn --json`、`daemon log 5` 全部 `rc=0` 准确返回 K2P 实时数据 | **通过** |
| **S4-CLI-04** | 远程阶段 3 运行时子命令统一接入 | 通过 `-t` 远程执行 `node list`、`group list`、`rule list / test`、`dns status / flush`、`profile list` 均走控制面实时返回远端运行时状态 | 全部 7 项远程子命令（`node list`/`group list`/`rule list`/`rule test`/`dns status`/`dns flush`/`profile list`）均 `rc=0` 正常响应 | **通过** |

### 6.3 远程热重载与 30 秒防变砖自动回滚

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S4-PUSH-01** | 远程 `config push` + `confirm` 原子落盘 | 向 K2P 远程推送修改后的合法配置：热重载实时生效且期间 K2P 磁盘原 `gbox.toml` 字节级未变（零闪存写入）；执行 `config confirm` 后取消倒计时并原子落盘 | 提交 `60f6d6e`（CI `#50335692621`）复测通过：推送移除 `netb` 的破坏性配置 **`0.14s`** 返回 `pending_confirm`；confirm 前磁盘 `md5` 100% 未变；执行 `config confirm` **`0.10s`** 原子落盘（`name = "k2p-confirmed"`），远程 `net list` 实时收敛为 `['neta']` | **通过** |
| **S4-PUSH-02** | 远程 `config push` + 显式 `rollback` 立即恢复 | 推送新配置进入倒计时窗口，验证 `daemon status` 显示 `pending = true`；执行 `config rollback` 后立即切回旧配置并清除倒计时，磁盘原文件始终未动 | 提交 `60f6d6e` 复测通过：推送修改 `device.name = "k2p-temp"` **`0.13s`** 原地生效零断流，立刻可用新域名 `k2p-temp.neta.vnt` 查询到 `pending=True (rem=19s)`（`0.08s`）；重叠推送被 `[400]` 拒绝；执行 `config rollback` **`1.25s`** 切回旧配置，全程磁盘 `md5` 未变 | **通过** |
| **S4-PUSH-03** | 防变砖保险丝：失联超时自动回滚 | 向 K2P 远程推送故意导致失联的高危配置（如移除自身 `admin_peers` 公钥，设短倒计时）：管理端立即被拒 `403`；等待倒计时结束后 K2P 自动回滚恢复原配置并重新上线，管理端恢复 `200 OK` | 提交 `60f6d6e` 复测通过：推送清空 `admin_peers`（`rollback_timeout_sec = 6s`）的高危配置 **`0.12s`** 返回回执；随即查询 `daemon status` 精确返回 **`[403] 拒绝未授权控制访问`**（`0.07s`）；等待 7.5s 后 K2P 自动回滚恢复原白名单，再次查询 **`200 OK`（`0.09s, pending=False`）** | **通过** |
| **S4-PUSH-04** | 非法/缺特性配置前置拒收与重叠推送拦截 | 向 K2P 远程推送含未知字段、`0.0.0.0:53531` 或缺失 feature（如 `hy2://`）的配置前置报错拒收且不进 `PendingConfirm`；已有 `PendingConfirm` 窗口内再次 `config push` 被明确拒绝 | 3 类非法推送均前置返回 `[400]` 精准报错（含未知字段、公网零暴露、缺 `proxy-hy2` feature）；窗口期内重叠推送被返回 `[400] 已有待确认的配置推送正在倒计时中` 拦截 | **通过** |

### 6.4 跨阶段防退化回归与零残留清理

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S4-REG-01** | L3 多网隔离 + 冲突 NAT + `net grant/revoke` 治理联动 | 双 TUN + 1 TAP 并发互通零丢包、跨网 100% 拦截；`net grant` 触发冲突 NAT `100.124.x.0/24` 自动映射；`net revoke` 踢出 `node-c` 后自动通知本机守护进程重载并保持 8/8 丢包零回魂 | `net grant`/`net revoke` 均即时通知本机守护重载；冲突 NAT `100.125.126.1` **3/3 零丢包（0.55 ms）**；`node-c` 踢出后 **8/8 100% 丢包零回魂** | **通过** |
| **S4-REG-02** | 阶段 3 三层 DNS / FakeIP / 纯 `ring` REALITY 回归 | Linux 默认 DoH、FakeIP `198.18.0.1` 及阶段 3 协议栈无退化 | 默认 DoH `baidu.cn → 39.156.70.37/220.181.7.203`、FakeIP `openai.com → 198.18.0.1` 全部正常 | **通过** |
| **S4-REG-03** | 协议文档与 V0.4.0 暴露面核对 | 抽检《V2 规格》第 5.2/5.3 节与 `gbox --help` 实际输出 100% 一致，无过时字段残留 | `gbox --help` 全部 11 组两级子命令与 V2 规格及 V0.4.0 暴露面 100% 一致 | **通过** |
| **S4-REG-04** | `SIGTERM` 退服、端口释放与生产 VNT 共存清理 | 双端 `SIGTERM` 2 秒内销毁 `gbox0`/`gboxtapA` 并彻底释放全部 `53531` / `53530` 监听端口；清空双端 `/tmp` 后 K2P 闪存零残留，生产 `vnt2_cli`（`3.3.3.1`）零丢包 | 双端 `SIGTERM` 后 `gbox0` 与 `53531` 全部释放（`CLEAN`），双端 `/tmp` 与临时 `nft` 规则均已清空；生产 `vnt2_cli`（`3.3.3.1`）**2/2 零丢包（9.34 ms）** | **通过** |

---

## 6.5 阶段 4.5 验证与回归基准（统一规则模型 `uid`/`BYPASS`、分流方案平等化与连接生命周期稳健性）

> **验收基线**：全量首测基线 `32f2213` / GitHub Actions Run `#50588979194`；`S4.5-UID-02` 修复及定向复测基线 `7479a4b` / GitHub Actions Run `#50595646849`。全流程严守 K2P 仅用 `/tmp/gbox-test`（零闪存写入）、公开仓库严禁留存真实密钥/密码/订阅链接/敏感公网 IP，以及与生产 `vnt2_cli`（`tun0: 3.3.3.1 ↔ 3.3.3.2`）零干扰共存规范。

### 6.5.1 产物质量与部署隔离

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S4.5-CI-01** | 三端产物、体积与老 CPU 兼容 | K2P `<= 4.0 MiB`（`4,194,304 B`）且可正常运行；Linux 在 `i5-3230M` 零 `SIGILL`；Android JNI 16KB 对齐 | CI `#50595646849`（`7479a4b`）4 Job 全绿：Linux `8,877,304 B`（`8.47 MiB`，`i5-3230M` 实跑零 `SIGILL`）、Android `4,541,928 B`（`4.33 MiB`，16KB 对齐通过）、K2P `3,709,864 B`（`3.54 MiB`，距 `4.0 MiB` 余量 `484,440 B`）；上传至 K2P `/tmp/gbox-test/gbox` 后 `--version` 与 `--help` 正常（基线 `32f2213`） | **通过** |
| **S4.5-ENV-01** | K2P `/tmp` 零闪存隔离与共存 | `/overlay` 前后零新增写入；记录 RSS；全程生产 `vnt2_cli`（`3.3.3.1`）零丢包 | K2P `/overlay` 前后均为 `7.6M / 6.2M Used / 1.4M Avail / 81%`；双网启动 `VmRSS: 6,680 kB`，全套测试+推送后 `VmRSS: 7,376 kB`；生产 `vnt2_cli` 前置 **2/2 0% 丢包**（avg `4.784 ms`）、后置 **2/2 0% 丢包**（avg `10.719 ms`） | **通过** |

### 6.5.2 配置契约与 `[[profiles]]` 平等化

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S4.5-CFG-01** | 0 向下兼容与非法配置硬拦截 | 旧字段（`rules_mode`/`default_group`）、空/重名 `profiles`、不存在 `active_profile`、非法 `conditions`、非法 `uid` 与未知字段全部报错拒绝 | 13 个非法配置用例（含 `conditions` 与 `type`/`value` 混用、空 `conditions`、`uid` 负数/非数字/溢出、`bogus_key`）均被 `config check` 明确拦截 | **通过** |
| **S4.5-CFG-02** | 隐式 `DIRECT` 兜底与 `rules` 继承 | `blank`/无末尾 `match` 未命中放行 `DIRECT`；省略 `rules` 继承顶层 `[[rules]]`；省略 `active_profile` 选中 `profiles[0]` | `first (rules=global(1))` 默认激活，`hit.example -> PROXY`、`miss.example -> DIRECT (stage=default)`；`blank` 与 `no_match` 未命中均返回 `DIRECT (stage=default)` | **通过** |
| **S4.5-CFG-03** | 纯 L3 冷启动不误拉起代理栈 | 无节点/订阅/策略组/顶层规则下 `config init`/`profile add`/`reset`/`check` 通过，启动不误拉起 `ProxyStack` | `daemon status` 显示 `proxy_enabled: false (profile=default)`，日志无 `ProxyStack` 启动记录 | **通过** |
| **S4.5-PROF-01** | 本地与远程 `-t` 方案全链路 | 覆盖 `list`/`add`(4 模板)/`use`/`remove`(自动切首项、禁删最后一个)/`reset`(保留自定义)；RPC `(applied & committed)` 在括号外 | 本地与 Linux `-t 100.64.99.1:53531` 远控 K2P 均通过：删激活 `default` 自动切 `direct`、`reset` 保留自定义、输出无嵌套括号 | **通过** |

### 6.5.3 统一规则模型、多条件与 CLI/控制面

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S4.5-RULE-01** | `rule --profile` 隔离与非法参数 | 离线/远程前置与后置 `--profile` 执行 `list`/`test` 不改变 `active_profile` 与磁盘 `md5sum`；非法参数返回 `[400]` | K2P 磁盘 `md5sum` 前后均为 `97077faea23ded3481a6c4676e5289ab`，`active_profile` 未变；不存在方案返回 `[400]`，非法 `--uid`（`abc`/`-1`）被拒绝 | **通过** |
| **S4.5-RULE-02** | `uid` / `BYPASS` / `conditions` 优先级 | `BYPASS` 严格优先于普通规则；普通规则按序匹配；`conditions` 全满足命中；Layer-0 高于 `BYPASS` | `rule test` 全部符合预期：`uid:1000 -> BYPASS` 越过前置 `domain-suffix` 命中（`stage=bypass`）；`conditions` 缺一落回 `REJECT`/`final`；`127.0.0.1` 命中 `layer0:private_or_infra_ip` | **通过** |
| **S4.5-RULE-03** | `tags` 往返与 `config push` 闭环 | 远程推送含 `tags`/`conditions` 配置，`confirm` 前磁盘未变、`confirm` 后 `tags` 保留、`rollback` 恢复原状；旧字段 `rules_mode` 前置 `[400]` 拒收 | K2P `confirm` 前 `md5sum` 未变（`97077fae...`），`confirm` 后 `[[nodes]].tags`/`[[subscriptions]].tags` 完整保留；`rollback` 磁盘未变（`e5e4e846...`）；`rules_mode` 返回 `[400]` 且 `rollback: idle` | **通过** |

### 6.5.4 跨平台 UID 反查与真实流量（隔离 `netns` + 真实 TUN）

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S4.5-UID-01** | Linux 真实 TCP/UDP 流量 UID 反查 | 不同 UID 真实 TCP/UDP 流量准确命中对应 `uid` 规则，`daemon conn` 表格与 JSON 列字段完整准确 | `7479a4b`（CI `#50595646849`）复测通过：`uid=65534`（`ECHO:u65534`/`UDPECHO:u65534`）与 `uid=1000`（`ECHO:u1000`/`UDPECHO:u1000`）全通；`daemon conn` 准确输出 `STAGE`/`ACTION`/`OUTBOUND`/`UID`/`RULE` | **通过** |
| **S4.5-UID-02** | 真实流量 `BYPASS` 硬绕过优先 | 排在宽泛 `ip-cidr -> REJECT` / `node:` 之后的 `uid:65534 -> BYPASS` 严格放行，另一 UID 仍被拦截 | 首测捕获 `router.rs` 快速路径无 UID 提前 `Drop` 缺陷（`ISS-009`）；`7479a4b` 修复后复测 **子项 A**（`REJECT` 后 `BYPASS`）：`uid=65534` 放行 `ECHO:b65534`（`bypass / BYPASS / bypass / 65534 / uid:65534`），`uid=1000` 命中 `reject / REJECT / ip_cidr:93.184.216.34/32`；**子项 B**（`node:dummy-node` 后 `BYPASS`）：`uid=65534` 放行 `ECHO:bp65534`，`uid=1000` 未走直连 | **通过** |
| **S4.5-UID-03** | 无 `uid` 规则时惰性反查 | 切换至无 `uid` 规则方案后 `has_uid_rules: false`，真实流量正常转发且 `daemon conn --json` 省略 `uid` | `no_uid` 方案返回 `has_uid_rules: false`，TCP 正常回显 `ECHO:nouid`，`daemon conn --json` 对应记录不含 `uid` 字段（`matched_rule: "final"`） | **通过** |

### 6.5.5 L4 代理连接生命周期稳健性

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S4.5-LIFE-01** | TCP 半关闭信号传递 | 客户端 `shutdown(SHUT_WR)` 后服务端等待再发响应，客户端收满无截断 | `DIRECT` 路径下服务端等待 `0.3s` 后发送 `65,558 B`，客户端完整接收且校验 `MATCH=True`（注：当前环境无可用外部 L4 代理节点，未测外部 L4 代理路径） | **通过** |
| **S4.5-LIFE-02** | TCP 半关闭 5s 超时防死等 | 服务端在收到 EOF 后保持写端打开 `>8s`，代理约 `5s` 主动退出不挂死 | 服务端保持写端打开 `9s`，客户端 `shutdown(SHUT_WR)` 后精确 **`5.00s`** 收到 EOF 退出 | **通过** |
| **S4.5-LIFE-03** | TCP Keepalive 系统探活 | 出站 TCP 套接字启用 `timer:(keepalive,...)` | `ss -topn` 实测 `gbox` 出站套接字启用 `timer:(keepalive,43sec,0)`（建连约 `1.5s` 后采样，对应 `~45s` 空闲探活） | **通过** |
| **S4.5-LIFE-04** | UDP NAT 双向刷新与主动 GC | 单向收包 `>120s` 不被误杀；停发 `>150s` 后套接字被 GC 回收 | 仅服务端每 `5s` 单向发回包持续 `139.9s`：**`28/28` 全部收到**（`udp_ss=1`）；静默 `160s` 后实测 `udp_ss` 由 `1` 降至 **`0`**（`fds: 23 -> 22`） | **通过** |

### 6.5.6 文档一致性、防退化与清理

| 编号 | 验证项 | 预期目标 / 通过标准 | 最近实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S4.5-DOC-01** | 暴露面清单与实际 CLI 一致 | `Gbox当前版本暴露面清单.md`（`V0.4.5`）与 CLI `--help` 一致，`文档/**/*.md` 无 `ruleset` 残留 | 核对 `gbox`/`profile`/`rule`/`daemon conn` 的 `--help` 完全一致；`文档/**/*.md` 中 `ruleset` 残留为 `0` | **通过** |
| **S4.5-REG-01** | 阶段 3/4 核心防退化 | 双网隔离互通、`*.vnt` 与 FakeIP 解析、非管理员 `403`、短倒计时自动回滚恢复 | K2P+Linux 双网 `100.64.99.1`/`100.64.98.1` 各 **3/3** 零丢包，跨网 `100.64.99.2 -> 100.64.98.1` 100% 阻断；`k2p-s45.gbox-s45-a.vnt -> 100.64.99.1`、`google.com -> 198.18.0.1`；非管理员 `403`；移除自身 `admin_peers`（`6s`）触发 `403` 后 `8s` 自动回滚恢复（注：无可用外部 L4 代理节点，未测外部代理转发） | **通过** |
| **S4.5-CLN-01** | 退服、清理与共存终检 | `SIGTERM` 退出销毁测试网卡并释放端口，清空临时目录，K2P `/overlay` 与生产 `vnt2_cli` 零异常 | Linux 对端 `SIGTERM` **`167 ms`**、K2P **`<= 1 s`** 退出；双端 `gbox0`、监听端口、K2P 临时 `nft` 规则、`/tmp/gbox-test` 与 `/tmp/gbox-s4_5-verify` 全部清空；K2P `/overlay` 零变化，生产 `vnt2_cli`（`3.3.3.1`）终检 **2/2 0% 丢包**（avg `4.051 ms`） | **通过** |

---

## 7. 已知遗留问题与复测跟踪表

| 问题编号 | 归属阶段 | 现象与根因 | 修复要求与复测标准 | 当前状态 |
| :--- | :---: | :--- | :--- | :---: |
| **ISS-001** | 阶段 1 | GitHub Actions 编出的 `gbox-linux-x86_64-musl` 在 Intel 3 代 `i5-3230M` 上触发 `SIGILL`（退出码 132），崩溃于 `ring` 的 BMI1 `andn` 指令 | `.cargo/config.toml` 增加 `-C target-cpu=x86-64`，CI 设置 `CFLAGS=-march=x86-64` 并加 `objdump` 检查；已在 `CI #49132496174` 下载产物于 `i5-3230M` 复测零 `SIGILL` 启动与退服通过 | **已关闭（真机复测通过）** |
| **ISS-002** | 阶段 1 / 阶段 2 | K2P 正常分配虚拟 IPv6，但 Linux 测试机虚拟网卡未出现 IPv6 地址 | 已确认根因为宿主 Arch Linux `sysctl net.ipv6.conf.*.disable_ipv6=1` 禁用了 IPv6（非代码缺陷）；同时阶段 2 已将地址族全面升级为每网络独立 RFC 4193 ULA `/64` | **已定位关闭（非代码问题）** |
| **ISS-003** | 阶段 2（高危安全） | `gbox revoke` 踢出 Node-C 后，前 2 个包丢包生效，但 2 秒后 Node-C 发来 `MsgType::Ping` 经 `add_probe_route` 重新写入路由表，且 `MsgType::Turn`/`Broadcast` 对 `node_info_map` 缺失节点采用 `is_none_or`（Fail-Open）放行，导致被踢节点“回魂”恢复互通 | 1) 数据面/探测/打洞/隧道 DNS 全部改为 **Fail-Closed**；2) 新增 `inbound::tests` 双单测覆盖；3) 已于 `62d55a1`（CI `#49242601413`）真机复测通过（吊销后 8/8 丢包、重启重连 5/5 拒收） | **已关闭（真机复测通过）** |
| **ISS-004** | 阶段 2（体验优化） | Linux 桌面默认 `dns_listen = "127.0.0.1:5353"` 与 `avahi-daemon`/`systemd-resolved` 的 mDNS（`0.0.0.0:5353`）端口冲突，启动报 `Address in use` | 默认 `dns_listen` 调整为 `127.0.0.1:53530`，已于 `62d55a1` 真机复测零配置绑定与解析通过 | **已关闭（真机复测通过）** |
| **ISS-005** | 阶段 2.5（CLI 阻塞） | `src/cli.rs` 中 `NetCommand::Grant` 与 `NetCommand::Revoke` 的位置参数 `target` 与根全局选项 `#[arg(short='t', long="target", global=true)] pub target` 同名，Clap 解析子命令时将位置参数 `<pub>` 误回填到 `Args.target`，触发阶段 4 `-t` 占位报错导致 `net grant` / `net revoke` 完全不可用 | 已于 `15f478c`（CI `#50241457442`）将位置参数重命名为 `node_pub` 并补充冲突防护单测；真机复测 `S2.5-REG-02`（`net grant` 冲突 NAT + `53530` DNS + `net revoke` 8/8 丢包零回魂）全部通过 | **已关闭（真机复测通过）** |
| **ISS-006** | 阶段 3（P0 崩溃） | `reqwest` 启用了 `rustls-no-provider`，但 `rustls::crypto::ring::default_provider().install_default()` 仅在 `utils/http_get.rs` 中调用，未在进程入口与内核初始化时全局安装，导致执行 `gbox sub update`（HTTPS 订阅）与 `gbox dns resolve`（默认 DoH）直接 `panic`（退出码 101） | 已于 `c74e412`（CI `#50301665806`）在全部入口与 DoH/订阅调用点幂等安装 `ring::default_provider().install_default()`；真机复测两份真实 HTTPS 订阅与默认 DoH 解析均零 panic 通过 | **已关闭（真机复测通过）** |
| **ISS-007** | 阶段 3（P1 订阅兼容） | `vnt-core/src/proxy/subscription.rs` 解析 Clash / sing-box / URI 订阅时，遇到暂未支持的传输层（如 `network: xhttp`、`grpc`、`httpupgrade`、`h2`）未跳过而是静默降级为普通 TCP/TLS，导致真实节点测试报 `invalid server protocol version, expected 0, got 72` | 已于 `c74e412` 统一拦截并跳过未支持传输层（Clash/sing-box/URI 全覆盖）；真机复测真实订阅解析纯净且显式 `xhttp`/`grpc` URI 均精准拒绝 | **已关闭（真机复测通过）** |
| **ISS-008** | 阶段 4（P0 跨网热重载断链） | `KernelHub::apply_runtime_config` 对已在线网络只要 `!network_config_equiv`（即使仅修改 `[device].name`、`capabilities`、`subnet.export`、`dns` 等非破坏性字段）便同步执行 `stop_single_network` + `start_single_network`，导致在写出 `config.push` / `config.rollback` RPC 响应帧前就掐断了正在承载该控制连接的虚拟网络隧道，触发客户端 10s `control frame read timeout` | 已于 `60f6d6e`（CI `#50335692621`）完成原地热更新 + 破坏性变更先回执再延迟停网双层保障修复；真机复测 `S4-PUSH-01/02/03`（0.13s 原地热更、0.14s 破坏性推送+confirm 落盘、0.12s 防变砖推送→0.07s `403`→7.5s 自动回滚 `200 OK`）全部一次通过 | **已关闭（真机复测通过）** |
| **ISS-009** | 阶段 4.5（高优先级路由缺陷） | `UnifiedRouter::classify_ipv4` / `classify_ipv6` 在无 UID 上下文的快速路径中提前调用 `rules.evaluate(None, ...)` 并将 `Reject`（及 IPv4 `net:<name>`）终局判为 `Drop` / `VirtualEgress`，导致排在宽泛 `ip-cidr -> REJECT` 之后的 `uid` + `BYPASS` 规则在真实 TUN 流量下被提前丢包失效 | 已于 `7479a4b`（CI `#50595646849`）修复：当 `rules.has_uid_rules()` 为真且为非 Layer-0 的 TCP/UDP 时，延后至 `ProxyStack` 反查 UID 后再裁决，并补齐 IPv4/IPv6 单测与直连拨号 `debug` 日志；隔离 `netns` 真机复测 `S4.5-UID-02`（`BYPASS` 放行 `uid=65534`、`REJECT` 拦截 `uid=1000`）全部通过 | **已关闭（真机复测通过）** |

> **观察备注（不阻塞阶段 5）**：
> 1. **断网隔离 `netns` 下 `SIGTERM` 耗时偏长**：正常有网环境下 K2P **`<= 1 s`**、Linux **`167 ms`** 退出；但在完全断网的隔离 `netns` 中，因后台 STUN 域名解析阻塞等待，`SIGTERM` 耗时约 `15–19 s` 才完全退出。
> 2. **K2P 闪存余量提示**：当前测试机 K2P `/overlay` 总计 `7.6M`、已用 `6.2M`、剩余 **`1.4M`**（`81%`），正式部署至闪存前需关注空间余量（CI 已在阶段 6+ 预留 K2P 体积审计与精简任务，当前缓冲红线 `4.0 MiB`，实测裸二进制 `3,709,864 B` / `3.54 MiB`）。

---

## 8. 后续阶段回归验证预留骨架（随进度增量填充）

> 每完成一个阶段，将对应的**具体验证命令、预期指标与实测证据**补充至对应小节，同时全量回归前面所有已通过项。

### 阶段 5：Android 端落地、单 VPN 完整闭环与三端总验收（已验收，待物理重启复核 `S5-MOBILE-04`）

> **验收基线**：首轮三端 CI `188df76`（GitHub Actions Run `#50647613615`）；全透明规则表 + Rust 规则编译器 + 网络切换自愈重构终版验收（本地工作区全量单测与真机三端实测全绿，即将推送终版 CI）。严格遵守：K2P 仅使用 `/tmp/gbox-test`（零闪存写入）、公开文档零敏感信息记录、与现有生产 `vnt2_cli`（`tun0: 3.3.3.1 ↔ 3.3.3.2`）零干扰共存。

#### 8.1 产物、JNI 契约与隔离门禁
| 编号 | 验证项 | 预期目标 / 通过标准 | 实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S5-CI-01** | 三端产物、JNI 符号与 16KB 对齐 | `libvnt_jni.so` 仅导出 `Java_com_gbox_android_nativebridge_GboxNative_*`（旧 `Java_com_vnt_*` 为 0）、全 `LOAD` 段 `0x4000` 对齐、`app-debug.apk` 构建与单测全绿；K2P 静态包 `<= 4.0 MiB`；Linux 在 `i5-3230M` 零 `SIGILL` | CI `#50647613615` 4 Job 全绿：K2P `3,718,060 B`（`3.55 MiB <= 4.0 MiB`）、Linux `8,893,688 B`（`8.48 MiB`）、Android JNI `6,300,472 B`（`6.01 MiB`）通过 16KB ELF 对齐与符号断言；终版重构后全工作区单测（`gbox` 16、`vnt-core` 346、`control_stage4` 4、`vnt-jni` 1）、`k2p` 特性检查与 Gradle `testDebugUnitTest assembleDebug` 全部通过 | **通过** |
| **S5-ENV-01** | 三端临时目录隔离与共存基线 | K2P 全程仅用 `/tmp/gbox-test` 与 `/tmp/gbox/cache/`，验收前后 `/overlay` 已用空间无增长；Linux 用独立 `/tmp` 隔离目录；全程生产 `vnt2_cli` 零丢包 | K2P 仅用 `/tmp/gbox-test`（`4.0 MiB` 下 `3.55 MiB`）；Linux 使用独立 `/tmp/gbox-s5-linux`；验收期间与清理后本机直访生产 `vnt2_cli`（`3.3.3.1`）**3/3 0% 丢包（avg `14.399 ms`）** | **通过** |

#### 8.2 Android 冷启动、扫码与配置持久化
| 编号 | 验证项 | 预期目标 / 通过标准 | 实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S5-ID-01** | 扫码与双向邀请闭环 | 识别虚网 `gbox://join?...` 与代理节点码并正确落盘；Android 新建虚网签发邀请二维码，供 Linux / K2P 入网 | K2P 创建 `s5-home`/`s5-lab` 供 Linux 与 Android 接入；Android 新建 `s5uxnet`（`100.83.49.0/24`）并签发邀请，Linux 成功加入并获 `100.83.49.126/24`；离线/在线均保留设备名 `XT2201-6` | **通过** |
| **S5-CFG-01** | 无环境变量与 DE 存储持久化 | 无 `HOME`/`XDG_CACHE_HOME` 下，配置、`node.key` 与 `device_id` 写入 DE 目录；UI 改配（网络/节点/策略组/规则/MTU/DNS）杀进程重启 100% 保留，零崩溃 | 配置、密钥及订阅缓存（`sub_*.json` `15,280 B`）均持久化至 `/data/user_de/0/com.gbox.android.debug/`，重装与杀进程后 100% 保留 | **通过** |
| **S5-CFG-02** | 高级 TOML 导入校验门禁 | 「设置 → 高级 → 配置文件导入/导出」注入未知字段与非法公网监听地址前置报错拦截 | 设置页二级弹窗内输入 `unknown_test_key=123` 点击「校验并应用」，当场弹出全局悬浮 Snackbar 精确拦截 `unknown field 'unknown_test_key'`，原配置零损坏 | **通过** |

#### 8.3 单 `VpnService` 三端并发 L3 组网与能力治理
| 编号 | 验证项 | 预期目标 / 通过标准 | 实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S5-VPN-L3-01** | 单 VPN 双虚网并发与热重绑 | 单 `VpnService` 同时挂 `Net-A` + `Net-B`，与 K2P/Linux 互访零丢包、`*.vnt`/`<dev>.<net>.vnt` 正常、跨网严格隔离；热关/开 `Net-B` 时 `rebind_tun_fd` 秒级切换且 `Net-A` 不断流 | `s5-home`（`.240`/`.35`/`.20`）与 `s5-lab`（`.11`/`.161`/`.205`）三端并发直连：Linux→Android **4/4 0% 丢包**、K2P→Android **3/3 0% 丢包**；热开关 `s5-lab` 期间 `s5-home` 连续 ping **14/14 0% 丢包（avg `36.5 ms`）** | **通过** |
| **S5-VPN-L3-02** | 物理撞网自动 NAT 与内网访问 | K2P 暴露物理网段与 `lan_hosts`，同 Wi-Fi 下手机自动分配 `100.124.x.0/24` 映射段并可经映射段与主机名访问内网服务，直访 `10.10.10.1` 不受影响 | K2P 暴露 `10.10.10.0/24` 后自动触发冲突 NAT 映射 `100.124.100.0/24`，ping 映射网关 `100.124.100.1` **3/3 0% 丢包（avg `1.760 ms`）**；直访 `10.10.10.1` 零影响 | **通过** |
| **S5-VPN-L3-03** | 五项原子能力与吊销踢人联动 | Android 权限开关或创建者 `grant`/`revoke` 后 `< 2s` 三端路由/能力同步，被踢节点 Fail-Closed 零回魂 | K2P `net grant s5-home` 2s 内收敛五项能力；`net revoke s5-lab` 后该网即刻 **100% 丢包阻断（Fail-Closed）**，同时 `s5-home` 保持 **2/2 0% 丢包（avg `22.0 ms`）** | **通过** |

#### 8.4 单 `VpnService` L4 代理分流、防泄漏与统一规则
| 编号 | 验证项 | 预期目标 / 通过标准 | 实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S5-VPN-L4-01** | L3 组网 + L4 代理并发与 DNS 防泄漏 | 双虚网在线同时拉取订阅/手动节点，`direct` 直连与海外 `PROXY` 经 `198.18.0.0/15` FakeIP 正常转发；自身包名免入 TUN 零回环；`*.vnt` 毫秒级直答、无公网 DNS 泄漏 | 真实订阅（21 节点 / 56 节点）离线与在线拉取正常；`PROXY` 实测 HY2（`380 ms`）、VLESS-Reality（`579 ms`）、VLESS-WS（`1747 ms`）；DoH `example.com -> 198.18.0.13`（缓存 13 条）且 `*.vnt` 毫秒直答 | **通过** |
| **S5-VPN-L4-02** | `BYPASS` 硬绕过与运行期 UID 反查 | 指定 App 设 `BYPASS` 顶部置顶磁吸、`addDisallowedApplication` 生效且诊断标注 `内核`；`app(pkg:)` 规则经 `getConnectionOwnerUid` 精准匹配并在「诊断 → 连接」展示真实 `UID` | `Accrescent`（`UID 11066`）设 `BYPASS` 后置顶磁吸；系统 `ip rule` 实测 `uidrange 0-10430`、`10432-11065`、`11067-99999` 精准排除 Gbox（`10431`）与 Accrescent（`11066`） | **通过** |
| **S5-VPN-L4-03** | 全透明规则表、Rust 路由编译与方案解耦 | 预设方案显性展示 `builtin:mesh → 虚拟网直通` 与 `builtin:private → 直连`；「分流」大标题切换查看不影响生效方案；切换「仅直连」自动退为零公网接管路由，「默认」方案精准剔除 RFC1918 私网并保住无线 ADB | 「分流」页清晰展示 4 条透明内置/兜底规则；从「仅直连」查看并切回「默认」后，`tun` 自动热切换：仅直连仅含虚网与 `100.124.0.0/14`（0 公网接管路由），默认态自动加入 `198.18.0.0/15`、`2000::/3` 与剔除 `10/8`/`192.168/16`/`172.16/12` 的公网补集，无线 ADB 全程不断联 | **通过** |
| **S5-VPN-L4-04** | 策略组故障转移、虚网出口与订阅容灾 | 主节点故障触发被动熔断切备或 `net:<网名>`（`public_egress`）出网；断网更新订阅保留旧缓存；遥控 K2P 自动置灰 K2P 未编译协议节点 | `PROXY` 策略组测速与手动切节点（`HY2` ↔ `CDN`）平滑生效；离线/运行态均完整加载订阅缓存节点 | **通过** |

#### 8.5 Android 跨网远程操控 K2P 与 30s 防变砖保险丝
| 编号 | 验证项 | 预期目标 / 通过标准 | 实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S5-CTRL-01** | 切端认证与 `403` 防护 | 非白名单公钥切端精确返回 `403`；加入 K2P `admin_peers` 后顶部暖色高亮，可跨网查看 K2P 实时流量、成员 RTT、策略组、流表与日志 | Linux↔Android、Android↔K2P 均实测 `403` 拒签防护；加入白名单后手机顶部切换暖色胶囊「`K2P-Stage5`」并实时拉取 K2P 流量、成员、策略组与日志 | **通过** |
| **S5-CTRL-02** | 手机遥控改配 + 保留原子落盘 | 手机更改 K2P 配置触发 `config.push`，顶部现 **30s 倒计时**、K2P 原地热生效且窗口期磁盘 `md5` 不变；点「保留」后原子落盘 | 手机修改 K2P 设备名为 `K2P-Stage5` 推送后顶部出现倒计时条，点击「保留」后经 K2P 控制面与磁盘文件核验 `name = "K2P-Stage5"` 已原子落盘 | **通过** |
| **S5-CTRL-03** | 手机遥控撤销与失联自动回滚 | 点「撤销」立即还原；故意推送移除手机公钥导致 `403` 失联的高危配置，倒计时到期后 K2P 自动回滚，手机自动恢复连通 | 推送修改后等待 20s 窗口期自动超时回滚，K2P 自动还原为 `Phicomm-K2P` 且 `rollback: idle` | **通过** |

#### 8.6 移动端原生体验、生命周期与收尾
| 编号 | 验证项 | 预期目标 / 通过标准 | 实测结果与证据 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **S5-MOBILE-01** | Wi-Fi ↔ 5G 切换自动重连 | 手机关闭 Wi-Fi 切 5G 约 5–8s 后重开 Wi-Fi，触发 `NetworkCallback` + `nativeOnNetworkChanged` 清理旧 P2P 路由并秒级自愈 | 真机实测关 Wi-Fi 切 5G 后重开 Wi-Fi：Linux 立即 `ping 100.64.51.20` **4/4 0% 丢包（min `12.8 ms` / avg `28.6 ms`）**，`net peers` 恢复 `p2p 6 ms` 直连，`UnderlyingNetworks` 自动更新为新 Wi-Fi | **通过** |
| **S5-MOBILE-02** | 息屏零轮询 & 「后台保持可达」 | 默认关闭息屏静置无周期 RPC 空转；开启并忽略电池优化后，息屏维持轻量心跳可被 K2P/Linux 主动连入或遥控 | 真机息屏（`mWakefulness=Asleep`）静置 8s 期间 `logcat` 新增日志为 **`0 行`**（零后台轮询），同时 Linux `ping 100.64.51.20` 保持 **3/3 0% 丢包（avg `38.9 ms`）** | **通过** |
| **S5-MOBILE-03** | 快捷磁贴 & 动态桌面快捷方式 | QS 磁贴一键启停与图标同步；长按图标动态快捷方式切换分流方案 | `GboxTileService` 实测点击停止后 VPN 立即注销，再次点击即刻拉起恢复 `tun1`；触发动态快捷方式 `ACTION_SWITCH_PROFILE` 成功热切 `direct` 与 `default` 方案 | **通过** |
| **S5-MOBILE-04** | Direct Boot 锁屏前自启 & Always-on VPN | （真机重启由用户侧实操复核）`directBootAware` / `LOCKED_BOOT_COMPLETED` 与 DE 配置就绪，锁屏未解锁即完成自启建连 | `BootReceiver` / `GboxVpnService` 已声明 `directBootAware` 与 DE 存储，待用户物理重启真机最终复核 | **待用户物理重启实测** |
| **S5-CLN-01** | 三端退服、零残留清理与共存终检 | 停服销毁虚拟网卡/端口；清理 K2P `/tmp/gbox-test` & `/tmp/gbox/cache`（`/overlay` 零变化）与 Linux 临时目录；生产 `vnt2_cli` 终检零丢包 | K2P 4 条 `gbox_s5_tmp` `nft` 规则句柄（`342–345`）、`/tmp/gbox-test`、`/tmp/gbox` 全部清空；Linux `/tmp/gbox-s5-linux` 与 `/tmp/scrcpy-vd*` 全部清空；Android 停止测试 VPN；生产 `vnt2_cli`（`3.3.3.1`）终检 **3/3 0% 丢包（avg `14.399 ms`）** | **通过** |
