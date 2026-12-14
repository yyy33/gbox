---
项目名称: gbox
标题: Gbox 阶段验证与回归测试基准清单
版本: V2.0（已完成阶段 1 复测闭环与阶段 2 单内核多网重构）
最后更新: 2026-12-14
基线提交: 阶段 2 单内核多网重构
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

## 3. 已知遗留问题与复测跟踪表

| 问题编号 | 归属阶段 | 现象与根因 | 修复要求与复测标准 | 当前状态 |
| :--- | :---: | :--- | :--- | :---: |
| **ISS-001** | 阶段 1 | GitHub Actions 编出的 `gbox-linux-x86_64-musl` 在 Intel 3 代 `i5-3230M` 上触发 `SIGILL`（退出码 132），崩溃于 `ring` 的 BMI1 `andn` 指令 | `.cargo/config.toml` 增加 `-C target-cpu=x86-64`，CI 设置 `CFLAGS=-march=x86-64` 并加 `objdump` 检查；已在 `CI #49132496174` 下载产物于 `i5-3230M` 复测零 `SIGILL` 启动与退服通过 | **已关闭（真机复测通过）** |
| **ISS-002** | 阶段 1 / 阶段 2 | K2P 正常分配虚拟 IPv6，但 Linux 测试机虚拟网卡未出现 IPv6 地址 | 已确认根因为宿主 Arch Linux `sysctl net.ipv6.conf.*.disable_ipv6=1` 禁用了 IPv6（非代码缺陷）；同时阶段 2 已将地址族全面升级为每网络独立 RFC 4193 ULA `/64` | **已定位关闭（非代码问题）** |

---

## 4. 后续阶段回归验证预留骨架（随进度增量填充）

> 每完成一个阶段，将对应的**具体验证命令、预期指标与实测证据**补充至对应小节，同时全量回归前面所有已通过项。

### 阶段 2：单内核多虚拟网络、无服务器身份与冲突治理（代码已实现，待真机端到端验收）
* `S2-MULTI-01`：单 `gbox` 进程通过 `[global] + [[networks]]` 同时在线至少 2 个 TUN 虚拟网络（共享同一三层虚网卡、共享 `tunnel_addr` 复用），双网均互通且跨网默认严格隔离（互不可达），`ip route` 带独立 `src <local_v4>` 首选源地址。
* `S2-MULTI-02`：Linux/OpenWrt 同时开启 2 个 TAP 虚拟网络，验证各自独占独立 TAP 网卡（`gboxtap-<short>`），ARP 广播域 100% 物理隔离不串台。
* `S2-ID-01`：无中心服务端下通过 `gbox init` / `gbox create` / `gbox join "gbox://join?v=2&p=..."` 一键入网（不渲染终端二维码）；校验基于身份确定性推导虚拟 IP（`100.64.0.0~100.123.255.255` 专属 `/24` + RFC 4193 ULA `/64`，较小/较大 `node_pub` 探针顺延）且重启不漂移。
* `S2-ID-02`：创建者通过 `gbox revoke` 签发 `.gov.json` 并经 `SIGHUP`/1s 热加载与 Gossip 广播踢出指定节点，验证被踢节点秒级失联、其余节点不断连且无需换密钥。
* `S2-CAP-01`：5 项原子能力（`public_egress`/`l3_mesh`/`subnet_export`/`anchor_relay`/`remote_dns`）按 `Offer ∩ Grant ∩ ConsumerTrust` 独立授权；通过 `gbox grant` 在线撤销后对端秒级感知回退。
* `S2-NAT-01`：2 个并行虚拟网络均暴露相同物理子网（如 `192.168.1.0/24`）或与本机物理网卡冲突时，自动在 `100.124.0.0/14` 冲突映射池分配不相交网段并下发 `src <local_v4>` 路由，同时验证本地 `127.0.0.1:5353` `*.vnt` 与 `<device>.<network_alias>.vnt` 解析（未知 `.vnt` 必返 `NXDOMAIN`）。

### 阶段 3：统一路由、三层 DNS/FakeIP 与 L4 代理出口（待执行）
* `S3-ROUTE-01`：单进程并发跑通家庭 L3 内网（含 ICMP ping 与 `*.vnt` 直答）+ 外部 L4 代理（SS AEAD-2022 / VLESS / Trojan / Hysteria2）公网分流。
* `S3-DNS-01`：三层 DNS（`*.vnt` 本机直答 + `*.lan` 远端代解析 / 直连 DoH / 代理 `198.18.0.0/15` FakeIP 池）零 DNS 泄漏验证。
* `S3-SUB-01`：订阅源导入（纯节点供给 + 动态节点组）与断网容灾刷新验证。
* `S3-LB-01`：L3 出口与 L4 代理同组调度，模拟主力节点断线验证被动熔断与滞回防抖不断流切换。

### 阶段 4：统一控制接口、单一 CLI 与跨网远程管理（待执行）
* `S4-CTRL-01`：控制接口默认仅监听本机回环与虚拟内网地址（公网端口扫描零暴露），非管理员白名单同网节点访问被拒绝。
* `S4-CTRL-02`：Linux CLI 跨虚拟内网远程修改 K2P 路由器配置并实时生效。
* `S4-CTRL-03`：防变砖保险丝验证——远程推送会导致失联的高危错误配置，验证 K2P 在 30 秒未确认后自动回滚并重新恢复在线。

### 阶段 5：Android 端落地与单 VPN 完整闭环（待执行）
* `S5-AND-01`：Android 真机单 `VpnService` 同时在线家庭虚拟网与外部 L4 代理分流，双层按应用分流生效，无 DNS 泄漏。
* `S5-AND-02`：Android App 顶部切换“当前操控设备”远程查看并安全修改家里 K2P 路由器配置。
* `S5-AND-03`：通知栏快捷磁贴、桌面快捷方式、Wi-Fi ↔ 5G 切换自动重连与锁屏低功耗回归。
