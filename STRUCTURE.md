# Repository Structure

## 目录布局

```text
/home/yyy/局域网/
├── .git/                                       # 单一独立 Git 仓库元数据 (yyy33/gbox)
├── .github/
│   └── workflows/
│       └── build.yml                           # 三目标 GitHub Actions 编译流水线
├── .cargo/
│   └── config.toml                             # musl / mipsel 交叉链接器配置
├── .gitignore                                  # 忽略构建产物、本地元数据与私密配置
├── Cargo.toml                                  # 根工作空间与单一 CLI 二进制 (gbox v0.1.0)
├── Cargo.lock                                  # 锁定的依赖版本
├── LICENSE
├── src/                                        # gbox 单一 CLI 入口与配置解析
├── vnt-core/                                   # 去中心化 P2P / Gossip / TUN / TAP 核心库
├── vnt-jni/                                    # Android JNI 桥接层与 Java 示例契约
├── 文档/
│   ├── 设计/
│   │   └── 局域网平台产品与架构规格_V2.md      # 当前唯一产品与架构真相源 (V2.0)
│   └── 计划/
│       └── MVP阶段实施计划.md                  # 5 阶段 MVP 实施计划
├── ARCHITECTURE.md                             # 仓库级 V2 架构摘要
└── STRUCTURE.md                                # 仓库级目录结构说明
```

## 目录与文件职责

* **`src/`**：`gbox` 单一命令行客户端入口，负责参数/TOML 解析与运行期生命周期管理。
* **`vnt-core/`**：精简后的去中心化 P2P 组网核心（TAP/TUN、Gossip 多跳、子网暴露与映射）。
* **`vnt-jni/`**：Android 原生 JNI 桥接库（`libvnt_jni.so`）及 `java_example/` 对齐契约。
* **`.github/workflows/build.yml`**：面向 Linux (`x86_64`)、K2P OpenWrt (`mipsel`)、Android (`aarch64`) 的定制 CI 流水线。
* **`文档/设计/局域网平台产品与架构规格_V2.md`**：V2 核心规格说明书（已冻结基线）。
* **`文档/计划/MVP阶段实施计划.md`**：5 阶段 MVP 实施计划。
