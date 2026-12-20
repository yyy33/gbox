use clap::{Parser, Subcommand};
use ipnet::Ipv4Net;
use std::path::PathBuf;

#[derive(Parser, Debug, Clone)]
#[command(name = "gbox", author, version, about, long_about = None)]
pub struct Args {
    /// 配置文件路径（优先级：-c/--conf > 环境变量 GBOX_CONF > 固定默认路径）
    #[arg(
        short = 'c',
        long = "conf",
        global = true,
        env = "GBOX_CONF",
        value_name = "PATH"
    )]
    pub conf: Option<PathBuf>,

    /// 纯内存运行时覆盖（可重复，格式 PATH=VAL / PATH+=VAL / PATH-=VAL）
    #[arg(short = 'o', long = "override", global = true, value_name = "PATH=VAL")]
    pub overrides: Vec<String>,

    /// 跨虚拟内网远程操控目标（省略操控本机；支持节点名 / *.vnt / 虚拟 IP[:PORT]）
    #[arg(
        short = 't',
        long = "target",
        global = true,
        value_name = "NODE_OR_ADDR"
    )]
    pub target: Option<String>,

    /// 以结构化 JSON 输出命令结果
    #[arg(long = "json", global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug, Clone)]
pub enum Command {
    /// 前台启动单内核多虚拟网络守护进程（不传子命令默认执行）
    Run,
    /// 配置文件生命周期管理（init / check / show / push / confirm / rollback）
    Config {
        #[command(subcommand)]
        action: ConfigCommand,
    },
    /// 本机 Ed25519 节点身份密钥管理（init / show）
    Key {
        #[command(subcommand)]
        action: KeyCommand,
    },
    /// 无服务器虚拟网络创建、邀请、入网、治理与运行时启停（create / invite / join / grant / revoke / list / up / down / peers）
    Net {
        #[command(subcommand)]
        action: NetCommand,
    },
    /// L4 代理节点管理与测速（list / add / remove / test）
    Node {
        #[command(subcommand)]
        action: NodeCommand,
    },
    /// 策略节点组查看与手动选路（list / select）
    Group {
        #[command(subcommand)]
        action: GroupCommand,
    },
    /// 纯 L4 机场/节点订阅管理与缓存更新（list / add / remove / update）
    Sub {
        #[command(subcommand)]
        action: SubCommand,
    },
    /// 规则列表、命中测试与 .grs 外置规则集更新（list / test / update）
    Rule {
        /// 指定目标分流方案（仅查看/测试，不改变 active_profile）
        #[arg(long = "profile", global = true, value_name = "NAME")]
        profile: Option<String>,
        #[command(subcommand)]
        action: RuleCommand,
    },
    /// 三层统一 DNS / FakeIP 状态查看、解析诊断与缓存清理（status / resolve / flush）
    Dns {
        #[command(subcommand)]
        action: DnsCommand,
    },
    /// 分流方案管理与切换（list / use / add / remove / reset）
    Profile {
        #[command(subcommand)]
        action: ProfileCommand,
    },
    /// 运行时守护进程可观测性与诊断（status / conn / log）
    Daemon {
        #[command(subcommand)]
        action: DaemonCommand,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum NodeCommand {
    /// 列出已配置的显式节点及已缓存订阅节点
    List,
    /// 通过 ss:// / vless:// / trojan:// / hy2:// URI 添加节点至 gbox.toml
    Add { name: String, uri: String },
    /// 从 gbox.toml 移除指定节点
    Remove { name: String },
    /// 使用当前二进制内置传输栈对节点发起单 URL 延迟测试
    Test {
        name: Option<String>,
        #[arg(long = "url", default_value = "http://www.gstatic.com/generate_204")]
        probe_url: String,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum GroupCommand {
    /// 列出所有节点组及其候选成员
    List,
    /// 将指定策略组设为手动选定目标成员（node / tag / net:<name>）
    Select { group: String, member: String },
}

#[derive(Subcommand, Debug, Clone)]
pub enum SubCommand {
    /// 列出已配置订阅源与本地缓存摘要
    List,
    /// 添加纯 L4 节点订阅源至 gbox.toml
    Add { name: String, url: String },
    /// 从 gbox.toml 移除订阅源
    Remove { name: String },
    /// 拉取并解析全部或指定订阅源至本地缓存
    Update { name: Option<String> },
}

#[derive(Subcommand, Debug, Clone)]
pub enum RuleCommand {
    /// 查看当前生效规则模式、规则明细与已加载 .grs 规则库统计
    List,
    /// 对域名或 IP 执行规则判定演练
    Test {
        #[arg(value_name = "HOST_OR_IP")]
        host_or_ip: String,
        #[arg(default_value_t = 443)]
        port: u16,
        /// 可选进程 UID（用于演练 uid 规则命中）
        #[arg(long = "uid", value_name = "UID")]
        uid: Option<u32>,
    },
    /// 下载并编译全部或指定 [[rule_providers]] 为紧凑 .grs 缓存
    Update { name: Option<String> },
}

#[derive(Subcommand, Debug, Clone)]
pub enum DnsCommand {
    /// 查看三层 DNS（*.vnt / 直连加密 / FakeIP）配置与状态
    Status,
    /// 使用三层 DNS 引擎执行一次域名查询演练（A / AAAA / HTTPS）
    Resolve {
        domain: String,
        #[arg(default_value = "A")]
        qtype: String,
    },
    /// 清空直连 DNS 缓存与 FakeIP 分配表
    Flush,
}

#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileTemplate {
    Blank,
    Default,
    Direct,
    Global,
}

impl ProfileTemplate {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blank => "blank",
            Self::Default => "default",
            Self::Direct => "direct",
            Self::Global => "global",
        }
    }
}

#[derive(Subcommand, Debug, Clone)]
pub enum ProfileCommand {
    /// 列出所有分流方案及当前 active_profile
    List,
    /// 切换 active_profile（写入 gbox.toml）
    Use { name: String },
    /// 按模板新建普通分流方案（blank / default / direct / global）
    Add {
        name: String,
        #[arg(long, value_enum, default_value_t = ProfileTemplate::Default)]
        template: ProfileTemplate,
    },
    /// 删除指定分流方案（不可删除最后一个方案）
    Remove { name: String },
    /// 恢复默认 3 个预设方案（default / direct / global），保留自定义方案
    Reset,
}

#[derive(Subcommand, Debug, Clone)]
pub enum DaemonCommand {
    /// 查看守护进程运行时概览、监听端口与防变砖倒计时状态
    Status,
    /// 查看代理层近期连接分流流表
    Conn {
        #[arg(default_value_t = 32)]
        limit: usize,
    },
    /// 查看守护进程内存环形日志与实例日志
    Log {
        #[arg(default_value_t = 50)]
        limit: usize,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum ConfigCommand {
    /// 在目标配置路径生成初始 gbox.toml 模板（若文件已存在则拒绝覆盖）
    Init,
    /// 校验配置文件与 -o 内存覆盖项的语法、字段与身份源合法性
    Check,
    /// 打印合并默认值与 -o 覆盖后的最终生效配置（绝不修改磁盘原文件）
    Show,
    /// 推送新 gbox.toml 至本机或 -t 远端守护进程，热重载生效并启动 30s 自动回滚保护
    Push { file: std::path::PathBuf },
    /// 在倒计时内确认推送配置生效并永久原子落盘，取消自动回滚
    Confirm,
    /// 立即回滚待确认的配置变更并恢复上一份正常配置
    Rollback,
}

#[derive(Subcommand, Debug, Clone)]
pub enum KeyCommand {
    /// 初始化本机 Ed25519 节点身份密钥（node.key）
    Init,
    /// 查看本机 Ed25519 节点公钥指纹（只读，缺失时严格报错）
    Show,
}

#[derive(Subcommand, Debug, Clone)]
pub enum NetCommand {
    /// 创建新虚拟网络根密钥并注册至 gbox.toml
    Create {
        /// 虚拟网络别名（同时作为 *.<name>.vnt 命名空间）
        name: String,
        /// 可选自定义 IPv4 网段前缀（省略则从 100.64~100.123 确定性派生 /24）
        ip_prefix: Option<Ipv4Net>,
    },
    /// 基于 gbox.toml 中已创建网络的根密钥签发 gbox://join 邀请链接
    Invite {
        /// 虚拟网络别名
        name: String,
    },
    /// 解析 gbox://join 邀请链接并将该网络写入 gbox.toml（零附加参数）
    Join {
        /// gbox://join?v=2&p=... 邀请链接
        uri: String,
    },
    /// 由网络创建者离线签发节点 5 项原子能力授权并写入 .gov.json
    Grant {
        /// 虚拟网络别名
        name: String,
        /// 目标节点公钥（hex 或 base64url）
        #[arg(value_name = "NODE_PUB")]
        node_pub: String,
        /// 能力列表（逗号分隔，如 l3_mesh,remote_dns 或 all / none）
        caps: String,
    },
    /// 由网络创建者离线签发节点吊销记录并写入 .gov.json
    Revoke {
        /// 虚拟网络别名
        name: String,
        /// 被吊销节点公钥（hex 或 base64url）
        #[arg(value_name = "NODE_PUB")]
        node_pub: String,
        /// 可选吊销原因
        reason: Option<String>,
    },
    /// 列出运行时全部分配的虚拟网络状态（本机或 -t 远端）
    List,
    /// 在运行中守护进程动态拉起指定虚拟网络
    Up { name: String },
    /// 在运行中守护进程下线指定虚拟网络并释放其虚网监听
    Down { name: String },
    /// 查看指定虚拟网络的在线节点、P2P/Relay 路径、暴露子网与有效能力
    Peers { name: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_two_level_commands_and_global_flags_in_any_order() {
        let bare = Args::try_parse_from(["gbox"]).unwrap();
        assert!(bare.command.is_none());

        let run_cmd =
            Args::try_parse_from(["gbox", "-c", "/tmp/gbox.toml", "-o", "tun.mtu=1400", "run"])
                .unwrap();
        assert!(matches!(run_cmd.command, Some(Command::Run)));
        assert_eq!(
            run_cmd.conf.as_deref(),
            Some(std::path::Path::new("/tmp/gbox.toml"))
        );
        assert_eq!(run_cmd.overrides, vec!["tun.mtu=1400"]);

        let show_cmd = Args::try_parse_from([
            "gbox",
            "config",
            "show",
            "--json",
            "-o",
            "networks.home.p2p.fec=true",
        ])
        .unwrap();
        assert!(show_cmd.json);
        assert!(matches!(
            show_cmd.command,
            Some(Command::Config {
                action: ConfigCommand::Show
            })
        ));
        assert_eq!(show_cmd.overrides, vec!["networks.home.p2p.fec=true"]);

        let key_init = Args::try_parse_from(["gbox", "key", "init"]).unwrap();
        assert!(matches!(
            key_init.command,
            Some(Command::Key {
                action: KeyCommand::Init
            })
        ));

        let join = Args::try_parse_from(["gbox", "net", "join", "gbox://join?v=2&p=abc"]).unwrap();
        assert!(matches!(
            join.command,
            Some(Command::Net {
                action: NetCommand::Join { .. }
            })
        ));

        let grant = Args::try_parse_from([
            "gbox",
            "net",
            "grant",
            "home",
            "deadbeef",
            "l3_mesh,remote_dns",
        ])
        .unwrap();
        assert!(matches!(
            grant.command,
            Some(Command::Net {
                action: NetCommand::Grant { .. }
            })
        ));

        let target = Args::try_parse_from(["gbox", "-t", "100.64.0.2", "config", "show"]).unwrap();
        assert_eq!(target.target.as_deref(), Some("100.64.0.2"));
    }

    #[test]
    fn net_grant_and_revoke_do_not_collide_with_global_target_flag() {
        let grant =
            Args::try_parse_from(["gbox", "net", "grant", "neta", "pub_abc_123", "l3_mesh"])
                .unwrap();
        assert!(
            grant.target.is_none(),
            "global -t/--target must stay None when parsing net grant"
        );
        match grant.command {
            Some(Command::Net {
                action:
                    NetCommand::Grant {
                        name,
                        node_pub,
                        caps,
                    },
            }) => {
                assert_eq!(name, "neta");
                assert_eq!(node_pub, "pub_abc_123");
                assert_eq!(caps, "l3_mesh");
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let revoke =
            Args::try_parse_from(["gbox", "net", "revoke", "neta", "pub_abc_123"]).unwrap();
        assert!(
            revoke.target.is_none(),
            "global -t/--target must stay None when parsing net revoke"
        );
        match revoke.command {
            Some(Command::Net {
                action:
                    NetCommand::Revoke {
                        name,
                        node_pub,
                        reason,
                    },
            }) => {
                assert_eq!(name, "neta");
                assert_eq!(node_pub, "pub_abc_123");
                assert!(reason.is_none());
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }
    }

    #[test]
    fn rejects_legacy_flat_flags_and_join_extra_flags() {
        for bad in [
            vec!["gbox", "-n", "home"],
            vec!["gbox", "--network-name", "home"],
            vec!["gbox", "--network-code", "home"],
            vec!["gbox", "--invite", "gbox://join?v=2&p=abc"],
            vec!["gbox", "--tunnel-addr", "0.0.0.0:29873"],
            vec!["gbox", "--dns-listen", "127.0.0.1:53530"],
            vec!["gbox", "--conf-example"],
            vec!["gbox", "create", "--name", "home"],
            vec!["gbox", "join", "gbox://join?v=2&p=abc"],
            vec![
                "gbox",
                "net",
                "join",
                "gbox://join?v=2&p=abc",
                "--ip",
                "100.64.0.2",
            ],
            vec![
                "gbox",
                "net",
                "join",
                "gbox://join?v=2&p=abc",
                "--save-only",
            ],
        ] {
            assert!(
                Args::try_parse_from(&bad).is_err(),
                "must reject legacy CLI syntax: {bad:?}"
            );
        }
    }

    #[test]
    fn parses_stage3_two_level_subcommands_without_target_collision() {
        type CliCase<'a> = (&'a [&'a str], fn(&Args));
        let cases: Vec<CliCase<'_>> = vec![
            (&["gbox", "node", "list"], |a| {
                assert!(matches!(
                    a.command,
                    Some(Command::Node {
                        action: NodeCommand::List
                    })
                ));
            }),
            (
                &[
                    "gbox",
                    "node",
                    "add",
                    "hk1",
                    "ss://2022-blake3-aes-128-gcm:abc@1.2.3.4:443#hk1",
                ],
                |a| {
                    assert!(matches!(
                        a.command,
                        Some(Command::Node {
                            action: NodeCommand::Add { .. }
                        })
                    ));
                },
            ),
            (&["gbox", "group", "select", "PROXY", "hk1"], |a| {
                assert!(matches!(
                    a.command,
                    Some(Command::Group {
                        action: GroupCommand::Select { .. }
                    })
                ));
            }),
            (
                &["gbox", "sub", "add", "airport", "https://example.com/sub"],
                |a| {
                    assert!(matches!(
                        a.command,
                        Some(Command::Sub {
                            action: SubCommand::Add { .. }
                        })
                    ));
                },
            ),
            (&["gbox", "rule", "test", "example.com", "443"], |a| {
                assert!(a.target.is_none());
                match &a.command {
                    Some(Command::Rule {
                        profile,
                        action:
                            RuleCommand::Test {
                                host_or_ip,
                                port,
                                uid,
                            },
                    }) => {
                        assert!(profile.is_none());
                        assert_eq!(host_or_ip, "example.com");
                        assert_eq!(*port, 443);
                        assert!(uid.is_none());
                    }
                    other => panic!("unexpected command: {other:?}"),
                }
            }),
            (&["gbox", "rule", "--profile", "direct", "list"], |a| {
                assert!(a.target.is_none());
                match &a.command {
                    Some(Command::Rule {
                        profile,
                        action: RuleCommand::List,
                    }) => {
                        assert_eq!(profile.as_deref(), Some("direct"));
                    }
                    other => panic!("unexpected command: {other:?}"),
                }
            }),
            (
                &[
                    "gbox",
                    "rule",
                    "--profile",
                    "direct",
                    "test",
                    "example.com",
                    "--uid",
                    "1000",
                ],
                |a| {
                    assert!(a.target.is_none());
                    match &a.command {
                        Some(Command::Rule {
                            profile,
                            action:
                                RuleCommand::Test {
                                    host_or_ip,
                                    port,
                                    uid,
                                },
                        }) => {
                            assert_eq!(profile.as_deref(), Some("direct"));
                            assert_eq!(host_or_ip, "example.com");
                            assert_eq!(*port, 443);
                            assert_eq!(*uid, Some(1000));
                        }
                        other => panic!("unexpected command: {other:?}"),
                    }
                },
            ),
            (&["gbox", "dns", "resolve", "example.com", "HTTPS"], |a| {
                assert!(matches!(
                    a.command,
                    Some(Command::Dns {
                        action: DnsCommand::Resolve { .. }
                    })
                ));
            }),
            (&["gbox", "profile", "use", "global"], |a| {
                assert!(matches!(
                    a.command,
                    Some(Command::Profile {
                        action: ProfileCommand::Use { .. }
                    })
                ));
            }),
            (
                &["gbox", "profile", "add", "work", "--template", "blank"],
                |a| match &a.command {
                    Some(Command::Profile {
                        action: ProfileCommand::Add { name, template },
                    }) => {
                        assert_eq!(name, "work");
                        assert_eq!(*template, ProfileTemplate::Blank);
                    }
                    other => panic!("unexpected command: {other:?}"),
                },
            ),
            (&["gbox", "profile", "remove", "direct"], |a| {
                assert!(matches!(
                    a.command,
                    Some(Command::Profile {
                        action: ProfileCommand::Remove { .. }
                    })
                ));
            }),
            (&["gbox", "profile", "reset"], |a| {
                assert!(matches!(
                    a.command,
                    Some(Command::Profile {
                        action: ProfileCommand::Reset
                    })
                ));
            }),
        ];

        for (argv, verify) in cases {
            let parsed = Args::try_parse_from(argv).expect("stage 3 subcommand should parse");
            verify(&parsed);
        }
    }

    #[test]
    fn parses_stage4_control_and_daemon_commands_with_remote_target() {
        let push = Args::try_parse_from([
            "gbox",
            "-t",
            "k2p-home.home.vnt",
            "config",
            "push",
            "/tmp/new.toml",
            "--json",
        ])
        .unwrap();
        assert_eq!(push.target.as_deref(), Some("k2p-home.home.vnt"));
        assert!(push.json);
        assert!(matches!(
            push.command,
            Some(Command::Config {
                action: ConfigCommand::Push { .. }
            })
        ));

        let confirm =
            Args::try_parse_from(["gbox", "-t", "100.64.10.2", "config", "confirm"]).unwrap();
        assert_eq!(confirm.target.as_deref(), Some("100.64.10.2"));
        assert!(matches!(
            confirm.command,
            Some(Command::Config {
                action: ConfigCommand::Confirm
            })
        ));

        let rb = Args::try_parse_from(["gbox", "config", "rollback"]).unwrap();
        assert!(rb.target.is_none());
        assert!(matches!(
            rb.command,
            Some(Command::Config {
                action: ConfigCommand::Rollback
            })
        ));

        for (argv, check) in [
            (&["gbox", "net", "list"][..], true),
            (&["gbox", "-t", "router", "net", "up", "home"][..], false),
            (&["gbox", "-t", "router", "net", "down", "home"][..], false),
            (&["gbox", "-t", "router", "net", "peers", "home"][..], false),
            (&["gbox", "daemon", "status"][..], true),
            (&["gbox", "daemon", "conn", "20"][..], true),
            (&["gbox", "-t", "router", "daemon", "log", "100"][..], false),
            (&["gbox", "rule", "list"][..], true),
            (&["gbox", "dns", "flush"][..], true),
        ] {
            let parsed = Args::try_parse_from(argv).expect("stage 4 subcommand should parse");
            assert_eq!(parsed.target.is_none(), check);
        }
    }
}
