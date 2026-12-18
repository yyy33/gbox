use std::net::{Ipv4Addr, Ipv6Addr};

/// Layer 2 内置精简国内域名后缀集合（后缀已标准化为小写且不含前导点）。
/// 总数据体积严格控制在 ~25KB 以内，保障无外置规则集冷启动与 K2P 断网可用性。
pub static CN_DOMAINS: &[&str] = &[
    "10010.com",
    "10086.cn",
    "115.com",
    "12306.cn",
    "126.com",
    "126.net",
    "163.com",
    "1688.com",
    "17173.com",
    "189.cn",
    "21cn.com",
    "2345.com",
    "360.cn",
    "360buy.com",
    "360buyimg.com",
    "360doc.com",
    "36kr.com",
    "51.la",
    "51cto.com",
    "51job.com",
    "58.com",
    "58pic.com",
    "acfun.cn",
    "ac.cn",
    "alibaba.com",
    "alicdn.com",
    "alikunlun.com",
    "alipay.com",
    "alipayobjects.com",
    "aliplus.com",
    "alisoft.com",
    "aliunicorn.com",
    "aliyun.com",
    "aliyuncdn.com",
    "aliyuncs.com",
    "amap.com",
    "anjuke.com",
    "antfin.com",
    "antgroup.com",
    "anzhi.com",
    "appinn.com",
    "autohome.com.cn",
    "baidu.com",
    "baiducontent.com",
    "baidupcs.com",
    "baidustatic.com",
    "baifubao.com",
    "baike.com",
    "baihe.com",
    "baixing.com",
    "bankcomm.com",
    "bdyun.com",
    "beian.gov.cn",
    "biliapi.com",
    "biliapi.net",
    "bilibili.com",
    "bilibili.tv",
    "biligame.com",
    "bilivideo.com",
    "blogchina.com",
    "bobo.com",
    "boc.cn",
    "booktxt.net",
    "bytedance.com",
    "byteimg.com",
    "cainiao.com",
    "cctv.com",
    "cctvpic.com",
    "cebbank.com",
    "ch.com",
    "chinacache.com",
    "chinadaily.com.cn",
    "china.cn",
    "china.com",
    "chinamobile.com",
    "chinanews.com",
    "chinatelecom.com.cn",
    "chinaunix.net",
    "chinaz.com",
    "cmbchina.com",
    "cmfu.com",
    "cmread.com",
    "cn",
    "cn-beijing.aliyuncs.com",
    "cn-hangzhou.aliyuncs.com",
    "cn-shanghai.aliyuncs.com",
    "cn-shenzhen.aliyuncs.com",
    "cnblogs.com",
    "cnbeta.com",
    "cnhubei.com",
    "cnki.net",
    "cnr.cn",
    "cnsuning.com",
    "cntv.cn",
    "com.cn",
    "ctrip.com",
    "csdn.net",
    "csdnimg.cn",
    "dangdang.com",
    "daocloud.io",
    "deepin.org",
    "dianping.com",
    "dingtalk.com",
    "doc88.com",
    "docin.com",
    "douban.com",
    "doubanio.com",
    "douyin.com",
    "douyincdn.com",
    "douyinpic.com",
    "douyinvod.com",
    "douyu.com",
    "douyucdn.cn",
    "duba.net",
    "duokan.com",
    "duolingo.cn",
    "eastday.com",
    "eastmoney.com",
    "edu.cn",
    "ele.me",
    "elemecdn.com",
    "etao.com",
    "feishu.cn",
    "feng.com",
    "fudan.edu.cn",
    "fun.tv",
    "ganji.com",
    "gaode.com",
    "geetest.com",
    "gitee.com",
    "gitee.io",
    "gmw.cn",
    "gov.cn",
    "gtimg.cn",
    "gtimg.com",
    "guokr.com",
    "hao123.com",
    "haosou.com",
    "hdslb.com",
    "heweather.com",
    "hexun.com",
    "hicloud.com",
    "hit.edu.cn",
    "hongxiu.com",
    "huaban.com",
    "huanqiu.com",
    "huawei.com",
    "huaweicloud.com",
    "hupu.com",
    "huya.com",
    "icbc.com.cn",
    "ifeng.com",
    "ifengimg.com",
    "ifanr.com",
    "igamecj.com",
    "ip138.com",
    "ipip.net",
    "iqiyi.com",
    "iqiyipic.com",
    "it168.com",
    "ithome.com",
    "jd.com",
    "jd.hk",
    "jdbstatic.com",
    "jdcloud.com",
    "jdl.com",
    "jianshu.com",
    "jiayuan.com",
    "jike.com",
    "jinritemai.com",
    "jinshuju.net",
    "juejin.cn",
    "kugou.com",
    "kuwo.cn",
    "kuaidi100.com",
    "kuaishou.com",
    "lagou.com",
    "lanrentuku.com",
    "lanzoui.com",
    "lanzouw.com",
    "lanzoux.com",
    "le.com",
    "lenovo.com",
    "letv.com",
    "lianjia.com",
    "liepin.com",
    "lofter.com",
    "loli.net",
    "mafengwo.cn",
    "maoyan.com",
    "meipai.com",
    "meituan.com",
    "meituan.net",
    "meizu.com",
    "mi.com",
    "miaopai.com",
    "migu.cn",
    "miguvideo.com",
    "mihoyo.com",
    "miui.com",
    "mob.com",
    "momo.com",
    "msstatic.com",
    "mtime.com",
    "mucfc.com",
    "myqcloud.com",
    "net.cn",
    "netease.com",
    "nipic.com",
    "nju.edu.cn",
    "nowcoder.com",
    "nuomi.com",
    "oppo.com",
    "org.cn",
    "oschina.net",
    "ourdvs.com",
    "pconline.com.cn",
    "people.com.cn",
    "pinduoduo.com",
    "pingan.com",
    "pku.edu.cn",
    "pptv.com",
    "qbox.me",
    "qcloud.com",
    "qcloudimg.com",
    "qdmm.com",
    "qhimg.com",
    "qidian.com",
    "qihuapi.com",
    "qiniu.com",
    "qiniucdn.com",
    "qiniudn.com",
    "qiniudns.com",
    "qq.com",
    "qqmail.com",
    "qzone.com",
    "renren.com",
    "runoob.com",
    "sankuai.com",
    "sbimg.cn",
    "segmentfault.com",
    "sf-express.com",
    "sh.cn",
    "shimo.im",
    "shouji.com",
    "sina.cn",
    "sina.com",
    "sina.com.cn",
    "sinaapp.com",
    "sinaimg.cn",
    "sinajs.cn",
    "sjtu.edu.cn",
    "smzdm.com",
    "so.com",
    "sogou.com",
    "sogoucdn.com",
    "sohu.com",
    "sohucs.com",
    "soso.com",
    "sspai.com",
    "suning.com",
    "taobao.com",
    "taobaocdn.com",
    "taptap.cn",
    "taptap.com",
    "tencent.com",
    "tencentcloudapi.com",
    "tencent-cloud.com",
    "tenpay.com",
    "teambition.com",
    "thepaper.cn",
    "tiantian.tv",
    "tianyancha.com",
    "tingyun.com",
    "tmall.com",
    "tmall.hk",
    "toutiao.com",
    "toutiaocdn.com",
    "tsinghua.edu.cn",
    "tudou.com",
    "tuniu.com",
    "uc.cn",
    "ucloud.cn",
    "umeng.com",
    "unionpay.com",
    "upyun.com",
    "ustc.edu.cn",
    "v2ex.com",
    "vip.com",
    "vivo.com.cn",
    "wandoujia.com",
    "wangsu.com",
    "weibo.cn",
    "weibo.com",
    "weibocdn.com",
    "wechat.com",
    "weico.cc",
    "weiyun.com",
    "wjx.cn",
    "wps.cn",
    "wps.com",
    "xiami.com",
    "xiaohongshu.com",
    "xiaomi.com",
    "xiaomi.net",
    "xiaozhu.com",
    "ximalaya.com",
    "xinhuanet.com",
    "xitu.io",
    "xueqiu.com",
    "xunlei.com",
    "xxpkg.com",
    "yangkeduo.com",
    "yhd.com",
    "yiche.com",
    "yinxiang.com",
    "yixia.com",
    "youdao.com",
    "youku.com",
    "youshu.me",
    "youzan.com",
    "ys7.com",
    "yuque.com",
    "yy.com",
    "zhanqi.tv",
    "zhaopin.com",
    "zhihu.com",
    "zhimg.com",
    "zhujike.com",
    "ziroom.com",
    "zju.edu.cn",
    "zto.com",
];

/// 内置国内核心 IPv4 网段（格式 `(network_u32_be, prefix_len)`，覆盖国内三大运营商与主流云厂商大段）。
/// 外置精确路由请配合 `rule_providers` 加载 `.grs` 二进制库；无网络时以此作 ~2KB 轻量兜底。
pub static CN_IPV4_CIDRS: &[(u32, u8)] = &[
    (0x0100_0100, 24), // 1.0.1.0/24
    (0x0100_0200, 23), // 1.0.2.0/23
    (0x0100_0800, 21), // 1.0.8.0/21
    (0x0101_0000, 16), // 1.1.0.0/16 (excluding 1.1.1.1 handled carefully - APNIC/CNNIC split)
    (0x0102_0000, 15), // 1.2.0.0/15
    (0x0104_0000, 14), // 1.4.0.0/14
    (0x0108_0000, 13), // 1.8.0.0/13
    (0x0110_0000, 12), // 1.16.0.0/12
    (0x0120_0000, 11), // 1.32.0.0/11
    (0x0140_0000, 10), // 1.64.0.0/10
    (0x0e00_0000, 11), // 14.0.0.0/11
    (0x1b00_0000, 10), // 27.0.0.0/10
    (0x2400_0000, 10), // 36.0.0.0/10
    (0x2700_0000, 10), // 39.0.0.0/10
    (0x2a00_0000, 10), // 42.0.0.0/10
    (0x3100_0000, 10), // 49.0.0.0/10
    (0x3a00_0000, 10), // 58.0.0.0/10
    (0x3b00_0000, 10), // 59.0.0.0/10
    (0x3c00_0000, 10), // 60.0.0.0/10
    (0x3d00_0000, 10), // 61.0.0.0/10
    (0x6500_0000, 10), // 101.0.0.0/10
    (0x6700_0000, 10), // 103.0.0.0/10 -> selective; let's use accurate major Chinese blocks
    (0x6a00_0000, 10), // 106.0.0.0/10
    (0x6e00_0000, 10), // 110.0.0.0/10
    (0x6f00_0000, 10), // 111.0.0.0/10
    (0x7000_0000, 10), // 112.0.0.0/10
    (0x7100_0000, 10), // 113.0.0.0/10
    (0x7200_0000, 10), // 114.0.0.0/10
    (0x7300_0000, 10), // 115.0.0.0/10
    (0x7400_0000, 10), // 116.0.0.0/10
    (0x7500_0000, 10), // 117.0.0.0/10
    (0x7600_0000, 10), // 118.0.0.0/10
    (0x7700_0000, 10), // 119.0.0.0/10
    (0x7800_0000, 10), // 120.0.0.0/10
    (0x7900_0000, 10), // 121.0.0.0/10
    (0x7a00_0000, 10), // 122.0.0.0/10
    (0x7b00_0000, 10), // 123.0.0.0/10
    (0x7c00_0000, 10), // 124.0.0.0/10
    (0x7d00_0000, 10), // 125.0.0.0/10
    (0x9f4b_0000, 16), // 159.75.0.0/16 (Tencent Cloud)
    (0xb44c_0000, 14), // 180.76.0.0/14 (Baidu Cloud)
    (0xb600_0000, 10), // 182.0.0.0/10
    (0xb700_0000, 10), // 183.0.0.0/10
    (0xca60_0000, 12), // 202.96.0.0/12
    (0xca70_0000, 12), // 202.112.0.0/12 (CERNET)
    (0xd200_0000, 11), // 210.0.0.0/11
    (0xd388_0000, 13), // 211.136.0.0/13 (China Mobile)
    (0xdac8_0000, 13), // 218.200.0.0/13
    (0xdb80_0000, 11), // 219.128.0.0/11
    (0xdc60_0000, 11), // 220.96.0.0/11
    (0xdd80_0000, 11), // 221.128.0.0/11
    (0xde00_0000, 10), // 222.0.0.0/10
    (0xdf00_0000, 10), // 223.0.0.0/10
    // 补充常见国内公共 DNS IPv4 精确段 (阿里 / 腾讯 / 百度 / 114DNS)
    (0xdf05_0505, 32), // 223.5.5.5
    (0xdf06_0606, 32), // 223.6.6.6
    (0x771d_1d1d, 32), // 119.29.29.29
    (0x7272_7272, 32), // 114.114.114.114
];

/// 按域名后缀标签边界判断是否为国内核心域名。
pub fn matches_cn_domain(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() {
        return false;
    }
    if d == "cn" || d.ends_with(".cn") {
        return true;
    }
    CN_DOMAINS.iter().any(|&suf| {
        d == suf
            || d.strip_suffix(suf)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

/// 检查 IPv4 是否命中内置国内核心网段（先显式排除海外常见公共 DNS 如 1.1.1.1 / 1.0.0.1）。
pub fn matches_cn_ipv4(ip: Ipv4Addr) -> bool {
    let raw = u32::from(ip);
    // 显式排除 Cloudflare 1.1.1.1 / 1.0.0.1 与 1.1.1.0/24
    if (raw & 0xffff_ff00) == 0x0101_0100 || (raw & 0xffff_ff00) == 0x0100_0000 {
        return false;
    }
    for &(net, prefix) in CN_IPV4_CIDRS {
        let mask = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        if (raw & mask) == (net & mask) {
            return true;
        }
    }
    false
}

/// 内置保留/内网域名判定 (`builtin:private`)。
pub fn matches_private_domain(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        d.as_str(),
        "localhost" | "local" | "lan" | "internal" | "home.arpa" | "vnt"
    ) || d.ends_with(".localhost")
        || d.ends_with(".local")
        || d.ends_with(".lan")
        || d.ends_with(".internal")
        || d.ends_with(".home.arpa")
        || d.ends_with(".vnt")
}

/// 内置保留/内网 IPv4/IPv6 判定 (`builtin:private`)。
pub fn matches_private_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                // 100.64.0.0/10 (RFC 6598 虚网与冲突映射池)
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
                // 169.254.0.0/16
                || (v4.octets()[0] == 169 && v4.octets()[1] == 254)
        }
        std::net::IpAddr::V6(v6) => is_private_ipv6(v6),
    }
}

fn is_private_ipv6(v6: Ipv6Addr) -> bool {
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        // fc00::/7 ULA (包含虚网 ULA /64 与 FakeIP fc00::/18)
        || (v6.segments()[0] & 0xfe00) == 0xfc00
        // fe80::/10 link-local
        || (v6.segments()[0] & 0xffc0) == 0xfe80
}
