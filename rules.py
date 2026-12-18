"""统一分流规则模型：TUN 的唯一规则源。

设计要点：
- 2026-12-14 PAC 下线，分流只剩 TUN 一条路；原 pac.template.js 的两张域名表
  （forceProxy 强制代理 / domestic 国内直连）已内嵌为本模块的常量；
- 域名表管不到「按 IP 直连、不带域名」的流量，另加一张手写的国内网段表
  （CN_DIRECT_CIDRS）覆盖 QQ/微信这类客户端；
- 用户自定义规则另存 config.json 的 tun.rules。

规则语义（与sing-box route规则一致，避免转换时改意思）：
- 同一条规则里多个字段之间是「且」（AND）；字段内部多个值是「或」（OR）；
- 规则按优先级分层，同层内按书写顺序，先命中先生效；
- 都不命中走default_policy。

优先级分层：
    exclude（强制排除，代码内置，用户不可覆盖）
  > user（用户在tun.rules里写的，按顺序）
  > builtin（从PAC拆出来的国内直连 / 强制代理表）
  > default_policy（默认策略）

只依赖标准库。所有函数都是纯函数，便于单测。
"""
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path

# ---------------------------------------------------------------- 内置域名表
#
# 原 `pac.template.js` 里的两张表（2026-12-14 PAC 下线时迁到这里）。
# 顺序与内容原样保留：改这里等于改分流，改完要重跑 tests/test_rules.py。

# 强制走代理（Google 系等，境外且必须代理才通）

FORCE_PROXY_SUFFIXES = (
    # PAC forceProxy 14 条
    "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "youtube.com", "ytimg.com", "ggpht.com", "twitter.com",
    "x.com", "t.co", "twimg.com", "telegram.org", "t.me", "githubusercontent.com",
)

# 国内直连（父域回退，子域自动覆盖）

DOMESTIC_SUFFIXES = (
    # PAC domestic 去重后 327 条
    "cn", "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "mil.cn",
    "qq.com", "weixin.qq.com", "wechat.com", "163.com", "126.com", "yeah.net", "188.com", "sina.com",
    "sohu.com", "baidu.com", "bilibili.com", "biligame.com", "zhihu.com", "bilivideo.com", "bilivideo.cn", "hdslb.com",
    "biliapi.net", "biliapi.com", "bstarstatic.com", "douyin.com", "ixigua.com", "kuaishou.com", "xiaohongshu.com", "weibo.com",
    "youku.com", "iqiyi.com", "le.com", "alipay.com", "alibaba.com", "aliyun.com", "aliyuncs.com", "1688.com",
    "taobao.com", "tmall.com", "jd.com", "pddpic.com", "pinduoduo.com", "meituan.com", "dianping.com", "ctrip.com",
    "qunar.com", "fliggy.com", "xiaomi.com", "mi.com", "huawei.com", "huaweicloud.com", "honor.com", "oppo.com",
    "vivo.com", "meizu.com", "bytedance.com", "doubao.com", "dingtalk.com", "feishu.cn", "csdn.net", "jianshu.com",
    "toutiao.com", "gitee.com", "coding.net", "oschina.net", "58.com", "ganji.com", "autohome.com", "bitauto.com",
    "dongchedi.com", "amap.com", "eastmoney.com", "hexun.com", "xueqiu.com", "tianyancha.com", "qcc.com", "360.com",
    "so.com", "sogou.com", "4399.com", "7k7k.com", "5173.com", "douyu.com", "huya.com", "yy.com",
    "ke.com", "lianjia.com", "anjuke.com", "fang.com", "sf-express.com", "zto.com", "unionpay.com", "95516.com",
    "10010.com", "10086.cn", "189.cn", "kingsoft.com", "wps.cn", "deepseek.com", "moonshot.cn", "kimi.com",
    "zhipuai.cn", "bigmodel.cn", "chatglm.cn", "tongyi.aliyun.com", "wenxin.baidu.com", "cnki.net", "wanfangdata.com.cn", "cqvip.com",
    "chaoxing.com", "zhihuishu.com", "icourse163.org", "thepaper.cn", "jiemian.com", "yicai.com", "caixin.com", "stcn.com",
    "bdstatic.com", "baidustatic.com", "qhimg.com", "qhres.com", "qhstat.com", "alicdn.com", "tbcdn.cn", "tbcache.com",
    "qlogo.cn", "qpic.cn", "gtimg.com", "gtimg.cn", "sinaimg.cn", "sinajs.cn", "pstatp.com", "bytecdn.com",
    "workbuddy.ai", "workbuddy.cn", "codebuddy.cn", "codebuddy.ai", "copilot.tencent.com", "tencent.com", "myhuaweicloud.com", "sina.com.cn",
    "sina.cn", "ifeng.com", "people.com.cn", "xinhuanet.com", "news.cn", "chinanews.com", "cctv.com", "cnr.cn",
    "gmw.cn", "ce.cn", "10jqka.com.cn", "cls.cn", "wallstreetcn.com", "36kr.com", "huxiu.com", "tmtpost.com",
    "ithome.com", "cnbeta.com", "mydrivers.com", "pconline.com.cn", "zol.com.cn", "yesky.com", "chinadaily.com.cn", "huanqiu.com",
    "mgtv.com", "tudou.com", "acfun.cn", "zhanqi.tv", "migu.cn", "wasu.cn", "music.163.com", "y.qq.com",
    "kugou.com", "kuwo.cn", "xiami.com", "qingting.fm", "ximalaya.com", "lizhi.fm", "suning.com", "vip.com",
    "dangdang.com", "yhd.com", "gome.com.cn", "kaola.com", "ele.me", "douban.com", "maoyan.com", "taopiaopiao.com",
    "ly.com", "tuniu.com", "didiglobal.com", "didichuxing.com", "zhuanzhuan.com", "zhaopin.com", "51job.com", "zhipin.com",
    "lagou.com", "nowcoder.com", "soufun.com", "autohome.com.cn", "yiche.com", "pcauto.com.cn", "meituan.net", "dianping.net",
    "hupu.com", "178.com", "tianya.cn", "cnblogs.com", "segmentfault.com", "51cto.com", "chinaunix.net", "iteye.com",
    "tenpay.com", "cmbchina.com", "icbc.com.cn", "ccb.com", "abchina.com", "boc.cn", "bankofchina.com", "psbc.com",
    "spdb.com.cn", "cib.com.cn", "citicbank.com", "cebbank.com", "pingan.com", "pa18.com", "jrj.com.cn", "chinaunicom.com.cn",
    "chinatelecom.com.cn", "chinamobile.com", "chinatax.gov.cn", "mps.gov.cn", "customs.gov.cn", "stats.gov.cn", "moe.gov.cn", "most.gov.cn",
    "nsfc.gov.cn", "xuetangx.com", "baidumap.com", "moji.com", "qcloud.com", "tencentcloud.com", "volcengine.com", "baidubce.com",
    "jdcloud.com", "ucloud.cn", "qiniu.com", "upyun.com", "myqcloud.com", "weiyun.com", "lanzou.com", "lanzoui.com",
    "lanzoux.com", "aliyundrive.com", "jianguoyun.com", "123pan.com", "baichuan-ai.com", "minimax.chat", "sensetime.com", "iflytek.com",
    "netease.com", "mihoyo.com", "yuanshen.com", "17173.com", "gamersky.com", "3dmgame.com", "ali213.net", "perfectworld.com",
    "changyou.com", "sdo.com", "xunlei.com", "onlinedown.net", "crsky.com", "pcsoft.com.cn", "xiazaiba.com", "duba.net",
    "360.cn", "quark.cn", "uc.cn", "ucweb.com", "haosou.com", "sm.cn", "yto.net.cn", "yundaex.com",
    "sto.cn", "ems.com.cn", "deppon.com", "126.net", "zhimg.com", "doubanio.com", "weixinbridge.com", "wxs.qq.com",
    "360safe.com", "qihoo.com", "snssdk.com", "douyinpic.com", "douyinvod.com", "qidian.com", "jjwxc.net", "zongheng.com",
    "17k.com", "hongxiu.com", "ciweimao.com", "u17.com", "dmzj.com", "manhuagui.com", "chiphell.com", "kdslife.com",
    "weather.com.cn", "dongqiudi.com", "dxy.cn", "haodf.com", "chunyuyisheng.com", "qixin.com", "pkulaw.com", "damai.cn",
    "228.com.cn", "babytree.com", "mama.cn", "jia.com", "to8to.com", "kongfz.com", "meilishuo.com",
)

# ---------------------------------------------------------------- 内置 IP 直连表
#
# 域名表管不到「用 IP 直连、不带 SNI/Host」的流量（QQ、微信通道、游戏等）：
# sing-box 自 1.12 起移除了 geoip/geosite（见 docs/AUDIT-TUN.md 第六节），
# 所以这里手写主要国内网段。2026-12-14 按 kernel.log 实测到的腾讯段整理：
# QQ 的 8080/14000 连接全落在这几段里，之前因落兜底被送进代理而反复断线。
# 这只是「主要网段」，不是全量 geoip；新增服务商要人工补。
CN_DIRECT_CIDRS = (
    "43.137.0.0/16",      # 腾讯（实测 43.137.59.174:14000）
    "49.7.0.0/16",        # 腾讯（实测 49.7.253.177:8080）
    "123.125.0.0/16",     # 腾讯（实测 123.125.0.195:8080）
    "117.62.0.0/16",      # 腾讯（实测 117.62.240.80:14000）
    "157.148.0.0/16",     # 腾讯（实测 157.148.49.163:14000）
    "153.3.0.0/16",       # 腾讯（实测 153.3.46.25:443）
    "60.29.0.0/16",       # 腾讯（实测 60.29.238.126:443）
    "119.147.0.0/16",     # 腾讯
    "121.51.0.0/16",      # 腾讯
    "183.3.0.0/16",       # 腾讯
    "203.205.0.0/16",     # 腾讯
    "182.50.0.0/16",      # 腾讯（实测 182.50.8.188:8080）
    "240e::/20",          # 中国电信 IPv6（实测 240e:97c:2f:5::f:14000）
    "2402:4e00::/32",     # 腾讯 IPv6（实测 2402:4e00:1900:1005::/64）
)

ACTIONS = ("direct", "proxy", "block")
TIERS = ("exclude", "user", "builtin")
TIER_ORDER = {"exclude": 0, "user": 1, "builtin": 2}
NETWORKS = ("tcp", "udp")

# 每个字段的取值类型：list表示可多值（OR），str表示单值
FIELDS = {
    "domain": list,          # 精确域名
    "domain_suffix": list,   # 域名后缀，如 .cn
    "domain_keyword": list,  # 域名关键词
    "ip_cidr": list,         # IP或CIDR网段
    "port": list,            # 端口（整数）
    "port_range": list,      # 端口区间 "1000:2000"
    "network": list,         # tcp或udp
    "process_name": list,    # 进程名（如steam.exe）
    "process_path": list,    # 进程完整路径
}
META_FIELDS = ("id", "enabled", "tier", "action", "note")


class RuleError(ValueError):
    """规则不合法。错误信息直接给人看，不吞细节。"""


def _as_list(v):
    if v is None:
        return []
    if isinstance(v, (list, tuple)):
        return [x for x in v if x not in (None, "")]
    if v == "":
        return []
    return [v]


def _domain_ok(d):
    s = str(d).strip().lower()
    if not s or s.startswith(".") or " " in s:
        return False
    if not re.fullmatch(r"[0-9a-z\u0080-\uffff.*_-]+", s):
        return False
    return "." in s or s.startswith("*") or _is_lan_name(s)


def _is_lan_name(s):
    """单标签主机名（localhost之类），允许出现。"""
    return re.fullmatch(r"[0-9a-z_-]+", s) is not None


def _suffix_ok(s):
    s = str(s).strip().lower()
    return bool(re.fullmatch(r"\.?[0-9a-z\u0080-\uffff.*_-]+", s))


def _cidr_ok(s):
    try:
        ipaddress.ip_network(str(s).strip(), strict=False)
        return True
    except ValueError:
        return False


def _port_ok(v):
    try:
        n = int(v)
    except (TypeError, ValueError):
        return False
    return 1 <= n <= 65535


def _port_range_ok(v):
    s = str(v).strip()
    m = re.fullmatch(r"(\d{1,5})\s*[:-]\s*(\d{1,5})", s)
    if not m:
        return False
    a, b = int(m.group(1)), int(m.group(2))
    return 1 <= a <= b <= 65535


def normalize_rule(rule, tier="user", index=0):
    """把一条规则洗成规范形状，字段不合法就抛RuleError（不静默丢弃）。

    非法即报错是刻意的：静默丢掉一条规则等于悄悄改了用户的分流结果。
    """
    if not isinstance(rule, dict):
        raise RuleError(f"第 {index + 1} 条规则不是对象")
    action = str(rule.get("action") or "").strip().lower()
    if action not in ACTIONS:
        raise RuleError(f"第 {index + 1} 条规则action必须是 {'/'.join(ACTIONS)}，实际 {action or '(空)'}")
    if "enabled" in rule:
        enabled = rule.get("enabled")
        if type(enabled) is not bool:
            raise RuleError(
                f"第 {index + 1} 条规则enabled必须是布尔值 true/false（实际 {type(enabled).__name__}）")
    else:
        enabled = True
    out = {
        "id": str(rule.get("id") or f"{tier}-{index + 1}"),
        "enabled": enabled,
        "tier": tier,
        "action": action,
        "note": str(rule.get("note") or ""),
    }
    empty = True
    for field, kind in FIELDS.items():
        vals = _as_list(rule.get(field))
        clean = []
        for v in vals:
            if field in ("domain",):
                if not _domain_ok(v):
                    raise RuleError(f"第 {index + 1} 条规则domain不合法：{v}")
                clean.append(str(v).strip().lower())
            elif field == "domain_suffix":
                if not _suffix_ok(v):
                    raise RuleError(f"第 {index + 1} 条规则domain_suffix不合法：{v}")
                s = str(v).strip().lower()
                clean.append(s if s.startswith(".") else "." + s)
            elif field == "domain_keyword":
                s = str(v).strip().lower()
                if not s:
                    continue
                clean.append(s)
            elif field == "ip_cidr":
                if not _cidr_ok(v):
                    raise RuleError(f"第 {index + 1} 条规则ip_cidr不合法：{v}")
                clean.append(str(ipaddress.ip_network(str(v).strip(), strict=False)))
            elif field == "port":
                if not _port_ok(v):
                    raise RuleError(f"第 {index + 1} 条规则port不合法：{v}")
                clean.append(int(v))
            elif field == "port_range":
                if not _port_range_ok(v):
                    raise RuleError(f"第 {index + 1} 条规则port_range不合法：{v}")
                clean.append(re.sub(r"\s*[:-]\s*", ":", str(v).strip()))
            elif field == "network":
                s = str(v).strip().lower()
                if s not in NETWORKS:
                    raise RuleError(f"第 {index + 1} 条规则network只能是tcp/udp，实际 {s}")
                if s not in clean:
                    clean.append(s)
            elif field in ("process_name", "process_path"):
                s = str(v).strip()
                if not s:
                    continue
                clean.append(s)
        if clean:
            empty = False
        out[field] = clean
    if empty:
        raise RuleError(f"第 {index + 1} 条规则没有任何匹配条件（至少要填域名 / IP / 端口 / 进程之一）")
    return out


def normalize_rules(rules, tier="user"):
    """按顺序规范化一批规则；返回 (规则列表, 警告列表)。"""
    out, warns = [], []
    for i, r in enumerate(_as_list(rules)):
        try:
            out.append(normalize_rule(r, tier=tier, index=i))
        except RuleError as e:
            warns.append(str(e))
    return out, warns


def sort_rules(rules):
    """按分层稳定排序：exclude -> user -> builtin，同层保持原顺序。"""
    return sorted(rules, key=lambda r: TIER_ORDER.get(r.get("tier", "user"), 1))


# ------------------------------------------------------------------ 内置规则

# 强制排除：任何情况下都不进TUN、也不经代理内核（回环；链路本地；组播；局域网）。
EXCLUDE_CIDRS = [
    "127.0.0.0/8", "::1/128",
    "169.254.0.0/16", "fe80::/10",
    "224.0.0.0/4", "ff00::/8",
    "255.255.255.255/32",
]


def builtin_exclude_rules(outlet_procs=(), exclude_private=True):
    """代码内置的强制排除层。outlet_procs是当前出口内核的进程名列表。

    为什么要把出口内核自己排除掉：TUN接管全部流量后，出口内核连远端节点的那条
    TCP与UDP流量如果被再送进TUN，就形成「代理 → TUN → 代理」路由循环，表现为瞬间
    断网。按进程直连（direct出站 + auto_detect_interface绑定物理网卡）是最直接
    的切断方式。
    """
    rules = [{
        "id": "exclude-loopback", "enabled": True, "tier": "exclude",
        "action": "direct", "ip_cidr": list(EXCLUDE_CIDRS),
        "note": "回环 / 链路本地 / 组播：一律直连，不进TUN",
    }]
    if exclude_private:
        rules.append({
            "id": "exclude-private", "enabled": True, "tier": "exclude",
            "action": "direct", "ip_cidr": ["10.0.0.0/8", "172.16.0.0/12",
                                            "192.168.0.0/16", "100.64.0.0/10",
                                            "fc00::/7"],
            "note": "私有网段（含运营商级NAT）：局域网与内网服务继续可达",
        })
    procs = [p for p in _as_list(outlet_procs) if p]
    if procs:
        rules.append({
            "id": "exclude-outlet", "enabled": True, "tier": "exclude",
            "action": "direct", "process_name": procs,
            "note": "出口内核自身：绕过TUN，避免路由循环",
        })
    return [normalize_rule(r, tier="exclude", index=i) for i, r in enumerate(rules)]


def builtin_domain_rules():
    """内置域名层：强制代理表 + 国内直连表。

    语义（与原来 PAC 的匹配方式一致，必须写明差异，不能假装完全一致）：
    - 原来的 domestic 表是「后缀匹配」（代码里做父域回退），这里用 domain_suffix；
    - 原来的 forceProxy 表同样按后缀回退，这里也用 domain_suffix；
    - PAC 只有 DIRECT / PROXY 两种动作，没有 BLOCK，因此内置层不会产生 block。
    """
    suffix = lambda xs: ["." + d for d in xs if d]  # noqa: E731
    rules = []
    if FORCE_PROXY_SUFFIXES:
        rules.append({"id": "builtin-proxy-domains", "action": "proxy",
                      "domain_suffix": suffix(FORCE_PROXY_SUFFIXES),
                      "note": f"强制走代理的域名（{len(FORCE_PROXY_SUFFIXES)} 个，原 PAC forceProxy）"})
    if DOMESTIC_SUFFIXES:
        rules.append({"id": "builtin-direct-domains", "action": "direct",
                      "domain_suffix": suffix(DOMESTIC_SUFFIXES),
                      "note": f"国内直连域名（{len(DOMESTIC_SUFFIXES)} 个，原 PAC domestic）"})
    return [normalize_rule(r, tier="builtin", index=i) for i, r in enumerate(rules)]


def builtin_cn_ip_rules():
    """内置网段层：国内主要网段直连。

    域名规则管不到「按 IP 直连、不带 SNI/Host」的客户端（QQ、微信通道、游戏）。
    这类流量以前落兜底被送进代理，表现是连接反复超时。sing-box 1.12 起没有
    geoip，只能手写网段；表在 CN_DIRECT_CIDRS，按实测观测整理。
    """
    if not CN_DIRECT_CIDRS:
        return []
    rule = {"id": "builtin-direct-cn-ip", "action": "direct",
            "ip_cidr": list(CN_DIRECT_CIDRS),
            "note": f"国内主要网段直连（{len(CN_DIRECT_CIDRS)} 段，手工维护，非全量 geoip）"}
    return [normalize_rule(rule, tier="builtin", index=0)]


def builtin_rules():
    """全部内置规则：域名层在前，网段层在后。"""
    return builtin_domain_rules() + builtin_cn_ip_rules()


# ------------------------------------------------------------------ 匹配（用于解释与测试）

def _host_matches_suffix(host, suffix):
    h = host.lower().rstrip(".")
    s = suffix.lower()
    if s.startswith("."):
        return h == s[1:] or h.endswith(s)
    return h == s or h.endswith("." + s)


def rule_matches(rule, conn):
    """单条规则是否命中一个连接。

    conn形如 {"domain": "a.b.cn", "ip": "1.2.3.4", "port": 443,
               "network": "tcp", "process_name": "chrome.exe", "process_path": "..."}
    规则内多个字段同时命中才算命中（AND），与sing-box语义一致。
    """
    host = str(conn.get("domain") or "").strip().lower()
    ip = str(conn.get("ip") or "").strip()
    hit_any_field = False
    for field in ("domain", "domain_suffix", "domain_keyword"):
        vals = rule.get(field) or []
        if not vals:
            continue
        if not host:
            return False
        if field == "domain" and host not in [v.lower() for v in vals]:
            return False
        if field == "domain_suffix" and not any(_host_matches_suffix(host, v) for v in vals):
            return False
        if field == "domain_keyword" and not any(v.lower() in host for v in vals):
            return False
        hit_any_field = True
    if rule.get("ip_cidr"):
        if not ip:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        nets = [ipaddress.ip_network(n, strict=False) for n in rule["ip_cidr"]]
        if addr.version == 6 and not any(n.version == 6 for n in nets):
            return False
        if not any(addr.version == n.version and addr in n for n in nets):
            return False
        hit_any_field = True
    if rule.get("port"):
        if conn.get("port") is None or int(conn["port"]) not in rule["port"]:
            return False
        hit_any_field = True
    if rule.get("port_range"):
        port = conn.get("port")
        if port is None:
            return False
        ok = False
        for rng in rule["port_range"]:
            a, b = rng.replace("-", ":").split(":")
            if int(a) <= int(port) <= int(b):
                ok = True
                break
        if not ok:
            return False
        hit_any_field = True
    if rule.get("network"):
        if str(conn.get("network") or "tcp").lower() not in rule["network"]:
            return False
        hit_any_field = True
    if rule.get("process_name"):
        name = str(conn.get("process_name") or "")
        if not name or name.lower() not in [v.lower() for v in rule["process_name"]]:
            return False
        hit_any_field = True
    if rule.get("process_path"):
        path = str(conn.get("process_path") or "").lower()
        if not path or path not in [v.lower() for v in rule["process_path"]]:
            return False
        hit_any_field = True
    return hit_any_field


def match(rules, conn, default_policy="proxy"):
    """按优先级给出最终动作，返回 {"action":..., "rule_id":..., "tier":...}。"""
    for r in sort_rules([x for x in rules if x.get("enabled", True)]):
        if rule_matches(r, conn):
            return {"action": r["action"], "rule_id": r.get("id", ""),
                    "tier": r.get("tier", "user")}
    action = default_policy if default_policy in ACTIONS else "proxy"
    return {"action": action, "rule_id": "", "tier": "default"}


# ------------------------------------------------------------------ 汇总

def _strict_tun_bool(tun_cfg, key, default):
    if key not in tun_cfg:
        return default
    v = tun_cfg.get(key)
    if type(v) is not bool:
        raise RuleError(
            f"tun.{key} 必须是布尔值 true/false（实际 {type(v).__name__}）")
    return v


def build_rule_set(tun_cfg, outlet_procs=()):
    """拼出完整规则集：exclude层 + 用户层 + 内置域名层 + 内置网段层。

    返回 {"rules": [...], "warnings": [...], "default_policy": "proxy"}。
    用户规则不合法只报警告、不中断（否则一个手误就让TUN起不来）；
    tun.use_builtin_rules / tun.exclude_private_networks 必须严格为布尔值。
    """
    if tun_cfg is None:
        tun_cfg = {}
    if not isinstance(tun_cfg, dict):
        raise RuleError("TUN规则配置必须是对象")
    exclude_private = _strict_tun_bool(tun_cfg, "exclude_private_networks", True)
    use_builtin = _strict_tun_bool(tun_cfg, "use_builtin_rules", True)
    # exclude_private_networks=false 时不再强塞私有网段规则（这个开关以前是摆设）
    rules = list(builtin_exclude_rules(
        outlet_procs, exclude_private=exclude_private))
    warns = []
    user_rules, w = normalize_rules(tun_cfg.get("rules") or [], tier="user")
    warns += w
    rules += user_rules
    if use_builtin:
        rules += builtin_rules()
    policy = str(tun_cfg.get("default_policy") or "proxy").lower()
    if policy not in ACTIONS:
        warns.append(f"default_policy={policy} 不合法，按proxy处理")
        policy = "proxy"
    return {"rules": sort_rules(rules), "warnings": warns, "default_policy": policy}


def summarize(rules):
    """给面板看的一行统计。"""
    by_action, by_tier, bare = {}, {}, []
    for r in rules:
        by_action[r["action"]] = by_action.get(r["action"], 0) + 1
        by_tier[r.get("tier", "user")] = by_tier.get(r.get("tier", "user"), 0) + 1
        if r.get("action") == "proxy" and len(r.get("domain_suffix") or []) > 200:
            bare.append(r.get("id", ""))
    return {"total": len(rules), "by_action": by_action, "by_tier": by_tier,
            "bulk": bare}


if __name__ == "__main__":  # 手工自检
    rs = build_rule_set({"use_builtin_rules": True}, outlet_procs=["sing-box.exe"])
    print(json.dumps(summarize(rs["rules"]), ensure_ascii=False, indent=2))
    print("warnings:", rs["warnings"])
    print("内置域名:", len(DOMESTIC_SUFFIXES), "直连 /", len(FORCE_PROXY_SUFFIXES), "代理；内置网段:",
          len(CN_DIRECT_CIDRS))
    for conn in ({"domain": "www.baidu.com", "network": "tcp", "port": 443},
                 {"domain": "www.google.com", "network": "tcp", "port": 443},
                 {"ip": "192.168.1.1", "network": "tcp", "port": 80},
                 {"ip": "8.8.8.8", "network": "udp", "port": 53}):
        print(conn, "->", match(rs["rules"], conn, rs["default_policy"]))
