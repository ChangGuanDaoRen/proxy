"""统一分流规则模型：PAC与TUN共用的唯一规则源。

设计要点（与core.py / pac.py的分工）：
- PAC是「浏览器级」分流，字符串里写死国内域名表（pac.template.js）；
- TUN是「系统级」分流，需要结构化规则。
两者若各维护一份域名表必然长期分叉，所以这里把pac.template.js里的两张表
（forceProxy强制走代理 / domestic国内直连）解析成规则对象，作为内置规则；
用户自定义规则另存config.json的tun.rules。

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

TUN_FILE = Path(__file__).resolve().parent / "pac.template.js"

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
    out = {
        "id": str(rule.get("id") or f"{tier}-{index + 1}"),
        "enabled": bool(rule.get("enabled", True)),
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


_JS_OBJECT_RE = r"var\s+%s\s*=\s*\{(.*?)\};"


def _parse_js_map(text, name):
    """从pac.template.js里抠出`var <name> = { ... };`的键（值恒为1）。"""
    m = re.search(_JS_OBJECT_RE % re.escape(name), text, re.S)
    if not m:
        return []
    keys = []
    for km in re.finditer(r'"([^"]+)"\s*:\s*\d', m.group(1)):
        keys.append(km.group(1).strip().lower())
    return keys


def load_pac_domains(path=None):
    """读pac.template.js，返回 (forceProxy列表, domestic列表)。纯读取。"""
    p = Path(path or TUN_FILE)
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return [], []
    return _parse_js_map(text, "forceProxy"), _parse_js_map(text, "domestic")


def builtin_pac_rules(path=None):
    """把PAC的两张表转成规则，保证PAC与TUN用同一份域名清单。

    语义对齐（必须写明差异，不能假装完全一致）：
    - PAC的domestic表是「后缀匹配」（代码里做父域回退），这里用domain_suffix；
    - PAC的forceProxy表同样按后缀回退，这里也用domain_suffix；
    - PAC只有DIRECT / PROXY两种动作，没有BLOCK，因此内置层不会产生block。
    """
    force, domestic = load_pac_domains(path)
    suffix = lambda xs: ["." + d for d in xs if d]  # noqa: E731
    rules = []
    if force:
        rules.append({"id": "builtin-pac-proxy", "action": "proxy",
                      "domain_suffix": suffix(force),
                      "note": f"来自PAC forceProxy（{len(force)} 个域名）"})
    if domestic:
        rules.append({"id": "builtin-pac-direct", "action": "direct",
                      "domain_suffix": suffix(domestic),
                      "note": f"来自PAC domestic（{len(domestic)} 个域名）"})
    return [normalize_rule(r, tier="builtin", index=i) for i, r in enumerate(rules)]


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

def build_rule_set(tun_cfg, outlet_procs=(), pac_path=None):
    """拼出完整规则集：exclude层 + 用户层 + PAC内置层。

    返回 {"rules": [...], "warnings": [...], "default_policy": "proxy"}。
    用户规则不合法只报警告、不中断（否则一个手误就让TUN起不来）。
    """
    tun_cfg = tun_cfg or {}
    # exclude_private_networks=false 时不再强塞私有网段规则（这个开关以前是摆设）
    rules = list(builtin_exclude_rules(
        outlet_procs, exclude_private=bool(tun_cfg.get("exclude_private_networks", True))))
    warns = []
    user_rules, w = normalize_rules(tun_cfg.get("rules") or [], tier="user")
    warns += w
    rules += user_rules
    if tun_cfg.get("use_builtin_rules", True):
        rules += builtin_pac_rules(pac_path)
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
    for conn in ({"domain": "www.baidu.com", "network": "tcp", "port": 443},
                 {"domain": "www.google.com", "network": "tcp", "port": 443},
                 {"ip": "192.168.1.1", "network": "tcp", "port": 80},
                 {"ip": "8.8.8.8", "network": "udp", "port": 53}):
        print(conn, "->", match(rs["rules"], conn, rs["default_policy"]))
