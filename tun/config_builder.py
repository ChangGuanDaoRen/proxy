"""统一规则 -> sing-box TUN配置。纯函数，不启进程、不碰系统设置。

版本约定：本文件按sing-box 1.13的配置格式生成（1.11起inbounds里的
sniff等legacy字段被移除，嗅探改成route规则里的action=sniff），
用`sing-box check -c`可以离线校验，见tun/manager.py的preflight。
"""
from __future__ import annotations

import ipaddress
import json
import re

DEFAULT_ADDRESS = "172.19.0.1/30"
DEFAULT_IFACE = "proxy-tun"
DEFAULT_MTU = 1500
STACKS = ("mixed", "system", "gvisor")

OUTLET_TAG = "outlet"
SOCKS_TAG = "socks-out"
HTTP_TAG = "http-out"
DIRECT_TAG = "direct"
BLOCK_TAG = "block"


class ConfigError(ValueError):
    """配置生成失败：参数不合法或出口端点不可用。"""


def _bare_suffix(v):
    """domain_suffix 出网前剥掉前导点。

    rules.py 内部把后缀规范成带前导点（.google.com）供自己的匹配器用；
    但 sing-box 的 domain_suffix 语义是「以该字符串结尾」，带前导点就只匹配子域名，
    裸域名（github.com 本身）匹配不上——2026-12-15 实测：github.com 因此落直连、超时。
    """
    out = []
    for x in _list(v):
        t = str(x)
        out.append(t[1:] if t.startswith(".") else t)
    return out


def _list(v):
    if v is None:
        return []
    if isinstance(v, (list, tuple)):
        return [x for x in v if x not in (None, "")]
    return [v]


def _bool_field(cfg, key, default):
    """布尔字段：缺失 -> 默认值；存在必须是 JSON bool true/false。

    拒绝字符串 "true"/"false"、0/1、其它数字、null、列表和对象；
    不做 bool(v) 宽松转换，也不把非法值静默替换成默认值。
    """
    if key not in cfg:
        return default
    v = cfg.get(key)
    if type(v) is not bool:
        raise ConfigError(f"tun.{key} 必须是布尔值 true/false（实际 {type(v).__name__}）")
    return v


def _int_field(cfg, key, default):
    """整数字段：缺失/空 -> 默认值；给了就必须是真正整数。

    明确拒绝 bool、数字字符串和浮点数，不做 int(v) 静默转换/截断；
    0 不当作「用默认」，交给范围校验拒绝。
    """
    v = cfg.get(key)
    if v is None or v == "":
        return default
    if isinstance(v, bool) or not isinstance(v, int):
        raise ConfigError(
            f"tun.{key}={v!r} 必须是整数（不能是布尔值、字符串或浮点数）")
    return v


def _tun_defaults(tun_cfg):
    cfg = dict(tun_cfg or {})
    stack = str(cfg.get("stack") or "mixed").lower()
    if stack not in STACKS:
        raise ConfigError(f"tun.stack={stack} 不支持，可选 {'/'.join(STACKS)}")
    addr = str(cfg.get("address") or DEFAULT_ADDRESS).strip()
    try:
        # 用ip_interface而不是ip_network：网卡地址要保留主机位（172.19.0.1/30），
        # 用ip_network会被归一成网络地址（172.19.0.0/30），网卡拿到的地址就是错的。
        iface = ipaddress.ip_interface(addr)
    except ValueError as e:
        raise ConfigError(f"tun.address={addr} 不是合法网段：{e}") from e
    if iface.version != 4:
        raise ConfigError("tun.address必须是IPv4网段（IPv6由tun.ipv6单独开启）")
    if iface.network.prefixlen > 30:
        raise ConfigError("tun.address前缀不能大于 /30（TUN需要至少两个可用地址）")
    tun = {
        "enabled": _bool_field(cfg, "enabled", False),
        "engine": str(cfg.get("engine") or "sing-box"),
        "address": str(iface),
        "interface_name": str(cfg.get("interface_name") or DEFAULT_IFACE),
        "mtu": _int_field(cfg, "mtu", DEFAULT_MTU),
        "stack": stack,
        "auto_route": _bool_field(cfg, "auto_route", True),
        "strict_route": _bool_field(cfg, "strict_route", False),
        "dns_hijack": _bool_field(cfg, "dns_hijack", True),
        "ipv6": _bool_field(cfg, "ipv6", True),
        "exclude_private_networks": _bool_field(cfg, "exclude_private_networks", True),
        "udp": str(cfg.get("udp") or "auto").lower(),
        "dns_local": str(cfg.get("dns_local") or "223.5.5.5"),
        "dns_remote": str(cfg.get("dns_remote") or "8.8.8.8"),
        # 远端 DNS 的传输方式。默认 tls（DoT，853）：实测纯 UDP 走 socks 中继时
        # AAAA 查询会超时（A 正常），而 DoT 经同一个出口 A 与 AAAA 都正常。
        "dns_remote_type": str(cfg.get("dns_remote_type") or "tls").lower(),
        # FakeIP：被代理的域名在 DNS 层返回 198.18.0.0/15 之类的假地址，
        # 应用连假地址时 sing-box 用「真实域名」去匹配规则、并把域名交给出口内核，
        # 由节点侧解析。实测必要性：TUN 若按本地解析出的 IP 拨号，节点连这些 IP
        # 会被断（google SSL EOF），而把域名交给节点就正常。
        "fakeip": _bool_field(cfg, "fakeip", True),
        "fakeip_v4": str(cfg.get("fakeip_v4") or "198.18.0.0/15"),
        "fakeip_v6": str(cfg.get("fakeip_v6") or "2001:2::/48"),
        "api_port": _int_field(cfg, "api_port", 9091),
        "default_policy": str(cfg.get("default_policy") or "proxy").lower(),
        "use_builtin_rules": _bool_field(cfg, "use_builtin_rules", True),
        "recover_on_start": _bool_field(cfg, "recover_on_start", True),
    }
    if not (1 <= tun["api_port"] <= 65535):
        raise ConfigError("tun.api_port必须在1-65535")
    if not (576 <= tun["mtu"] <= 9000):
        raise ConfigError("tun.mtu必须在576-9000")
    return tun


def normalize_outlet(outlet):
    """出口端点: {"type": "socks"|"http", "host": "127.0.0.1", "port": 17890}。

    只接受回环地址：TUN的PROXY出口必须是本机端口，否则等于把流量交给
    一个未必存在的远端，出错时无从解释。
    """
    if not isinstance(outlet, dict):
        raise ConfigError("缺少出口端点（需要当前出口内核的本地入站）")
    kind = str(outlet.get("type") or "").lower()
    if kind not in ("socks", "http"):
        raise ConfigError(f"出口类型 {kind or '(空)'} 不支持：TUN只能接socks5或http本地入站")
    host = str(outlet.get("host") or "127.0.0.1").strip()
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ConfigError(f"出口地址 {host} 不是回环地址")
    raw_port = outlet.get("port")
    if (isinstance(raw_port, bool) or not isinstance(raw_port, int)
            or not (1 <= raw_port <= 65535)):
        raise ConfigError("出口端口必须是1-65535的整数（不能是布尔值或字符串）")
    port = raw_port
    return {"type": kind, "host": "127.0.0.1", "port": port}


def validate(tun_cfg):
    """校验tun段并补齐默认值（不写盘）。不合法抛ConfigError，信息直接给人看。"""
    raw = tun_cfg if isinstance(tun_cfg, dict) else {}
    raw_api = raw.get("api_port")
    if raw_api not in (None, ""):
        if (isinstance(raw_api, bool) or not isinstance(raw_api, int)
                or not (1 <= raw_api <= 65535)):
            raise ConfigError("tun.api_port 必须是1-65535的整数（不能是布尔值或字符串）")
    tun = _tun_defaults(tun_cfg)
    if tun["udp"] not in ("auto", "block"):
        raise ConfigError(f"tun.udp只能是auto或block，实际 {tun['udp']}")
    if not (1 <= tun["api_port"] <= 65535):
        raise ConfigError("tun.api_port必须在1-65535")
    if not (576 <= tun["mtu"] <= 9000):
        raise ConfigError("tun.mtu必须在576-9000")
    if tun["dns_remote_type"] not in ("tls", "udp", "https"):
        raise ConfigError(f"tun.dns_remote_type 只能是 tls、udp、https，实际 {tun['dns_remote_type']}")
    if tun["default_policy"] not in ("proxy", "direct", "block"):
        raise ConfigError(f"tun.default_policy 只能是 proxy、direct、block，实际 {tun['default_policy']}")
    if tun["fakeip"]:
        for key in ("fakeip_v4", "fakeip_v6"):
            try:
                ipaddress.ip_network(tun[key], strict=False)
            except ValueError as e:
                raise ConfigError(f"tun.{key}={tun[key]} 不是合法网段：{e}") from e
    if not str(tun["interface_name"]).strip():
        raise ConfigError("tun.interface_name不能为空")
    # 网卡名会被拼进 PowerShell 探针命令：只允许安全字符，拒绝引号/分号/换行等。
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", str(tun["interface_name"])):
        raise ConfigError(
            "tun.interface_name只能包含字母、数字、下划线、点和短横线（最长64），"
            f"实际 {tun['interface_name']!r}")
    for key in ("dns_local", "dns_remote"):
        if not str(tun[key]).strip():
            raise ConfigError(f"tun.{key} 不能为空")
    raw_rules = raw.get("rules", [])
    if not isinstance(raw_rules, list):
        raise ConfigError("tun.rules必须是数组")
    for idx, rule in enumerate(raw_rules):
        if isinstance(rule, dict) and "enabled" in rule:
            ev = rule.get("enabled")
            if type(ev) is not bool:
                raise ConfigError(
                    f"tun.rules[{idx}].enabled 必须是布尔值 true/false（实际 {type(ev).__name__}）")
    return tun


def _outbound(entry):
    tag = SOCKS_TAG if entry["type"] == "socks" else HTTP_TAG
    if entry["type"] == "socks":
        return {"type": "socks", "tag": tag, "server": entry["host"],
                "server_port": entry["port"], "version": "5"}
    return {"type": "http", "tag": tag, "server": entry["host"],
            "server_port": entry["port"]}


def _rule_fields(rule):
    """规则字段 -> sing-box route规则字段（只搬语义等价的字段）。"""
    out = {}
    for key in ("domain", "domain_suffix", "domain_keyword", "ip_cidr",
                "network", "process_name", "process_path"):
        vals = _bare_suffix(rule.get(key)) if key == "domain_suffix" else _list(rule.get(key))
        if vals:
            out[key] = vals
    if _list(rule.get("port")):
        ports = []
        for p in _list(rule.get("port")):
            if isinstance(p, bool) or not isinstance(p, int) or not (1 <= p <= 65535):
                raise ConfigError(
                    f"规则port={p!r} 必须是1-65535的整数（不能是布尔值、字符串或浮点数）")
            ports.append(p)
        out["port"] = ports
    if _list(rule.get("port_range")):
        out["port_range"] = [str(r).replace("-", ":") for r in rule["port_range"]]
    return out


def _rule_matches_udp(fields):
    nets = fields.get("network")
    if not nets:
        return True
    return any(str(x).lower() == "udp" for x in nets)


def _rule_tcp_only(fields):
    """把匹配所有/双栈的规则收窄为只匹配 TCP；原本只匹配 UDP 时返回 None。"""
    nets = fields.get("network")
    out = dict(fields)
    if nets is None:
        out["network"] = ["tcp"]
        return out
    tcp = [x for x in nets if str(x).lower() == "tcp"]
    if not tcp:
        return None
    out["network"] = tcp
    return out


def to_route_rules(rule_set, tun):
    """规则集 -> sing-box route.rules（含嗅探与DNS劫持两条前置规则）。

    顺序即优先级：嗅探 -> DNS劫持 -> 规则（已按exclude/user/builtin排好）。
    tun.udp=block 时只对“本来会去 proxy 出口”的 UDP 生效：在每条 proxy 规则原位置
    插入同条件的 UDP reject，并把 proxy 规则收窄为 TCP；direct/block 规则、exclude
    层与 DNS 劫持保持原优先级，不被误伤。默认策略为 proxy 时再在末尾兜底拒绝未匹配 UDP；
    默认 direct 时未匹配 UDP 继续直连。
    """
    rules = []
    if tun.get("dns_hijack", True):
        rules.append({"action": "sniff"})
        rules.append({"protocol": "dns", "action": "hijack-dns"})
    block_udp = str(tun.get("udp") or "auto").lower() == "block"
    for r in rule_set.get("rules", []):
        if not r.get("enabled", True):
            continue
        fields = _rule_fields(r)
        if not fields:
            continue
        action = r.get("action", "proxy")
        if action == "block":
            rules.append(dict(fields, action="reject"))
        elif action == "direct":
            rules.append(dict(fields, action="route", outbound=DIRECT_TAG))
        else:
            if block_udp and _rule_matches_udp(fields):
                rules.append(dict(fields, network=["udp"], action="reject"))
                tcp_fields = _rule_tcp_only(fields)
                if tcp_fields:
                    rules.append(dict(tcp_fields, action="route", outbound=OUTLET_TAG))
            else:
                rules.append(dict(fields, action="route", outbound=OUTLET_TAG))
    policy = str(rule_set.get("default_policy") or tun.get("default_policy") or "proxy").lower()
    if block_udp and policy == "proxy":
        # 默认走代理时，未命中任何规则的 UDP 也会落到 outlet；显式拒绝而不是交给不支持UDP的出口。
        rules.append({"network": ["udp"], "action": "reject"})
    return rules


def to_dns_block(rule_set, tun, outlet):
    """DNS 跟路由用同一份规则，但两种默认策略的取向相反：

    - 默认走代理（白名单直连）：直连域名用本地 DNS 拿真 IP，其余一律给假地址，
      让被代理的流量按域名出节点；
    - 默认直连（黑名单代理，2026-12-14 起本机采用）：只有「要代理的域名」才给假地址
      （节点侧解析），其余域名直接问本地 DNS 拿真 IP——国内站不该为了一次解析
      绕一圈代理，也不该在本地 DNS 里拿到 198.18 的假地址。
    """
    local = {"tag": "local-dns", "type": "udp", "server": tun["dns_local"]}
    remote = {"tag": "remote-dns", "type": tun.get("dns_remote_type") or "tls",
              "server": tun["dns_remote"]}
    policy = str(rule_set.get("default_policy") or tun["default_policy"] or "proxy").lower()
    want = "proxy" if policy == "direct" else "direct"   # 需要单独挑出来的那一侧
    dns_rules = []
    suffixes, domains, keywords = [], [], []
    for r in rule_set.get("rules", []):
        if not r.get("enabled", True) or r.get("action") != want:
            continue
        suffixes += _bare_suffix(r.get("domain_suffix"))
        domains += _list(r.get("domain"))
        keywords += _list(r.get("domain_keyword"))
    block = list(_list(tun.get("dns_block") or []))

    fake = None
    if tun.get("fakeip", True):
        fake = {"tag": "fakeip", "type": "fakeip",
                "inet4_range": tun.get("fakeip_v4") or "198.18.0.0/15"}
        if tun.get("ipv6"):
            fake["inet6_range"] = tun.get("fakeip_v6") or "2001:2::/48"

    if policy == "direct":
        # 黑名单：只有代理域名吃假地址，其余走本地 DNS（拿真 IP 直连）
        fake_server = "fakeip" if fake else "remote-dns"
        if suffixes:
            dns_rules.append({"domain_suffix": suffixes, "server": fake_server})
        if domains:
            dns_rules.append({"domain": domains, "server": fake_server})
        if keywords:
            dns_rules.append({"domain_keyword": keywords, "server": fake_server})
        if block:
            dns_rules.append({"domain_suffix": block, "action": "reject"})
        if fake:
            dns_rules.append({"query_type": ["A", "AAAA"], "server": "local-dns"})
        final = "local-dns"
    else:
        if suffixes:
            dns_rules.append({"domain_suffix": suffixes, "server": "local-dns"})
        if domains:
            dns_rules.append({"domain": domains, "server": "local-dns"})
        if keywords:
            dns_rules.append({"domain_keyword": keywords, "server": "local-dns"})
        if block:
            dns_rules.append({"domain_suffix": block, "action": "reject"})
        if fake:
            # 直连域名先走 local-dns（要真实 IP 才能直连），其余 A/AAAA 一律给假地址，
            # 这样被代理的流量一定是「按域名」出去的，节点侧解析、节点侧决定 IP。
            dns_rules.append({"query_type": ["A", "AAAA"], "server": "fakeip"})
        final = "remote-dns"

    servers = [local, remote] + ([fake] if fake else [])
    out_type = "socks" if outlet["type"] == "socks" else "http"
    dns = {
        "servers": servers,
        "rules": dns_rules,
        "final": final,
        "independent_cache": bool(fake),
        "strategy": "ipv4_only" if not tun.get("ipv6") else "prefer_ipv4",
    }
    if out_type:
        # remote-dns必须走代理出口，否则境外域名解析被污染
        dns["servers"][1]["detour"] = OUTLET_TAG
    return dns


def build(rule_set, tun_cfg, outlet, *, log_path="", api_controller=None,
          udp_capable=None):
    """生成完整的sing-box配置（dict）。

    参数：
      rule_set   rules.build_rule_set() 的结果（含rules / default_policy）
      tun_cfg    config.json里的tun段
      outlet     normalize_outlet() 的结果
      log_path引擎日志文件（写绝对路径；空则不落文件）
      api_controller  clash_api监听地址，热切换出口要用，默认127.0.0.1:<api_port>
      udp_capable True/False/None（None=未验证）
    返回dict；不校验合法性（交给sing-box check）。
    """
    tun = _tun_defaults(tun_cfg)
    entry = normalize_outlet(outlet)
    # 出口明确不支持 UDP 时，即使配置写 auto 也在本次生成的规则里自动降级为 block；
    # udp=auto + 能力未知/支持时保持原行为（不额外拒绝 UDP）。
    if str(tun.get("udp") or "auto").lower() == "auto" and udp_capable is False:
        tun = dict(tun, udp="block")
    policy = str(rule_set.get("default_policy") or tun["default_policy"] or "proxy")
    if policy not in ("direct", "proxy", "block"):
        raise ConfigError(f"默认策略 {policy} 不合法")
    final = {"proxy": OUTLET_TAG, "direct": DIRECT_TAG, "block": BLOCK_TAG}[policy]

    address = [tun["address"]]
    if tun["ipv6"]:
        address.append("fdfe:dcba:9876::1/126")

    inbound = {
        "type": "tun",
        "tag": "tun-in",
        "interface_name": tun["interface_name"],
        "address": address,
        "mtu": tun["mtu"],
        "auto_route": tun["auto_route"],
        "strict_route": tun["strict_route"],
        "stack": tun["stack"],
    }

    outbounds = [
        _outbound(entry),
        # 两条本地出站都留着：切换出口内核时只改selector，不重建网卡
        _outbound({"type": "http" if entry["type"] == "socks" else "socks",
                   "host": entry["host"], "port": entry["port"]}),
        {"type": "direct", "tag": DIRECT_TAG},
        {"type": "block", "tag": BLOCK_TAG},
        {"type": "selector", "tag": OUTLET_TAG,
         "outbounds": [SOCKS_TAG, HTTP_TAG],
         "default": SOCKS_TAG if entry["type"] == "socks" else HTTP_TAG},
    ]

    cfg = {
        "log": {"level": "warn", "timestamp": True},
        "dns": to_dns_block(rule_set, tun, entry),
        "inbounds": [inbound],
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": True,
            "default_domain_resolver": "local-dns",
            "rules": to_route_rules(rule_set, tun),
            "final": final,
        },
    }
    if log_path:
        cfg["log"]["output"] = str(log_path)
    ctrl = api_controller or f"127.0.0.1:{tun['api_port']}"
    cfg["experimental"] = {"clash_api": {"external_controller": ctrl}}
    return cfg


def dns_mapping_notes(rule_set):
    """说明「连接规则」到「DNS 规则」的映射边界（不能假装两者完全一致）。

    能映射的：domain、domain_suffix、domain_keyword（DNS 阶段只有域名可判）。
    不能映射的：ip_cidr、port、network、process_name/process_path —— DNS 查询时
    既没有目标 IP，也没有端口与进程，这些条件只作用于连接本身。
    """
    notes = []
    lost = {}
    for r in rule_set.get("rules", []):
        if not r.get("enabled", True) or r.get("action") != "direct":
            continue
        for key in ("ip_cidr", "port", "port_range", "network",
                    "process_name", "process_path"):
            if _list(r.get(key)):
                lost.setdefault(key, []).append(str(r.get("id") or "?"))
    if lost:
        parts = "；".join(f"{k}（{len(v)}条）" for k, v in sorted(lost.items()))
        notes.append("DNS解析只按域名匹配：这些直连规则里的 " + parts +
                     " 只影响连接，不影响解析路径（对应域名可能仍走远端DNS）")
    return notes


def dumps(cfg):
    return json.dumps(cfg, ensure_ascii=False, indent=2)


def selector_tag(kind):
    """出口类型 -> 需要切到哪个selector成员。"""
    return SOCKS_TAG if str(kind).lower() in ("socks", "socks5") else HTTP_TAG


def describe(rule_set, tun_cfg, outlet, udp_capable=None):
    """给面板的一段人话说明（不落盘、不含凭据）。"""
    tun = _tun_defaults(tun_cfg)
    entry = normalize_outlet(outlet)
    notes = []
    policy = str(tun.get("udp") or "auto").lower()
    if policy == "block":
        notes.append("UDP已被显式拒绝（BLOCK）：不会把UDP交给出口，也不会悄悄丢包")
    elif udp_capable is False:
        notes.append("出口内核不支持UDP，tun.udp=auto 已自动降级为显式拒绝（block）；TCP 不受影响")
    elif udp_capable is None:
        notes.append("出口内核的UDP能力未验证：auto会把UDP交给出口尝试，可能失败（不宣称可用）")
    else:
        notes.append("出口内核UDP已实测可用：auto会把UDP经出口转发")
    if not tun["ipv6"]:
        notes.append("IPv6未接管：IPv6流量仍走物理网卡")
    notes.append(f"出口127.0.0.1:{entry['port']}（{entry['type']}）· "
                 f"网卡 {tun['interface_name']} · {tun['address']} · stack={tun['stack']}")
    return notes
