"""proxy 节点池（阶段 1，无 UI）：抓订阅 -> 解析 -> 生成 sing-box 配置；凭据只允许落 nodes.json。"""
import base64
import binascii
import collections
import contextlib
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse as up
import urllib.request as ur
from concurrent.futures import ThreadPoolExecutor
from lib.spawn import hidden_flags  # noqa: E402

try:
    import msvcrt
except ImportError:  # pragma: no cover - 非 Windows
    msvcrt = None
try:
    import fcntl
except ImportError:  # pragma: no cover - 非 POSIX
    fcntl = None

def _configure_stdio():
    """控制台编码可能不是 UTF-8（如英文 Windows cp1252）：不要因为打印中文而崩。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass


_configure_stdio()


HERE = os.path.dirname(os.path.abspath(__file__))
POOL_DIR = os.path.join(HERE, "runtime", "pools")
NODES_JSON = os.path.join(POOL_DIR, "nodes.json")
POOL_JSON = os.path.join(POOL_DIR, "pool.json")
ACTIVE_POOL = os.path.join(HERE, "runtime", "active", "pool.json")
LOCK_FILE = os.path.join(POOL_DIR, ".nodes.lock")
AUTO_LOCK_FILE = os.path.join(POOL_DIR, ".auto.lock")
PROXY = "http://127.0.0.1:17890"          # 全机唯一出口，抓源失败时回退用它
DEFAULT_PORT = 17890
CLASH_API = "127.0.0.1:9090"
DELAY_URL = "https://www.gstatic.com/generate_204"
# 自动维护用的临时测速内核：独立端口与 clash_api，不碰在线内核（17890 / 9090）与 TUN
AUTO_PORT = 17999
AUTO_API = "127.0.0.1:9099"
SINGBOX_EXE = os.path.join(HERE, "kernels", "singbox", "sing-box.exe")
AUTO_LOG = os.path.join(HERE, "runtime", "nodes-auto.log")
# 失败订阅源的历史节点标记为 stale 后的保留时效（天）；过期后下次刷新不再保留
STALE_TTL_DAYS = 7
SUB_SOURCES = [
    ("pawdroid", "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub"),
    ("v2rayfree", "https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub"),
    ("snakem982", "https://raw.githubusercontent.com/snakem982/proxypool/main/source/v2ray-2.txt"),
    ("free18", "https://cdn.jsdelivr.net/gh/free18/v2ray@main/v.txt"),
    # 2026-12-15 并入（用户裁决）：Grok 清单核实后只有这两个能直接接进来
    ("nodesradar", "https://leidahub.top/v2ray.txt"),
    ("learnLi", "https://github.com/learnLi/free-nodes/releases/latest/download/list.txt"),
]
_LOCALAPPDATA = os.environ.get("LOCALAPPDATA") or os.path.expanduser(os.path.join("~", "AppData", "Local"))
V2RAYN_DB = os.path.join(_LOCALAPPDATA, "Programs", "v2rayN", "guiConfigs", "guiNDB.db")
V2RAYN_NOTE = "sing-box 1.13.13 对 xhttp 支持不全"
DROP_SCHEMES = ("hysteria2", "hy2", "anytls")   # 免费源按委员口径剔除（旧库单独放行）
SRC_ABBR = {"pawdroid": "pd", "v2rayfree": "vf", "snakem982": "sk", "free18": "f18", "v2rayn": "v2n",
            "nodesradar": "nr", "learnLi": "ll"}


def _raw(url, timeout=8, proxy=None):
    """取字节。显式给空 ProxyHandler，避免环境 HTTP_PROXY 污染回环请求。"""
    op = ur.build_opener(ur.ProxyHandler({"http": proxy, "https": proxy} if proxy else {}))
    req = ur.Request(url, headers={"User-Agent": "proxy-nodes/1.0"})
    with op.open(req, timeout=timeout) as resp:
        return resp.read()


def _b64_text(raw):
    """正文疑似 Base64 整包时解码，否则原样返回。"""
    txt = raw.decode("utf-8", "replace")
    compact = re.sub(r"\s+", "", txt)
    if "://" in txt or len(compact) < 32:
        return txt
    try:
        out = base64.b64decode(compact + "=" * (-len(compact) % 4)).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return txt
    return out if "://" in out else txt


def fetch_subs_status(sources, timeout=8):
    """按源抓取并返回 (entries, statuses)。

    entries: [(source, uri)]；
    statuses: [{source, fetch_status, fetched_at, error_type, raw_count, via}]。
    fetch_status: ok（拿到节点）/ empty（请求成功但没有节点）/ failed（请求失败）。
    失败信息只记异常类型名，不包含 URL、节点凭据或原始分享链接。
    """
    entries, statuses = [], []
    for item in sources:
        name, url = (item[0], item[1]) if isinstance(item, (tuple, list)) else \
            ("sub-" + hashlib.sha1(str(item).encode()).hexdigest()[:8], item)
        raw, via, last_err = None, "direct", ""
        for proxy, via in ((None, "direct"), (PROXY, "proxy")):
            try:
                raw = _raw(url, timeout, proxy)
                break
            except Exception as exc:
                last_err = type(exc).__name__
                print("[warn] 源 %s %s 抓取失败: %s" % (name, via, last_err), file=sys.stderr)
        rec = {"source": name, "fetch_status": "failed", "fetched_at": _stamp(),
               "error_type": "", "raw_count": 0, "via": ""}
        if raw is None:
            rec["error_type"] = last_err or "UnknownError"
            statuses.append(rec)
            continue
        lines = [ln.strip() for ln in _b64_text(raw).splitlines() if ln.strip()]
        uris = [ln for ln in lines if "://" in ln and not ln.startswith("#")]
        print("[fetch] %-10s %-6s bytes=%-6d lines=%d" % (name, via, len(raw), len(lines)))
        rec["raw_count"] = len(uris)
        rec["via"] = via
        if uris:
            rec["fetch_status"] = "ok"
            entries.extend((name, uri) for uri in uris)
        else:
            rec["fetch_status"] = "empty"
        statuses.append(rec)
    return entries, statuses


def iter_subs(sources, timeout=8):
    """按源产出 (source, uri)：先直连、失败再经 17890；单源失败只告警，不中断其余源。"""
    entries, _statuses = fetch_subs_status(sources, timeout)
    for entry in entries:
        yield entry


def fetch_subs(sources, timeout=8):
    """所有源展开后的分享链接（Base64 自动解）。"""
    return [uri for _, uri in iter_subs(sources, timeout)]


def _qs(query):
    return {k.lower(): v for k, v in up.parse_qsl(query, keep_blank_values=True)}


def _truthy(v):
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _b64d(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "replace")


def _json_or_empty(raw):
    """宽松解析 JSON 列：坏数据退化成空 dict。"""
    try:
        return json.loads(raw or "{}")
    except Exception:
        return {}


def _node(**kw):
    """统一内部结构，缺字段给默认值，避免下游 KeyError。"""
    n = {"type": "", "server": "", "port": 0, "remark": "", "source": "", "uuid": "", "password": "", "method": "",
         "flow": "", "alter_id": 0, "cipher": "auto", "net": "tcp", "host": "", "path": "", "header_type": "",
         "tls": False, "reality": False, "sni": "", "alpn": "", "fp": "", "pbk": "", "sid": "", "insecure": False}
    n.update(kw)
    n["xhttp"] = str(n["net"]).lower() in ("xhttp", "splithttp")
    return n


def _common(sp, q):
    """vless/trojan/anytls 共有的 url 字段；各协议只补凭据与少数特例。"""
    sec = (q.get("security") or "none").lower()
    return dict(
        server=sp.hostname or "", port=int(sp.port or 0), net=(q.get("type") or "tcp").lower(),
        host=q.get("host", ""), path=up.unquote(q.get("path", "")), header_type=q.get("headertype", ""),
        tls=sec in ("tls", "reality", "xtls"), reality=sec == "reality", sni=q.get("sni") or q.get("peer") or "",
        alpn=q.get("alpn", ""), fp=q.get("fp") or q.get("fingerprint") or "",
        insecure=_truthy(q.get("allowinsecure", q.get("insecure", ""))), remark=up.unquote(sp.fragment))


def _parse_vmess(uri, source):
    body = uri[8:].strip()
    d = json.loads(body if body.endswith("}") else _b64d(body))
    return _node(
        type="vmess", server=(d.get("add") or "").strip(), uuid=(d.get("id") or "").strip(),
        port=int(str(d.get("port") or 0).strip().split(",")[0] or 0), net=(d.get("net") or "tcp").lower(),
        alter_id=int(str(d.get("aid") or 0).strip() or 0), cipher=(d.get("scy") or "auto").strip() or "auto",
        host=(d.get("host") or "").strip(), path=(d.get("path") or "").strip(), header_type=(d.get("type") or "").strip(),
        tls=(d.get("tls") or "").lower() in ("tls", "reality"),
        sni=(d.get("sni") or "").strip(), alpn=(d.get("alpn") or "").strip(), fp=(d.get("fp") or "").strip(),
        remark=(d.get("ps") or "").strip(), source=source)


_FLOW_OK = ("xtls-rprx-vision",)


def _flow(value):
    """sing-box 只认 xtls-rprx-vision；订阅里常见 xtls-rprx-vision-udp443（甚至叠成 -udp443-udp443），
    会让整份 pool.json 被拒载（FATAL: unsupported flow: xtls-rprx-vision-udp443，2026-12-15 实测 4 条）。
    这里统一收敛：剥掉 -udp443 后缀，不认识的流控清空。"""
    v = str(value or "").strip().lower()
    while v.endswith("-udp443"):
        v = v[: -len("-udp443")]
    return v if v in _FLOW_OK else ""


def _parse_vless(uri, source):
    sp = up.urlsplit(uri)
    q = _qs(sp.query)
    return _node(type="vless", uuid=up.unquote(sp.username or ""), flow=_flow(q.get("flow", "")),
                 pbk=q.get("pbk") or q.get("publickey") or "", sid=q.get("sid") or q.get("shortid") or "",
                 source=source, **_common(sp, q))


def _parse_trojan(uri, source):
    sp = up.urlsplit(uri)
    q = _qs(sp.query)
    d = dict(_common(sp, q), tls=(q.get("security") or "tls").lower() != "none")   # 无 security 视为 tls
    return _node(type="trojan", password=up.unquote(sp.username or ""), source=source, **d)


def _parse_anytls(uri, source):
    """仅用于旧 v2rayN 库迁移；免费源里的 anytls 仍按委员口径剔除。"""
    sp = up.urlsplit(uri)
    d = _common(sp, _qs(sp.query))
    d["tls"] = True
    return _node(type="anytls", password=up.unquote(sp.username or ""), source=source, **d)


def _parse_ss(uri, source):
    """ss:// 两种写法：SIP002（userinfo 可 base64 或明文）与全量 base64。"""
    main, _, frag = uri[5:].partition("#")
    if "?" in main:                   # 带 ?plugin= 的需要本地插件二进制，池里不收
        main, _, query = main.partition("?")
        if "plugin" in _qs(query): return None
    if "@" in main:
        userinfo, _, hostpart = main.rpartition("@")
        decoded = up.unquote(userinfo)
        try:
            plain = _b64d(userinfo)
            decoded = plain if ":" in plain else decoded
        except Exception:
            pass
        method, _, password = decoded.partition(":")
        hp = up.urlsplit("//" + hostpart)
        host, port = hp.hostname, hp.port
    else:                             # base64(method:pass@host:port)
        method, _, tail = _b64d(main).partition(":")
        password, _, hostport = tail.rpartition("@")
        host, _, port = hostport.rpartition(":")
        port = int(port or 0)
    return _node(type="ss", server=host or "", port=int(port or 0), method=method.strip(),
                 password=password, remark=up.unquote(frag), source=source)


_PARSERS = {"vmess": _parse_vmess, "vless": _parse_vless, "trojan": _parse_trojan,
            "ss": _parse_ss, "anytls": _parse_anytls}


def parse_uri(uri, source=""):
    """解析一条分享链接；不认识的协议或关键字段缺失返回 None。"""
    if not uri or "://" not in uri: return None
    fn = _PARSERS.get(uri.split("://", 1)[0].strip().lower())
    if not fn: return None
    try:
        n = fn(uri, source)
    except Exception:
        return None
    if not n: return None
    cred = n["uuid"] if n["type"] in ("vmess", "vless") else n["password"]
    return n if (cred and n["server"] and n["port"]) else None


# sing-box 只认这几个 uTLS 指纹；订阅里常见 `fp=unsafe`（v2rayN 的写法）会让
# 整个 pool.json 加载失败（FATAL: unknown uTLS fingerprint），这里统一收敛。
_FP_OK = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq",
          "random", "randomized"}


def _fp(value):
    """把订阅里的 uTLS 指纹映射到 sing-box 认识的值，未知的一律退回 chrome。"""
    v = str(value or "").strip().lower()
    if v in _FP_OK:
        return v
    if v in ("", "none", "unsafe"):  # unsafe 是 v2rayN 的“不模拟”，等价于不指定
        return ""
    return "chrome"


def _tls_block(p):
    """sing-box tls 段：reality 用 utls+reality，否则只在意 fp 时开 utls。"""
    if not (p["tls"] or p["reality"]):
        return None
    tls = {"enabled": True, "server_name": p["sni"] or p["server"]}
    fp = _fp(p["fp"])
    if p["insecure"]: tls["insecure"] = True
    if p["alpn"]: tls["alpn"] = [x for x in p["alpn"].split(",") if x]
    if p["reality"] and p["pbk"]:
        tls.update(reality={"enabled": True, "public_key": p["pbk"], "short_id": p["sid"]},
                   utls={"enabled": True, "fingerprint": fp or "chrome"})
    elif fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    return tls


def _transport_block(p):
    net, path, host = (p["net"] or "tcp").lower(), p["path"] or "/", p["host"]
    if net == "ws":
        return {"type": "ws", "path": path, "headers": {"Host": host} if host else {}}
    if net == "httpupgrade":
        return {"type": "httpupgrade", "host": host, "path": path}
    if net == "grpc":
        return {"type": "grpc", "service_name": path.lstrip("/")}
    if net in ("h2", "http"):
        return {"type": "http", "path": path, "host": [host] if host else []}
    return None


def to_singbox_outbound(node):
    """节点 -> sing-box outbound；不支持返回 None。1.13 只认 shadowsocks 不认 ss；anytls 阶段 0 已验 schema。"""
    p = parse_uri(node.get("raw_uri", ""), node.get("source", ""))
    if not p: return None
    t = p["type"]
    ob = {"type": "shadowsocks" if t == "ss" else t, "tag": node["tag"],
          "server": p["server"], "server_port": p["port"]}
    if t == "vmess":
        ob.update(uuid=p["uuid"], security=p["cipher"] or "auto", alter_id=int(p["alter_id"] or 0))
    elif t == "vless":
        ob["uuid"] = p["uuid"]
        fl = _flow(p["flow"])
        if fl: ob["flow"] = fl
    elif t in ("trojan", "anytls"):
        ob["password"] = p["password"]
    elif t == "ss":
        ob.update(method=p["method"], password=p["password"])
    else:
        return None
    tls = None if t == "ss" else _tls_block(p)
    if tls: ob["tls"] = tls
    tr = _transport_block(p)
    if tr: ob["transport"] = tr
    return ob


_NO_MANUAL = object()


def _delay(n):
    """节点的 delay_ms 转成 int；没有/非法返回 None。"""
    v = (n or {}).get("delay_ms")
    return int(v) if isinstance(v, (int, float)) and v > 0 else None


def _stamp():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _dead(n):
    """上次测速是否已明确判死：last_ok 是假值但不是 None（False/0/空串）。

    从没测过（None 或键不存在）不算死——没测过不能当不可用，要尊重用户的手选。
    """
    lv = (n or {}).get("last_ok")
    return lv is not None and not lv


def _clear_manual_tag(meta, reason, stamp=None):
    """清除 meta.manual_tag 并写入结构化清理记录；调用方负责在同一把锁内保存。"""
    if not isinstance(meta, dict):
        return None
    tag = meta.get("manual_tag")
    if not tag:
        return None
    meta["manual_tag"] = None
    meta["manual_tag_cleared"] = {
        "at": stamp or _stamp(),
        "tag": tag,
        "reason": reason,
    }
    return reason


def _invalid_manual_tag_reason(nodes, tag, require_usable=False):
    """返回 manual_tag 对当前节点库无效的原因；有效或为空返回空串。"""
    if not tag:
        return ""
    rec = next((n for n in (nodes or []) if n.get("tag") == tag), None)
    if rec is None:
        return "节点已不存在"
    if not rec.get("enabled"):
        return "被用户禁用"
    if require_usable and (_delay(rec) is None or _dead(rec)):
        return "测速不可用"
    return ""


def _runtime_read(retries=0):
    """读取 clash_api selector 当前节点；异常/响应缺 now 时重试，返回 (now, error)。"""
    last = ""
    for _ in range(max(0, int(retries)) + 1):
        try:
            data = _api("/proxies/proxy") or {}
            now = data.get("now") if isinstance(data, dict) else None
            if isinstance(now, str) and now.strip():
                return now, ""
            last = "clash_api响应缺少有效的 now 字段"
        except Exception as exc:
            last = "%s: %s" % (type(exc).__name__, exc)
    return None, last


def _runtime_restore(prev_now):
    """PUT 恢复 prev_now 并 GET 验证；返回 (restored, current_or_None, error)。"""
    if not prev_now:
        return False, None, "切换前未确认原运行时节点，无法恢复"
    put_err = ""
    try:
        _api_put("/proxies/proxy", {"name": prev_now})
    except Exception as exc:
        put_err = "%s: %s" % (type(exc).__name__, exc)
    after, get_err = _runtime_read(retries=1)
    if after == prev_now:
        return True, after, ""
    if after is None:
        err = "恢复后无法读取运行时节点：" + get_err
    else:
        err = "恢复后读回仍不一致：期望 %r，实际 %r" % (prev_now, after)
    if put_err:
        err = "恢复PUT调用异常 %s；%s" % (put_err, err)
    return False, after, err


def _heal_result(status, *, ok=False, from_node=None, to_node=None, current=None,
                 current_known=False, changed=False, verified=False, restored=False,
                 delay=None, error="", log="", partial_failure=False, **extra):
    out = {
        "ok": bool(ok),
        "status": status,
        "changed": bool(changed),
        "verified": bool(verified),
        "restored": bool(restored),
        "partial_failure": bool(partial_failure),
        "from": from_node,
        "to": to_node,
        "current": current if current_known else None,
        "current_known": bool(current_known),
        "state": "known" if current_known else "unknown",
        "delay": delay,
    }
    if error:
        out["error"] = error
    if log:
        out["log"] = log
    out.update(extra)
    return out


def rank_key(n):
    """质量排序键：能用的在前（有有效 delay），延迟小的在前，其余按 tag 稳定排。

    2026-12-15 用户要求：节点池按质量从上到下排。这里只定义键，排序由 prune_and_sort 做。
    """
    d = _delay(n)
    return (0 if d is not None else 1, d if d is not None else 10 ** 9, str((n or {}).get("tag") or ""))


def prune_and_sort(nodes):
    """只留测速能用的节点（启用、有 delay、上次测速没判死），按质量排序。

    返回 (保留下来的列表, 剔除条数)。给 core.nodes_auto 与单测用；不改磁盘。
    """
    kept = [n for n in nodes if n.get("enabled") and _delay(n) is not None and not _dead(n)]
    kept.sort(key=rank_key)
    return kept, len(nodes) - len(kept)


def pick_exit(nodes, manual_tag=_NO_MANUAL):
    """三级候选出口，返回 (tag 或 "auto", reason)。

    1. manual：meta.manual_tag 指向的节点存在、启用、有延迟数值且上次测速未判死 → 用它；
    2. fastest：启用且 last_ok=true 里 delay 最小的一条 → 用它（自动挑最快）；
    3. fallback：都没有 → "auto"（交给 urltest）。
    """
    if manual_tag is _NO_MANUAL:
        # 兼容旧接口省略 manual_tag：严格读一次 meta，读取失败向上抛，不伪装成没有手动选择。
        manual_tag = load_meta_strict().get("manual_tag")
    by_tag = {n.get("tag"): n for n in nodes if n.get("tag")}
    m = by_tag.get(manual_tag) if manual_tag else None
    if m and m.get("enabled") and _delay(m) is not None and not _dead(m):
        return m["tag"], "manual"
    ok = [n for n in nodes if n.get("enabled") and n.get("last_ok") and _delay(n) is not None]
    if ok:
        return min(ok, key=_delay)["tag"], "fastest"
    return "auto", "fallback"


def _api(path, method="GET", body=None, timeout=3.0):
    """打 clash_api（回环一律绕开环境代理）。"""
    req = ur.Request("http://%s%s" % (CLASH_API, path), method=method,
                     data=None if body is None else json.dumps(body).encode("utf-8"),
                     headers={"Content-Type": "application/json"})
    with ur.build_opener(ur.ProxyHandler({})).open(req, timeout=timeout) as r:
        raw = r.read().decode("utf-8", "replace")
    return json.loads(raw) if raw.strip() else {}


def _api_put(path, body):
    return _api(path, "PUT", body)


def heal_exit(current=None, nodes=None):
    """全量测速后的自动纠偏：当前出口不可用就换成「启用且 last_ok 里最快」的那条。

    只切 clash_api selector，运行时状态以 GET 实际读回为准；不写盘、不调用
    set_manual()，由持有节点库锁的 Core 在确认切换成功后统一保存 manual_tag。
    返回统一结构：from/to/current/current_known/changed/verified/restored/status。
    PUT 异常后会重新 GET：若确认目标已生效按成功返回；若仍在原节点报告失败；
    读到意外节点或 PUT 正常但 GET 失败/重试仍失败时，尝试恢复原节点并 GET 验证，
    恢复失败或读回始终失败返回 partial_failure / state=unknown。
    """
    if nodes is None:
        try:
            nodes = load_nodes_strict()
        except NodesReadError as exc:
            msg = "读取节点库失败，跳过自动纠偏：" + str(exc)
            return _heal_result("read_error", error=msg, log=msg)

    # 1) 发送 PUT 前必须通过 GET 确认原运行节点；不信任调用方传入值作为操作后状态
    runtime_from, read_err = _runtime_read(retries=0)
    if runtime_from is None:
        msg = "clash_api 读不到当前出口（%s），跳过自动纠偏" % (read_err or "无有效now")
        return _heal_result("clash_api_failed", error=msg, log=msg)

    by_tag = {n.get("tag"): n for n in nodes if n.get("tag")}
    cur = by_tag.get(runtime_from)
    if cur and cur.get("enabled") and cur.get("last_ok") and _delay(cur) is not None:
        return _heal_result("unchanged", ok=True, from_node=runtime_from,
                            to_node=runtime_from, current=runtime_from,
                            current_known=True, verified=True, delay=_delay(cur))

    ok = [n for n in nodes if n.get("enabled") and n.get("last_ok") and _delay(n) is not None]
    if not ok:
        msg = "节点池当前出口 %s 不可用，且没有可用备选" % (runtime_from or "未知")
        return _heal_result("no_candidate", ok=True, from_node=runtime_from,
                            to_node=None, current=runtime_from, current_known=True,
                            verified=True, log=msg)

    best = min(ok, key=_delay)
    if best["tag"] == runtime_from:
        return _heal_result("unchanged", ok=True, from_node=runtime_from,
                            to_node=runtime_from, current=runtime_from,
                            current_known=True, verified=True, delay=_delay(best))

    target = best["tag"]
    step = _delay(best)
    put_err = ""
    try:
        _api_put("/proxies/proxy", {"name": target})
    except Exception as exc:
        put_err = "%s: %s" % (type(exc).__name__, exc)

    if put_err:
        # 2) PUT 异常后重新 GET 实际节点：可能已生效、仍为原节点或意外节点
        got, get_err = _runtime_read(retries=1)
        if got is None:
            msg = ("自动纠偏切换 %s -> %s 失败（%s），且无法读取运行时当前节点：%s" % (
                runtime_from or "未知", target, put_err, get_err))
            return _heal_result("partial_failure", from_node=runtime_from,
                                to_node=target, current=None, current_known=False,
                                restored=False, delay=step, error=msg, log=msg,
                                partial_failure=True, put_error=put_err)
        if got == target:
            msg = ("节点池自动换出口 %s (delay=%s)，原 %s 不可用（PUT响应异常但GET确认已生效）" % (
                target, ("%dms" % step) if step is not None else "未知",
                runtime_from or "未知"))
            return _heal_result("changed", ok=True, from_node=runtime_from,
                                to_node=target, current=got, current_known=True,
                                changed=True, verified=True, restored=False,
                                delay=step, log=msg, put_error=put_err)
        if got == runtime_from:
            msg = ("自动纠偏切换 %s -> %s 失败（%s），GET确认仍在原节点 %s" % (
                runtime_from or "未知", target, put_err, runtime_from or "未知"))
            return _heal_result("clash_api_failed", from_node=runtime_from,
                                to_node=target, current=got, current_known=True,
                                restored=False, delay=step, error=msg, log=msg,
                                actual=got, put_error=put_err)
        # 读到意外节点：尝试恢复原节点并 GET 验证
        restored, after, restore_err = _runtime_restore(runtime_from)
        if restored:
            msg = ("自动纠偏切换 %s -> %s 失败（%s），读回意外节点 %r，已恢复原节点 %s" % (
                runtime_from or "未知", target, put_err, got, runtime_from))
            return _heal_result("clash_api_failed", from_node=runtime_from,
                                to_node=target, current=after, current_known=True,
                                restored=True, delay=step, error=msg, log=msg,
                                actual=got, readback_now=got, put_error=put_err)
        known = after is not None
        msg = ("自动纠偏切换 %s -> %s 失败（%s），读回意外节点 %r，恢复原节点失败：%s" % (
            runtime_from or "未知", target, put_err, got, restore_err))
        return _heal_result("partial_failure", from_node=runtime_from,
                            to_node=target, current=after if known else None,
                            current_known=known, restored=False, delay=step,
                            error=msg, log=msg, partial_failure=True,
                            actual=got, readback_now=got,
                            put_error=put_err, restore_error=restore_err)

    # 3) PUT 正常返回：GET 读回（失败重试）；仍不一致时按实际状态补偿
    got, get_err = _runtime_read(retries=1)
    if got == target:
        msg = ("节点池自动换出口 %s (delay=%s)，原 %s 不可用" % (
            target, ("%dms" % step) if step is not None else "未知",
            runtime_from or "未知"))
        return _heal_result("changed", ok=True, from_node=runtime_from,
                            to_node=target, current=got, current_known=True,
                            changed=True, verified=True, restored=False,
                            delay=step, log=msg)

    if got is None:
        restored, after, restore_err = _runtime_restore(runtime_from)
        if restored:
            msg = ("自动纠偏切换 %s -> %s 后读回失败（%s），已恢复并验证原节点 %s" % (
                runtime_from or "未知", target, get_err, runtime_from))
            return _heal_result("clash_api_failed", from_node=runtime_from,
                                to_node=target, current=after, current_known=True,
                                restored=True, delay=step, error=msg, log=msg)
        known = after is not None
        msg = ("自动纠偏切换 %s -> %s 后读回失败（%s），恢复原节点失败：%s" % (
            runtime_from or "未知", target, get_err, restore_err))
        return _heal_result("partial_failure", from_node=runtime_from,
                            to_node=target, current=after if known else None,
                            current_known=known, restored=False, delay=step,
                            error=msg, log=msg, partial_failure=True,
                            restore_error=restore_err)

    if got == runtime_from:
        msg = ("自动纠偏切换后读回仍为原节点 %r，未发生切换（期望 %r）" % (
            runtime_from, target))
        return _heal_result("readback_mismatch", from_node=runtime_from,
                            to_node=target, current=got, current_known=True,
                            restored=False, delay=step, error=msg, log=msg,
                            actual=got)

    # 读到意外节点：尝试恢复原节点并 GET 验证；最终 current 以 GET 结果为准
    restored, after, restore_err = _runtime_restore(runtime_from)
    if restored:
        msg = ("自动纠偏切换后读回不一致（期望 %r，实际 %r），已恢复原节点 %s" % (
            target, got, runtime_from))
        return _heal_result("readback_mismatch", from_node=runtime_from,
                            to_node=target, current=after, current_known=True,
                            restored=True, delay=step, error=msg, log=msg,
                            actual=got, readback_now=got)
    known = after is not None
    msg = ("自动纠偏切换后读回不一致（期望 %r，实际 %r），恢复原节点失败：%s" % (
        target, got, restore_err))
    return _heal_result("partial_failure", from_node=runtime_from,
                        to_node=target, current=after if known else None,
                        current_known=known, restored=False, delay=step,
                        error=msg, log=msg, partial_failure=True,
                        actual=got, readback_now=got,
                        restore_error=restore_err)


def _picked_meta(nodes, manual_tag=_NO_MANUAL):
    """selector 默认项与写入 meta 的 picked 字段（不写盘）。"""
    tags = set()
    for n in nodes:
        if not n.get("enabled"):
            continue
        ob = to_singbox_outbound(n)
        if ob:
            tags.add(ob["tag"])
    picked, reason = pick_exit(nodes, manual_tag)
    default = picked if (picked == "auto" or picked in tags) else ("auto" if tags else "direct")
    return {"picked": None if default in ("auto", "direct") else default,
            "picked_reason": reason, "picked_at": _stamp()}


def build_pool(nodes, port=DEFAULT_PORT, clash_api=CLASH_API, manual_tag=_NO_MANUAL,
               write_picked=True, meta_path=None):
    """生成整份配置：每个 enabled 节点 1 条 + selector / urltest / direct / block。

    selector 的 default 由 pick_exit() 三级候选决定（manual → fastest → auto），并把
    选中的 tag / 原因 / 时间写回 nodes.json 的 meta（picked / picked_reason / picked_at）。
    meta 读取走严格接口：节点库损坏时拒绝写入/回写，不用空 meta 覆盖正式库。
    """
    meta = None
    if write_picked or manual_tag is _NO_MANUAL:
        meta = load_meta_strict(meta_path)
        stored_manual = meta.get("manual_tag")
        reason = _invalid_manual_tag_reason(nodes, stored_manual, require_usable=True)
        if reason:
            _clear_manual_tag(meta, reason)
        if manual_tag is _NO_MANUAL:
            manual_tag = None if reason else stored_manual
    outbounds, tags = [], []
    for n in nodes:
        if not n.get("enabled"):
            continue
        ob = to_singbox_outbound(n)
        if not ob:
            print("[warn] 节点 %s(%s) 无法生成 outbound，已跳过" % (n.get("id"), n.get("type")), file=sys.stderr)
            continue
        outbounds.append(ob)
        tags.append(ob["tag"])
    picked, reason = pick_exit(nodes, manual_tag)
    default = picked if (picked == "auto" or picked in tags) else ("auto" if tags else "direct")
    if write_picked:
        meta.update({"picked": None if default in ("auto", "direct") else default,
                     "picked_reason": reason, "picked_at": _stamp()})
        save_nodes(list(nodes), meta_path, meta=meta)
    outbounds += [{"type": "selector", "tag": "proxy", "outbounds": tags + ["auto"],
                   "default": default},
                  {"type": "urltest", "tag": "auto", "outbounds": tags or ["direct"], "url": DELAY_URL,
                   "interval": "5m", "tolerance": 50},
                  {"type": "direct", "tag": "direct"}, {"type": "block", "tag": "block"}]
    return {
        "log": {"level": "warn", "timestamp": True},
        "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": int(port)}],
        "outbounds": outbounds,
        "route": {"final": "proxy"},
        "experimental": {"clash_api": {"external_controller": clash_api}},
    }


def probe_tcp(host, port, timeout=2):
    """粗筛：能否建立 TCP 连接。**不得**用它判断出口是否可用。"""
    try:
        socket.create_connection((host, int(port)), timeout=timeout).close()
        return True
    except Exception:
        return False


def clash_delay(tag, url=DELAY_URL, timeout=5000, api=None):
    """经 clash_api 测单节点延迟（毫秒），不通返回 None。api 缺省用 CLASH_API。"""
    api = "http://%s/proxies/%s/delay?url=%s&timeout=%d" % (
        api or CLASH_API, ur.quote(str(tag), safe=""), ur.quote(url, safe=""), int(timeout))
    try:
        with ur.build_opener(ur.ProxyHandler({})).open(api, timeout=timeout / 1000.0 + 3) as r:
            ms = json.loads(r.read().decode("utf-8")).get("delay")
        return int(ms) if isinstance(ms, (int, float)) and ms > 0 else None
    except Exception:
        return None


_TAG_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def load_meta(path=None):
    """兼容旧调用者的宽松 meta 读取（只读、展示/过渡用途）。

    文件缺失、解析失败或结构不合法时返回空 dict；**不得用于正式写路径**：
    写路径（pick_exit/build_pool/save_nodes/commit_library/heal_exit 等）必须使用
    load_library/load_meta_strict/load_nodes_strict，避免读取失败后以空数据覆盖正式库。
    """
    try:
        with open(path or NODES_JSON, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        meta = data.get("meta") if isinstance(data, dict) else {}
        return meta if isinstance(meta, dict) else {}
    except Exception:
        return {}


def load_nodes(path=None):
    """兼容旧调用者的宽松节点数组读取（只读、展示/过渡用途）。

    兼容纯数组与 {meta,nodes} 格式；读取/解析失败返回 []，**不得用于正式写路径**。
    写路径必须使用 load_library/load_nodes_strict，读取失败抛 NodesReadError 并拒绝写入。
    """
    try:
        with open(path or NODES_JSON, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return []
    data = data.get("nodes") if isinstance(data, dict) else data
    return data if isinstance(data, list) else []


def _validate_library_structure(nodes, meta, path):
    """严格校验节点库结构；兼容历史可选字段，但核心字段/类型/重复 tag 必须合法。

    兼容原则：
    - 顶层纯数组合法（旧版格式），视为 meta={}；
    - 对象格式缺 meta 视为 {}，缺 nodes 视为 []；meta 字段一旦出现必须原始类型为 dict；
    - 每个节点必须是 dict，必须包含 tag/enabled/type/server/port/raw_uri；
    - 历史可选字段（id/remark/source/note/delay_ms/last_test/last_ok/preserve/stale* 等）
      允许缺失，不强制补齐；但 tag 必须是非空字符串、符合基本格式且不重复；
      enabled 必须是 JSON 布尔 true/false；
    - 结构不合法抛 NodesReadError，不返回伪装的空库。
    """
    if not isinstance(meta, dict):
        raise NodesReadError("节点库结构不合法（%s）：meta 必须是对象" % path)
    seen = set()
    for idx, n in enumerate(nodes):
        where = "第 %d 个节点" % (idx + 1)
        if not isinstance(n, dict):
            raise NodesReadError("节点库结构不合法（%s）：%s 必须是对象" % (path, where))
        tag = n.get("tag")
        if not isinstance(tag, str) or not _TAG_RE.fullmatch(tag):
            raise NodesReadError(
                "节点库结构不合法（%s）：%s tag 缺失、类型错误或格式不合法" % (path, where))
        if tag in seen:
            raise NodesReadError(
                "节点库结构不合法（%s）：%s tag 重复（%s）" % (path, where, tag))
        seen.add(tag)
        if "enabled" not in n or not isinstance(n.get("enabled"), bool):
            raise NodesReadError(
                "节点库结构不合法（%s）：%s enabled 缺失或不是布尔值" % (path, where))
        for key in ("type", "server", "raw_uri"):
            v = n.get(key)
            if not isinstance(v, str) or not v.strip():
                raise NodesReadError(
                    "节点库结构不合法（%s）：%s 缺少必要字段 %s 或类型错误" % (
                        path, where, key))
        port = n.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            raise NodesReadError(
                "节点库结构不合法（%s）：%s port 缺失或不是1-65535的整数" % (path, where))


def load_library(path=None):
    """严格读取一次 nodes.json，返回同一次读取的 (nodes, meta) 快照。

    读文件失败、JSON 解析失败或结构不合法时抛 NodesReadError，不返回伪装的空列表；
    只有文件确实不存在时按首次安装/空节点库返回 ([], {})。
    兼容旧版纯数组与 {nodes: [...]} 结构；结构校验见 _validate_library_structure。
    调用方（读取状态或事务）负责先持有节点库锁，保证看到的是同一代提交。
    """
    path = path or NODES_JSON
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return [], {}
    except Exception as exc:
        raise NodesReadError("读取节点库失败（%s）：%s: %s" % (
            path, type(exc).__name__, exc)) from exc
    if isinstance(data, dict):
        nodes = data.get("nodes", [])
        if "meta" in data:
            meta = data.get("meta")
        else:
            meta = {}
    elif isinstance(data, list):
        nodes, meta = data, {}
    else:
        raise NodesReadError("节点库结构不合法（%s）：顶层必须是对象或数组" % path)
    if not isinstance(nodes, list):
        raise NodesReadError("节点库结构不合法（%s）：nodes 必须是数组" % path)
    _validate_library_structure(nodes, meta, path)
    return list(nodes), dict(meta)


def load_nodes_strict(path=None):
    """严格读取节点数组（读取/解析失败抛 NodesReadError，不伪装空库）。"""
    return load_library(path)[0]


def load_meta_strict(path=None):
    """严格读取 meta（读取/解析失败抛 NodesReadError，不伪装空对象）。"""
    return load_library(path)[1]


class LockError(RuntimeError):
    """跨进程节点库锁获取失败（另一个进程正在写/正在维护）。"""


class NodesReadError(RuntimeError):
    """节点库读取/解析失败；不得伪装成正常的空节点库。"""


class CommitRecoveryError(RuntimeError):
    """多文件提交失败且回滚未完成：正式文件可能处于不同代次，需要恢复。"""


def _lock_fh(fh):
    if msvcrt is not None:
        fh.seek(0)
        if os.fstat(fh.fileno()).st_size == 0:
            fh.write(b"0")
            fh.flush()
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
    else:  # pragma: no cover - 非 Windows
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock_fh(fh):
    try:
        if msvcrt is not None:
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:  # pragma: no cover
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass


@contextlib.contextmanager
def file_lock(path, timeout=0.0, label="节点库"):
    """跨进程互斥文件锁（Windows 用 msvcrt.locking，POSIX 用 flock）。

    timeout=0 表示立即失败并抛 LockError（不静默执行）；否则最多等 timeout 秒。
    """
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    deadline = time.time() + max(0.0, float(timeout))
    fh = open(path, "a+b")
    got = False
    try:
        while True:
            try:
                _lock_fh(fh)
                got = True
                break
            except OSError:
                if time.time() >= deadline:
                    raise LockError(f"{label}正被另一个进程操作（锁 {os.path.basename(path)} 被占用）")
                time.sleep(0.1)
        yield
    finally:
        if got:
            _unlock_fh(fh)
        fh.close()


def nodes_lock(timeout=5.0, lock_path=None):
    """节点库写入锁：auto_refresh 提交 / build / nodes_* / pool_build 共用。"""
    if lock_path is None:
        np_abs = os.path.abspath(NODES_JSON)
        lf = os.path.abspath(LOCK_FILE) if LOCK_FILE else ""
        default_lock = os.path.abspath(os.path.join(HERE, "runtime", "pools", ".nodes.lock"))
        default_nodes = os.path.abspath(os.path.join(HERE, "runtime", "pools", "nodes.json"))
        # 只把 NODES_JSON 移走（隔离测试/按实际路径恢复）时，锁跟实际节点库同目录；
        # 否则沿用（可能被测试显式打桩的）LOCK_FILE。
        if (lf == default_lock and np_abs != default_nodes) or (
                lf and os.path.dirname(lf) != os.path.dirname(np_abs)):
            lock_path = os.path.join(os.path.dirname(np_abs), ".nodes.lock")
        else:
            lock_path = lf or os.path.join(os.path.dirname(np_abs), ".nodes.lock")
    return file_lock(lock_path, timeout=timeout, label="节点库")


def _atomic_write_text(path, text):
    """每次写入用唯一临时文件名，避免多进程共享同一个 .tmp 互相覆盖。"""
    path = str(path)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.{time.time_ns()}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    finally:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass


def save_nodes(nodes, path=None, meta=None):
    """原子写 JSON，避免半截文件被内核读到（唯一临时名，可多进程并发）。

    nodes.json 落 {meta, nodes}（meta 缺省沿用旧值）；pool.json 等其它路径原样落配置。
    """
    path = path or NODES_JSON
    data = nodes
    if os.path.basename(path).lower() == "nodes.json":
        if meta is None:
            # 严格读取旧 meta：文件损坏时拒绝写入，不用空 meta 覆盖正式库。
            meta = load_meta_strict(path)
        if not isinstance(meta, dict):
            raise NodesReadError("节点库结构不合法（%s）：meta 必须是对象" % path)
        data = {"meta": meta, "nodes": list(nodes)}
    _atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=1) + "\n")


def _commit_journal_path(nodes_path=None):
    base = os.path.dirname(os.path.abspath(str(nodes_path or NODES_JSON)))
    return os.path.join(base, ".commit-journal.json")


def _atomic_write_bytes(path, data):
    path = str(path)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.{time.time_ns()}.tmp"
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    finally:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass


def _write_commit_journal(path, journal):
    _atomic_write_text(path, json.dumps(journal, ensure_ascii=False, indent=1) + "\n")


def _cleanup_commit_artifacts(journal_path, entries):
    for e in entries or []:
        for key in ("backup", "tmp"):
            p = e.get(key)
            if p:
                try:
                    if os.path.exists(p):
                        os.unlink(p)
                except OSError:
                    pass
    try:
        if journal_path and os.path.exists(journal_path):
            os.unlink(journal_path)
    except OSError:
        pass


def _norm_abs(path):
    return os.path.normcase(os.path.abspath(str(path)))


def _journal_allowed_paths(journal_path, nodes_path=None):
    """返回 journal 中允许出现的正式文件路径、备份目录、临时文件目录。"""
    base = os.path.dirname(os.path.abspath(str(journal_path)))
    nodes_abs = os.path.abspath(str(nodes_path)) if nodes_path else os.path.join(base, "nodes.json")
    allowed_formal = {
        _norm_abs(nodes_abs),
        _norm_abs(os.path.join(base, "nodes.json")),
        _norm_abs(os.path.join(base, "pool.json")),
        _norm_abs(os.path.join(base, "active", "pool.json")),
        _norm_abs(os.path.join(os.path.dirname(base), "active", "pool.json")),
    }
    allowed_dirs = {
        _norm_abs(base),
        _norm_abs(os.path.join(base, "active")),
        _norm_abs(os.path.join(os.path.dirname(base), "active")),
    }
    return base, allowed_formal, allowed_dirs


def _validate_journal_entries(journal_path, j, nodes_path=None):
    """验证 journal 中所有路径都属于节点库预期目录；非法路径直接拒绝，绝不写入/删除。"""
    base, allowed_formal, allowed_dirs = _journal_allowed_paths(journal_path, nodes_path)
    base_norm = _norm_abs(base)
    for idx, e in enumerate(j.get("files") or []):
        if not isinstance(e, dict) or not e.get("path"):
            raise CommitRecoveryError(f"提交记录 {journal_path} 第 {idx} 条缺文件条目；请人工核对节点库")
        raw_path = e.get("path")
        if not isinstance(raw_path, str) or not os.path.isabs(raw_path):
            raise CommitRecoveryError(
                f"提交记录 {journal_path} 包含非绝对正式文件路径：{raw_path!r}；拒绝恢复")
        pnorm = _norm_abs(raw_path)
        if pnorm not in allowed_formal:
            raise CommitRecoveryError(
                f"提交记录 {journal_path} 的正式文件路径不在节点库预期目录：{raw_path}；拒绝恢复")
        old_exists = e.get("old_exists")
        if not isinstance(old_exists, bool):
            raise CommitRecoveryError(
                f"提交记录 {journal_path} 文件 {raw_path} 的 old_exists 非布尔值；拒绝恢复")
        new_sha = e.get("new_sha256")
        if not isinstance(new_sha, str) or not new_sha:
            raise CommitRecoveryError(
                f"提交记录 {journal_path} 文件 {raw_path} 缺 new_sha256；拒绝恢复")
        old_sha = e.get("old_sha256")
        if old_sha is not None and not isinstance(old_sha, str):
            raise CommitRecoveryError(
                f"提交记录 {journal_path} 文件 {raw_path} 的 old_sha256 非法；拒绝恢复")
        if old_exists and not (isinstance(old_sha, str) and old_sha):
            raise CommitRecoveryError(
                f"提交记录 {journal_path} 文件 {raw_path} 缺 old_sha256；拒绝恢复")
        backup = e.get("backup")
        if old_exists:
            if not isinstance(backup, str) or not os.path.isabs(backup):
                raise CommitRecoveryError(
                    f"提交记录 {journal_path} 文件 {raw_path} 的备份路径非法；拒绝恢复")
            b_abs = os.path.abspath(backup)
            if _norm_abs(os.path.dirname(b_abs)) != base_norm or \
                    not os.path.basename(b_abs).startswith(".commit-backup-"):
                raise CommitRecoveryError(
                    f"提交记录 {journal_path} 的备份路径不在预期存储范围：{backup}；拒绝恢复")
        elif backup not in (None, ""):
            raise CommitRecoveryError(
                f"提交记录 {journal_path} 文件 {raw_path} 标记不存在却带备份路径；拒绝恢复")
        tmp = e.get("tmp")
        if tmp is not None:
            if not isinstance(tmp, str) or not os.path.isabs(tmp):
                raise CommitRecoveryError(
                    f"提交记录 {journal_path} 文件 {raw_path} 的临时路径非法；拒绝恢复")
            t_abs = os.path.abspath(tmp)
            t_parent = _norm_abs(os.path.dirname(t_abs))
            if t_parent not in allowed_dirs:
                raise CommitRecoveryError(
                    f"提交记录 {journal_path} 的临时路径不在预期存储范围：{tmp}；拒绝恢复")
            if not os.path.basename(t_abs).endswith(".tmp"):
                raise CommitRecoveryError(
                    f"提交记录 {journal_path} 的临时路径不是 .tmp 文件：{tmp}；拒绝恢复")
    return j


def _read_commit_journal(journal_path, nodes_path=None):
    try:
        with open(journal_path, "r", encoding="utf-8") as fh:
            j = json.load(fh)
    except Exception as exc:
        raise CommitRecoveryError(
            f"提交记录 {journal_path} 无法读取/解析（{type(exc).__name__}: {exc}）；"
            f"请人工核对 nodes.json / pool.json / active/pool.json 是否同一代次") from exc
    if not isinstance(j, dict) or j.get("version") != 1 or not isinstance(j.get("files"), list):
        raise CommitRecoveryError(
            f"提交记录 {journal_path} 结构非法；请人工核对节点库三个文件")
    if not j.get("files"):
        raise CommitRecoveryError(f"提交记录 {journal_path} 没有文件条目；拒绝恢复")
    return _validate_journal_entries(journal_path, j, nodes_path=nodes_path)


def recover_library_commit(nodes_path=None, *, quiet=False):
    """检查并恢复上次异常中断的多文件提交（幂等，只动节点库三个文件与提交记录）。

    调用方必须已持有节点库跨进程锁（nodes_lock/commit_library/build/auto 的约定）。
    - 所有目标文件都已是新内容（hash 匹配）→ 视为提交已完成，清理记录/备份；
    - 否则按备份原子回滚到提交前旧内容；
    - 备份缺失/校验失败/回滚再次失败 → 保留提交记录并抛 CommitRecoveryError，
      明确告知哪些文件需要人工恢复，不假装成功。
    - journal 中任何路径越出节点库预期目录 → 直接 CommitRecoveryError，不写入/删除。
    """
    journal_path = _commit_journal_path(nodes_path)
    if not os.path.isfile(journal_path):
        return {"ok": True, "recovered": False, "action": "none"}
    j = _read_commit_journal(journal_path, nodes_path=nodes_path)
    entries = j["files"]
    all_new = True
    for e in entries:
        path = e.get("path")
        want = e.get("new_sha256")
        try:
            with open(path, "rb") as fh:
                data = fh.read()
            got = hashlib.sha256(data).hexdigest()
        except Exception:
            all_new = False
            break
        if not want or got != want:
            all_new = False
            break
    if all_new:
        _cleanup_commit_artifacts(journal_path, entries)
        if not quiet:
            _auto_log("检测到上次多文件提交已完成但记录未清理：已确认三文件一致并清理提交记录")
        return {"ok": True, "recovered": True, "action": "completed",
                "detail": "上次提交实际已完成，已清理提交记录"}
    errors = []
    for e in reversed(entries):
        path = e.get("path")
        try:
            if e.get("old_exists"):
                backup = e.get("backup")
                if not backup or not os.path.isfile(backup):
                    raise RuntimeError("缺少旧文件备份")
                with open(backup, "rb") as fh:
                    old_data = fh.read()
                want_old = e.get("old_sha256")
                if want_old and hashlib.sha256(old_data).hexdigest() != want_old:
                    raise RuntimeError("旧文件备份校验失败")
                _atomic_write_bytes(path, old_data)
            else:
                if os.path.exists(path):
                    os.unlink(path)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{path}: {type(exc).__name__}: {exc}")
    if errors:
        j["state"] = "rollback_failed"
        j["errors"] = errors
        try:
            _write_commit_journal(journal_path, j)
        except Exception:
            pass
        raise CommitRecoveryError(
            "节点库多文件提交异常中断且自动恢复失败：" + "；".join(errors) +
            f"。请人工核对 nodes.json / pool.json / active/pool.json（提交记录：{journal_path}）")
    _cleanup_commit_artifacts(journal_path, entries)
    if not quiet:
        _auto_log("检测到上次异常中断的多文件提交：已从备份回滚到提交前状态")
    return {"ok": True, "recovered": True, "action": "rolled_back",
            "detail": "已回滚到提交前状态"}


def _write_files_atomic(files):
    """批量提交多个文件（调用方需持有节点库锁）。

    保证范围：进程内失败会原子回滚旧内容；极端情况下（回滚也失败/进程崩溃）
    会留下 .commit-journal.json + 备份，由 recover_library_commit() 在启动/下次提交时
    识别并恢复或明确报错。不是跨崩溃的真正多文件事务，不能宣称任何时刻三文件原子一致。
    """
    files = [(str(path), str(text)) for path, text in files]
    if not files:
        return
    journal_path = _commit_journal_path(files[0][0])
    # 先处理上次崩溃留下的记录；无法恢复时 fail-closed，不覆盖任何正式文件
    recover_library_commit(files[0][0])
    txn = f"{os.getpid()}-{threading.get_ident()}-{time.time_ns()}"
    entries, tmps, replaced = [], [], []
    journal = {"version": 1, "txn": txn, "at": _stamp(), "state": "prepared", "files": entries}
    try:
        os.makedirs(os.path.dirname(journal_path) or ".", exist_ok=True)
        for path, text in files:
            abs_path = os.path.abspath(path)
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            old_exists = os.path.exists(path)
            old_data = None
            if old_exists:
                with open(path, "rb") as fh:
                    old_data = fh.read()
            backup = None
            if old_exists:
                backup = os.path.join(
                    os.path.dirname(journal_path),
                    f".commit-backup-{txn}-{len(entries)}")
                with open(backup, "wb") as fh:
                    fh.write(old_data)
            tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.{time.time_ns()}.tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(text)
            tmps.append(tmp)
            entries.append({
                "path": abs_path,
                "old_exists": old_exists,
                "old_sha256": hashlib.sha256(old_data).hexdigest() if old_data is not None else None,
                "backup": backup,
                "new_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "tmp": tmp,
            })
        _write_commit_journal(journal_path, journal)
        for e in entries:
            os.replace(e["tmp"], e["path"])
            replaced.append(e)
    except Exception as exc:
        # 回滚：只恢复已经被替换过的文件；未替换的文件保持原样，避免对锁定/故障目标做无谓写入
        rollback_errors = []
        for e in reversed(replaced):
            path = e["path"]
            try:
                if e.get("old_exists"):
                    backup = e.get("backup")
                    if not backup or not os.path.isfile(backup):
                        raise RuntimeError("缺少回滚备份")
                    with open(backup, "rb") as fh:
                        old_data = fh.read()
                    _atomic_write_bytes(path, old_data)
                else:
                    if os.path.exists(path):
                        os.unlink(path)
            except Exception as rexc:  # noqa: BLE001
                rollback_errors.append(f"{path}: {type(rexc).__name__}: {rexc}")
        for tmp in tmps:
            try:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            except OSError:
                pass
        if rollback_errors:
            journal["state"] = "rollback_failed"
            journal["errors"] = rollback_errors
            try:
                _write_commit_journal(journal_path, journal)
            except Exception:
                pass
            raise CommitRecoveryError(
                f"多文件提交失败（{type(exc).__name__}: {exc}）且回滚未完成："
                + "；".join(rollback_errors)
                + f"。正式文件可能处于不同代次，请人工核对（提交记录：{journal_path}）") from exc
        _cleanup_commit_artifacts(journal_path, entries)
        raise
    else:
        # 全部替换成功：清理备份/提交记录（失败也不回滚已成功的提交，下次启动会按 hash 收尾）
        _cleanup_commit_artifacts(journal_path, entries)


def _validate_pool_text(text):
    """用 sing-box check 离线校验 pool 配置；没有二进制时跳过（不假装通过）。"""
    if not os.path.isfile(SINGBOX_EXE):
        return False
    td = tempfile.mkdtemp(prefix="poolcheck-")
    try:
        p = os.path.join(td, "pool.json")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        r = subprocess.run([SINGBOX_EXE, "check", "-c", p], capture_output=True, timeout=60,
                           creationflags=hidden_flags())
        if r.returncode != 0:
            out = ((r.stdout or b"") + (r.stderr or b"")).decode("utf-8", "replace").strip()
            raise RuntimeError("pool.json 未通过 sing-box check：" + out[:400])
        return True
    finally:
        shutil.rmtree(td, ignore_errors=True)


def commit_library(nodes, meta=None, *, nodes_path=None, pool_path=None, active_path=None,
                   validate=True, port=DEFAULT_PORT, clash_api=CLASH_API, write_active=True):
    """生成 pool、校验、原子写 nodes.json / pool.json / active/pool.json 三者一致。

    调用方需先持有 nodes_lock（本函数不再取锁，避免重入）；失败抛异常且不改正式文件。
    """
    nodes_path = nodes_path or NODES_JSON
    pool_path = pool_path or POOL_JSON
    active_path = active_path or ACTIVE_POOL
    recover_library_commit(nodes_path)
    meta = dict(meta if meta is not None else load_meta_strict(nodes_path))
    manual = meta.get("manual_tag") or None
    reason = _invalid_manual_tag_reason(nodes, manual, require_usable=True)
    if reason:
        _clear_manual_tag(meta, reason)
        manual = None
    pool = build_pool(nodes, port=port, clash_api=clash_api, manual_tag=manual,
                      write_picked=False)
    meta.update(_picked_meta(nodes, manual))
    nodes_text = json.dumps({"meta": meta, "nodes": list(nodes)}, ensure_ascii=False, indent=1) + "\n"
    pool_text = json.dumps(pool, ensure_ascii=False, indent=1) + "\n"
    if validate:
        _validate_pool_text(pool_text)
    files = [(nodes_path, nodes_text), (pool_path, pool_text)]
    if write_active:
        files.append((active_path, pool_text))
    _write_files_atomic(files)
    return pool, meta


def set_manual(tag, path=None):
    """记住用户手动指定的出口节点（写 meta.manual_tag，供下次 build_pool 用）；传空则回到自动。"""
    tag = (tag or "").strip() or None
    nodes, meta = load_library(path)
    meta["manual_tag"] = tag
    save_nodes(nodes, path, meta=meta)
    return tag


def v2rayn_nodes(db_path=None):
    """只读打开 v2rayN 的 guiNDB.db，导出 ProfileItem 全部行（source=v2rayn, preserve=true）。

    实测：Id 列恒 NULL、凭据在 Password；Path/Flow 列为空，真值在 TransportExtra.Path 与 ProtoExtra.Flow。
    """
    import sqlite3
    db_path = db_path or V2RAYN_DB
    if not os.path.isfile(db_path):
        print("[warn] 旧库不存在，跳过: %s" % db_path, file=sys.stderr)
        return []
    con = sqlite3.connect("file:%s?mode=ro" % db_path.replace("\\", "/"), uri=True)
    con.row_factory = sqlite3.Row
    try:
        rows = list(con.execute("SELECT * FROM ProfileItem"))
    finally:
        con.close()
    out = []
    for row in rows:
        ctype, net = int(row["ConfigType"] or 0), (row["Network"] or "tcp").lower()
        host, port, remark, cred = row["Address"] or "", int(row["Port"] or 0), row["Remarks"] or "", row["Password"] or ""
        tls, sni, fp = (row["StreamSecurity"] or "").lower(), row["Sni"] or "", row["Fingerprint"] or ""
        extra = _json_or_empty(row["TransportExtra"])
        if ctype == 5:                                   # VLESS
            q = {"encryption": "none", "security": tls or "none", "type": net or "tcp"}
            vals = (("sni", sni), ("fp", fp), ("path", extra.get("Path")), ("host", extra.get("Host")),
                    ("flow", _json_or_empty(row["ProtoExtra"]).get("Flow")))
            q.update({k: v for k, v in vals if v})
            uri = "vless://%s@%s:%d?%s#%s" % (cred, host, port, up.urlencode(q, quote_via=up.quote), up.quote(remark))
            ntype = "vless"
        elif ctype == 1:                                 # VMess
            body = {"v": "2", "ps": remark, "add": host, "port": str(port), "id": cred, "sni": sni, "fp": fp,
                    "aid": str(row["AlterId"] or 0), "scy": "auto", "net": net or "tcp", "alpn": "",
                    "type": extra.get("RawHeaderType") or "none", "host": extra.get("Host") or "",
                    "path": extra.get("Path") or "", "tls": "tls" if tls else ""}
            uri = "vmess://" + base64.b64encode(json.dumps(body).encode("utf-8")).decode("ascii")
            ntype = "vmess"
        elif ctype == 11:                                # anytls
            q = dict(security="tls", **({"sni": sni} if sni else {}))
            if _truthy(row["AllowInsecure"]): q["insecure"] = "1"
            uri = "anytls://%s@%s:%d?%s#%s" % (cred, host, port, up.urlencode(q, quote_via=up.quote), up.quote(remark))
            ntype = "anytls"
        else:
            print("[warn] 旧库 ConfigType=%s 未支持，跳过 %s" % (ctype, remark), file=sys.stderr)
            continue
        if not parse_uri(uri, "v2rayn"):
            print("[warn] 旧库行解析失败: %s" % remark, file=sys.stderr)
            continue
        xhttp = net in ("xhttp", "splithttp")
        out.append({
            "id": "v2n-" + hashlib.sha1(uri.encode("utf-8")).hexdigest()[:12],
            "tag": "v2n-%03d" % (len(out) + 1), "remark": remark, "type": ntype, "server": host,
            "port": port, "enabled": not xhttp, "source": "v2rayn", "delay_ms": None,
            "last_test": None, "last_ok": None, "raw_uri": uri,
            "note": V2RAYN_NOTE if xhttp else "", "preserve": True,
        })
    return out


def _identity(n):
    return (n or {}).get("raw_uri") or (n or {}).get("id") or ""


def collect_nodes(sources=None, use_probe=True, probe_timeout=2, keep_dead=False,
                  db_path=None, include_v2rayn=True):
    """抓源 -> 解析 -> 过滤 -> 去重 -> TCP 粗筛 -> 并入 v2rayn 旧库。不读不写正式库。"""
    db_path = db_path or V2RAYN_DB
    stats = dict(raw=0, parsed=0, drop_scheme=0, drop_xhttp=0, drop_invalid=0, dup=0,
                 tcp_ok=0, tcp_bad=0)
    src_list = SUB_SOURCES if sources is None else sources
    entries, statuses = fetch_subs_status(src_list)
    stats["source_status"] = statuses
    seen, nodes = set(), []
    for source, uri in entries:
        stats["raw"] += 1
        if uri.split("://", 1)[0].lower() in DROP_SCHEMES:
            stats["drop_scheme"] += 1
            continue
        p = parse_uri(uri, source)
        if not p:
            stats["drop_invalid"] += 1
            continue
        if p["xhttp"]:
            stats["drop_xhttp"] += 1
            continue
        stats["parsed"] += 1
        key = hashlib.sha1(("%s|%s|%s|%s|%s" % (p["type"], p["server"].lower(), p["port"],
                                                p["uuid"] or p["password"], p["net"])).encode()).hexdigest()
        if key in seen:
            stats["dup"] += 1
            continue
        seen.add(key)
        nodes.append({
            "id": "%s-%s" % (SRC_ABBR.get(source, "sub"), hashlib.sha1(uri.encode("utf-8")).hexdigest()[:10]),
            "tag": "", "remark": p["remark"] or "%s:%d" % (p["server"], p["port"]), "type": p["type"],
            "server": p["server"], "port": p["port"], "enabled": True, "source": source,
            "delay_ms": None, "last_test": None, "last_ok": None, "raw_uri": uri, "note": ""})
    if use_probe and nodes:
        with ThreadPoolExecutor(max_workers=32) as ex:
            oks = list(ex.map(lambda n: probe_tcp(n["server"], n["port"], probe_timeout), nodes))
        kept = []
        for n, ok in zip(nodes, oks):
            stats["tcp_ok" if ok else "tcp_bad"] += 1
            if not ok:
                n["enabled"], n["note"] = False, "TCP 粗筛不通"
            if ok or keep_dead:
                kept.append(n)   # 默认丢弃不通节点（2026-12-15 用户裁决：只留能用的）
        nodes = kept
    if include_v2rayn:
        nodes += v2rayn_nodes(db_path)
    return nodes, stats


def _parse_stamp(value):
    try:
        return time.mktime(time.strptime(str(value), "%Y-%m-%d %H:%M:%S"))
    except Exception:
        return None


def _stale_expired(node, now_epoch=None, ttl_days=None):
    since = node.get("stale_since")
    if not since:
        return False
    ts = _parse_stamp(since)
    if ts is None:
        return False
    ttl = STALE_TTL_DAYS if ttl_days is None else ttl_days
    now = time.time() if now_epoch is None else now_epoch
    return (now - ts) > float(ttl) * 86400.0


def merge_prev(nodes, prev_nodes, failed_sources=None, now_str=None, stale_ttl_days=None):
    """按稳定身份（raw_uri/id）合并新旧数据：客观节点信息用新的，用户管理字段保留旧的。

    保留：tag / enabled / remark（旧值非空时）/ note / last_test / last_ok / delay_ms；
    source=manual 的手动节点即使不在订阅里也原样保留；
    订阅源本轮抓取失败（failed_sources）时，该源的历史节点保留并标记 stale
    （stale_since / stale_reason），超过 STALE_TTL_DAYS 后不再保留。
    """
    prev_nodes = prev_nodes or []
    failed_sources = set(failed_sources or [])
    now_str = now_str or _stamp()
    now_epoch = _parse_stamp(now_str) or time.time()
    prev_by_uri = {n.get("raw_uri"): n for n in prev_nodes if n.get("raw_uri")}
    prev_by_id = {n.get("id"): n for n in prev_nodes if n.get("id")}
    out, seen = [], set()
    for n in nodes:
        p = prev_by_uri.get(n.get("raw_uri")) or prev_by_id.get(n.get("id"))
        if p:
            if p.get("tag"):
                n["tag"] = p["tag"]
            if "enabled" in p:
                n["enabled"] = bool(p.get("enabled"))
            if str(p.get("remark") or "").strip():
                n["remark"] = p["remark"]
            n["note"] = p.get("note", n.get("note", ""))
            for k in ("delay_ms", "last_test", "last_ok"):
                if p.get(k) is not None:
                    n[k] = p[k]
            if p.get("preserve"):
                n["preserve"] = True
            # 源成功返回了该节点：清除之前的 stale 标记
            n.pop("stale", None)
            n.pop("stale_since", None)
            n.pop("stale_reason", None)
        out.append(n)
        if _identity(n):
            seen.add(_identity(n))
    for p in prev_nodes:
        ident = _identity(p)
        if not ident or ident in seen:
            continue
        if p.get("source") == "manual":
            out.append(dict(p))
            seen.add(ident)
            continue
        if p.get("source") in failed_sources:
            since = p.get("stale_since") or now_str
            c = dict(p)
            c["stale"] = True
            c["stale_since"] = since
            c["stale_reason"] = "source_failed"
            if _stale_expired(c, now_epoch, stale_ttl_days):
                continue
            out.append(c)
            seen.add(ident)
        # 源成功（ok/empty）但节点已不在本轮结果里：按正常更新丢弃
    return out


def _assign_tags(nodes, prev_nodes):
    """tag 按身份沿用旧库；新节点按来源续编号，避开旧库已占用的 tag。"""
    prev_by_key = {}
    for p in prev_nodes or []:
        k = _identity(p)
        if k:
            prev_by_key[k] = p
    used, seq = set(), collections.Counter()
    for p in prev_nodes or []:
        t = p.get("tag") or ""
        if t:
            used.add(t)
            ab, _, num = t.rpartition("-")
            if ab and num.isdigit():
                seq[ab] = max(seq[ab], int(num))
    for n in nodes:
        if not n.get("tag"):
            p = prev_by_key.get(_identity(n))
            t = (p or {}).get("tag") or ""
            if t:
                n["tag"] = t
    for n in nodes:
        if n.get("tag"):
            used.add(n["tag"])
            continue
        ab = SRC_ABBR.get(n.get("source"), "sub")
        while True:
            seq[ab] += 1
            cand = "%s-%03d" % (ab, seq[ab])
            if cand not in used:
                n["tag"] = cand
                used.add(cand)
                break


def build(sources=None, use_probe=True, probe_timeout=2, keep_dead=False, out_dir=None,
          db_path=None, include_v2rayn=True):
    """抓源 -> 解析 -> 过滤 -> 去重 -> TCP 粗筛 -> 合并旧库 -> 写 nodes.json / pool.json。

    写入阶段持有跨进程节点库锁，并把 nodes.json / pool.json / active/pool.json 作为一组提交。
    """
    out_dir = out_dir or POOL_DIR
    nodes_path = os.path.join(out_dir, "nodes.json")
    pool_path = os.path.join(out_dir, "pool.json")
    is_default = os.path.abspath(out_dir) == os.path.abspath(POOL_DIR)
    active_path = ACTIVE_POOL if is_default else os.path.join(out_dir, "active", "pool.json")
    lock_path = LOCK_FILE if is_default else os.path.join(out_dir, ".nodes.lock")
    fresh, stats = collect_nodes(sources=sources, use_probe=use_probe,
                                 probe_timeout=probe_timeout, keep_dead=keep_dead,
                                 db_path=db_path, include_v2rayn=include_v2rayn)
    statuses = stats.get("source_status") or []
    failed_sources = {x.get("source") for x in statuses if x.get("fetch_status") == "failed"}
    if statuses and all(x.get("fetch_status") == "failed" for x in statuses):
        raise RuntimeError("所有订阅源抓取失败（" + ", ".join(str(x.get("source")) for x in statuses)
                           + "），保留正式节点库不变")
    now_str = _stamp()
    with nodes_lock(timeout=30.0, lock_path=lock_path):
        recover_library_commit(nodes_path)
        prev, meta = load_library(nodes_path)
        nodes = merge_prev(fresh, prev, failed_sources=failed_sources, now_str=now_str)
        _assign_tags(nodes, prev)
        meta["sources"] = statuses
        meta["stale_count"] = sum(1 for n in nodes if n.get("stale"))
        pool, _meta = commit_library(nodes, meta, nodes_path=nodes_path, pool_path=pool_path,
                                     active_path=active_path, validate=is_default,
                                     write_active=is_default or os.path.isdir(os.path.dirname(active_path)))
    by_src = dict(collections.Counter(n["source"] for n in nodes))
    print("[build] raw=%d parsed=%d drop_scheme=%d drop_xhttp=%d invalid=%d dup=%d tcp_ok=%d tcp_bad=%d" % (
        stats["raw"], stats["parsed"], stats["drop_scheme"], stats["drop_xhttp"], stats["drop_invalid"],
        stats["dup"], stats["tcp_ok"], stats["tcp_bad"]))
    print("[build] nodes=%d enabled=%d by_source=%s" % (
        len(nodes), sum(1 for n in nodes if n["enabled"]), json.dumps(by_src, ensure_ascii=False, sort_keys=True)))
    print("[build] outbounds=%d (=enabled+4) wrote %s , %s" % (
        len(pool["outbounds"]), nodes_path, pool_path))
    return nodes, pool, stats


def _auto_log(msg):
    line = "%s | %s" % (_stamp(), msg)
    print(line)
    try:
        os.makedirs(os.path.dirname(AUTO_LOG), exist_ok=True)
        with open(AUTO_LOG, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except Exception:
        pass


def _port_owner(port):
    """谁在监听该 TCP 端口（netstat -ano + tasklist 映像名）。返回 {pid, exe}。"""
    try:
        r = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, timeout=8,
                           creationflags=hidden_flags())
        text = r.stdout.decode("gbk", errors="replace")
        for line in text.splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[3].upper() == "LISTENING" \
                    and parts[1].endswith(":" + str(port)):
                try:
                    pid = int(parts[4])
                except ValueError:
                    continue
                exe = ""
                try:
                    out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH", "/FO", "CSV"],
                                         capture_output=True, timeout=8,
                                         creationflags=hidden_flags()).stdout
                    txt = out.decode("gbk", errors="replace").strip()
                    m = re.match(r'"([^"]*)"', txt)
                    if m:
                        exe = m.group(1)
                except Exception:
                    pass
                return {"pid": pid, "exe": exe}
    except Exception:
        pass
    return {"pid": None, "exe": ""}


def _port_in_use(port):
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=0.4):
            return True
    except Exception:
        return False


def _pool_ready(port, api, proc=None, timeout=30.0):
    """等本次临时 sing-box 就绪：进程存活 + 端口与 clash_api 的监听者确实是这个 pid。

    只看端口监听或 API 能回包不够：已有其他服务占着 17999/9099 时会被误认为
    本次临时内核，进而把节点测速打到别的服务的 Clash API 上。
    """
    try:
        api_port = int(str(api).rsplit(":", 1)[-1])
    except ValueError:
        return False
    end = time.time() + timeout
    while time.time() < end:
        if proc is not None and proc.poll() is not None:
            return False
        owner = _port_owner(port)
        if owner.get("pid"):
            ok_pid = (proc is None) or (int(owner["pid"]) == int(proc.pid))
            if ok_pid:
                api_owner = _port_owner(api_port)
                if api_owner.get("pid") and (proc is None or int(api_owner["pid"]) == int(proc.pid)):
                    try:
                        with ur.build_opener(ur.ProxyHandler({})).open(
                                "http://%s/proxies/proxy" % api, timeout=2) as r:
                            if r.status == 200:
                                return True
                    except Exception:
                        pass
        time.sleep(0.5)
    return False


def _stop_temp_proc(proc):
    """确认临时测速进程退出；返回 (是否已退出, 说明)。"""
    if proc is None:
        return True, ""
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
                try:
                    proc.wait(timeout=3)
                except Exception:
                    pass
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"
    if proc.poll() is None:
        return False, f"pid={getattr(proc, 'pid', '?')} 仍在运行"
    return True, ""


def _merge_auto_final(staged, latest_nodes, now_str=None, stale_ttl_days=None):
    """把本次自动维护的结果与提交时刻的最新正式库合并，不覆盖期间的用户修改。

    - 最新库里的手动节点（source=manual）全部保留；期间被删掉的手动节点不会被重新加回；
    - 期间新增的节点、用户禁用状态、备注/备注/标签一律以最新库为准；
    - 若最新库对同一节点有更新的测速时间，以最新的测速结果为准；
    - 最新库里的 stale 节点保留（超过保留时效的丢弃），disabled 状态保留。
    """
    latest_nodes = latest_nodes or []
    now_epoch = _parse_stamp(now_str) if now_str else time.time()
    latest_by_id = {_identity(n): n for n in latest_nodes if _identity(n)}
    out, seen = [], set()
    for n in staged:
        ident = _identity(n)
        if n.get("source") == "manual":
            continue   # 手动节点以最新正式库为准（避免复活已删的手动节点）
        cur = latest_by_id.get(ident)
        if cur is not None:
            if cur.get("tag"):
                n["tag"] = cur["tag"]
            if "enabled" in cur:
                n["enabled"] = bool(cur.get("enabled"))
            if str(cur.get("remark") or "").strip():
                n["remark"] = cur["remark"]
            n["note"] = cur.get("note", n.get("note", ""))
            if str(cur.get("last_test") or "") > str(n.get("last_test") or ""):
                for k in ("delay_ms", "last_test", "last_ok"):
                    n[k] = cur.get(k)
        out.append(n)
        if ident:
            seen.add(ident)
    for cur in latest_nodes:
        ident = _identity(cur)
        if ident and ident in seen:
            continue
        # 保留：手动节点（含期间新增的）+ 用户已禁用的节点 + stale 节点
        if cur.get("source") == "manual" or cur.get("enabled") is False or cur.get("stale"):
            if cur.get("stale") and _stale_expired(cur, now_epoch, stale_ttl_days):
                continue
            out.append(dict(cur))
            if ident:
                seen.add(ident)
    return out


def _apply_manual_tag_rule(meta, final_nodes, stamp):
    """manual_tag 只在对应节点仍存在、启用、测速可用时保留；否则清除并留记录。"""
    tag = meta.get("manual_tag")
    if not tag:
        return None
    by_tag = {n.get("tag"): n for n in final_nodes if n.get("tag")}
    rec = by_tag.get(tag)
    reason = ""
    if rec is None:
        reason = "节点已不存在"
    elif not rec.get("enabled"):
        reason = "被用户禁用"
    elif _delay(rec) is None or not rec.get("last_ok"):
        reason = "测速不可用"
    if reason:
        _clear_manual_tag(meta, reason, stamp)
        _auto_log(f"清除手动出口选择 {tag}：{reason}")
        return reason
    meta.pop("manual_tag_cleared", None)
    return None


def auto_refresh(workers=16, timeout=5000, keep_dead=False):
    """开机自动维护节点池：抓源 → TCP 粗筛 → 临时 sing-box 实测延迟 → 只留能用 → 按质量排序 → 统一提交。

    中间过程全部在临时目录，不提前覆盖正式 nodes.json / pool.json；
    提交时在节点库锁内与最新正式库合并（保留手动节点/禁用/备注等用户设置），
    校验后原子写入 nodes.json / pool.json / active/pool.json。
    失败时正式文件完全不动（不再用旧备份回写，避免覆盖其他进程的合法修改）。
    """
    t0 = time.time()
    try:
        with file_lock(AUTO_LOCK_FILE, timeout=0.0, label="节点自动维护"):
            return _auto_refresh_inner(workers, timeout, keep_dead, t0)
    except LockError as exc:
        _auto_log("已有节点自动维护在运行，本次跳过：" + str(exc))
        return {"ok": False, "busy": True, "error": str(exc), "elapsed_s": round(time.time() - t0, 1)}


def _auto_refresh_inner(workers, timeout, keep_dead, t0):
    _auto_log("=== 节点池自动维护开始 ===")
    tmpdir = tempfile.mkdtemp(prefix="nodes-auto-")
    proc, err_fh = None, None
    keep_tmp = False
    try:
        fresh, stats = collect_nodes(keep_dead=keep_dead)
        statuses = stats.get("source_status") or []
        failed_sources = {x.get("source") for x in statuses if x.get("fetch_status") == "failed"}
        if statuses:
            _auto_log("抓源状态 " + " ".join(
                f"{x.get('source')}={x.get('fetch_status')}({x.get('raw_count')})"
                + (f"[{x.get('error_type')}]" if x.get("error_type") else "")
                for x in statuses))
        if statuses and all(x.get("fetch_status") == "failed" for x in statuses):
            raise RuntimeError("所有订阅源抓取失败（"
                               + ", ".join(str(x.get("source")) for x in statuses)
                               + "），保留正式节点库不变")
        now_str = _stamp()
        with nodes_lock(timeout=10.0):
            recover_library_commit(NODES_JSON)
            prev_snapshot, _prev_meta = load_library(NODES_JSON)
        nodes = merge_prev(fresh, prev_snapshot, failed_sources=failed_sources, now_str=now_str)
        _assign_tags(nodes, prev_snapshot)
        targets = [n for n in nodes
                   if n.get("enabled") and n.get("tag") and n.get("source") != "manual"]
        _auto_log("抓源完成 raw=%d parsed=%d tcp_ok=%d tcp_bad=%d 入池=%d 待测速=%d" % (
            stats["raw"], stats["parsed"], stats["tcp_ok"], stats["tcp_bad"], len(nodes), len(targets)))
        if not targets:
            raise RuntimeError("抓源后没有可测速的节点")

        # 启动前检查固定端口：被别的服务占着就失败，绝不把已有服务误认为临时内核
        api_port = int(str(AUTO_API).rsplit(":", 1)[-1])
        for p in (AUTO_PORT, api_port):
            if _port_in_use(p):
                owner = _port_owner(p)
                raise RuntimeError(
                    f"临时测速端口 {p} 已被占用（pid={owner.get('pid')}, "
                    f"exe={owner.get('exe') or '未知'}），本次不测速")
        if not os.path.isfile(SINGBOX_EXE):
            raise RuntimeError("缺少临时测速用的 sing-box 二进制：" + SINGBOX_EXE)

        cfg_path = os.path.join(tmpdir, "pool-test.json")
        with open(cfg_path, "w", encoding="utf-8") as fh:
            json.dump(build_pool(nodes, port=AUTO_PORT, clash_api=AUTO_API, write_picked=False),
                      fh, ensure_ascii=False)
        err_path = os.path.join(tmpdir, "singbox-stderr.log")
        err_fh = open(err_path, "wb")
        proc = subprocess.Popen([SINGBOX_EXE, "run", "-c", cfg_path], cwd=HERE,
                                stdout=err_fh, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL,
                                creationflags=hidden_flags())
        if not _pool_ready(AUTO_PORT, AUTO_API, proc=proc, timeout=30):
            try:
                err_fh.flush()
                with open(err_path, "rb") as fh:
                    tail = fh.read()[-400:].decode("utf-8", "replace")
            except Exception:
                tail = ""
            raise RuntimeError("临时 sing-box 没起来（端口 %d / clash_api %s，exit=%s）：%s" % (
                AUTO_PORT, AUTO_API, proc.poll(), tail.strip()))
        with ThreadPoolExecutor(max_workers=max(1, int(workers))) as ex:
            delays = list(ex.map(
                lambda n: clash_delay(n["tag"], timeout=timeout, api=AUTO_API), targets))
        stamp = _stamp()
        ok = 0
        for n, d in zip(targets, delays):
            n["delay_ms"], n["last_test"], n["last_ok"] = d, stamp, bool(d)
            if d:
                ok += 1
        kept, dropped = prune_and_sort(nodes)
        _auto_log("测速完成 ok=%d fail=%d（耗时 %.1fs）→ 保留 %d 剔除 %d" % (
            ok, len(targets) - ok, time.time() - t0, len(kept), dropped))
        if not kept:
            raise RuntimeError("测速后没有可用节点")

        with nodes_lock(timeout=10.0):
            latest_nodes, latest_meta = load_library(NODES_JSON)
            latest_meta = dict(latest_meta or {})
            final = _merge_auto_final(kept, latest_nodes, now_str=stamp)
            meta = latest_meta
            meta.update({
                "tested_at": stamp, "total_nodes": len(nodes),
                "enabled": sum(1 for n in final if n.get("enabled")), "ok": ok,
                "fail": len(targets) - ok, "clash_api": AUTO_API, "delay_url": DELAY_URL,
                "timeout_ms": int(timeout), "workers": int(workers),
                "elapsed_s": round(time.time() - t0, 1),
                "sources": statuses,
                "stale_count": sum(1 for n in final if n.get("stale")),
                "note": "auto_refresh：临时 sing-box 测速；只留 last_ok 且有 delay 的节点，按延迟升序排；"
                        "手动节点/用户禁用状态/失败源历史节点(stale)保留",
            })
            _apply_manual_tag_rule(meta, final, stamp)
            _pool, meta = commit_library(final, meta, validate=True)
        fastest = [{"tag": n["tag"], "delay_ms": n.get("delay_ms")}
                   for n in sorted(final, key=rank_key)[:3] if _delay(n) is not None]
        _auto_log("=== 完成 保留=%d 剔除=%d 最快=%s 耗时=%.1fs ===" % (
            len(final), dropped, fastest[:1], time.time() - t0))
        return {"ok": True, "kept": len(final), "dropped": dropped, "ok_count": ok,
                "fastest": fastest, "elapsed_s": round(time.time() - t0, 1)}
    except Exception as exc:  # noqa: BLE001
        _auto_log("失败（正式节点库未改动）：%s: %s" % (type(exc).__name__, exc))
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc),
                "elapsed_s": round(time.time() - t0, 1)}
    finally:
        try:
            if err_fh is not None:
                err_fh.close()
        except Exception:
            pass
        gone, why = _stop_temp_proc(proc)
        if not gone:
            keep_tmp = True
            _auto_log(f"警告：临时测速内核未能退出（{why}），诊断目录保留：{tmpdir}")
        if not keep_tmp:
            shutil.rmtree(tmpdir, ignore_errors=True)


def main(argv):
    """CLI：build 生成 nodes.json 与 pool.json；auto 开机自动维护；其余打印用法。"""
    args = argv[1:]
    if args[:1] == ["build"]:
        build(use_probe="--no-probe" not in args, keep_dead="--keep-dead" in args,
              out_dir=args[args.index("--out") + 1] if "--out" in args else None)
        return 0
    if args[:1] == ["auto"]:
        r = auto_refresh()
        return 0 if r.get("ok") else 1
    print("用法: nodes.py build [--no-probe] [--keep-dead] [--out DIR] | nodes.py auto", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
