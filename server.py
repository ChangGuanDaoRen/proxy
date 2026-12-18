"""go控制面板的HTTP层：路由、鉴权、参数校验，动作统一转给core。

默认只绑127.0.0.1:8801；认证、局域网访问都由config.json显式开启。
"""
from __future__ import annotations

import atexit
import hmac
import ipaddress
import json
import mimetypes
import os
import re
import socket
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    import msvcrt
except ImportError:  # pragma: no cover - 非 Windows
    msvcrt = None
try:
    import fcntl
except ImportError:  # pragma: no cover - 非 POSIX
    fcntl = None

import core

HERE = Path(__file__).resolve().parent
STATIC = HERE / "static"
MAX_BODY = 2 * 1024 * 1024
# 导入阶段只读配置/状态，不在端口绑定前迁移配置、拉起内核或恢复 TUN；
# main() 拿到单实例锁并成功 bind 后再调用 C.startup()。
C = core.Core(defer_startup=True)


class PanelHTTPServer(ThreadingHTTPServer):
    """禁用地址复用，避免 Windows 上同端口重复绑定；daemon 线程随进程退出。"""
    allow_reuse_address = False
    daemon_threads = True


def _instance_lock_path():
    return Path(getattr(core, "RUNTIME", HERE / "runtime")) / ".panel.lock"


class _InstanceLock:
    """轻量单实例文件锁：拿不到锁说明已有面板在控制同一份 runtime。"""

    def __init__(self, path):
        self.path = Path(path)
        self.fh = None

    def acquire(self):
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.fh = open(self.path, "a+b")
            if msvcrt is not None:
                self.fh.seek(0)
                if os.fstat(self.fh.fileno()).st_size == 0:
                    self.fh.write(b"0")
                    self.fh.flush()
                self.fh.seek(0)
                msvcrt.locking(self.fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:  # pragma: no cover - 非 Windows
                fcntl.flock(self.fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except Exception:
            try:
                if self.fh is not None:
                    self.fh.close()
            except Exception:
                pass
            self.fh = None
            return False

    def release(self):
        fh, self.fh = self.fh, None
        if fh is None:
            return
        try:
            if msvcrt is not None:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:  # pragma: no cover
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except Exception:
            pass
        try:
            fh.close()
        except Exception:
            pass


def public_config(cfg):
    """面板认证令牌不回发给页面，避免出现在浏览器可见的响应里。"""
    out = json.loads(json.dumps(cfg))
    if out.get("service", {}).get("auth_token"):
        out["service"]["auth_token"] = "***"
    return out


def dispatch(name, params):
    p = params or {}
    table = {
        "state": lambda: {"ok": True, "state": C.state()},
        "kernel.start": lambda: C.start(p.get("preset_id")),
        "kernel.ensure": lambda: C.kernel_ensure(),
        "kernel.stop": lambda: C.stop(),
        "all.off": lambda: C.all_off(),
        "proxy.restore": lambda: C.restore_proxy(),
        "proxy.disable_dead": lambda: C.disable_dead_local_proxy(bool(p.get("confirm")), p.get("snapshot")),
        "proxy.restore_repair": lambda: C.restore_repaired_proxy(),
        "proxy.scope": lambda: C.set_scope(p.get("scope"), p.get("browser")),
        "config.text": lambda: C.config_text(p.get("preset_id")),
        "config.save_text": lambda: C.config_save_text(p.get("preset_id"), p.get("text", "")),
        "source.test": lambda: C.source_test(p.get("template_id"), p.get("slot", 1)),
        "config.prepare": lambda: C.prepare_fetch(p.get("template_id"), p.get("slot", 1), p.get("preset_id")),
        "config.commit": lambda: C.commit(p.get("token", "")),
        "log.tail": lambda: {"ok": True, "lines": C.log_tail(p.get("n", 80))},
        # 第二轮：全通道更新矩阵、显式出口探测
        "update.matrix": lambda: C.update_matrix(),
        "browser.list": lambda: C.browser_list(),
        "browser.scan": lambda: C.browser_scan(),
        "outlet.probe": lambda: C.outlet_probe(p.get("url"), p.get("timeout", 6)),
        # 第四轮：把「被代理对象 / 内核」做成点选即切的操作台，内部模板不再暴露
        "target.list": lambda: C.targets(),
        "target.switch": lambda: C.switch_target(p.get("target_id")),
        "targets.set_active": lambda: C.set_active_objects(p.get("ids") or []),
        "kernel.switch": lambda: C.switch_kernel(p.get("preset_id")),
        "kernel.select": lambda: C.select_kernel(p.get("preset_id")),
        "local.ensure": lambda: C.local_ensure(),
        # 第五轮：可新建/删除/重命名的具名代理对象，支持同时代理多个对象
        "object.add": lambda: C.object_add(p.get("obj") or {}),
        "object.update": lambda: C.object_update(p.get("id"), p.get("patch") or {}),
        "object.delete": lambda: C.object_delete(p.get("id")),
        # 阶段4：节点池（与「原有内核」互斥）与当前模式查询
        "nodes.state": lambda: C.nodes_state(),
        "nodes.test": lambda: C.nodes_test(),
        "nodes.add": lambda: C.nodes_add(p.get("node") or {}),
        "nodes.delete": lambda: C.nodes_delete(p.get("tag")),
        "nodes.patch": lambda: C.nodes_patch(p.get("tag"), p.get("patch") or {}),
        "nodes.update": lambda: C.nodes_update(),
        "pool.build": lambda: C.pool_build(),
        "pool.select": lambda: C.pool_select(p.get("tag")),
        "pool.apply": lambda: C.pool_apply(bool(p.get("full"))),
        "kernel.apply": lambda: C.kernel_apply(p.get("preset")),
        "mode.get": lambda: C.mode(),
        # 阶段5：TUN全局接管（独立引擎 + 统一规则，与出口内核解耦）
        "tun.status": lambda: C.tun_status(force=True),
        "tun.preflight": lambda: C.tun_preflight(p.get("preset_id")),
        "tun.start": lambda: C.tun_start(p.get("preset_id")),
        "tun.stop": lambda: C.tun_stop(p.get("reason") or "用户关闭TUN"),
        "tun.enable": lambda: C.tun_set_enabled(p.get("on", True), p.get("preset_id")),
        "tun.outlet": lambda: C.tun_outlet_sync(p.get("preset_id")),
        "tun.recover": lambda: C.tun_recover(),
        "tun.explain": lambda: C.tun_explain(p.get("conn") or {}),
        "tun.adapters": lambda: C.adapters_matrix(),
    }
    fn = table.get(name)
    if not fn:
        return {"ok": False, "error": f"未知动作 {name}"}
    try:
        return fn()
    except Exception as e:
        C.log(f"动作 {name} 异常：{type(e).__name__}: {e}")
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "go-panel/1"

    def log_message(self, fmt, *args):
        # 默认实现会把完整URL打到stderr，这里只留方法和状态码。
        try:
            sys.stderr.write("%s - %s\n" % (self.command, fmt % args))
        except Exception:
            pass

    def _send(self, code, obj, ctype="application/json; charset=utf-8"):
        body = obj if isinstance(obj, bytes) else json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _header_values(self, name):
        """取某个请求头的全部值（兼容测试里用普通 dict 充当 headers 的情况）。"""
        h = self.headers
        try:
            if hasattr(h, "get_all"):
                vals = h.get_all(name)
                return [str(x) for x in (vals or [])]
        except Exception:
            pass
        try:
            keys = [name] if name in h else []
            if not keys:
                keys = [k for k in h.keys() if str(k).lower() == name.lower()]
            return [str(h[k]) for k in keys]
        except Exception:
            return []

    def _listen_port(self):
        """当前服务实际监听的端口：优先真实 socket，其次配置值。"""
        srv = getattr(self, "server", None)
        try:
            addr = getattr(srv, "server_address", None)
            if addr and len(addr) >= 2:
                p = int(addr[1])
                if 1 <= p <= 65535:
                    return p
        except Exception:
            pass
        try:
            return int((C.config.get("service") or {}).get("port") or 0)
        except Exception:
            return 0

    @staticmethod
    def _parse_host_port(raw, default_port=None):
        """严格解析 Host / Origin 的 host[:port]；非法格式返回 None。"""
        s = str(raw or "").strip()
        if not s or len(s) > 255:
            return None
        if any(ch in s for ch in "\r\n\t /\\@?#"):
            return None
        if s.startswith("["):
            end = s.find("]")
            if end <= 1:
                return None
            host = s[1:end].lower()
            rest = s[end + 1:]
            if rest == "":
                port = default_port
            elif rest.startswith(":") and rest[1:].isdigit():
                port = int(rest[1:])
            else:
                return None
            try:
                ip = ipaddress.ip_address(host)
            except ValueError:
                return None
            if ip.version != 6:
                return None
        else:
            if s.count(":") > 1:
                return None
            if ":" in s:
                host, p = s.rsplit(":", 1)
                if not p.isdigit():
                    return None
                port = int(p)
            else:
                host, port = s, default_port
            host = host.lower().rstrip(".")
            if not host or not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host):
                return None
            if ".." in host or ".-" in host or "-." in host:
                return None
        if port is None or not (1 <= int(port) <= 65535):
            return None
        return host, int(port)

    @staticmethod
    def _is_loopback_host(host):
        if str(host).lower() == "localhost":
            return True
        try:
            ip = ipaddress.ip_address(str(host))
            if ip.version == 6 and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            return bool(ip.is_loopback)
        except ValueError:
            return False

    def _host_ok(self):
        """校验 TCP 对端 + HTTP Host/端口。

        本机模式必须同时满足：对端是回环、Host 是 localhost/回环 IP、端口等于实际监听端口。
        allow_lan 模式保留局域网访问，但仍校验 Host 格式与端口，认证由 _auth_ok 强制。
        任何 service 配置类型不合法（如 allow_lan="false"）一律 fail-closed 拒绝。
        """
        svc = C.config.get("service") if isinstance(getattr(C, "config", None), dict) else None
        if core.validate_service_config(svc):
            return False
        allow_lan = svc.get("allow_lan") is True
        if not allow_lan:
            try:
                peer = str(self.client_address[0])
            except Exception:
                return False
            if peer.startswith("::ffff:"):
                peer = peer[7:]
            try:
                if not ipaddress.ip_address(peer).is_loopback:
                    return False
            except ValueError:
                return False
        hosts = self._header_values("Host")
        if len(hosts) != 1:
            return False
        parsed = self._parse_host_port(hosts[0])
        if parsed is None:
            return False
        host, port = parsed
        if port != self._listen_port():
            return False
        if allow_lan:
            return True
        return self._is_loopback_host(host)

    def _auth_ok(self):
        """认证独立 fail-closed：allow_lan=true 时无论 auth_enabled 是什么都强制令牌。"""
        svc = C.config.get("service") if isinstance(getattr(C, "config", None), dict) else None
        if core.validate_service_config(svc):
            return False          # 配置类型不合法：直接拒绝
        allow_lan = svc.get("allow_lan") is True
        auth_enabled = svc.get("auth_enabled") is True
        if allow_lan and not auth_enabled:
            return False          # LAN 模式未开认证：绝不因为 auth_enabled=false 就放行
        if not auth_enabled and not allow_lan:
            return True
        token = svc.get("auth_token")
        if not isinstance(token, str) or not token.strip():
            return False          # 开了认证或 LAN 却没有令牌：fail-closed
        got = str(self.headers.get("Authorization", ""))
        return hmac.compare_digest(got, "Bearer " + token)

    def _origin_ok(self):
        """校验状态修改请求的 Origin；没有 Origin 的本地非浏览器客户端放行。

        浏览器跨站 POST/PUT 会带 Origin（或 Sec-Fetch-Site），必须与当前 Host/端口同源；
        recover.py 等本地 Python 客户端不带 Origin，继续允许，但 Host/端口/认证仍然严格校验。
        """
        origins = self._header_values("Origin")
        if not origins:
            return True
        if len(origins) != 1:
            return False
        raw = origins[0].strip()
        if not raw or raw.lower() == "null":
            return False
        try:
            u = urllib.parse.urlsplit(raw)
        except Exception:
            return False
        if u.scheme not in ("http", "https") or not u.netloc:
            return False
        if u.username is not None or u.password is not None:
            return False
        if u.path not in ("", "/") or u.query or u.fragment:
            return False
        try:
            host = (u.hostname or "").lower().rstrip(".")
            port = int(u.port) if u.port is not None else (443 if u.scheme == "https" else 80)
        except ValueError:
            return False
        hosts = self._header_values("Host")
        if len(hosts) != 1:
            return False
        req = self._parse_host_port(hosts[0])
        if req is None:
            return False
        req_host, req_port = req
        if port != req_port or host != req_host:
            return False
        svc = C.config.get("service") if isinstance(getattr(C, "config", None), dict) else None
        if core.validate_service_config(svc):
            return False
        if svc.get("allow_lan") is not True:
            return self._is_loopback_host(host)
        return True

    def _sec_fetch_ok(self):
        vals = self._header_values("Sec-Fetch-Site")
        if not vals:
            return True
        if len(vals) != 1:
            return False
        return vals[0].strip().lower() == "same-origin"

    def _json_content_type_ok(self):
        vals = self._header_values("Content-Type")
        if len(vals) != 1:
            return False
        media = vals[0].split(";", 1)[0].strip().lower()
        return media == "application/json"

    def _guard(self, state_changing=False):
        if not self._host_ok():
            self._send(403, {"ok": False, "error": "Host/端口不在允许范围（默认仅本机访问）"})
            return False
        if not self._auth_ok():
            self._send(401, {"ok": False, "error": "需要面板认证令牌"})
            return False
        if state_changing:
            if not self._origin_ok():
                self._send(403, {"ok": False, "error": "Origin 与当前面板来源不一致"})
                return False
            if not self._sec_fetch_ok():
                self._send(403, {"ok": False, "error": "拒绝跨站状态修改请求"})
                return False
        return True

    def _body(self):
        if not self._json_content_type_ok():
            return None
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if n <= 0 or n > MAX_BODY:
            return None
        raw = self.rfile.read(n)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return None

    @staticmethod
    def _safe_resolve(base, rel):
        """把相对路径严格限制在 base 目录内部（拒绝 .. / 绝对路径 / 反斜杠 / NUL）。"""
        if not isinstance(rel, str) or not rel:
            return None
        if rel.startswith(("/", "\\")) or "\\" in rel or "\x00" in rel:
            return None
        parts = rel.split("/")
        if any(p in ("", ".", "..") or ":" in p for p in parts):
            return None
        try:
            base_r = Path(base).resolve()
            target = (base_r / Path(*parts)).resolve()
            target.relative_to(base_r)
        except (ValueError, OSError):
            return None
        return target

    def _static(self, rel, base=None):
        """只服务指定目录内的静态文件；任何越界访问统一 404。"""
        base_dir = STATIC if base is None else Path(base)
        target = self._safe_resolve(base_dir, rel)
        if target is None or not target.is_file():
            return self._send(404, {"ok": False, "error": "not found"})
        ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        if ctype.startswith("text/") or "javascript" in ctype:
            ctype += "; charset=utf-8"
        self._send(200, target.read_bytes(), ctype)

    def do_GET(self):
        if not self._guard():
            return
        raw_path = urllib.parse.urlparse(self.path).path
        try:
            path = urllib.parse.unquote(raw_path, errors="strict")
        except Exception:  # noqa: BLE001
            return self._send(404, {"ok": False, "error": "not found"})
        if "\\" in path or "\x00" in path:
            return self._send(404, {"ok": False, "error": "not found"})
        if path == "/":
            # 根路径只服务明确指定的 panel.html，不接受其它相对路径
            return self._static("panel.html", base=HERE)
        if path.startswith("/static/"):
            # /static/... 只允许访问 STATIC 目录内部的真实文件
            return self._static(path[len("/static/"):], base=STATIC)
        if path == "/api/state":
            return self._send(200, {"ok": True, "state": C.state()})
        if path == "/api/config":
            return self._send(200, {"ok": True, "config": public_config(C.config)})
        if path == "/api/logs":
            return self._send(200, {"ok": True, "lines": C.log_tail(120)})
        if path == "/api/matrix":
            return self._send(200, C.update_matrix())
        if path == "/api/browsers":
            return self._send(200, C.browser_list())
        if path == "/api/targets":
            return self._send(200, C.targets())
        if path == "/api/nodes":
            # 节点列表在core.nodes_state() 里已脱敏：不含raw_uri，凭据字段一律 ****
            return self._send(200, C.nodes_state())
        if path == "/api/tun":
            # TUN状态聚合：不进state() 的重活儿放这里（适配器矩阵 / 预检需手动触发）
            return self._send(200, {"ok": True, "tun": C.tun_status(force=True),
                                    "adapters": C.adapters_matrix()})
        return self._send(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        if not self._guard(state_changing=True):
            return
        path = urllib.parse.urlparse(self.path).path
        if path != "/api/action":
            return self._send(404, {"ok": False, "error": "not found"})
        if not self._json_content_type_ok():
            return self._send(415, {"ok": False, "error": "Content-Type 必须是 application/json"})
        body = self._body()
        if not isinstance(body, dict):
            return self._send(400, {"ok": False, "error": "请求体必须是JSON对象且不超过2 MB"})
        return self._send(200, dispatch(str(body.get("action", "")), body.get("params")))

    def do_PUT(self):
        if not self._guard(state_changing=True):
            return
        path = urllib.parse.urlparse(self.path).path
        if path != "/api/config":
            return self._send(404, {"ok": False, "error": "not found"})
        if not self._json_content_type_ok():
            return self._send(415, {"ok": False, "error": "Content-Type 必须是 application/json"})
        body = self._body()
        if not isinstance(body, dict):
            return self._send(400, {"ok": False, "error": "请求体必须是JSON对象"})
        if isinstance(body.get("service"), dict) and body["service"].get("auth_token") == "***":
            body["service"]["auth_token"] = C.config["service"].get("auth_token", "")
        return self._send(200, C.save_config(body))


def _start_watchdog(core_obj):
    """后台看门狗：内核进程被外部杀掉时做清理（不放在 /api/state 里，读取接口保持只读）。"""
    def _loop():
        while True:
            time.sleep(2.0)
            try:
                core_obj.reconcile_dead_kernel()
            except Exception:
                pass
            try:
                core_obj.tun_outlet_guard()
            except Exception:
                pass
    t = threading.Thread(target=_loop, name="dead-kernel-watchdog", daemon=True)
    t.start()
    return t


def _make_server(bind, port):
    cls = PanelHTTPServer
    if ":" in str(bind):
        class _V6Server(PanelHTTPServer):
            address_family = socket.AF_INET6
        cls = _V6Server
    return cls((bind, port), Handler)


_STARTUP_CLEANUP_PHASES = ("side_effects", "startup_side_effects", "ready", "failed")


def _startup_cleanup_required(core_obj, result=None, started_with_exception=False):
    """失败退出时是否需要调用 Core.shutdown()。

    优先读 Core 显式暴露的 startup_cleanup_required / startup_phase；
    仅对兼容的 mock 对象退回 result.cleanup_required；未知异常按可能已进入副作用处理。
    """
    flag = getattr(core_obj, "startup_cleanup_required", None)
    if isinstance(flag, bool):
        return flag
    phase = getattr(core_obj, "startup_phase", None)
    if isinstance(phase, str):
        return phase in _STARTUP_CLEANUP_PHASES
    if isinstance(result, dict):
        if isinstance(result.get("cleanup_required"), bool):
            return result["cleanup_required"]
        stage = result.get("stage")
        if isinstance(stage, str) and stage in _STARTUP_CLEANUP_PHASES:
            return True
    return bool(started_with_exception)


def main():
    cfg = C.config if isinstance(getattr(C, "config", None), dict) else None
    svc = cfg.get("service") if isinstance(cfg, dict) else None
    svc_err = core.validate_service_config(svc)
    if svc_err:
        print("service 配置不合法，拒绝启动：" + svc_err, file=sys.stderr)
        return 2
    if svc.get("allow_lan") is True:
        bind = "0.0.0.0"
    else:
        bind = str(svc.get("bind") or "127.0.0.1").strip()
        if bind not in ("127.0.0.1", "localhost", "::1"):
            print("allow_lan=false 但 service.bind 不是回环地址，已强制绑定 127.0.0.1",
                  file=sys.stderr)
            bind = "127.0.0.1"
    if bind == "localhost":
        bind = "127.0.0.1"
    port = svc["port"]
    # 可选 --port N：只覆盖本次绑定的端口（验收时在8802起临时实例，不动config.json）
    argv = sys.argv[1:]
    if "--port" in argv:
        idx = argv.index("--port")
        if idx + 1 >= len(argv):
            print("--port缺少端口号", file=sys.stderr)
            return 2
        try:
            port = int(argv[idx + 1])
        except ValueError:
            print("--port需要整数端口号", file=sys.stderr)
            return 2
    # 先拿单实例锁：拿不到就直接退出，不初始化 Core 副作用、不改 state/配置、不碰另一个面板的代理链路。
    lock = _InstanceLock(_instance_lock_path())
    if not lock.acquire():
        print("已有另一个面板实例在运行（单实例锁被占用）；不重复启动，也不改动现有代理。",
              file=sys.stderr)
        return 1
    srv = None
    try:
        # 直接 bind（allow_reuse_address=False），消除 probe 与 bind 之间的竞争窗口。
        try:
            srv = _make_server(bind, port)
        except OSError as e:
            print(f"端口 {port} 无法绑定：{e}", file=sys.stderr)
            return 1
        srv.daemon_threads = True
        cleanup_required = False
        try:
            # fail-closed：监听0.0.0.0却不开令牌，等于把面板暴露给整个局域网。
            if svc.get("allow_lan") is True:
                try:
                    token, created = C.ensure_lan_auth()
                except Exception as e:  # noqa: BLE001
                    print("LAN 认证初始化失败，拒绝继续监听：" + str(e), file=sys.stderr)
                    return 3
                svc_now = (C.config.get("service")
                           if isinstance(getattr(C, "config", None), dict) else None)
                err_now = core.validate_service_config(svc_now)
                if (err_now or not isinstance(token, str) or not token.strip()
                        or svc_now.get("allow_lan") is not True
                        or svc_now.get("auth_enabled") is not True
                        or svc_now.get("auth_token") != token):
                    print("LAN 认证初始化失败：认证配置未生效或未持久化，拒绝继续监听",
                          file=sys.stderr)
                    return 3
                print(f"open LAN: token auth {'enabled (new token)' if created else 'active'}; "
                      f"令牌只保存在本机 config.json 的 service.auth_token，启动日志不输出令牌")
            # 成功绑定后才执行启动副作用，避免第二个实例或绑定失败实例误停现有内核/TUN。
            try:
                started = C.startup()
            except Exception as e:  # noqa: BLE001
                cleanup_required = _startup_cleanup_required(
                    C, None, started_with_exception=True)
                print("核心初始化失败，拒绝继续监听：" + str(e), file=sys.stderr)
                return 4
            if not isinstance(started, dict) or started.get("ok") is not True:
                cleanup_required = _startup_cleanup_required(
                    C, started, started_with_exception=False)
                why = (started.get("error") if isinstance(started, dict) else
                       f"返回值不是对象（{type(started).__name__}）")
                print("核心初始化失败，拒绝继续监听：" + str(why or "未知错误"), file=sys.stderr)
                return 4
            cleanup_required = True
            try:
                # 默认全部使用go自带配置：缺生效副本时自动从kernels\ 原件补齐，不需要用户填路径模板。
                C.local_ensure()
            except Exception:
                pass
            atexit.register(C.shutdown)
            _start_watchdog(C)
            print(f"go panel: http://{bind}:{port}  (Ctrl+C停止：还原系统代理 + 代理对象自动切回「关闭」)")
            try:
                srv.serve_forever()
            except KeyboardInterrupt:
                pass
        finally:
            if cleanup_required:
                try:
                    C.shutdown()
                except Exception as e:  # noqa: BLE001
                    print("清理运行状态失败：" + str(e), file=sys.stderr)
            srv.server_close()
            srv = None
        return 0
    finally:
        if srv is not None:
            try:
                srv.server_close()
            except Exception:
                pass
        lock.release()


if __name__ == "__main__":
    raise SystemExit(main())
