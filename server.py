"""go控制面板的HTTP层：路由、鉴权、参数校验，动作统一转给core。

默认只绑127.0.0.1:8801；认证、局域网访问都由config.json显式开启。
"""
from __future__ import annotations

import atexit
import hmac
import ipaddress
import json
import mimetypes
import socket
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import core

HERE = Path(__file__).resolve().parent
STATIC = HERE / "static"
MAX_BODY = 2 * 1024 * 1024
C = core.Core()
# 默认全部使用go自带配置：缺生效副本时自动从kernels\ 原件补齐，不需要用户填路径模板。
try:
    C.local_ensure()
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

    def _host_ok(self):
        """按真实 socket 对端地址判断来源，不信任客户端提供的 Host 头。"""
        svc = C.config.get("service") or {}
        if svc.get("allow_lan"):
            return True
        try:
            peer = str(self.client_address[0])
        except Exception:
            return False
        if peer.startswith("::ffff:"):
            peer = peer[7:]
        try:
            return ipaddress.ip_address(peer).is_loopback
        except ValueError:
            return False

    def _auth_ok(self):
        svc = C.config.get("service") or {}
        if not svc.get("auth_enabled"):
            return True
        token = str(svc.get("auth_token") or "")
        if not token:
            return False          # 开了认证却没有令牌：fail-closed
        got = str(self.headers.get("Authorization", ""))
        return hmac.compare_digest(got, "Bearer " + token)

    def _guard(self):
        if not self._host_ok():
            self._send(403, {"ok": False, "error": "Host不在允许范围（默认仅本机访问）"})
            return False
        if not self._auth_ok():
            self._send(401, {"ok": False, "error": "需要面板认证令牌"})
            return False
        return True

    def _body(self):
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
        if not self._guard():
            return
        path = urllib.parse.urlparse(self.path).path
        if path != "/api/action":
            return self._send(404, {"ok": False, "error": "not found"})
        body = self._body()
        if not isinstance(body, dict):
            return self._send(400, {"ok": False, "error": "请求体必须是JSON对象且不超过2 MB"})
        return self._send(200, dispatch(str(body.get("action", "")), body.get("params")))

    def do_PUT(self):
        if not self._guard():
            return
        path = urllib.parse.urlparse(self.path).path
        if path != "/api/config":
            return self._send(404, {"ok": False, "error": "not found"})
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


def main():
    svc = C.config["service"]
    if svc.get("allow_lan"):
        bind = "0.0.0.0"
    else:
        bind = str(svc.get("bind") or "127.0.0.1").strip()
        if bind not in ("127.0.0.1", "localhost", "::1"):
            print("allow_lan=false 但 service.bind 不是回环地址，已强制绑定 127.0.0.1",
                  file=sys.stderr)
            bind = "127.0.0.1"
    port = int(svc["port"])
    # fail-closed：监听0.0.0.0却不开令牌，等于把面板暴露给整个局域网。
    if svc.get("allow_lan"):
        token, created = C.ensure_lan_auth()
        print(f"open LAN: token auth {'enabled (new token)' if created else 'active'}; "
              f"requests need Authorization: Bearer {token}")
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
    # 防重复启动：HTTPServer默认allow_reuse_address，Windows上能在同一端口绑定两次，
    # 结果就是两个面板各持一份状态、互相覆盖state.json。
    probe = socket.socket()
    probe.settimeout(0.6)
    try:
        probe.connect(("127.0.0.1" if bind in ("0.0.0.0", "127.0.0.1") else bind, port))
        print(f"端口 {port} 已被占用，可能已有一个面板在跑；不重复启动。", file=sys.stderr)
        return 1
    except OSError:
        pass
    finally:
        probe.close()

    atexit.register(C.shutdown)
    _start_watchdog(C)
    try:
        srv = ThreadingHTTPServer((bind, port), Handler)
    except OSError as e:
        print(f"端口 {port} 无法绑定：{e}", file=sys.stderr)
        return 1
    srv.daemon_threads = True
    print(f"go panel: http://{bind}:{port}  (Ctrl+C停止：还原系统代理 + 代理对象自动切回「关闭」)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        C.shutdown()
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
