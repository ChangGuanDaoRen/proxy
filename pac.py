#!/usr/bin/env python3
"""pac.py — 分流 PAC 服务（proxy 自带，不再依赖调试浏览器）

从 `pac.template.js` 读模板，把 `__PROXY__` 换成 `127.0.0.1:<统一端口>`，
在 127.0.0.1:8767 提供 `/proxy.pac`。

用法：
    pythonw pac.py [--port 8767] [--proxy-port 17890]
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
TEMPLATE = HERE / "pac.template.js"
CONFIG = HERE / "config.json"
DEFAULT_PORT = 8767


def load_proxy_port(explicit: int | None) -> int:
    if explicit:
        return explicit
    try:
        cfg = json.loads(CONFIG.read_text(encoding="utf-8-sig"))
        return int(cfg.get("proxy", {}).get("unified_port") or 17890)
    except Exception:  # noqa: BLE001
        return 17890


def render(proxy_port: int) -> bytes:
    tpl = TEMPLATE.read_text(encoding="utf-8")
    return tpl.replace("__PROXY__", f"127.0.0.1:{proxy_port}").encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    body = b""
    server_version = "proxy-pac"

    def do_GET(self):  # noqa: N802
        if self.path.split("?")[0] not in ("/proxy.pac", "/"):
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ns-proxy-autoconfig")
        self.send_header("Content-Length", str(len(self.body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, fmt, *args):  # noqa: A003
        pass  # pythonw 没有控制台，保持安静


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="proxy PAC server")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--proxy-port", type=int, default=None)
    args = ap.parse_args(argv)

    if not TEMPLATE.is_file():
        print(f"缺少模板 {TEMPLATE}", file=sys.stderr)
        return 2
    proxy_port = load_proxy_port(args.proxy_port)
    Handler.body = render(proxy_port)

    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    srv.daemon_threads = True
    threading.current_thread().name = "pac"
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
