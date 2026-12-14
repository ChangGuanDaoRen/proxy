"""识别一个进程实际在听的本地代理端口。

为什么需要它：有些内核（Psiphon 最典型）不读外部配置，端口由程序内部决定，
预设里写不出 17890；还有些内核启动失败后会退到别的端口。靠「猜」没有意义，
这里直接看进程在听哪些端口，再逐个握手确认它是 SOCKS5 还是 HTTP 代理。

只做两次最小握手，不发任何业务请求：
- SOCKS5：发 05 01 00（version=5，1 种方法，无认证），回 05 00 即认为支持；
- HTTP：发 CONNECT 127.0.0.1:1，任何以 HTTP/ 开头的应答都算（不回 200 也没关系，
  我们要的是「它是 HTTP 代理」而不是「它能连上」）。
"""
from __future__ import annotations

import re
import socket
import subprocess

CREATE_NO_WINDOW = 0x08000000

# 这些端口一定不是出口代理：面板、PAC 服务、节点池 clash_api、TUN 引擎 clash_api
RESERVED_PORTS = {8801, 8767, 9090, 9091}

_LINE = re.compile(r"^\s*TCP\s+(\S+):(\d+)\s+\S+\s+LISTENING\s+(\d+)\s*$")


def listening_ports(pid):
    """某个 pid 正在监听的 TCP 端口（只认 127.0.0.1 与本机地址），按端口升序。"""
    try:
        r = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True,
                           timeout=10, creationflags=CREATE_NO_WINDOW)
    except Exception:
        return []
    text = r.stdout.decode("gbk", errors="replace")
    ports = set()
    for line in text.splitlines():
        m = _LINE.match(line)
        if not m:
            continue
        if int(m.group(3)) != int(pid):
            continue
        port = int(m.group(2))
        if port in RESERVED_PORTS:
            continue
        ports.add(port)
    return sorted(ports)


def probe(port, host="127.0.0.1", timeout=1.2):
    """握手判断端口是 socks 还是 http 代理；都不是返回 ""。"""
    # SOCKS5
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        try:
            s.sendall(b"\x05\x01\x00")
            data = s.recv(2)
            if data == b"\x05\x00":
                return "socks"
            if data[:1] == b"\x05":
                return "socks"      # 需要认证也算 socks 代理，只是我们连不上
        finally:
            s.close()
    except Exception:
        pass
    # HTTP
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        try:
            s.sendall(b"CONNECT 127.0.0.1:1 HTTP/1.0\r\nHost: 127.0.0.1:1\r\n\r\n")
            data = s.recv(16)
            if data.startswith(b"HTTP/"):
                return "http"
        finally:
            s.close()
    except Exception:
        pass
    return ""


def find_outlet(pid, exclude=()):
    """在 pid 的监听端口里找第一个能当代理用的，返回 {"port":n,"kind":"socks"/"http"} 或 None。"""
    skip = set(RESERVED_PORTS) | {int(p) for p in (exclude or []) if p}
    for port in listening_ports(pid):
        if port in skip:
            continue
        kind = probe(port)
        if kind:
            return {"port": port, "kind": kind, "host": "127.0.0.1"}
    return None
