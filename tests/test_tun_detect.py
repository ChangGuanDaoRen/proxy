"""本地入站识别（tun/detect.py）的单元测试。

真的开两个本机监听来做：一个只回 SOCKS5 握手，一个只回 HTTP 应答，
再确认探测能把它们分开、也不会把无关端口说成代理。
"""
from __future__ import annotations

import socket
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tun import detect  # noqa: E402


class FakeServer:
    """最小服务器：监听 127.0.0.1 随机端口，accept 一次，按模式回包。"""

    def __init__(self, mode):
        self.mode = mode
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        # 探针会先试 SOCKS5 再试 HTTP，同一个端口要能接住多次连接
        for _ in range(4):
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                try:
                    conn.recv(64)
                    if self.mode == "socks":
                        conn.sendall(b"\x05\x00")
                    elif self.mode == "http":
                        conn.sendall(b"HTTP/1.0 200 Connection established\r\n\r\n")
                    # silent：什么都不回
                except OSError:
                    pass

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class TestProbe(unittest.TestCase):
    def _probe(self, mode):
        srv = FakeServer(mode)
        try:
            return detect.probe(srv.port, timeout=2.0)
        finally:
            srv.close()

    def test_socks(self):
        self.assertEqual(self._probe("socks"), "socks")

    def test_http(self):
        self.assertEqual(self._probe("http"), "http")

    def test_nothing_there(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        self.assertEqual(detect.probe(port, timeout=0.5), "")

    def test_silent_port_is_not_a_proxy(self):
        self.assertEqual(self._probe("silent"), "")

    def test_reserved_ports_are_never_outlets(self):
        for p in (8801, 8767, 9090, 9091):
            self.assertIn(p, detect.RESERVED_PORTS)

    def test_listening_ports_parses_netstat(self):
        line = "  TCP    127.0.0.1:17890        0.0.0.0:0              LISTENING       7104"
        m = detect._LINE.match(line)
        self.assertIsNotNone(m)
        self.assertEqual(int(m.group(2)), 17890)
        self.assertEqual(int(m.group(3)), 7104)

    def test_listening_ports_of_unknown_pid_is_empty(self):
        self.assertEqual(detect.listening_ports(999999), [])


if __name__ == "__main__":
    unittest.main()
