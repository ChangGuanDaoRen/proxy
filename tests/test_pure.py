"""纯函数测试：端口改写。不启动进程、不碰注册表。

运行：
    python -m unittest discover -s tests -v
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from lib import ports  # noqa: E402
import core  # noqa: E402


class TestReplaceValue(unittest.TestCase):
    def test_int(self):
        self.assertEqual(ports.replace_port_in_value(1080, 17890), 17890)

    def test_host_port_string(self):
        self.assertEqual(ports.replace_port_in_value("127.0.0.1:1080", 17890), "127.0.0.1:17890")

    def test_scheme_host_port(self):
        self.assertEqual(ports.replace_port_in_value("socks://127.0.0.1:1080", 17890), "socks://127.0.0.1:17890")

    def test_unknown(self):
        self.assertIsNone(ports.replace_port_in_value("not-a-port", 17890))
        self.assertIsNone(ports.replace_port_in_value(True, 17890))
        self.assertIsNone(ports.replace_port_in_value(None, 17890))


class TestSetByPath(unittest.TestCase):
    def test_json_nested(self):
        text = json.dumps({"socks5": {"listen": 1080}, "outbounds": [{"server_port": 443}]})
        out, changes = ports.set_port_by_path(text, "socks5.listen", 17890)
        self.assertEqual(json.loads(out)["socks5"]["listen"], 17890)
        self.assertEqual(json.loads(out)["outbounds"][0]["server_port"], 443)  # 远端端口不能动
        self.assertTrue(changes)

    def test_yaml_flat(self):
        text = "mixed-port: 1080\nallow-lan: true\n"
        out, changes = ports.set_port_by_path(text, "mixed-port", 17890)
        self.assertIn("mixed-port: 17890", out)
        self.assertTrue(changes)

    def test_missing_path(self):
        # 路径不存在时抛错（core 侧会捕获成可读错误），不会静默改错东西
        with self.assertRaises((KeyError, ValueError)):
            ports.set_port_by_path("{}", "a.b.c", 17890)


class TestRewrite(unittest.TestCase):
    def test_yaml_only_listen_keys(self):
        text = "mixed-port: 1080\nsocks-port: 1080\nserver-port: 443\n"
        out, changes = ports.rewrite_yaml_ports(text, 17890)
        self.assertIn("mixed-port: 17890", out)
        self.assertIn("socks-port: 17890", out)
        self.assertIn("server-port: 443", out)  # 不能误改
        self.assertEqual(len(changes), 2)

    def test_json_keeps_all_inbounds_and_moves_conflicts(self):
        """多入站配置不能被删：撞端口的那个挪位，其余原样保留。"""
        obj = {
            "inbounds": [
                {"type": "socks", "port": 1080},
                {"type": "mixed", "port": 1080},
            ],
            "outbounds": [{"type": "direct"}],
        }
        out, changes = ports.rewrite_json_ports(json.dumps(obj), 17890)
        data = json.loads(out)
        self.assertEqual(len(data["inbounds"]), 2)
        by_type = {ib["type"]: ib["port"] for ib in data["inbounds"]}
        self.assertEqual(by_type["mixed"], 17890)
        self.assertEqual(by_type["socks"], 1081)
        self.assertTrue(any("挪位" in c for c in changes))

    def test_json_distinct_inbound_ports_untouched(self):
        obj = {"inbounds": [
            {"type": "mixed", "port": 1080},
            {"type": "socks", "port": 1090},
        ]}
        out, _ = ports.rewrite_json_ports(json.dumps(obj), 17890)
        data = json.loads(out)
        by_type = {ib["type"]: ib["port"] for ib in data["inbounds"]}
        self.assertEqual(by_type, {"mixed": 17890, "socks": 1090})

    def test_json_top_level_keys(self):
        obj = {"mixed-port": 1080, "socks-port": 1080, "log-level": "info"}
        out, _ = ports.rewrite_json_ports(json.dumps(obj), 17890)
        data = json.loads(out)
        self.assertEqual(data["mixed-port"], 17890)
        self.assertEqual(data["socks-port"], 17890)
        self.assertEqual(data["log-level"], "info")

    def test_auto_detect(self):
        j, cj = ports.rewrite_ports('{"mixed-port": 1080}', 17890)
        y, cy = ports.rewrite_ports("mixed-port: 1080\n", 17890)
        self.assertEqual(json.loads(j)["mixed-port"], 17890)
        self.assertIn("17890", y)
        self.assertTrue(cj and cy)

    def test_no_change_returns_original(self):
        text = "allow-lan: true\n"
        out, changes = ports.rewrite_ports(text, 17890)
        self.assertEqual(out, text)
        self.assertEqual(changes, [])


if __name__ == "__main__":
    unittest.main()

class TestShouldRevive(unittest.TestCase):
    """启动自愈判定：主动关闭不再起回，异常退出仍然起回。"""

    def test_normal_crash_revives(self):
        st = {"kernel_pid": 4242, "system_proxy_modified": True}
        self.assertTrue(core.should_revive(st, False))

    def test_clean_exit_does_not_revive(self):
        st = {"kernel_pid": 4242, "system_proxy_modified": True, "clean_exit": True}
        self.assertFalse(core.should_revive(st, False))

    def test_kernel_alive_does_not_touch(self):
        st = {"kernel_pid": 4242, "system_proxy_modified": True}
        self.assertFalse(core.should_revive(st, True))

    def test_no_trace_does_not_revive(self):
        self.assertFalse(core.should_revive({}, False))
        self.assertFalse(core.should_revive({"system_proxy_modified": False}, False))


class TestManualNodeTag(unittest.TestCase):
    def test_allocates_next_unused_tag_after_delete(self):
        nodes = [{"tag": "man-001"}, {"tag": "man-003"}, {"tag": "pd-001"}]
        self.assertEqual(core._next_manual_tag(nodes), "man-002")
        self.assertEqual(core._next_manual_tag([]), "man-001")
        self.assertEqual(core._next_manual_tag([{"tag": "man-001"}, {"tag": "man-002"}]),
                         "man-003")
