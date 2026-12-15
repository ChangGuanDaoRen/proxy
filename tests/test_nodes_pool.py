"""节点池（nodes.py）的纯函数测试：源清单、flow 收敛。不联网、不启进程。"""
import base64
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import nodes as N  # noqa: E402


def _vless_uri(flow):
    inner = {
        "v": "2", "ps": "t", "add": "example.com", "port": "443", "id": "11111111-1111-1111-1111-111111111111",
        "aid": "0", "scy": "auto", "net": "tcp", "type": "none", "host": "", "path": "", "tls": "tls",
        "flow": flow,
    }
    return "vless://11111111-1111-1111-1111-111111111111@example.com:443?flow=" + flow + "&security=tls&sni=example.com#t"


class TestSources(unittest.TestCase):
    def test_new_sources_present(self):
        """2026-12-15 并入的两个源（Grok 清单里核实可用的两个）。"""
        src = dict(N.SUB_SOURCES)
        self.assertIn("nodesradar", src)
        self.assertIn("learnLi", src)
        self.assertTrue(src["nodesradar"].startswith("https://"))
        self.assertTrue(src["learnLi"].startswith("https://"))

    def test_every_source_has_abbr(self):
        for name, _ in N.SUB_SOURCES:
            self.assertIn(name, N.SRC_ABBR, f"源 {name} 缺 SRC_ABBR 缩写")


class TestFlow(unittest.TestCase):
    """sing-box 只认 xtls-rprx-vision；带 -udp443 会让整份 pool.json 被拒载。"""

    def test_udp443_suffix_stripped(self):
        self.assertEqual(N._flow("xtls-rprx-vision-udp443"), "xtls-rprx-vision")
        self.assertEqual(N._flow("xtls-rprx-vision-udp443-udp443"), "xtls-rprx-vision")
        self.assertEqual(N._flow("xtls-rprx-vision"), "xtls-rprx-vision")

    def test_unknown_flow_cleared(self):
        self.assertEqual(N._flow(""), "")
        self.assertEqual(N._flow("whatever"), "")
        self.assertEqual(N._flow(None), "")

    def test_outbound_never_emits_bad_flow(self):
        node = {"tag": "t-001", "source": "test", "raw_uri": _vless_uri("xtls-rprx-vision-udp443")}
        ob = N.to_singbox_outbound(node)
        self.assertEqual(ob.get("flow"), "xtls-rprx-vision")


class TestQualitySort(unittest.TestCase):
    """2026-12-15：只留能用的 + 按质量（延迟升序）从上到下排。"""

    def test_prune_keeps_only_usable_and_sorts(self):
        nodes = [
            {"tag": "b", "enabled": True, "delay_ms": 800, "last_ok": True},
            {"tag": "a", "enabled": True, "delay_ms": 300, "last_ok": True},
            {"tag": "dead", "enabled": True, "delay_ms": None, "last_ok": False},
            {"tag": "failed", "enabled": True, "delay_ms": 500, "last_ok": False},
            {"tag": "off", "enabled": False, "delay_ms": 100, "last_ok": True},
        ]
        kept, dropped = N.prune_and_sort(nodes)
        self.assertEqual([n["tag"] for n in kept], ["a", "b"])
        self.assertEqual(dropped, 3)

    def test_rank_key_prefers_low_delay(self):
        lo = {"tag": "x", "enabled": True, "delay_ms": 100, "last_ok": True}
        hi = {"tag": "y", "enabled": True, "delay_ms": 900, "last_ok": True}
        self.assertLess(N.rank_key(lo), N.rank_key(hi))

    def test_auto_refresh_is_exposed(self):
        self.assertTrue(callable(N.auto_refresh))
        self.assertEqual(N.AUTO_PORT, 17999)   # 临时测速内核不得占在线端口


if __name__ == "__main__":
    unittest.main()
