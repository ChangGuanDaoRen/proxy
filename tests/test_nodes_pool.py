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


if __name__ == "__main__":
    unittest.main()
