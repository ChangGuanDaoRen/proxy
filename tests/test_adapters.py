"""内核能力矩阵的单元测试。

重点不是「表里写了什么」，而是：
1. 能力不足时**必须**明确说不行，不能默认成可用；
2. UDP三态（支持 / 不支持 / 未验证）不能被压成布尔；
3. 新增内核忘了写能力表时要能被测试抓到。
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import adapters  # noqa: E402

CFG_EXAMPLE = ROOT / "config.example.json"


def load_example_cfg():
    """测试统一读取仓库模板，不依赖开发者本机 config.json。"""
    return json.loads(CFG_EXAMPLE.read_text(encoding="utf-8"))


def kern(kid, proto="mixed", port=17890, exe=None):
    return {"id": kid, "label": kid, "protocol": proto, "port": port,
            "exe": exe or f"kernels\\{kid}\\{kid}.exe"}


class TestTableCoverage(unittest.TestCase):
    def test_every_configured_kernel_has_entry(self):
        cfg = load_example_cfg()
        ids = [k.get("id") for k in cfg.get("kernels", [])]
        missing = [i for i in ids if i not in adapters.CAPABILITY_TABLE]
        self.assertEqual(missing, [], f"这些内核没有能力记录，TUN无法判断能否接入：{missing}")

    def test_every_entry_has_all_caps(self):
        for kid, entry in adapters.CAPABILITY_TABLE.items():
            caps = entry.get("caps") or {}
            for key in adapters.CAP_KEYS:
                self.assertIn(key, caps, f"{kid} 缺 {key}")
                status, evidence = caps[key]
                self.assertIn(status, adapters.STATUS_ORDER, f"{kid}.{key} 状态非法")
                self.assertTrue(str(evidence).strip(), f"{kid}.{key} 没有依据")
            self.assertTrue(entry.get("as_of"), f"{kid} 缺as_of日期")

    def test_verified_requires_date_in_evidence(self):
        """标verified的项必须在依据里写日期或实测读数，否则不许标verified。"""
        for kid, entry in adapters.CAPABILITY_TABLE.items():
            for key, (status, evidence) in (entry.get("caps") or {}).items():
                if status == "verified":
                    self.assertRegex(evidence, r"\d{4}-\d{2}-\d{2}|\d+\s*字节|0500|200",
                                     f"{kid}.{key} 标了verified却没写读数")


class TestAdapterBehaviour(unittest.TestCase):
    def test_singbox_is_full(self):
        a = adapters.KernelAdapter(kern("singbox"))
        self.assertEqual(a.compat()["key"], "full")
        self.assertIs(a.udp_state(), True)
        self.assertEqual(a.preferred_endpoint(17890),
                         {"type": "socks", "host": "127.0.0.1", "port": 17890})

    def test_naive_udp_unsupported_is_partial_not_full(self):
        a = adapters.KernelAdapter(kern("naiveproxy", proto="socks5"))
        self.assertIs(a.udp_state(), False)
        self.assertEqual(a.compat()["key"], "partial")
        self.assertFalse(a.compat()["label"].startswith("完整"))

    def test_unknown_udp_stays_none(self):
        """没依据的UDP必须是None（未验证），不能变成True。"""
        for kid in ("juicity", "mieru", "shadowquic", "hysteria2"):
            a = adapters.KernelAdapter(kern(kid, proto="socks5"))
            self.assertIsNone(a.udp_state(), kid)

    def test_http_only_kernel_still_eligible_tcp(self):
        a = adapters.KernelAdapter(kern("xray", proto="http"))
        # xray同时有socks入站，优先socks
        self.assertEqual(a.preferred_endpoint(17890)["type"], "socks")

    def test_http_fallback(self):
        table = {"k": {"as_of": "2026-12-14", "caps": {
            "tcp": ("static", "x"), "socks5": ("unsupported", "x"),
            "http": ("static", "x"), "socks5_udp": ("unsupported", "x"),
            "ipv4": ("static", "x"), "ipv6": ("unverified", "x")}}}
        a = adapters.KernelAdapter(kern("k"), table=table)
        self.assertEqual(a.preferred_endpoint(1234)["type"], "http")
        self.assertEqual(a.compat()["key"], "partial")

    def test_psiphon_tried_via_runtime_detection(self):
        """psiphon 写不出端口：不再判死，改成「启动后识别本地入站」，但绝不当成已验证可用。"""
        a = adapters.KernelAdapter(kern("psiphon", proto="internal"))
        self.assertIsNone(a.preferred_endpoint())      # 预设层面给不出端点
        self.assertIsNone(a.get_local_endpoint())
        self.assertNotEqual(a.compat()["key"], "full")
        self.assertTrue(a.local_inbound_hint())        # 需要运行时识别
        self.assertTrue(a.describe()["tun_eligible"])

    def test_unregistered_kernel_falls_back_to_declared_protocol(self):
        """新加的内核还没登记能力表时，按预设声明的协议试，不要直接拒绝。"""
        a = adapters.KernelAdapter(kern("brand-new2", proto="mixed"))
        self.assertEqual(a.preferred_endpoint(1234)["type"], "socks")
        b = adapters.KernelAdapter(kern("brand-new3", proto="http"))
        self.assertEqual(b.preferred_endpoint(1234)["type"], "http")

    def test_udp_policy_blocks_when_outlet_cannot_do_udp(self):
        naive = adapters.KernelAdapter(kern("naiveproxy", proto="socks5"))
        policy, reason = naive.udp_policy("auto")
        self.assertEqual(policy, "block")
        self.assertIn("显式拒绝", reason)
        sb = adapters.KernelAdapter(kern("singbox"))
        self.assertEqual(sb.udp_policy("auto"), ("auto", ""))
        h2 = adapters.KernelAdapter(kern("hysteria2", proto="socks5"))
        policy2, reason2 = h2.udp_policy("auto")
        self.assertEqual(policy2, "auto")
        self.assertIn("未验证", reason2)

    def test_unknown_kernel_defaults_to_unverified(self):
        a = adapters.KernelAdapter(kern("brand-new", proto="mixed"))
        self.assertEqual(a.compat()["key"], "unverified")
        self.assertFalse(a.describe()["tun_eligible"])
        for key in adapters.CAP_KEYS:
            self.assertEqual(a.capabilities()[key]["status"], "unverified")

    def test_outbound_process_names(self):
        a = adapters.KernelAdapter(kern("xray", exe="kernels\\xray\\xray.exe"))
        self.assertEqual(a.outbound_process_names(), ["xray.exe"])

    def test_describe_shape(self):
        d = adapters.KernelAdapter(kern("singbox")).describe()
        for key in ("id", "label", "protocol", "port", "version", "as_of",
                    "capabilities", "endpoint", "udp", "compat", "tun_eligible"):
            self.assertIn(key, d)


class TestMatrix(unittest.TestCase):
    def test_example_config_is_repo_template_not_personal_config(self):
        cfg = load_example_cfg()
        self.assertTrue(cfg.get("kernels"))
        self.assertIs(cfg["tun"]["enabled"], False)
        self.assertEqual(cfg["proxy"].get("active_objects"), [])
        self.assertEqual(cfg["proxy"].get("objects"), [])
        self.assertIs(cfg["service"].get("allow_lan"), False)
        self.assertIs(cfg["service"].get("auth_enabled"), False)

    def test_matrix_sorted_and_complete(self):
        cfg = load_example_cfg()
        rows = adapters.capability_matrix(cfg["kernels"])
        self.assertEqual(len(rows), len(cfg["kernels"]))
        order = {"full": 0, "partial": 1, "unverified": 2, "unsupported": 3}
        keys = [order[r["compat"]["key"]] for r in rows]
        self.assertEqual(keys, sorted(keys))
        # 至少有一项是本机已实测的完整兼容（sing-box），否则说明表被改坏了
        self.assertTrue(any(r["compat"]["key"] == "full" for r in rows))


if __name__ == "__main__":
    unittest.main()
