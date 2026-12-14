"""统一规则模型的单元测试：schema、优先级、匹配、PAC转换。

不启进程、不联网、不碰注册表。
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import rules  # noqa: E402


class TestSchema(unittest.TestCase):
    def test_minimal_rule(self):
        r = rules.normalize_rule({"action": "direct", "domain_suffix": ["cn"]})
        self.assertEqual(r["action"], "direct")
        self.assertEqual(r["domain_suffix"], [".cn"])   # 自动补前导点
        self.assertTrue(r["enabled"])
        self.assertEqual(r["tier"], "user")

    def test_bad_action(self):
        with self.assertRaises(rules.RuleError):
            rules.normalize_rule({"action": "bypass", "domain": ["a.com"]})

    def test_empty_rule_rejected(self):
        # 没有匹配条件的规则会让「后面的规则永远不生效」，必须报错而不是静默跳过
        with self.assertRaises(rules.RuleError):
            rules.normalize_rule({"action": "proxy"})

    def test_bad_cidr_port_range(self):
        with self.assertRaises(rules.RuleError):
            rules.normalize_rule({"action": "direct", "ip_cidr": ["1.2.3.0/99"]})
        with self.assertRaises(rules.RuleError):
            rules.normalize_rule({"action": "direct", "port_range": ["2000:1000"]})
        with self.assertRaises(rules.RuleError):
            rules.normalize_rule({"action": "direct", "port": [70000]})

    def test_network_values(self):
        with self.assertRaises(rules.RuleError):
            rules.normalize_rule({"action": "direct", "network": ["icmp"]})
        r = rules.normalize_rule({"action": "direct", "network": ["udp", "udp", "tcp"]})
        self.assertEqual(r["network"], ["udp", "tcp"])

    def test_cidr_normalized(self):
        r = rules.normalize_rule({"action": "direct", "ip_cidr": ["10.1.2.3/8"]})
        self.assertEqual(r["ip_cidr"], ["10.0.0.0/8"])

    def test_normalize_rules_collects_warnings(self):
        got, warns = rules.normalize_rules([
            {"action": "direct", "domain": ["a.com"]},
            {"action": "nope", "domain": ["b.com"]},
        ])
        self.assertEqual(len(got), 1)
        self.assertEqual(len(warns), 1)


class TestPriority(unittest.TestCase):
    def test_tier_order(self):
        rules_ = [
            {"action": "proxy", "tier": "builtin", "domain": ["x.com"]},
            {"action": "direct", "tier": "exclude", "ip_cidr": ["10.0.0.0/8"]},
            {"action": "block", "tier": "user", "domain_keyword": ["ads"]},
        ]
        ordered = rules.sort_rules([rules.normalize_rule(r, tier=r["tier"]) for r in rules_])
        self.assertEqual([r["tier"] for r in ordered], ["exclude", "user", "builtin"])

    def test_exclude_beats_user(self):
        rs = {"rules": rules.builtin_exclude_rules(["sing-box.exe"])}
        rs["rules"] += [rules.normalize_rule({"action": "proxy", "ip_cidr": ["127.0.0.0/8"]})]
        got = rules.match(rs["rules"], {"ip": "127.0.0.1", "port": 80})
        self.assertEqual(got["action"], "direct")
        self.assertEqual(got["tier"], "exclude")

    def test_outlet_process_rule(self):
        rs = {"rules": rules.builtin_exclude_rules(["sing-box.exe"])}
        got = rules.match(rs["rules"], {"ip": "1.2.3.4", "process_name": "sing-box.exe"})
        self.assertEqual(got["action"], "direct")
        # 大小写不一致也应命中
        got2 = rules.match(rs["rules"], {"ip": "1.2.3.4", "process_name": "SING-BOX.EXE"})
        self.assertEqual(got2["action"], "direct")


class TestMatcher(unittest.TestCase):
    def setUp(self):
        self.rs = rules.build_rule_set({"use_builtin_rules": True,
                                        "rules": [{"id": "u1", "action": "block",
                                                   "domain_keyword": ["ads"]}]},
                                       outlet_procs=["sing-box.exe"])
        self.rules = self.rs["rules"]

    def test_domestic_direct(self):
        for host in ("www.baidu.com", "bilibili.com", "a.b.zhihu.com"):
            got = rules.match(self.rules, {"domain": host, "port": 443, "network": "tcp"})
            self.assertEqual(got["action"], "direct", host)

    def test_force_proxy(self):
        for host in ("www.google.com", "youtube.com", "x.com"):
            got = rules.match(self.rules, {"domain": host, "port": 443})
            self.assertEqual(got["action"], "proxy", host)

    def test_user_block_wins_over_builtin(self):
        got = rules.match(self.rules, {"domain": "ssp.ads.example.net", "port": 443})
        self.assertEqual(got["action"], "block")

    def test_private_ip_direct(self):
        for ip in ("192.168.1.10", "10.23.0.1", "172.16.5.5", "169.254.1.1"):
            got = rules.match(self.rules, {"ip": ip, "port": 80})
            self.assertEqual(got["action"], "direct", ip)

    def test_unknown_domain_default(self):
        got = rules.match(self.rules, {"domain": "example.net", "port": 443},
                          default_policy="proxy")
        self.assertEqual(got["tier"], "default")
        got2 = rules.match(self.rules, {"domain": "example.net"}, default_policy="direct")
        self.assertEqual(got2["action"], "direct")

    def test_and_semantics_within_rule(self):
        r = rules.normalize_rule({"action": "block", "domain_suffix": [".test"],
                                  "port": [8080]})
        self.assertEqual(rules.match([r], {"domain": "a.test", "port": 8080})["action"], "block")
        self.assertEqual(rules.match([r], {"domain": "a.test", "port": 443})["action"], "proxy")
        self.assertEqual(rules.match([r], {"domain": "a.other", "port": 8080})["action"], "proxy")

    def test_port_range(self):
        r = rules.normalize_rule({"action": "block", "port_range": ["1000:2000"]})
        self.assertEqual(rules.match([r], {"port": 1500})["action"], "block")
        self.assertEqual(rules.match([r], {"port": 2001})["action"], "proxy")

    def test_disabled_rule_ignored(self):
        r = rules.normalize_rule({"action": "block", "domain": ["a.com"], "enabled": False})
        self.assertEqual(rules.match([r], {"domain": "a.com"})["action"], "proxy")


class TestPacBridge(unittest.TestCase):
    def test_pac_tables_parse(self):
        force, domestic = rules.load_pac_domains()
        self.assertIn("google.com", force)
        self.assertIn("baidu.com", domestic)
        # 2026-12-14 扩容：常见国内站点要覆盖到，别只剩几十条
        self.assertGreaterEqual(len(domestic), 300)

    def test_common_cn_sites_are_direct(self):
        rs = rules.build_rule_set({"use_builtin_rules": True})
        samples = ["www.ifeng.com", "news.sina.com.cn", "www.hupu.com", "www.mihoyo.com",
                   "music.163.com", "www.kugou.com", "www.amap.com", "www.qidian.com",
                   "www.dxy.cn", "www.tianyancha.com", "www.damai.cn", "www.58.com",
                   "www.sf-express.com", "www.12306.cn", "cloud.tencent.com"]
        for host in samples:
            got = rules.match(rs["rules"], {"domain": host, "port": 443})
            self.assertEqual(got["action"], "direct", host)

    def test_foreign_sites_still_proxy(self):
        rs = rules.build_rule_set({"use_builtin_rules": True})
        for host in ("www.google.com", "github.com", "www.youtube.com",
                     "openai.com", "v2ex.com"):
            got = rules.match(rs["rules"], {"domain": host, "port": 443})
            self.assertEqual(got["action"], "proxy", host)

    def test_builtin_rules_from_pac(self):
        rs = rules.builtin_pac_rules()
        actions = {r["action"] for r in rs}
        self.assertEqual(actions, {"direct", "proxy"})
        self.assertTrue(all(r["tier"] == "builtin" for r in rs))

    def test_pac_and_tun_share_one_source(self):
        """PAC改了域名表，TUN的内置规则必须跟着变（同一份文件）。"""
        rs = rules.build_rule_set({"use_builtin_rules": True})
        direct = [r for r in rs["rules"] if r["action"] == "direct"]
        self.assertTrue(any(".baidu.com" in (r.get("domain_suffix") or []) for r in direct))

    def test_use_builtin_can_be_disabled(self):
        rs = rules.build_rule_set({"use_builtin_rules": False, "rules": []})
        self.assertEqual([r["tier"] for r in rs["rules"]], ["exclude"] * len(rs["rules"]))

    def test_summarize(self):
        rs = rules.build_rule_set({"use_builtin_rules": True})
        s = rules.summarize(rs["rules"])
        self.assertEqual(s["total"], len(rs["rules"]))
        self.assertGreaterEqual(s["by_action"]["direct"], 1)


if __name__ == "__main__":
    unittest.main()
