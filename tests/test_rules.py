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


class TestBuiltinTables(unittest.TestCase):
    def test_builtin_tables_embedded(self):
        """PAC 下线后域名表内嵌在 rules.py：两张表都在，国内表够全。"""
        self.assertIn("google.com", rules.FORCE_PROXY_SUFFIXES)
        self.assertIn("baidu.com", rules.DOMESTIC_SUFFIXES)
        self.assertIn("qq.com", rules.DOMESTIC_SUFFIXES)
        self.assertGreaterEqual(len(rules.DOMESTIC_SUFFIXES), 300)
        self.assertEqual(len(rules.DOMESTIC_SUFFIXES), len(set(rules.DOMESTIC_SUFFIXES)),
                         "域名表不该有重复项")

    def test_cn_ip_table_directs_qq(self):
        """QQ/微信这类按 IP 直连的国内流量必须直连，不能落兜底走代理。"""
        rs = rules.build_rule_set({"use_builtin_rules": True})
        for ip in ("43.137.59.174", "49.7.253.177", "123.125.0.195", "117.62.240.80",
                   "157.148.49.163", "153.3.46.25", "60.29.238.126", "182.50.8.188"):
            got = rules.match(rs["rules"], {"ip": ip, "port": 14000})
            self.assertEqual(got["action"], "direct", ip)
            self.assertEqual(got["rule_id"], "builtin-direct-cn-ip", ip)
        # 境外 IP 仍然走代理（不能因为加了网段表就全直连）
        for ip in ("8.8.8.8", "1.1.1.1", "104.16.0.1"):
            self.assertEqual(rules.match(rs["rules"], {"ip": ip, "port": 443})["action"],
                             "proxy", ip)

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

    def test_builtin_rules_shape(self):
        rs = rules.builtin_rules()
        actions = {r["action"] for r in rs}
        self.assertEqual(actions, {"direct", "proxy"})
        self.assertTrue(all(r["tier"] == "builtin" for r in rs))
        self.assertTrue(any(r.get("ip_cidr") for r in rs), "内置层必须含网段规则")

    def test_domain_table_reaches_tun_rules(self):
        """内置域名表必须真的进到 TUN 规则里（不是只躺在常量里）。"""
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


class TestStrictBooleanRules(unittest.TestCase):
    def test_normalize_rule_enabled_strict_boolean(self):
        for good in (True, False):
            r = rules.normalize_rule({"action": "direct", "domain": ["a.com"],
                                      "enabled": good})
            self.assertIs(r["enabled"], good)
        self.assertIs(rules.normalize_rule({"action": "direct",
                                            "domain": ["a.com"]})["enabled"], True)
        for bad in ("true", "false", 0, 1, None, [], {}):
            with self.subTest(enabled=bad):
                with self.assertRaises(rules.RuleError) as cm:
                    rules.normalize_rule({"action": "direct", "domain": ["a.com"],
                                          "enabled": bad})
                self.assertIn("enabled", str(cm.exception))

    def test_build_rule_set_tun_booleans_strict(self):
        for field in ("use_builtin_rules", "exclude_private_networks"):
            for good in (True, False):
                with self.subTest(field=field, good=good):
                    rs = rules.build_rule_set({field: good})
                    self.assertIn("rules", rs)
            for bad in ("true", "false", 0, 1, None, [], {}):
                with self.subTest(field=field, bad=bad):
                    with self.assertRaises(rules.RuleError) as cm:
                        rules.build_rule_set({field: bad})
                    self.assertIn(field, str(cm.exception))
        # 合法旧配置缺字段仍采用默认值
        self.assertTrue(rules.build_rule_set({})["rules"])
        # 用户规则 enabled 非法不会变成启用规则（按既有语义产生警告并跳过）
        rs = rules.build_rule_set({"use_builtin_rules": False, "rules": [
            {"action": "block", "domain": ["bad.example"], "enabled": "false"},
            {"action": "block", "domain": ["good.example"], "enabled": True},
        ]})
        self.assertTrue(any("enabled" in w for w in rs["warnings"]))
        self.assertFalse(any("bad.example" in (r.get("domain") or []) for r in rs["rules"]))
        self.assertTrue(any("good.example" in (r.get("domain") or []) for r in rs["rules"]))


if __name__ == "__main__":
    unittest.main()
