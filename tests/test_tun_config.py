"""TUN配置生成与校验。

两层测试：
1. 纯结构断言（不依赖外界）；
2. 用仓库里的sing-box二进制跑`check -c`（真正的官方校验器，离线无副作用）。
   二进制不存在时跳过，不假装通过。
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import rules  # noqa: E402
from tun import config_builder as cb  # noqa: E402

SINGBOX = ROOT / "kernels" / "singbox" / "sing-box.exe"
OUTLET = {"type": "socks", "host": "127.0.0.1", "port": 17890}


def build(tun_cfg=None, outlet=None, rule_set=None):
    rs = rule_set or rules.build_rule_set(
        {"use_builtin_rules": True, "default_policy": "proxy",
         "rules": [{"id": "u1", "action": "block", "domain_keyword": ["ads"]}]},
        outlet_procs=["sing-box.exe"])
    return cb.build(rs, tun_cfg or {}, outlet or OUTLET)


class TestNormalize(unittest.TestCase):
    def test_defaults(self):
        tun = cb._tun_defaults({})
        self.assertEqual(tun["address"], "172.19.0.1/30")
        self.assertEqual(tun["stack"], "mixed")
        self.assertTrue(tun["auto_route"])
        self.assertTrue(tun["ipv6"])      # 2026-12-14 起默认接管 IPv6
        self.assertEqual(tun["api_port"], 9091)

    def test_bad_address(self):
        for addr in ("10.0.0.0/31", "not-an-ip", "fd00::/64"):
            with self.assertRaises(cb.ConfigError, msg=addr):
                cb._tun_defaults({"address": addr})

    def test_bad_stack_and_udp(self):
        with self.assertRaises(cb.ConfigError):
            cb._tun_defaults({"stack": "magic"})
        with self.assertRaises(cb.ConfigError):
            cb.validate({"udp": "maybe"})
        with self.assertRaises(cb.ConfigError):
            cb.validate({"default_policy": "nonsense"})

    def test_outlet_must_be_loopback(self):
        with self.assertRaises(cb.ConfigError):
            cb.normalize_outlet({"type": "socks", "host": "10.0.0.1", "port": 1})
        with self.assertRaises(cb.ConfigError):
            cb.normalize_outlet({"type": "quic", "host": "127.0.0.1", "port": 1})
        with self.assertRaises(cb.ConfigError):
            cb.normalize_outlet({"type": "socks", "host": "127.0.0.1", "port": 0})
        for bad_port in (True, False, "17890", 65536):
            with self.assertRaises(cb.ConfigError, msg=repr(bad_port)):
                cb.normalize_outlet({"type": "socks", "host": "127.0.0.1",
                                     "port": bad_port})


    def test_mtu_strict_integer_validation(self):
        with self.subTest(case="missing default"):
            self.assertEqual(cb.validate({})["mtu"], 1500)
            self.assertEqual(cb._tun_defaults({})["mtu"], 1500)
        for good in (1500, 576, 9000):
            with self.subTest(mtu=good):
                self.assertEqual(cb.validate({"mtu": good})["mtu"], good)
                self.assertEqual(cb._tun_defaults({"mtu": good})["mtu"], good)
        for bad in (True, False, "1500", 1500.5, 575, 9001, 0, -1):
            with self.subTest(mtu=bad):
                with self.assertRaises(cb.ConfigError):
                    cb.validate({"mtu": bad})
                with self.assertRaises(cb.ConfigError):
                    cb._tun_defaults({"mtu": bad})

    def test_api_port_strict_in_tun_defaults_and_rule_port_strict(self):
        for bad in (True, False, "9091", 9091.0, 0, 65536):
            with self.subTest(api_port=bad):
                with self.assertRaises(cb.ConfigError):
                    cb._tun_defaults({"api_port": bad})
        tun = cb._tun_defaults({})
        rs = {"rules": [{"id": "r1", "enabled": True, "action": "proxy",
                         "port": [True]}], "default_policy": "proxy"}
        with self.assertRaises(cb.ConfigError):
            cb.to_route_rules(rs, tun)
        rs["rules"][0]["port"] = ["443"]
        with self.assertRaises(cb.ConfigError):
            cb.to_route_rules(rs, tun)


class TestStructure(unittest.TestCase):
    def setUp(self):
        self.cfg = build()

    def test_tun_inbound(self):
        ib = self.cfg["inbounds"][0]
        self.assertEqual(ib["type"], "tun")
        self.assertEqual(ib["address"][0], "172.19.0.1/30")
        self.assertTrue(ib["address"][1].startswith("fdfe:"))   # 默认同时接管 IPv6
        self.assertTrue(ib["auto_route"])
        self.assertNotIn("sniff", ib)   # 1.11起legacy字段被移除，嗅探改走route action

    def test_sniff_and_dns_hijack_first(self):
        r = self.cfg["route"]["rules"]
        self.assertEqual(r[0]["action"], "sniff")
        self.assertEqual(r[1], {"protocol": "dns", "action": "hijack-dns"})

    def test_outbounds_and_selector(self):
        tags = [o["tag"] for o in self.cfg["outbounds"]]
        for t in ("socks-out", "http-out", "direct", "block", "outlet"):
            self.assertIn(t, tags)
        sel = next(o for o in self.cfg["outbounds"] if o["tag"] == "outlet")
        self.assertEqual(sel["type"], "selector")
        self.assertEqual(sel["default"], "socks-out")

    def test_proxy_outbound_points_to_unified_port(self):
        socks = next(o for o in self.cfg["outbounds"] if o["tag"] == "socks-out")
        self.assertEqual(socks["server"], "127.0.0.1")
        self.assertEqual(socks["server_port"], 17890)
        http = next(o for o in self.cfg["outbounds"] if o["tag"] == "http-out")
        self.assertEqual(http["type"], "http")
        self.assertEqual(http["server_port"], 17890)   # 同一端点，热切换只换selector

    def test_http_outlet_selector_default(self):
        cfg = build(outlet={"type": "http", "host": "127.0.0.1", "port": 17890})
        sel = next(o for o in cfg["outbounds"] if o["tag"] == "outlet")
        self.assertEqual(sel["default"], "http-out")

    def test_actions_mapping(self):
        acts = {}
        for r in self.cfg["route"]["rules"]:
            if "action" in r and r["action"] in ("reject", "route"):
                acts.setdefault(r["action"], 0)
                acts[r["action"]] += 1
        self.assertGreaterEqual(acts["reject"], 1)   # 用户BLOCK规则 -> reject
        self.assertGreaterEqual(acts["route"], 2)    # builtin direct + exclude

    def test_final_policy(self):
        self.assertEqual(self.cfg["route"]["final"], "outlet")
        rs = rules.build_rule_set({"use_builtin_rules": False, "default_policy": "direct"})
        cfg = cb.build(rs, {}, OUTLET)
        self.assertEqual(cfg["route"]["final"], "direct")

    def test_auto_detect_interface_on(self):
        # 防路由循环的关键：sing-box自己的出站要绑物理网卡，而不是回进TUN
        self.assertTrue(self.cfg["route"]["auto_detect_interface"])

    def test_clash_api_controller(self):
        self.assertEqual(self.cfg["experimental"]["clash_api"]["external_controller"],
                         "127.0.0.1:9091")

    def test_fakeip_defaults_on(self):
        """被代理的域名默认给假地址：这样一定是「按域名」出网，由节点解析。"""
        cfg = build()
        tags = {x["tag"]: x for x in cfg["dns"]["servers"]}
        self.assertIn("fakeip", tags)
        self.assertEqual(tags["fakeip"]["type"], "fakeip")
        self.assertEqual(tags["fakeip"]["inet4_range"], "198.18.0.0/15")
        self.assertEqual(tags["fakeip"]["inet6_range"], "2001:2::/48")
        self.assertEqual(cfg["dns"]["rules"][-1],
                         {"query_type": ["A", "AAAA"], "server": "fakeip"})
        self.assertTrue(cfg["dns"]["independent_cache"])

    def test_fakeip_can_be_disabled(self):
        cfg = build({"fakeip": False})
        self.assertNotIn("fakeip", [x["tag"] for x in cfg["dns"]["servers"]])
        self.assertNotIn({"query_type": ["A", "AAAA"], "server": "fakeip"}, cfg["dns"]["rules"])

    def test_bad_fakeip_range_rejected(self):
        with self.assertRaises(cb.ConfigError):
            cb.validate({"fakeip": True, "fakeip_v4": "not-a-cidr"})

    def test_remote_dns_defaults_to_dot(self):
        """远端DNS默认走DoT：实测纯UDP经socks中继时AAAA查询超时，DoT的A与AAAA都正常。"""
        cfg = build()
        remote = next(x for x in cfg["dns"]["servers"] if x["tag"] == "remote-dns")
        self.assertEqual(remote["type"], "tls")
        self.assertEqual(remote.get("detour"), "outlet")
        udp = build({"dns_remote_type": "udp"})
        self.assertEqual(next(x for x in udp["dns"]["servers"] if x["tag"] == "remote-dns")["type"], "udp")

    def test_bad_dns_remote_type_rejected(self):
        with self.assertRaises(cb.ConfigError):
            cb.validate({"dns_remote_type": "quic"})

    def test_dns_remote_goes_through_outlet(self):
        serves = {s["tag"]: s for s in self.cfg["dns"]["servers"]}
        self.assertEqual(serves["remote-dns"].get("detour"), "outlet")
        self.assertNotIn("detour", serves["local-dns"])

    def test_dns_direct_domains_use_local(self):
        r = self.cfg["dns"]["rules"][0]
        self.assertEqual(r["server"], "local-dns")
        self.assertTrue(any(s == "baidu.com" for s in r["domain_suffix"]),
                        "域名后缀出网必须不带前导点（带点就匹配不上裸域名）")

    def test_blacklist_mode_dns_and_final(self):
        """默认直连（黑名单代理）：只有代理域名吃假地址，其余问本地 DNS，兜底直连。"""
        rs = rules.build_rule_set({"use_builtin_rules": True, "default_policy": "direct"},
                                  outlet_procs=["sing-box.exe"])
        cfg = cb.build(rs, {}, OUTLET)
        self.assertEqual(cfg["route"]["final"], "direct")
        self.assertEqual(cfg["dns"]["final"], "local-dns")
        dns_rules = cfg["dns"]["rules"]
        self.assertEqual(dns_rules[0]["server"], "fakeip")
        self.assertTrue(any(x == "google.com" for x in dns_rules[0]["domain_suffix"]),
                        "代理域名必须走假地址（节点侧解析）")
        self.assertEqual(dns_rules[-1], {"query_type": ["A", "AAAA"], "server": "local-dns"})
        # 国内域名表在这种模式下不该再出现在 DNS 规则里（默认就是直连）
        self.assertFalse(any(".baidu.com" in x for r in dns_rules
                             for x in (r.get("domain_suffix") or [])))

    def test_blacklist_mode_routing(self):
        """黑名单：未知域名/未知 IP 默认直连；列出来的境外域名走代理。"""
        rs = rules.build_rule_set({"use_builtin_rules": True, "default_policy": "direct"},
                                  outlet_procs=["sing-box.exe"])
        policy = rs["default_policy"]
        self.assertEqual(rules.match(rs["rules"], {"domain": "unknown-site.example", "port": 443},
                                     policy)["action"], "direct")
        self.assertEqual(rules.match(rs["rules"], {"ip": "203.0.113.9", "port": 8080},
                                     policy)["action"], "direct")
        self.assertEqual(rules.match(rs["rules"], {"domain": "www.google.com", "port": 443},
                                     policy)["action"], "proxy")
        self.assertEqual(rules.match(rs["rules"], {"domain": "www.youtube.com", "port": 443},
                                     policy)["action"], "proxy")

    def test_emitted_suffixes_have_no_leading_dot(self):
        """回归：rules.py 内部带前导点，出网必须剥掉，否则 sing-box 匹配不上裸域名。"""
        rs = rules.build_rule_set({
            "use_builtin_rules": False, "default_policy": "direct",
            "rules": [{"id": "u1", "action": "proxy", "domain_suffix": [".github.com", "chatgpt.com"]}],
        })
        cfg = cb.build(rs, {}, OUTLET)
        emitted = [x for r in cfg["route"]["rules"] for x in (r.get("domain_suffix") or [])]
        self.assertIn("github.com", emitted)
        self.assertIn("chatgpt.com", emitted)
        self.assertFalse(any(x.startswith(".") for x in emitted),
                         "sing-box domain_suffix 不能带前导点")
        dns_emitted = [x for r in cfg["dns"]["rules"] for x in (r.get("domain_suffix") or [])]
        self.assertIn("github.com", dns_emitted)
        self.assertFalse(any(x.startswith(".") for x in dns_emitted))

    def test_ipv6_taken_over_by_default(self):
        """2026-12-14 起默认接管 IPv6：v4 与 v6 两个地址都挂在 TUN 上。"""
        cfg = build()
        self.assertEqual(len(cfg["inbounds"][0]["address"]), 2)
        self.assertTrue(any(":" in a for a in cfg["inbounds"][0]["address"]))
        off = build({"ipv6": False})
        self.assertEqual(len(off["inbounds"][0]["address"]), 1)
        self.assertEqual(off["dns"]["strategy"], "ipv4_only")
        self.assertEqual(cfg["dns"]["strategy"], "prefer_ipv4")

    def test_udp_block_adds_reject(self):
        cfg = build({"udp": "block"})
        last = cfg["route"]["rules"][-1]
        self.assertEqual(last, {"network": ["udp"], "action": "reject"})
        self.assertNotIn({"network": ["udp"], "action": "reject"},
                         build({"udp": "auto"})["route"]["rules"])


class TestUdpPolicyOrdering(unittest.TestCase):
    """udp=block 必须在 proxy 规则原位置拒绝 UDP，不能把 UDP 先交给出口。"""

    def setUp(self):
        self.cfg = build()

    def _cfg(self, default_policy="proxy", udp="block", user_rules=None, udp_capable=None):
        rs = rules.build_rule_set({
            "use_builtin_rules": True,
            "default_policy": default_policy,
            "rules": user_rules or [],
        }, outlet_procs=["sing-box.exe"])
        return rs, cb.build(rs, {"udp": udp, "dns_hijack": True}, OUTLET,
                            udp_capable=udp_capable)

    @staticmethod
    def _first(route_rules, pred):
        for i, r in enumerate(route_rules):
            if pred(r):
                return i, r
        return None, None

    def test_sniff_and_dns_hijack_remain_first(self):
        _rs, cfg = self._cfg()
        rr = cfg["route"]["rules"]
        self.assertEqual(rr[0], {"action": "sniff"})
        self.assertEqual(rr[1], {"protocol": "dns", "action": "hijack-dns"})
        self.assertLess(1, self._first(rr, lambda r: r.get("network") == ["udp"]
                                      and r.get("action") == "reject")[0])

    def test_builtin_force_proxy_domain_udp_is_rejected_before_proxy(self):
        _rs, cfg = self._cfg()
        rr = cfg["route"]["rules"]
        i_rej, rej = self._first(rr, lambda r: r.get("network") == ["udp"]
                                 and r.get("action") == "reject"
                                 and "google.com" in (r.get("domain_suffix") or []))
        i_prox, prox = self._first(rr, lambda r: r.get("action") == "route"
                                   and r.get("outbound") == "outlet"
                                   and "google.com" in (r.get("domain_suffix") or []))
        self.assertIsNotNone(rej)
        self.assertIsNotNone(prox)
        self.assertLess(i_rej, i_prox, "UDP reject 必须在同位置 proxy 规则之前")
        self.assertEqual(prox.get("network"), ["tcp"])

    def test_user_proxy_rule_udp_is_rejected_before_proxy(self):
        _rs, cfg = self._cfg(user_rules=[{
            "id": "u-proxy", "action": "proxy", "domain_suffix": ["proxy.example"],
        }])
        rr = cfg["route"]["rules"]
        i_rej, rej = self._first(rr, lambda r: r.get("network") == ["udp"]
                                 and r.get("action") == "reject"
                                 and "proxy.example" in (r.get("domain_suffix") or []))
        i_prox, prox = self._first(rr, lambda r: r.get("action") == "route"
                                   and r.get("outbound") == "outlet"
                                   and "proxy.example" in (r.get("domain_suffix") or []))
        self.assertIsNotNone(rej)
        self.assertIsNotNone(prox)
        self.assertLess(i_rej, i_prox)
        self.assertEqual(prox.get("network"), ["tcp"])

    def test_user_direct_udp_rule_is_not_rejected(self):
        _rs, cfg = self._cfg(user_rules=[{
            "id": "u-direct-udp", "action": "direct", "network": ["udp"],
            "domain_suffix": ["direct-udp.example"],
        }])
        rr = cfg["route"]["rules"]
        i_dir, direct = self._first(rr, lambda r: r.get("outbound") == "direct"
                                    and "direct-udp.example" in (r.get("domain_suffix") or []))
        self.assertIsNotNone(direct)
        self.assertEqual(direct.get("network"), ["udp"])
        i_rej, _ = self._first(rr, lambda r: r.get("network") == ["udp"]
                               and r.get("action") == "reject"
                               and "direct-udp.example" in (r.get("domain_suffix") or []))
        self.assertIsNone(i_rej, "direct UDP 规则不能被插入 UDP reject")
        self.assertLess(i_dir, len(rr) - 1, "direct 规则应位于默认兜底 reject 之前")

    def test_user_block_rule_stays_blocking(self):
        _rs, cfg = self._cfg(user_rules=[{
            "id": "u-block", "action": "block", "domain_suffix": ["ads.example"],
        }])
        rr = cfg["route"]["rules"]
        _i, blk = self._first(rr, lambda r: r.get("action") == "reject"
                              and "ads.example" in (r.get("domain_suffix") or []))
        self.assertIsNotNone(blk)
        self.assertNotIn("network", blk, "原 block 规则保持原样")

    def test_outlet_process_exclude_remains_direct(self):
        _rs, cfg = self._cfg()
        rr = cfg["route"]["rules"]
        i_ex, ex = self._first(rr, lambda r: r.get("outbound") == "direct"
                               and "sing-box.exe" in (r.get("process_name") or []))
        self.assertIsNotNone(ex)
        self.assertEqual(ex.get("network"), None, "防环排除规则不应被收窄成 TCP-only")
        i_rej, _ = self._first(rr, lambda r: r.get("network") == ["udp"]
                               and r.get("action") == "reject")
        self.assertLess(i_ex, i_rej, "出口进程排除必须先于 UDP reject")

    def test_default_policy_direct_keeps_unmatched_udp_direct(self):
        _rs, cfg = self._cfg(default_policy="direct")
        rr = cfg["route"]["rules"]
        self.assertEqual(cfg["route"]["final"], "direct")
        self.assertNotEqual(rr[-1], {"network": ["udp"], "action": "reject"},
                            "默认 direct 时未匹配 UDP 仍走直连，不应全局拒绝")
        # 但 proxy 域名规则下的 UDP 仍被拒绝
        self.assertTrue(any(r.get("network") == ["udp"] and r.get("action") == "reject"
                            and "google.com" in (r.get("domain_suffix") or []) for r in rr))

    def test_default_policy_proxy_rejects_unmatched_udp_at_end(self):
        _rs, cfg = self._cfg(default_policy="proxy")
        rr = cfg["route"]["rules"]
        self.assertEqual(cfg["route"]["final"], "outlet")
        self.assertEqual(rr[-1], {"network": ["udp"], "action": "reject"})

    def test_auto_does_not_split_or_reject(self):
        rs, cfg = self._cfg(udp="auto", default_policy="proxy")
        rr = cfg["route"]["rules"]
        self.assertFalse(any(r.get("network") == ["udp"] and r.get("action") == "reject"
                             for r in rr))
        _i, prox = self._first(rr, lambda r: r.get("action") == "route"
                               and r.get("outbound") == "outlet"
                               and "google.com" in (r.get("domain_suffix") or []))
        self.assertIsNotNone(prox)
        self.assertIsNone(prox.get("network"), "udp=auto 保持原规则字段不变")

    def test_unsupported_outlet_auto_downgrades_to_block(self):
        _rs, cfg = self._cfg(udp="auto", default_policy="proxy", udp_capable=False)
        rr = cfg["route"]["rules"]
        self.assertEqual(rr[-1], {"network": ["udp"], "action": "reject"})
        self.assertTrue(any(r.get("network") == ["udp"] and r.get("action") == "reject"
                            and "google.com" in (r.get("domain_suffix") or []) for r in rr))
        # 能力未知时保持 auto 原行为
        _rs2, cfg2 = self._cfg(udp="auto", default_policy="proxy", udp_capable=None)
        self.assertNotEqual(cfg2["route"]["rules"][-1],
                            {"network": ["udp"], "action": "reject"})

    def test_dns_hijack_can_be_disabled(self):
        r = build({"dns_hijack": False})["route"]["rules"]
        self.assertNotIn({"action": "sniff"}, r)
        self.assertNotIn({"protocol": "dns", "action": "hijack-dns"}, r)

    def test_no_geo_rules(self):
        """1.12起geoip/geosite已移除，配置里不能出现依赖geo库的规则。"""
        text = json.dumps(self.cfg, ensure_ascii=False)
        self.assertNotIn("geoip", text)
        self.assertNotIn("geosite", text)
        self.assertNotIn("rule_set", text)

    def test_describe_mentions_udp_limits(self):
        rs = rules.build_rule_set({"use_builtin_rules": False})
        notes = cb.describe(rs, {}, OUTLET, udp_capable=None)
        self.assertTrue(any("未验证" in n for n in notes))
        notes_false = cb.describe(rs, {}, OUTLET, udp_capable=False)
        self.assertTrue(any("不支持UDP" in n for n in notes_false))

    def test_dumps_is_json_serializable(self):
        json.loads(cb.dumps(self.cfg))


@unittest.skipUnless(SINGBOX.is_file(), "仓库里没有sing-box二进制，跳过官方校验")
class TestOfficialCheck(unittest.TestCase):
    """用sing-box 1.13自带check逐份校验（离线、无副作用）。"""

    def _check(self, cfg):
        tmp = Path(tempfile.mkdtemp(prefix="tuncheck-"))
        p = tmp / "c.json"
        p.write_text(cb.dumps(cfg), encoding="utf-8")
        try:
            r = subprocess.run([str(SINGBOX), "check", "-c", str(p)],
                               capture_output=True, text=True, timeout=60,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        return r.returncode, (r.stdout or "") + (r.stderr or "")

    def test_variants_pass(self):
        cases = [
            {},
            {"ipv6": True},
            {"udp": "block"},
            {"stack": "system"},
            {"stack": "gvisor"},
            {"dns_hijack": False},
            {"dns_remote_type": "udp"},
            {"auto_route": False, "strict_route": True},
        ]
        for tun_cfg in cases:
            rc, out = self._check(build(tun_cfg))
            self.assertEqual(rc, 0, f"{tun_cfg} 被官方校验器拒绝：{out}")

    def test_blacklist_policy_passes(self):
        rs = rules.build_rule_set({"use_builtin_rules": True, "default_policy": "direct"},
                                  outlet_procs=["sing-box.exe"])
        rc, out = self._check(cb.build(rs, {}, OUTLET))
        self.assertEqual(rc, 0, out)

    def test_http_outlet_passes(self):
        rc, out = self._check(build(outlet={"type": "http", "host": "127.0.0.1",
                                            "port": 17890}))
        self.assertEqual(rc, 0, out)

    def test_all_kernel_rules_pass(self):
        """把每种规则字段都塞进去，校验没写错的字段名。"""
        rs = rules.build_rule_set({
            "use_builtin_rules": True, "default_policy": "proxy",
            "rules": [
                {"action": "block", "domain": ["x.example.com"]},
                {"action": "direct", "domain_keyword": ["ads"]},
                {"action": "direct", "ip_cidr": ["1.2.3.0/24"], "port": [8080]},
                {"action": "proxy", "port_range": ["1000:2000"], "network": ["udp"]},
                {"action": "direct", "process_name": ["steam.exe"]},
                {"action": "direct", "process_path": ["C:\\a\\b.exe"]},
            ]}, outlet_procs=["sing-box.exe"])
        rc, out = self._check(cb.build(rs, {}, OUTLET))
        self.assertEqual(rc, 0, out)

    def test_broken_config_is_rejected(self):
        """反向验证：校验器确实在工作（不是永远返回0）。

        另有一条实测结论写在这里：sing-box check **不校验** tun.stack这类枚举值
        （拿 "nonsense" 实测仍是exit=0），所以stack由本项目validate() 把关。
        这里用「未知入站类型」这种必然被拒的样本做反向验证。
        """
        cfg = build()
        cfg["inbounds"][0]["type"] = "tun2"
        rc, out = self._check(cfg)
        self.assertNotEqual(rc, 0, "官方校验器竟然接受了非法入站类型，说明这层测试没起作用")
        self.assertIn("unknown inbound type", out)



class TestAdapterDetailsProbe(unittest.TestCase):
    """网卡状态探针必须区分 absent/enabled/disabled/unknown，不依赖本地化文本。"""

    def _details(self, rc, out, name="proxy-tun"):
        from tun import windows
        with mock.patch.object(windows, "powershell", return_value=(rc, out)):
            return windows.adapter_details(name)

    def test_enabled_adapter(self):
        d = self._details(0, "OK|proxy-tun|Up|Up|sing-tun Tunnel|SWD\\Wintun\\{ABC}")
        self.assertEqual(d["status"], "enabled")
        self.assertEqual(d["desc"], "sing-tun Tunnel")
        self.assertEqual(d["pnp"], "SWD\\Wintun\\{ABC}")

    def test_disabled_adapter_still_present(self):
        d = self._details(0, "OK|proxy-tun|Disabled|Down|sing-tun Tunnel|SWD\\Wintun\\{ABC}")
        self.assertEqual(d["status"], "disabled")
        self.assertEqual(d["admin_status"], "Down")

    def test_absent_adapter(self):
        self.assertEqual(self._details(0, "ABSENT")["status"], "absent")

    def test_query_failures_are_unknown(self):
        self.assertEqual(self._details(1, "boom")["status"], "unknown")
        self.assertEqual(self._details(0, "ERROR|Access denied")["status"], "unknown")
        self.assertEqual(self._details(0, "")["status"], "unknown")
        self.assertEqual(self._details(0, "OK|proxy-tun|Up|weird")["status"], "unknown")
        self.assertEqual(self._details(0, "OK|proxy-tun|Up|Maybe|desc|pnp")["status"], "unknown")

    def test_adapter_name_quoted_safely(self):
        from tun import windows
        captured = {}

        def fake_ps(script, timeout=20):
            captured["script"] = script
            return 0, "ABSENT"

        with mock.patch.object(windows, "powershell", side_effect=fake_ps):
            windows.adapter_details("x'; calc; '")
        self.assertIn("'x''; calc; '''", captured["script"])
        self.assertIn("Get-NetAdapter", captured["script"])

    def test_tun_adapters_exposes_device_evidence(self):
        from tun import windows
        out = ("proxy-tun|Up|sing-tun Tunnel|Up|SWD\\Wintun\\{ABC}\n"
               "proxy-tun2|Disabled|sing-box Tunnel|Down|SWD\\Wintun\\{DEF}\n")
        with mock.patch.object(windows, "powershell", return_value=(0, out)):
            items = windows.tun_adapters()
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["name"], "proxy-tun")
        self.assertEqual(items[0]["pnp"], "SWD\\Wintun\\{ABC}")
        self.assertEqual(items[1]["admin_status"], "Down")
        with mock.patch.object(windows, "powershell", return_value=(1, "")):
            self.assertEqual(windows.tun_adapters(), [])


class TestAdapterOwnership(unittest.TestCase):
    def test_physical_nic_with_same_name_is_not_treated_as_tun(self):
        from tun.manager import TunManager
        import tempfile
        import shutil
        tmp = Path(tempfile.mkdtemp(prefix="own-"))
        try:
            m = TunManager(tmp, probe=object())
            ok, why = m._adapter_is_ours("proxy-tun", {
                "name": "proxy-tun", "desc": "Realtek PCIe FE Family Controller",
                "pnp": "PCI\\VEN_10EC&DEV_8136"})
            self.assertFalse(ok, why)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_wintun_device_is_recognized_and_recorded_identity_must_match(self):
        from tun.manager import TunManager
        import tempfile
        import shutil
        tmp = Path(tempfile.mkdtemp(prefix="own-"))
        try:
            m = TunManager(tmp, probe=object())
            info = {"name": "proxy-tun", "desc": "sing-tun Tunnel",
                    "pnp": "SWD\\Wintun\\{ABC}"}
            ok, why = m._adapter_is_ours("proxy-tun", info)
            self.assertTrue(ok, why)
            m.st["adapter_identity"] = {"name": "proxy-tun", "desc": "sing-tun Tunnel",
                                        "pnp": "SWD\\Wintun\\{ABC}"}
            ok2, why2 = m._adapter_is_ours("proxy-tun", info)
            self.assertTrue(ok2, why2)
            ok3, why3 = m._adapter_is_ours("proxy-tun", dict(info, pnp="SWD\\Wintun\\{OTHER}"))
            self.assertFalse(ok3)
            self.assertIn("不一致", why3)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()


class TestInterfaceNameAndPsEscaping(unittest.TestCase):
    """tun.interface_name 会被拼进 PowerShell 探针命令：必须严格校验 + 安全转义。"""

    def test_interface_name_rejects_injection(self):
        for bad in ("proxy'tun", "a; calc", "a$(calc)", "a`b", "a\nb", "a b", "x" * 65):
            with self.assertRaises(cb.ConfigError, msg=repr(bad)):
                cb.validate({"interface_name": bad})

    def test_interface_name_accepts_safe(self):
        for good in ("proxy-tun", "Proxy_Tun.1", "a"):
            self.assertEqual(cb.validate({"interface_name": good})["interface_name"], good)
        self.assertEqual(cb.validate({"interface_name": ""})["interface_name"], "proxy-tun")

    def test_ps_single_quote_escapes_and_rejects_control_chars(self):
        from tun import windows
        self.assertEqual(windows._ps_single_quote("a'b; c"), "'a''b; c'")
        self.assertIsNone(windows._ps_single_quote("bad\nname"))
        self.assertIsNone(windows._ps_single_quote(""))
        self.assertIsNone(windows._ps_single_quote("x\x00y"))

    def test_routes_on_interface_quotes_alias_safely(self):
        from tun import windows
        captured = {}

        def fake_powershell(script, timeout=20):
            captured["script"] = script
            return 0, "0.0.0.0/1|172.19.0.2"

        with mock.patch.object(windows, "powershell", side_effect=fake_powershell):
            items = windows.routes_on_interface("x'; calc; '")
        self.assertEqual(items, [{"prefix": "0.0.0.0/1", "next_hop": "172.19.0.2"}])
        # 单引号被双写，整串留在单个 PowerShell 字符串字面量里，不会变成可执行语句
        self.assertIn("'x''; calc; '''", captured["script"])

    def test_unsafe_alias_never_calls_powershell(self):
        from tun import windows
        with mock.patch.object(windows, "powershell", side_effect=AssertionError("不应执行")):
            self.assertIsNone(windows.routes_on_interface("bad\nname"))
            self.assertEqual(windows.dns_servers("bad\rname"), [])


class TestStrictTunBooleans(unittest.TestCase):
    FIELDS = {
        "enabled": False,
        "auto_route": True,
        "strict_route": False,
        "dns_hijack": True,
        "ipv6": True,
        "exclude_private_networks": True,
        "fakeip": True,
        "use_builtin_rules": True,
        "recover_on_start": True,
    }

    def test_all_tun_boolean_fields_strict(self):
        defaults = cb._tun_defaults({})
        for field, default in self.FIELDS.items():
            with self.subTest(field=field, case="missing default"):
                self.assertIs(defaults[field], default)
                self.assertIs(cb.validate({})[field], default)
            for good in (True, False):
                with self.subTest(field=field, good=good):
                    got = cb._tun_defaults({field: good})[field]
                    self.assertIs(got, good)
                    self.assertIs(cb.validate({field: good})[field], good)
            for bad in ("true", "false", 0, 1, 2, None, [], {}):
                with self.subTest(field=field, bad=bad):
                    with self.assertRaises(cb.ConfigError) as cm:
                        cb.validate({field: bad})
                    self.assertIn(f"tun.{field}", str(cm.exception))
                    with self.assertRaises(cb.ConfigError) as cm2:
                        cb._tun_defaults({field: bad})
                    self.assertIn(f"tun.{field}", str(cm2.exception))

    def test_user_rule_enabled_strict_boolean(self):
        for good in (True, False):
            with self.subTest(good=good):
                cb.validate({"rules": [{"action": "block", "domain": ["a.com"],
                                        "enabled": good}]})
        for bad in ("true", "false", 0, 1, None, [], {}):
            with self.subTest(bad=bad):
                with self.assertRaises(cb.ConfigError) as cm:
                    cb.validate({"rules": [{"action": "block", "domain": ["a.com"],
                                            "enabled": bad}]})
                self.assertIn("rules[0].enabled", str(cm.exception))
        # 缺失 enabled 的旧规则仍合法（默认启用）
        cb.validate({"rules": [{"action": "block", "domain": ["a.com"]}]})
