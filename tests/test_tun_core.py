"""core.py的TUN接线测试：配置迁移、开关语义、与出口内核解耦。

做法：把core的路径常量全部指到临时目录，用最小config.json构造Core，
所以既验证真实代码路径，又不会碰本机正在跑的面板 / state.json / 系统代理。
不启任何进程、不写注册表。
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import core  # noqa: E402
import nodes as N  # noqa: E402
import recover  # noqa: E402
from tun import manager as manager_mod  # noqa: E402

# 在 setUp 打桩之前抓住真实实现：个别用例要验证「等端口」的真实循环
_REAL_WAIT_PORT_OPEN = core.Core._wait_port_open

MINIMAL = {
    "version": 1,
    "service": {"bind": "127.0.0.1", "port": 8801, "allow_lan": False,
                "auth_enabled": False, "auth_token": ""},
    "proxy": {"unified_port": 17890, "scope": "none", "browsers": [],
              "objects": [], "active_objects": []},
    "kernels": [
        {"id": "singbox", "label": "sing-box", "exe": "kernels\\singbox\\sing-box.exe",
         "args_template": "run -c {config}", "port": 17890,
         "config_path": "kernels\\singbox\\config.json", "work_dir": "kernels\\singbox",
         "port_path": "", "protocol": "mixed", "prepare_commands": []},
        {"id": "psiphon", "label": "psiphon", "exe": "kernels\\psiphon\\psiphon3.exe",
         "args_template": "", "port": 17890, "config_path": "", "work_dir": "kernels\\psiphon",
         "port_path": "", "protocol": "internal", "prepare_commands": []},
    ],
    "sources": [], "templates": [],
    "update": {"min_size": 64, "max_size": 2097152},
}


class Probe:
    """给 core 测试用的探针替身：admin/wintun 都齐，端口按需在听。"""

    def __init__(self, admin=True, wintun=True, listening=(17890,), adapter=False):
        self.admin = admin
        self.wintun = "/fake/wintun.dll" if wintun else ""
        self.listening = set(listening)
        self.adapter = adapter
        self.adapter_disabled = False
        self.routes = [{"gateway": "10.23.0.1", "interface": "10.23.2.143", "metric": 45}]
        self.disabled = []

    def is_admin(self):
        return self.admin

    def wintun_dll(self, *dirs):
        return self.wintun

    def port_listening(self, port, host="127.0.0.1", timeout=0.4):
        return int(port) in self.listening

    def adapter_details(self, name):
        if not self.adapter:
            return {"status": "absent", "name": name, "desc": "", "pnp": "",
                    "admin_status": "", "link_status": "", "detail": "fake absent"}
        dis = bool(getattr(self, "adapter_disabled", False))
        return {"status": "disabled" if dis else "enabled", "name": name,
                "desc": "sing-tun Tunnel", "pnp": r"SWD\Wintun\{FAKE-ADAPTER}",
                "admin_status": "Down" if dis else "Up",
                "link_status": "Disabled" if dis else "Up", "detail": "fake"}

    def adapter_exists(self, name):
        return self.adapter

    def adapter_has_address(self, name, address):
        return self.adapter

    def wait_adapter(self, name, want_up=True, address="", timeout=12.0):
        ok = self.adapter if want_up else not self.adapter
        return ok, 0.1, ("up" if self.adapter else "")

    def default_routes(self, version=4):
        if version == 4:
            return list(self.routes)
        return list(getattr(self, "routes_v6", []))

    def routes_on_interface(self, alias):
        # 网卡在 → 报出 TUN 加的路由；网卡不在 → 空表（模拟已撤销）
        return list(getattr(self, "tun_routes", [])) if self.adapter else []

    def default_v4_routes(self):
        return list(self.routes)

    def active_adapter(self):
        return "WLAN"

    def dns_servers(self, name):
        return ["223.5.5.5"]

    def wintun_service_state(self):
        return {"status": "Running", "start_type": "Manual", "detail": "Running（Manual）"}

    def disable_adapter(self, name):
        self.disabled.append(name)
        self.adapter = False
        return True, "ok"


class CoreTunCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="coretun-"))
        self.saved = {}
        for name in ("RUNTIME", "ACTIVE", "RUN", "STAGING", "SNAPSHOTS", "STATE_PATH",
                     "LOG_PATH", "KERNEL_LOG", "CONFIG_PATH"):
            self.saved[name] = getattr(core, name)
        rt = self.tmp / "runtime"
        for sub in ("active", "run", "staging", "snapshots"):
            (rt / sub).mkdir(parents=True, exist_ok=True)
        core.RUNTIME = rt
        core.ACTIVE = rt / "active"
        core.RUN = rt / "run"
        core.STAGING = rt / "staging"
        core.SNAPSHOTS = rt / "snapshots"
        core.STATE_PATH = rt / "state.json"
        core.LOG_PATH = rt / "panel.log"
        core.KERNEL_LOG = rt / "kernel.log"
        core.CONFIG_PATH = self.tmp / "config.json"
        fake_exe = self.tmp / "sing-box.exe"
        fake_exe.write_bytes(b"stub")
        cfg = json.loads(json.dumps(MINIMAL))
        for k in cfg.get("kernels") or []:
            k["exe"] = str(fake_exe)
            k["work_dir"] = str(self.tmp)
        cfg["tun"] = {"exe": str(fake_exe), "work_dir": str(self.tmp)}
        self.write_config(cfg)
        # 整轮打桩：测试绝不允许拉起真的内核进程。
        # 2026-12-14 踩过：某条用例走 set_active_objects 时没打桩，真起了 sing-box
        # 并留下孤儿进程占着 17890（配置在 temp/coretun-* 下）。
        # 绝不允许测试写真实 HKCU：2026-12-14 踩过——某条用例把 proxy_original 设成
        # 127.0.0.1:8080，restore_proxy 真写进了注册表，用户浏览器因此三次整页报错。
        for patcher in (
            mock.patch.object(core.Core, "_read_proxy_fields",
                              staticmethod(lambda: {"enable": 0, "server": "", "autoconfig": "",
                                                   "has_enable": True, "has_server": False,
                                                   "has_autoconfig": False})),
            mock.patch.object(core.Core, "_write_proxy",
                              staticmethod(lambda *a, **k: None)),
            mock.patch.object(core.Core, "start",
                              return_value={"ok": True, "pid": 999, "port": 17890}),
            mock.patch.object(core.Core, "stop", return_value={"ok": True}),
            mock.patch.object(core.Core, "stop_kernel_only", return_value={"ok": True}),
            # 端口探针打桩：port_open 一律 False（避免撞上本机真在跑的内核、也避免走「接管孤儿」分支），
            # _wait_port_open 一律 True（否则每条用例真等 12 秒）。需要这两个真实行为的用例会自己再打桩。
            mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)),
            mock.patch.object(core.Core, "_wait_port_open", staticmethod(lambda port, timeout=12.0: True)),
            mock.patch.object(manager_mod, "engine_version",
                              return_value=("1.13.13", (1, 13, 13))),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self):
        core.CONFIG_PATH = self.saved["CONFIG_PATH"]
        for name, v in self.saved.items():
            setattr(core, name, v)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_config(self, cfg):
        core.CONFIG_PATH.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")

    def make(self):
        c = core.Core()
        # Core 自己会建 TunManager（默认用真实 windows 探针）。测试里换成替身，
        # 否则预检会读到本机真实的管理员状态、9091 占用与网卡。
        if c.tun is not None:
            c.tun.probe = Probe()
        return c


class TestMigration(CoreTunCase):
    def test_missing_tun_block_is_filled(self):
        c = self.make()
        self.assertIn("tun", c.config)
        self.assertFalse(c.config["tun"]["enabled"])
        self.assertEqual(c.config["tun"]["api_port"], 9091)
        self.assertEqual(c.config["tun_enabled"], False)

    def test_legacy_tun_enabled_true_migrates_without_killing_defaults(self):
        cfg = json.loads(json.dumps(MINIMAL))
        cfg["tun_enabled"] = True
        self.write_config(cfg)
        c = self.make()
        self.assertTrue(c.config["tun"]["enabled"])
        self.assertEqual(c.config["tun"]["_migrated_from"], "tun_enabled")
        # 迁移不等于接管：不会有TUN进程被拉起
        self.assertNotIn(c.tun_status()["state"], ("running", "starting"))

    def test_user_values_are_not_overwritten(self):
        cfg = json.loads(json.dumps(MINIMAL))
        cfg["tun"] = {"enabled": False, "address": "172.20.0.1/30", "stack": "system",
                      "api_port": 9099, "rules": [{"action": "block",
                                                   "domain_keyword": ["ads"]}]}
        self.write_config(cfg)
        c = self.make()
        self.assertEqual(c.config["tun"]["address"], "172.20.0.1/30")
        self.assertEqual(c.config["tun"]["stack"], "system")
        self.assertEqual(c.config["tun"]["api_port"], 9099)
        self.assertEqual(len(c.config["tun"]["rules"]), 1)
        # 缺的键仍然补齐
        self.assertIn("dns_local", c.config["tun"])

    def test_tun_enabled_mirror_is_kept_in_sync(self):
        c = self.make()
        cfg = json.loads(json.dumps(c.config))
        cfg["tun"]["enabled"] = False
        c.save_config(cfg)
        self.assertFalse(c.config["tun_enabled"])


class TestSaveValidation(CoreTunCase):
    def test_bad_tun_rejected(self):
        c = self.make()
        for patch in ({"address": "10.0.0.0/31"}, {"stack": "magic"}, {"udp": "maybe"},
                      {"api_port": 0}, {"rules": "not-a-list"}):
            cfg = json.loads(json.dumps(c.config))
            cfg["tun"].update(patch)
            r = c.save_config(cfg)
            self.assertFalse(r.get("ok"), f"{patch} 竟然被接受")
            self.assertIn("tun", str(r.get("error", "")).lower() + "tun")

    def test_api_port_rejects_bool_and_string_without_side_effects(self):
        c = self.make()
        before_disk = core.CONFIG_PATH.read_bytes()
        before_cfg = json.loads(json.dumps(c.config))
        for bad in (True, False, "9091", 0, -1, 65536):
            with self.subTest(bad=bad):
                cfg = json.loads(json.dumps(c.config))
                cfg["tun"]["api_port"] = bad
                r = c.save_config(cfg)
                self.assertFalse(r.get("ok"), f"tun.api_port={bad!r} 不应被接受")
                self.assertIn("api_port", str(r.get("error") or ""))
                self.assertEqual(core.CONFIG_PATH.read_bytes(), before_disk)
                self.assertEqual(c.config, before_cfg)
        cfg = json.loads(json.dumps(c.config))
        cfg["tun"]["api_port"] = 9091
        r = c.save_config(cfg)
        self.assertTrue(r.get("ok"), r.get("error"))

    def test_good_tun_saved(self):
        c = self.make()
        cfg = json.loads(json.dumps(c.config))
        cfg["tun"].update({"address": "172.21.0.1/30", "udp": "block"})
        r = c.save_config(cfg)
        self.assertTrue(r.get("ok"), r.get("error"))
        on_disk = json.loads(core.CONFIG_PATH.read_text(encoding="utf-8"))
        self.assertEqual(on_disk["tun"]["address"], "172.21.0.1/30")

    def test_unknown_legacy_flag_rejected_when_no_tun_block(self):
        c = self.make()
        cfg = json.loads(json.dumps(c.config))
        cfg.pop("tun", None)
        cfg["tun_enabled"] = True
        r = c.save_config(cfg)
        self.assertFalse(r.get("ok"))
        self.assertIn("tun", r.get("error", ""))


    def test_tun_boolean_fields_rejected_without_memory_disk_or_tun_side_effects(self):
        c = self.make()
        before_disk = core.CONFIG_PATH.read_bytes()
        before_cfg = json.loads(json.dumps(c.config))
        fields = ("enabled", "auto_route", "strict_route", "dns_hijack", "ipv6",
                  "exclude_private_networks", "fakeip", "use_builtin_rules",
                  "recover_on_start")
        with mock.patch.object(c.tun, "start", side_effect=AssertionError("不得启动TUN")) as tstart:
            for field in fields:
                for bad in ("true", "false", 0, 1, None, [], {}):
                    with self.subTest(field=field, bad=bad):
                        cfg = json.loads(json.dumps(c.config))
                        cfg["tun"][field] = bad
                        r = c.save_config(cfg)
                        self.assertIs(r.get("ok"), False)
                        self.assertIn(f"tun.{field}", str(r.get("error", "")))
                        self.assertEqual(core.CONFIG_PATH.read_bytes(), before_disk)
                        self.assertEqual(c.config, before_cfg)
            for bad in ("false", "true", 0, 1, None, [], {}):
                with self.subTest(field="rules[0].enabled", bad=bad):
                    cfg = json.loads(json.dumps(c.config))
                    cfg["tun"]["rules"] = [{"id": "r1", "action": "block",
                                            "domain": ["ads.example"], "enabled": bad}]
                    r = c.save_config(cfg)
                    self.assertIs(r.get("ok"), False)
                    self.assertIn("rules[0].enabled", str(r.get("error", "")))
                    self.assertEqual(core.CONFIG_PATH.read_bytes(), before_disk)
                    self.assertEqual(c.config, before_cfg)
            tstart.assert_not_called()
        self.assertEqual(c.tun.st.get("state", "off"), "off")

    def test_tun_boolean_explicit_false_not_turned_true(self):
        c = self.make()
        cfg = json.loads(json.dumps(c.config))
        cfg["tun"].update({"enabled": False, "auto_route": False, "ipv6": False,
                           "use_builtin_rules": False, "recover_on_start": False,
                           "rules": [{"id": "r1", "action": "block",
                                      "domain": ["ads.example"], "enabled": False}]})
        r = c.save_config(cfg)
        self.assertTrue(r.get("ok"), r.get("error"))
        saved = json.loads(core.CONFIG_PATH.read_text(encoding="utf-8"))
        self.assertIs(saved["tun"]["enabled"], False)
        self.assertIs(saved["tun"]["auto_route"], False)
        self.assertIs(saved["tun"]["ipv6"], False)
        self.assertIs(saved["tun"]["use_builtin_rules"], False)
        self.assertIs(saved["tun"]["recover_on_start"], False)
        self.assertIs(saved["tun"]["rules"][0]["enabled"], False)
        self.assertIs(saved["tun_enabled"], False)

    def test_invalid_recover_on_start_skips_tun_recover(self):
        c = self.make()
        c.st.update({"kernel_pid": None, "kernel_preset": ""})
        c.config["tun"]["recover_on_start"] = "false"
        with mock.patch.object(c.tun, "recover",
                               side_effect=AssertionError("非法布尔值不得触发recover")) as rec:
            c._startup_side_effects()
        rec.assert_not_called()
        self.assertTrue(any("recover_on_start" in x for x in list(c.logs)[-20:]))


class TestTunStatus(CoreTunCase):
    def test_status_available(self):
        c = self.make()
        st = c.tun_status(force=True)
        self.assertTrue(st["available"])
        self.assertEqual(st["state"], "off")
        self.assertFalse(st["desired"])
        self.assertIn("settings", st)
        self.assertIn("engine", st)

    def test_kernel_compat_reported(self):
        c = self.make()
        st = c.tun_status(force=True)
        self.assertEqual(st["kernel"]["preset"], "singbox")
        self.assertEqual(st["kernel"]["compat"]["key"], "full")
        self.assertEqual(st["kernel"]["endpoint"],
                         {"type": "socks", "host": "127.0.0.1", "port": 17890})

    def test_psiphon_needs_a_running_process_to_detect_its_port(self):
        """psiphon 端口由程序内部决定：没启动它之前给不出出口，这是一条硬边界。"""
        c = self.make()
        c.st["selected_kernel"] = "psiphon"
        ctx = c.tun_ctx(ensure_kernel=False)
        self.assertFalse(ctx["ok"])
        self.assertIn("必须先启动", ctx["error"])

    def test_psiphon_outlet_is_resolved_by_detection_when_running(self):
        """启动后按实际监听端口识别；识别到就用它当出口（这里用桩替身）。"""
        c = self.make()
        c.st["selected_kernel"] = "psiphon"
        with mock.patch.object(core.Core, "start", return_value={"ok": True, "pid": 9}), \
                mock.patch.object(core.Core, "_detect_outlet",
                                  return_value={"port": 51234, "kind": "socks"}):
            ctx = c.tun_ctx(ensure_kernel=True)
        self.assertTrue(ctx.get("ok"), ctx.get("error"))
        self.assertEqual(ctx["outlet"], {"type": "socks", "host": "127.0.0.1", "port": 51234})
        self.assertTrue(any("按实际监听确定" in w for w in ctx["warnings"]), ctx["warnings"])

    def test_detection_failure_is_reported_not_guessed(self):
        c = self.make()
        c.st["selected_kernel"] = "psiphon"
        with mock.patch.object(core.Core, "start", return_value={"ok": True, "pid": 9}), \
                mock.patch.object(core.Core, "_detect_outlet", return_value=None):
            ctx = c.tun_ctx(ensure_kernel=True)
        self.assertFalse(ctx.get("ok"))
        self.assertIn("没识别出", ctx["error"])

    def test_state_includes_tun(self):
        c = self.make()
        s = c.state()
        self.assertIn("tun", s)
        self.assertEqual(s["tun"]["state"], "off")

    def test_matrix_covers_config(self):
        c = self.make()
        m = c.adapters_matrix()
        self.assertTrue(m["ok"])
        ids = {r["id"] for r in m["rows"]}
        self.assertEqual(ids, {"singbox", "psiphon"})

    def test_explain(self):
        c = self.make()
        r = c.tun_explain({"domain": "www.baidu.com", "port": 443})
        self.assertTrue(r["ok"])
        self.assertEqual(r["result"]["action"], "direct")
        r2 = c.tun_explain({"domain": "www.google.com", "port": 443})
        self.assertEqual(r2["result"]["action"], "proxy")

    def test_rules_include_outlet_process_exclusion(self):
        c = self.make()
        rs = c.tun_rule_set(c._adapter())
        self.assertTrue(any(r["id"] == "exclude-outlet" for r in rs["rules"]))


class TestCardSwap(CoreTunCase):
    """2026-12-14：代理对象页的「系统全局HKCU」卡已删除，换成 TUN 卡。"""

    def test_targets_have_tun_card_and_no_system_card(self):
        c = self.make()
        ids = [x["id"] for x in c.targets()["items"]]
        self.assertIn("tun", ids)
        self.assertNotIn("system", ids)
        tun = next(x for x in c.targets()["items"] if x["id"] == "tun")
        for key in ("kind", "label", "running", "tun_state", "elevated", "compat", "desc"):
            self.assertIn(key, tun)
        self.assertEqual(tun["kind"], "tun")

    def test_legacy_system_selection_migrates_to_tun(self):
        cfg = json.loads(json.dumps(MINIMAL))
        cfg["proxy"]["active_objects"] = ["system"]
        cfg["proxy"]["scope"] = "system"
        self.write_config(cfg)
        c = self.make()
        self.assertEqual(c.config["proxy"]["active_objects"], ["tun"])

    def test_switch_target_accepts_tun(self):
        c = self.make()
        with mock.patch.object(core.Core, "tun_set_enabled", return_value={"ok": True}):
            r = c.switch_target("tun")
        self.assertTrue(r.get("ok"), r.get("error"))
        self.assertEqual(r["active_objects"], ["tun"])

    def test_selecting_system_maps_to_tun(self):
        c = self.make()
        with mock.patch.object(core.Core, "tun_set_enabled",
                               return_value={"ok": True}) as m:
            r = c.set_active_objects(["system"])
        self.assertTrue(r.get("ok"), r.get("error"))
        self.assertEqual(r["active_objects"], ["tun"])
        self.assertTrue(m.called)          # 选 TUN 必须真的去拉引擎
        self.assertEqual(c.config["proxy"]["scope"], "tun")

    def test_tun_failure_keeps_selection_unchanged(self):
        c = self.make()
        before = list(c.config["proxy"]["active_objects"])
        with mock.patch.object(core.Core, "tun_set_enabled",
                               return_value={"ok": False, "error": "预检未通过：wintun"}):
            r = c.set_active_objects(["tun"])
        self.assertFalse(r.get("ok"))
        self.assertIn("TUN", r.get("error", ""))
        self.assertEqual(list(c.config["proxy"]["active_objects"]), before)

    def test_tun_selected_but_not_running_does_not_touch_hkcu(self):
        c = self.make()
        with mock.patch.object(core.Core, "tun_set_enabled", return_value={"ok": True}):
            c.set_active_objects(["tun"])
        server, warn = c._apply_scope(17890, "mixed")
        self.assertFalse(c.st.get("system_proxy_modified"))
        self.assertIn("未改动系统代理", warn)

    def test_pipeline_reports_tun_step_and_scope(self):
        c = self.make()
        with mock.patch.object(core.Core, "tun_set_enabled", return_value={"ok": True}):
            c.set_active_objects(["tun"])
        p = c._pipeline()
        self.assertEqual(p["steps"][-1]["key"], "tun")
        self.assertIn("TUN全局接管", p["scope_cn"])

    def test_close_card_stops_tun(self):
        """「关闭」卡走 kernel.stop()，它必须顺带停 TUN（否则系统流量仍被接管）。"""
        c = self.make()
        self.assertEqual(c.stop().get("ok"), True)

    def test_kernel_ensure_starts_selected_kernel_without_touching_tun(self):
        c = self.make()
        with mock.patch.object(core.Core, "start",
                               return_value={"ok": True, "pid": 999, "port": 17890}) as st:
            r = c.kernel_ensure()
        self.assertTrue(r.get("ok"), r.get("error"))
        st.assert_called_once_with("singbox")
        self.assertNotIn("tun", c.config.get("proxy", {}).get("active_objects", []))

    def test_kernel_ensure_skips_when_verified_kernel_already_running(self):
        c = self.make()
        preset_exe = core.resolve_path(c._preset("singbox")["exe"])
        c.st.update({"kernel_pid": 4321, "kernel_exe": preset_exe, "kernel_created": 777,
                     "kernel_preset": "singbox"})
        ident = {"status": "running", "alive": True, "exe": preset_exe,
                 "created": 777, "winerror": 0, "error": ""}
        with mock.patch.object(core, "proc_identity", return_value=ident), \
                mock.patch.object(core.Core, "start", side_effect=AssertionError("不得重复启动")):
            r = c.kernel_ensure()
        self.assertTrue(r.get("ok"), r.get("error"))
        self.assertTrue(r.get("already_running"))
        self.assertEqual(r.get("pid"), 4321)

    def test_kernel_ensure_refuses_running_identity_mismatch(self):
        c = self.make()
        preset_exe = core.resolve_path(c._preset("singbox")["exe"])
        c.st.update({"kernel_pid": 4321, "kernel_exe": preset_exe, "kernel_created": 777,
                     "kernel_preset": "singbox"})
        ident = {"status": "running", "alive": True, "exe": r"C:\Windows\notepad.exe",
                 "created": 777, "winerror": 0, "error": ""}
        with mock.patch.object(core, "proc_identity", return_value=ident), \
                mock.patch.object(core.Core, "start", side_effect=AssertionError("不得启动")):
            r = c.kernel_ensure()
        self.assertFalse(r.get("ok"))
        self.assertIn("身份校验失败", r.get("error", ""))

    def test_kernel_ensure_refuses_unknown_process(self):
        c = self.make()
        c.st.update({"kernel_pid": 4321, "kernel_exe": "x", "kernel_created": 777})
        ident = {"status": "unknown", "alive": False, "exe": None, "created": None,
                 "winerror": 5, "error": "OpenProcess 拒绝访问"}
        with mock.patch.object(core, "proc_identity", return_value=ident), \
                mock.patch.object(core.Core, "start", side_effect=AssertionError("不得启动")):
            r = c.kernel_ensure()
        self.assertFalse(r.get("ok"))
        self.assertIn("无法确认", r.get("error", ""))

    def test_agent_stop_without_bridge_marker_does_not_kill_current_kernel(self):
        c = self.make()
        c.st.update({"kernel_pid": 4321, "kernel_exe": "x", "kernel_created": 777})
        ident = {"status": "running", "alive": True, "exe": "x", "created": 777,
                 "winerror": 0, "error": ""}
        with mock.patch.object(core, "proc_identity", return_value=ident), \
                mock.patch.object(core.Core, "_kill_owned", side_effect=AssertionError("不得杀非桥接内核")):
            r = c.agent_stop()
        self.assertTrue(r.get("ok"), r.get("error"))
        self.assertEqual(r.get("state"), "not-owned")

    def test_tun_enable_retryable_schedules_retry_without_attribute_error(self):
        c = self.make()
        with mock.patch.object(core.Core, "tun_start",
                               return_value={"ok": False, "retryable": True, "error": "冷启动"}):
            r = c.tun_set_enabled(True)
        self.assertFalse(r.get("ok"))
        self.assertTrue((r.get("retry") or {}).get("scheduled"))
        c._tun_retry_cancel()

    def test_tun_retry_worker_runs_and_can_be_cancelled(self):
        import time as _t
        c = self.make()
        called = []
        with mock.patch.object(core.Core, "tun_start",
                               side_effect=lambda *a, **k: (called.append(a) or {"ok": True})), \
                mock.patch.object(core.Core, "_tun_flag", return_value={"ok": True}):
            r = c._tun_retry_later(0.01, "singbox")
            self.assertTrue(r.get("scheduled"))
            for _ in range(50):
                if called:
                    break
                _t.sleep(0.01)
            self.assertTrue(called)
            called.clear()
            c._tun_retry_later(0.05, "singbox")
            c._tun_retry_cancel()
            _t.sleep(0.1)
            self.assertEqual(called, [])

    def test_commit_stop_failure_keeps_active_config_and_token(self):
        c = self.make()
        preset = c._preset("singbox")
        ap = c._active_path(preset)
        ap.write_text("old", encoding="utf-8")
        staging = core.STAGING / "pending-new.json"
        staging.write_text("new", encoding="utf-8")
        c.pending["tok"] = {"preset_id": "singbox", "staging": str(staging),
                            "label": "src/tpl/slot1", "created": 0}
        c.st.update({"kernel_pid": 4242, "kernel_exe": "x", "kernel_created": 777})
        ident = {"status": "running", "alive": True, "exe": "x", "created": 777,
                 "winerror": 0, "error": ""}
        with mock.patch.object(core, "proc_identity", return_value=ident), \
                mock.patch.object(core.Core, "stop", return_value={"ok": False, "error": "TUN 未确认关闭"}):
            r = c.commit("tok")
        self.assertFalse(r.get("ok"))
        self.assertIn("未落盘", r.get("error", ""))
        self.assertEqual(ap.read_text(encoding="utf-8"), "old")
        self.assertIn("tok", c.pending, "停止失败后应保留一次性令牌供重试")


class TestConfigPortability(CoreTunCase):
    def _example_cfg(self):
        cfg = json.loads(json.dumps(MINIMAL))
        cfg["tun"] = json.loads(json.dumps(core.TUN_DEFAULTS))
        cfg["tun"]["enabled"] = False
        cfg["tun"]["rules"] = []
        cfg["tun_enabled"] = False
        cfg["proxy"]["objects"] = []
        cfg["proxy"]["active_objects"] = []
        cfg["service"]["bind"] = "127.0.0.1"
        cfg["service"]["port"] = 8801
        return cfg

    def test_missing_config_initialized_from_example_without_auto_tun(self):
        core.CONFIG_PATH.unlink()
        example = core.CONFIG_PATH.with_name("config.example.json")
        example.write_text(json.dumps(self._example_cfg(), ensure_ascii=False), encoding="utf-8")
        c = core.Core()
        self.assertTrue(core.CONFIG_PATH.is_file())
        saved = json.loads(core.CONFIG_PATH.read_text(encoding="utf-8"))
        self.assertIs(saved["tun"]["enabled"], False)
        self.assertEqual(saved["proxy"]["objects"], [])
        self.assertIs(c.config["tun"]["enabled"], False)

    def test_existing_config_is_never_overwritten_by_example(self):
        example = core.CONFIG_PATH.with_name("config.example.json")
        ex = self._example_cfg()
        ex["proxy"]["objects"] = [{"id": "from-example", "name": "模板对象", "path": "x"}]
        example.write_text(json.dumps(ex, ensure_ascii=False), encoding="utf-8")
        cur = self._example_cfg()
        cur["proxy"]["objects"] = [{"id": "mine", "name": "我的对象", "path": "y"}]
        core.CONFIG_PATH.write_text(json.dumps(cur, ensure_ascii=False), encoding="utf-8")
        before = core.CONFIG_PATH.read_bytes()
        c = core.Core()
        self.assertEqual(core.CONFIG_PATH.read_bytes(), before)
        self.assertEqual([o["id"] for o in c.config["proxy"]["objects"]], ["mine"])

    def test_deferred_startup_does_not_create_config_before_startup(self):
        core.CONFIG_PATH.unlink()
        example = core.CONFIG_PATH.with_name("config.example.json")
        example.write_text(json.dumps(self._example_cfg(), ensure_ascii=False), encoding="utf-8")
        c = core.Core(defer_startup=True)
        self.assertFalse(core.CONFIG_PATH.exists(), "绑定成功前不得写 config.json")
        c.startup()
        self.assertTrue(core.CONFIG_PATH.is_file())
        self.assertIs(json.loads(core.CONFIG_PATH.read_text(encoding="utf-8"))["tun"]["enabled"], False)

    def test_legacy_config_migration_backs_up_before_writing(self):
        cfg = self._example_cfg()
        cfg.pop("tun", None)
        cfg.pop("tun_enabled", None)
        core.CONFIG_PATH.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
        old = core.CONFIG_PATH.read_bytes()
        c = core.Core()
        self.assertIn("tun", c.config)
        backups = list(core.SNAPSHOTS.glob("config-*-tun-migrate.json"))
        self.assertTrue(backups, "迁移旧配置前必须写快照备份")
        self.assertEqual(backups[-1].read_bytes(), old)


class TestCoreStartupDeferred(CoreTunCase):
    def _example_cfg(self):
        cfg = json.loads(json.dumps(MINIMAL))
        cfg["tun"] = json.loads(json.dumps(core.TUN_DEFAULTS))
        cfg["tun"]["enabled"] = False
        cfg["tun"]["rules"] = []
        cfg["tun_enabled"] = False
        cfg["proxy"]["objects"] = []
        cfg["proxy"]["active_objects"] = []
        cfg["service"]["bind"] = "127.0.0.1"
        cfg["service"]["port"] = 8801
        return cfg

    def test_deferred_init_write_failure_keeps_pending_and_retry_succeeds(self):
        core.CONFIG_PATH.unlink()
        example = core.CONFIG_PATH.with_name("config.example.json")
        example.write_text(json.dumps(self._example_cfg(), ensure_ascii=False), encoding="utf-8")
        c = core.Core(defer_startup=True)
        self.assertIsNotNone(c._deferred_config)
        self.assertFalse(core.CONFIG_PATH.exists())
        with mock.patch.object(core, "_write_json_atomic", side_effect=OSError("disk full")):
            r = c.startup()
        self.assertIsInstance(r, dict)
        self.assertIs(r.get("ok"), False)
        self.assertEqual(r.get("stage"), "config")
        self.assertIn("延迟写入配置失败", r.get("error", ""))
        self.assertIs(c._startup_done, False, "首次配置写入失败不得标记启动完成")
        self.assertIsNotNone(c._deferred_config, "写入失败后待初始化配置必须保留")
        self.assertFalse(core.CONFIG_PATH.exists())
        # 恢复后再次 startup 必须能重试成功
        r2 = c.startup()
        self.assertIs(r2.get("ok"), True, r2)
        self.assertIs(c._startup_done, True)
        self.assertIsNone(c._deferred_config)
        self.assertTrue(core.CONFIG_PATH.is_file())
        saved = json.loads(core.CONFIG_PATH.read_text(encoding="utf-8"))
        self.assertIs(saved["tun"]["enabled"], False)

    def test_deferred_init_readback_mismatch_or_corrupt_file_keeps_pending(self):
        core.CONFIG_PATH.unlink()
        example = core.CONFIG_PATH.with_name("config.example.json")
        example.write_text(json.dumps(self._example_cfg(), ensure_ascii=False), encoding="utf-8")
        c = core.Core(defer_startup=True)
        with mock.patch.object(core.Core, "_config_matches_expected", return_value=False):
            r = c.startup()
        self.assertIs(r.get("ok"), False)
        self.assertIs(c._startup_done, False)
        self.assertIsNotNone(c._deferred_config)
        # 模拟上一次失败未留下文件后，写入内容损坏（JSON 无法解析）同样必须失败并保留待写入内容
        core.CONFIG_PATH.unlink(missing_ok=True)
        def corrupt_write(path, obj):
            Path(path).write_text("{broken", encoding="utf-8")
        with mock.patch.object(core, "_write_json_atomic", side_effect=corrupt_write):
            r2 = c.startup()
        self.assertIs(r2.get("ok"), False)
        self.assertIs(c._startup_done, False)
        self.assertIsNotNone(c._deferred_config)
        # 再重试一次成功覆盖损坏文件（模板初始化场景）
        r3 = c.startup()
        self.assertIs(r3.get("ok"), True, r3)
        self.assertIs(c._startup_done, True)
        self.assertIsNone(c._deferred_config)

    def test_deferred_init_never_overwrites_config_that_appears_before_startup(self):
        core.CONFIG_PATH.unlink()
        example = core.CONFIG_PATH.with_name("config.example.json")
        example.write_text(json.dumps(self._example_cfg(), ensure_ascii=False), encoding="utf-8")
        c = core.Core(defer_startup=True)
        user_cfg = self._example_cfg()
        user_cfg["proxy"]["objects"] = [{"id": "mine", "name": "用户对象", "path": "x"}]
        core.CONFIG_PATH.write_text(json.dumps(user_cfg, ensure_ascii=False), encoding="utf-8")
        before = core.CONFIG_PATH.read_bytes()
        r = c.startup()
        self.assertIs(r.get("ok"), True, r)
        self.assertEqual(core.CONFIG_PATH.read_bytes(), before,
                         "启动前已出现的用户 config.json 绝不能被模板覆盖")
        self.assertEqual([o["id"] for o in c.config["proxy"]["objects"]], ["mine"])
        self.assertIsNone(c._deferred_config)

    def test_deferred_init_never_overwrites_corrupt_existing_config_on_retry(self):
        core.CONFIG_PATH.unlink()
        example = core.CONFIG_PATH.with_name("config.example.json")
        example.write_text(json.dumps(self._example_cfg(), ensure_ascii=False), encoding="utf-8")
        c = core.Core(defer_startup=True)
        core.CONFIG_PATH.write_text("{broken-user-config", encoding="utf-8")
        before = core.CONFIG_PATH.read_bytes()
        r1 = c.startup()
        r2 = c.startup()
        self.assertIs(r1.get("ok"), False)
        self.assertIs(r2.get("ok"), False)
        self.assertIn("拒绝用模板覆盖", r1.get("error", ""))
        self.assertEqual(core.CONFIG_PATH.read_bytes(), before,
                         "已存在的损坏 config.json 不得被首次初始化逻辑覆盖")
        self.assertIsNotNone(c._deferred_config)

    def test_startup_recovers_pending_node_library_commit(self):
        with mock.patch.object(core.node_pool, "recover_library_commit",
                               return_value={"ok": True, "recovered": True,
                                             "action": "rolled_back", "detail": "已回滚"}) as rec:
            c = core.Core()
        self.assertTrue(c._startup_done)
        rec.assert_called_once_with(str(core.RUNTIME / "pools" / "nodes.json"), quiet=True)

    def test_defer_startup_defers_side_effects_until_startup_called_once(self):
        with mock.patch.object(core.Core, "_cleanup_runtime") as cl, \
                mock.patch.object(core.Core, "_migrate_proxy_objects") as mg, \
                mock.patch.object(core.Core, "_clear_stale_fetch_errors") as clr, \
                mock.patch.object(core.Core, "_startup_side_effects") as side:
            c = core.Core(defer_startup=True)
            cl.assert_not_called()
            mg.assert_not_called()
            clr.assert_not_called()
            side.assert_not_called()
            c.startup()
            cl.assert_called_once()
            mg.assert_called_once()
            clr.assert_called_once()
            side.assert_called_once()
            c.startup()
            cl.assert_called_once()
            mg.assert_called_once()
            clr.assert_called_once()
            side.assert_called_once()


class TestNodeRecoveryStartupLock(CoreTunCase):
    """启动期节点库恢复必须持跨进程锁；锁占用/失败状态要暴露到 nodes_state 并阻止后续写入。"""

    def _paths(self):
        pools = core.RUNTIME / "pools"
        pools.mkdir(parents=True, exist_ok=True)
        active = core.RUNTIME / "active"
        active.mkdir(parents=True, exist_ok=True)
        return pools / "nodes.json", pools / "pool.json", active / "pool.json", pools / ".nodes.lock"

    def _make_crash_journal(self):
        nodes, pool, active, lock = self._paths()
        for p, text in ((nodes, "nodes-old\n"), (pool, "pool-old\n"), (active, "pool-old\n")):
            p.write_text(text, encoding="utf-8")
        files = [(str(nodes), "nodes-new\n"), (str(pool), "pool-new\n"), (str(active), "pool-new\n")]
        real_replace = core.node_pool.os.replace
        def crash(src, dst, target=None):
            if os.path.abspath(str(dst)) == os.path.abspath(str(pool)):
                raise KeyboardInterrupt("simulated crash")
            return real_replace(src, dst)
        with mock.patch.object(core.node_pool.os, "replace", side_effect=crash):
            with self.assertRaises(KeyboardInterrupt):
                core.node_pool._write_files_atomic(files)
        self.assertTrue((nodes.parent / ".commit-journal.json").is_file())
        return nodes, pool, active, lock

    def _assert_old(self, nodes, pool, active):
        self.assertEqual(nodes.read_text(encoding="utf-8"), "nodes-old\n")
        self.assertEqual(pool.read_text(encoding="utf-8"), "pool-old\n")
        self.assertEqual(active.read_text(encoding="utf-8"), "pool-old\n")

    def test_startup_recovery_waits_for_nodes_lock_and_does_not_rollback_when_busy(self):
        nodes, pool, active, lock = self._make_crash_journal()
        with core.node_pool.nodes_lock(timeout=0.0, lock_path=str(lock)):
            c = core.Core()
            self.assertFalse(c._nodes_recovery.get("ok"))
            self.assertEqual(c._nodes_recovery.get("status"), "locked")
            self.assertTrue((nodes.parent / ".commit-journal.json").is_file())
            self.assertEqual(nodes.read_text(encoding="utf-8"), "nodes-new\n")
            self.assertEqual(pool.read_text(encoding="utf-8"), "pool-old\n")
            with mock.patch.object(core.node_pool, "NODES_JSON", str(nodes)), \
                    mock.patch.object(core.node_pool, "POOL_JSON", str(pool)):
                st = c.nodes_state()
            self.assertIs(st["ok"], False)
            self.assertIs(st["recovery_ok"], False)
            self.assertEqual(st["recovery"]["status"], "locked")
            self.assertIn("节点库", st["recovery_error"])
        # 锁释放后，新一次启动恢复必须成功回滚并清理 journal
        c2 = core.Core()
        self.assertTrue(c2._nodes_recovery.get("ok"), c2._nodes_recovery)
        self._assert_old(nodes, pool, active)
        self.assertFalse((nodes.parent / ".commit-journal.json").exists())

    def test_startup_recovery_under_lock_rolls_back_crash_journal(self):
        nodes, pool, active, lock = self._make_crash_journal()
        c = core.Core()
        self.assertTrue(c._nodes_recovery.get("ok"), c._nodes_recovery)
        self.assertEqual(c._nodes_recovery.get("action"), "rolled_back")
        self._assert_old(nodes, pool, active)
        self.assertFalse((nodes.parent / ".commit-journal.json").exists())

    def test_startup_recovery_failure_visible_in_nodes_state_and_blocks_writes(self):
        nodes, pool, active, lock = self._paths()
        nodes.write_text("KEEP\n", encoding="utf-8")
        (nodes.parent / ".commit-journal.json").write_text("{not json", encoding="utf-8")
        c = core.Core()
        self.assertFalse(c._nodes_recovery.get("ok"))
        self.assertEqual(c._nodes_recovery.get("status"), "error")
        self.assertIn("提交记录", c._nodes_recovery.get("error", ""))
        with mock.patch.object(core.node_pool, "NODES_JSON", str(nodes)), \
                mock.patch.object(core.node_pool, "POOL_JSON", str(pool)):
            st = c.nodes_state()
        self.assertIs(st["ok"], False)
        self.assertIs(st["recovery_ok"], False)
        self.assertIn("提交记录", st["recovery_error"])
        r = c.nodes_add({"uri": "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#x"})
        self.assertFalse(r.get("ok"), r)
        self.assertIn("恢复", r.get("error", ""))
        self.assertEqual(nodes.read_text(encoding="utf-8"), "KEEP\n")
        self.assertTrue((nodes.parent / ".commit-journal.json").is_file())


    def _valid_node(self, tag="n1"):
        return {"tag": tag, "remark": "R-" + tag, "enabled": True,
                "type": "vless", "server": "example.com", "port": 443,
                "source": "test", "raw_uri": "vless://hidden"}

    def test_nodes_state_refreshes_startup_locked_after_lock_release(self):
        nodes, pool, active, lock = self._paths()
        nodes.write_text(json.dumps({"meta": {"manual_tag": "n1"},
                                     "nodes": [self._valid_node()]}), encoding="utf-8")
        pool.write_text("{}", encoding="utf-8")
        with core.node_pool.nodes_lock(timeout=0.0, lock_path=str(lock)):
            c = core.Core()
            self.assertFalse(c._nodes_recovery.get("ok"))
            self.assertEqual(c._nodes_recovery.get("status"), "locked")
            with mock.patch.object(core.node_pool, "NODES_JSON", str(nodes)), \
                    mock.patch.object(core.node_pool, "POOL_JSON", str(pool)):
                st_locked = c.nodes_state()
            self.assertEqual(st_locked.get("status"), "locked")
        with mock.patch.object(core.node_pool, "NODES_JSON", str(nodes)), \
                mock.patch.object(core.node_pool, "POOL_JSON", str(pool)):
            st = c.nodes_state()
        self.assertIs(st["ok"], True, st)
        self.assertEqual(st["status"], "ok")
        self.assertIs(st["recovery_ok"], True)
        self.assertEqual(c._nodes_recovery.get("status"), "ok")
        self.assertEqual([n["tag"] for n in st["nodes"]], ["n1"])

    def test_nodes_state_keeps_recovery_error_when_journal_still_corrupt(self):
        nodes, pool, active, lock = self._paths()
        before_text = json.dumps({"meta": {"manual_tag": "n1"},
                                  "nodes": [self._valid_node()]})
        nodes.write_text(before_text, encoding="utf-8")
        pool.write_text("{}", encoding="utf-8")
        journal = nodes.parent / ".commit-journal.json"
        journal.write_text("{broken journal", encoding="utf-8")
        before = nodes.read_bytes()
        with core.node_pool.nodes_lock(timeout=0.0, lock_path=str(lock)):
            c = core.Core()
            self.assertEqual(c._nodes_recovery.get("status"), "locked")
            self.assertTrue(journal.is_file())
        with mock.patch.object(core.node_pool, "NODES_JSON", str(nodes)), \
                mock.patch.object(core.node_pool, "POOL_JSON", str(pool)):
            st = c.nodes_state()
        self.assertIs(st["ok"], False)
        self.assertEqual(st["status"], "recovery_error")
        self.assertIs(st["recovery_ok"], False)
        self.assertIn("提交记录", st.get("recovery_error", ""))
        self.assertTrue(journal.is_file(), "恢复失败时不得清理损坏 journal")
        self.assertEqual(nodes.read_bytes(), before)

    def test_nodes_state_recovers_valid_journal_after_startup_lock_release(self):
        nodes, pool, active, lock = self._paths()
        old_nodes_text = json.dumps({"meta": {"manual_tag": "n1"},
                                     "nodes": [self._valid_node()]})
        new_nodes_text = json.dumps({"meta": {}, "nodes": [self._valid_node("n2")]})
        for path, text in ((nodes, old_nodes_text), (pool, "pool-old\n"),
                           (active, "pool-old\n")):
            path.write_text(text, encoding="utf-8")
        files = [(str(nodes), new_nodes_text), (str(pool), "pool-new\n"),
                 (str(active), "pool-new\n")]
        real_replace = core.node_pool.os.replace
        def crash(src, dst, target=None):
            if os.path.abspath(str(dst)) == os.path.abspath(str(pool)):
                raise KeyboardInterrupt("simulated crash")
            return real_replace(src, dst)
        with mock.patch.object(core.node_pool.os, "replace", side_effect=crash):
            with self.assertRaises(KeyboardInterrupt):
                core.node_pool._write_files_atomic(files)
        journal = nodes.parent / ".commit-journal.json"
        self.assertTrue(journal.is_file())
        with core.node_pool.nodes_lock(timeout=0.0, lock_path=str(lock)):
            c = core.Core()
            self.assertEqual(c._nodes_recovery.get("status"), "locked")
        with mock.patch.object(core.node_pool, "NODES_JSON", str(nodes)), \
                mock.patch.object(core.node_pool, "POOL_JSON", str(pool)):
            st = c.nodes_state()
        self.assertIs(st["ok"], True, st)
        self.assertEqual(st["status"], "ok")
        self.assertIs(st["recovery_ok"], True)
        self.assertEqual([n["tag"] for n in st["nodes"]], ["n1"])
        self.assertEqual(nodes.read_text(encoding="utf-8"), old_nodes_text)
        self.assertFalse(journal.exists())


class TestOutletPortWait(CoreTunCase):
    """TUN 启动前必须等出口端口真的监听（2026-12-14 实测踩到：内核刚起来就点了 TUN 卡）。"""

    def test_waits_until_port_opens(self):
        c = self.make()
        calls = {"n": 0}

        def fake_open(port, timeout=0.5):
            calls["n"] += 1
            return calls["n"] > 2          # 前两次说没通，之后通

        with mock.patch.object(core.Core, "port_open", staticmethod(fake_open)), \
                mock.patch.object(core.Core, "_probe_endpoint", return_value="socks5"), \
                mock.patch.object(core.Core, "_wait_port_open", _REAL_WAIT_PORT_OPEN), \
                mock.patch.object(core.Core, "start", return_value={"ok": True, "pid": 111}):
            ctx = c.tun_ctx(ensure_kernel=True)
        self.assertTrue(ctx.get("ok"), ctx.get("error"))
        self.assertGreaterEqual(calls["n"], 3)

    def test_fails_with_actionable_message_when_port_never_opens(self):
        c = self.make()
        with mock.patch.object(core.Core, "port_open",
                               staticmethod(lambda port, timeout=0.5: False)), \
                mock.patch.object(core.Core, "start", return_value={"ok": True, "pid": 111}), \
                mock.patch.object(core.Core, "_wait_port_open", return_value=False):
            ctx = c.tun_ctx(ensure_kernel=True)
        self.assertFalse(ctx.get("ok"))
        self.assertIn("仍未监听", ctx.get("error", ""))
        self.assertIn("内核日志", ctx.get("error", ""))


class TestEndpointProbe(CoreTunCase):
    """出口协议必须按实测校正：xray 的 17890 是 http 入站，能力表却写着 socks5 可用。"""

    def test_endpoint_follows_the_handshake(self):
        """端点类型以真实握手为准（xray 的 17890 是 http，能力表却写 socks5）。"""
        c = self.make()
        with mock.patch.object(core.Core, "_probe_endpoint", return_value="http"):
            ctx = c.tun_ctx(ensure_kernel=True)
        self.assertTrue(ctx.get("ok"), ctx.get("error"))
        self.assertEqual(ctx["outlet"]["type"], "http")
        self.assertTrue(any("出口按实际监听确定" in w for w in ctx["warnings"]))

    def test_no_handshake_is_a_hard_failure(self):
        """候选端口一个都不回应 → 失败，不再「按预设声明硬上」。"""
        c = self.make()
        with mock.patch.object(core.Core, "_probe_endpoint", return_value=""), \
                mock.patch.object(core.Core, "_wait_port_open", return_value=True), \
                mock.patch.object(core.Core, "_detect_outlet", return_value=None):
            ctx = c.tun_ctx(ensure_kernel=True)
        self.assertFalse(ctx.get("ok"))
        self.assertIn("没一个能完成握手", ctx["error"])
        self.assertEqual(ctx.get("phase"), "outlet")


class TestOrphanAndDesired(CoreTunCase):
    """2026-12-14 实测踩到的两种「端口上已经有东西」的情形，以及 enabled 与实际不一致。"""

    def _run_copy_file(self, name="run-orphan.json"):
        p = core.RUN / name
        p.write_text("{}", encoding="utf-8")
        return p

    def _running_ident(self, exe, created=777):
        return {"status": "running", "alive": True, "exe": exe,
                "created": created, "winerror": 0, "error": ""}

    def test_adopts_orphan_kernel_on_the_port(self):
        c = self.make()
        preset_exe = core.resolve_path(c._preset("singbox")["exe"])
        runp = self._run_copy_file()
        cmdline = f'"{preset_exe}" run -c "{runp}"'
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: True)), \
                mock.patch.object(core.Core, "_probe_endpoint", return_value="http"), \
                mock.patch.object(core.Core, "port_owner",
                                  staticmethod(lambda port: {"pid": 4321, "exe": preset_exe})), \
                mock.patch.object(core, "proc_identity",
                                  return_value=self._running_ident(preset_exe, 777)), \
                mock.patch.object(core, "proc_cmdline", return_value=cmdline):
            ctx = c.tun_ctx(ensure_kernel=True)
        self.assertTrue(ctx.get("ok"), ctx.get("error"))
        self.assertEqual(c.st.get("kernel_pid"), 4321)      # 接管，便于之后 stop 能收掉
        self.assertEqual(c.st.get("kernel_exe"), preset_exe)
        self.assertEqual(c.st.get("kernel_created"), 777)
        self.assertEqual(c.st.get("kernel_preset"), "singbox")
        self.assertTrue(any("已接管" in w for w in ctx["warnings"]))

    def _reject_adoption(self, c, preset_exe, ident, cmdline, old_state=None):
        c.st.update({"kernel_pid": None, "kernel_exe": "", "kernel_created": None})
        if old_state:
            c.st.update(old_state)
        c._save_state()
        before = {k: c.st.get(k) for k in ("kernel_pid", "kernel_exe", "kernel_created",
                                           "kernel_preset")}
        old_pid = (old_state or {}).get("kernel_pid")

        def ident_for(pid):
            if old_pid is not None and int(pid) == int(old_pid) and int(pid) != 4321:
                return {"status": "exited", "alive": False, "exe": None, "created": None,
                        "winerror": 87, "error": ""}
            return ident

        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: True)), \
                mock.patch.object(core.Core, "_probe_endpoint", return_value="http"), \
                mock.patch.object(core.Core, "port_owner",
                                  staticmethod(lambda port: {"pid": 4321, "exe": preset_exe})), \
                mock.patch.object(core, "proc_identity", side_effect=ident_for), \
                mock.patch.object(core, "proc_cmdline", return_value=cmdline), \
                mock.patch.object(core.Core, "_terminate_owned_process",
                                  side_effect=AssertionError("拒绝认领不得杀进程")), \
                mock.patch.object(core.subprocess, "run",
                                  side_effect=AssertionError("拒绝认领不得执行外部命令")):
            ctx = c.tun_ctx(ensure_kernel=True)
        self.assertFalse(ctx.get("ok"))
        self.assertEqual(ctx.get("phase"), "outlet")
        self.assertIn("无法证明", ctx.get("error", ""))
        after = {k: c.st.get(k) for k in ("kernel_pid", "kernel_exe", "kernel_created",
                                          "kernel_preset")}
        self.assertEqual(after, before, "拒绝认领不得修改旧状态记录")
        return ctx

    def test_rejects_adoption_same_exe_but_cmdline_outside_project(self):
        c = self.make()
        preset_exe = core.resolve_path(c._preset("singbox")["exe"])
        outside = self.tmp / "outside-config.json"
        outside.write_text("{}", encoding="utf-8")
        cmdline = f'"{preset_exe}" run -c "{outside}"'
        ctx = self._reject_adoption(c, preset_exe, self._running_ident(preset_exe), cmdline)
        self.assertIn("runtime/run", ctx["error"])

    def test_rejects_adoption_same_exe_without_created_time(self):
        c = self.make()
        preset_exe = core.resolve_path(c._preset("singbox")["exe"])
        runp = self._run_copy_file()
        ident = self._running_ident(preset_exe)
        ident["created"] = None
        ctx = self._reject_adoption(c, preset_exe, ident,
                                    f'"{preset_exe}" run -c "{runp}"')
        self.assertIn("创建时间", ctx["error"])

    def test_rejects_adoption_identity_unknown(self):
        c = self.make()
        preset_exe = core.resolve_path(c._preset("singbox")["exe"])
        runp = self._run_copy_file()
        ident = {"status": "unknown", "alive": False, "exe": None, "created": None,
                 "winerror": 5, "error": "OpenProcess 拒绝访问（ERROR_ACCESS_DENIED）"}
        ctx = self._reject_adoption(c, preset_exe, ident,
                                    f'"{preset_exe}" run -c "{runp}"')
        self.assertIn("无法确认", ctx["error"])

    def test_rejects_adoption_when_pid_exited_between_queries(self):
        c = self.make()
        preset_exe = core.resolve_path(c._preset("singbox")["exe"])
        runp = self._run_copy_file()
        ident = {"status": "exited", "alive": False, "exe": None, "created": None,
                 "winerror": 87, "error": ""}
        ctx = self._reject_adoption(c, preset_exe, ident,
                                    f'"{preset_exe}" run -c "{runp}"')
        self.assertIn("已不在运行", ctx["error"])

    def test_rejects_adoption_when_old_state_identity_mismatch(self):
        c = self.make()
        preset_exe = core.resolve_path(c._preset("singbox")["exe"])
        runp = self._run_copy_file()
        ctx = self._reject_adoption(
            c, preset_exe, self._running_ident(preset_exe),
            f'"{preset_exe}" run -c "{runp}"',
            old_state={"kernel_pid": 999, "kernel_exe": preset_exe, "kernel_created": 777})
        self.assertIn("PID=999", ctx["error"])

    def test_rejects_adoption_when_old_state_exe_or_created_mismatch(self):
        c = self.make()
        preset_exe = core.resolve_path(c._preset("singbox")["exe"])
        runp = self._run_copy_file()
        cmdline = f'"{preset_exe}" run -c "{runp}"'
        for label, old_state, expect in (
            ("exe", {"kernel_exe": r"C:\other\sing-box.exe", "kernel_created": 777}, "EXE"),
            ("created", {"kernel_exe": preset_exe, "kernel_created": 999}, "创建时间"),
        ):
            with self.subTest(case=label):
                ctx = self._reject_adoption(c, preset_exe, self._running_ident(preset_exe),
                                            cmdline, old_state=old_state)
                self.assertIn(expect, ctx["error"])

    def test_cmdline_run_config_path_requires_strict_run_boundary(self):
        c = self.make()
        self.assertIsNotNone(c)
        runp = self._run_copy_file("boundary.json")
        self.assertEqual(core.cmdline_run_config_path(f'x -c "{runp}"'), runp.resolve())
        # 目录前缀相似但不在 runtime/run 内、以及 .. 逃逸都必须拒绝
        sibling = core.RUNTIME / "run_evil"
        sibling.mkdir(parents=True, exist_ok=True)
        evil = sibling / "cfg.json"
        evil.write_text("{}", encoding="utf-8")
        self.assertIsNone(core.cmdline_run_config_path(f'x -c "{evil}"'))
        escape = core.RUNTIME / "escape.json"
        escape.write_text("{}", encoding="utf-8")
        self.assertIsNone(core.cmdline_run_config_path(
            f'x -c "{core.RUN}\\..\\escape.json"'))
        self.assertIsNone(core.cmdline_run_config_path(""))

    def test_refuses_foreign_process_on_the_port(self):
        c = self.make()
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: True)), \
                mock.patch.object(core.Core, "port_owner",
                                  staticmethod(lambda port: {"pid": 1,
                                                             "exe": r"C:\Windows\System32\svchost.exe"})):
            ctx = c.tun_ctx(ensure_kernel=True)
        self.assertFalse(ctx.get("ok"))
        self.assertIn("不是本预设的内核", ctx["error"])

    def test_desired_but_not_running_is_surfaced(self):
        cfg = json.loads(json.dumps(MINIMAL))
        cfg["tun"] = {"enabled": True}
        self.write_config(cfg)
        c = self.make()
        st = c.tun_status(force=True)
        self.assertTrue(st["desired"])
        self.assertEqual(st["state"], "off")
        self.assertTrue(any("不会自动接管" in w for w in st["warnings"]))


class TestTunPreflight(CoreTunCase):
    def test_preflight_reports_real_blockers(self):
        c = self.make()
        pre = c.tun_preflight()
        self.assertIn("checks", pre)
        keys = {x["key"] for x in pre["checks"]}
        self.assertTrue({"admin", "wintun", "engine", "engine_version",
                         "api_port", "outlet", "adapter_clean"} <= keys)
        # 本机事实：没提权 / 没wintun.dll时必须如实列出来，而不是假装能启用
        self.assertTrue(any(x["key"] in ("admin", "wintun", "outlet")
                            and not x["ok"] for x in pre["checks"]))

    def test_start_refuses_without_prereqs_and_changes_nothing(self):
        c = self.make()
        c.tun.probe = Probe(admin=False, wintun=False)
        before = json.loads(core.CONFIG_PATH.read_text(encoding="utf-8"))
        r = c.tun_start()
        self.assertFalse(r["ok"])
        self.assertEqual(c.tun_status(force=True)["state"], "off")
        after = json.loads(core.CONFIG_PATH.read_text(encoding="utf-8"))
        self.assertEqual(before, after)          # 启动失败不得改配置
        self.assertFalse(c.st.get("system_proxy_modified"))



class TestExistingKernelIdentity(CoreTunCase):
    """已有 kernel_pid 的快速通道必须核对完整身份；身份失败不得进入 orphan adoption。"""

    def _seed(self, c, preset="singbox", exe=None, created=777, pid=4321):
        preset_exe = core.resolve_path(c._preset(preset)["exe"])
        if exe is None:
            exe = preset_exe
        c.st.update({"kernel_pid": pid, "kernel_exe": exe, "kernel_created": created,
                     "kernel_preset": preset, "protocol": "mixed"})
        c._save_state()
        return preset_exe

    def _ident(self, exe=None, created=777, status="running", exe_error="", created_error=""):
        d = {"status": status, "alive": status == "running", "exe": exe,
             "created": created, "winerror": 0, "error": ""}
        if exe_error:
            d["exe_error"] = exe_error
        if created_error:
            d["created_error"] = created_error
        return d

    def _reject(self, c, ident, expected, preset="singbox"):
        before = {k: c.st.get(k) for k in ("kernel_pid", "kernel_exe", "kernel_created",
                                           "kernel_preset")}
        probe_mock = mock.Mock(return_value="http")
        with mock.patch.object(core, "proc_identity", return_value=ident), \
                mock.patch.object(core.Core, "port_open",
                                  staticmethod(lambda port, timeout=0.5: True)), \
                mock.patch.object(core.Core, "_probe_endpoint", probe_mock), \
                mock.patch.object(core.Core, "start",
                                  return_value={"ok": True, "pid": 999}) as start_mock, \
                mock.patch.object(core.Core, "stop_kernel_only",
                                  return_value={"ok": True}) as stop_mock, \
                mock.patch.object(core.subprocess, "Popen",
                                  side_effect=AssertionError("不得执行第二次 Popen")), \
                mock.patch.object(core.Core, "_terminate_owned_process",
                                  side_effect=AssertionError("不得 taskkill")):
            ctx = c.tun_ctx(preset, ensure_kernel=True)
        self.assertFalse(ctx.get("ok"))
        self.assertEqual(ctx.get("phase"), "outlet")
        self.assertIn(expected, ctx.get("error", ""))
        start_mock.assert_not_called()
        stop_mock.assert_not_called()
        probe_mock.assert_not_called()
        after = {k: c.st.get(k) for k in ("kernel_pid", "kernel_exe", "kernel_created",
                                          "kernel_preset")}
        self.assertEqual(after, before, "身份失败不得覆盖原 kernel_pid/kernel_exe/kernel_created")
        return ctx

    def test_existing_kernel_identity_complete_reuses_without_starting(self):
        c = self.make()
        preset_exe = self._seed(c, created=777)
        ident = self._ident(exe=preset_exe, created=777)
        with mock.patch.object(core, "proc_identity", return_value=ident), \
                mock.patch.object(core.Core, "port_open",
                                  staticmethod(lambda port, timeout=0.5: True)), \
                mock.patch.object(core.Core, "_probe_endpoint", return_value="http"), \
                mock.patch.object(core.Core, "start") as start_mock, \
                mock.patch.object(core.Core, "stop_kernel_only") as stop_mock, \
                mock.patch.object(core.subprocess, "Popen",
                                  side_effect=AssertionError("不得启动新进程")):
            ctx = c.tun_ctx("singbox", ensure_kernel=True)
        self.assertTrue(ctx.get("ok"), ctx.get("error"))
        start_mock.assert_not_called()
        stop_mock.assert_not_called()
        self.assertEqual(c.st.get("kernel_pid"), 4321)
        self.assertEqual(c.st.get("kernel_exe"), preset_exe)
        self.assertEqual(c.st.get("kernel_created"), 777)
        self.assertEqual(c.st.get("kernel_preset"), "singbox")

    def test_existing_kernel_exe_mismatch_rejected(self):
        c = self.make()
        preset_exe = self._seed(c)
        self._reject(c, self._ident(exe=r"C:\other\evil.exe", created=777), "EXE")
        self.assertEqual(c.st.get("kernel_exe"), preset_exe)

    def test_existing_kernel_created_mismatch_rejected(self):
        c = self.make()
        preset_exe = self._seed(c, created=777)
        self._reject(c, self._ident(exe=preset_exe, created=888), "创建时间")

    def test_existing_kernel_exe_unreadable_rejected(self):
        c = self.make()
        self._seed(c, created=777)
        self._reject(c, self._ident(exe=None, created=777,
                                    exe_error="QueryFullProcessImageName 失败"), "EXE")

    def test_existing_kernel_created_unreadable_rejected(self):
        c = self.make()
        preset_exe = self._seed(c, created=777)
        self._reject(c, self._ident(exe=preset_exe, created=None,
                                    created_error="GetProcessTimes 失败"), "创建时间")

    def test_existing_kernel_state_missing_created_rejected(self):
        c = self.make()
        preset_exe = self._seed(c, created=None)
        self._reject(c, self._ident(exe=preset_exe, created=777), "kernel_created")
        self.assertIsNone(c.st.get("kernel_created"))

    def test_existing_pid_reused_by_other_exe_rejected(self):
        c = self.make()
        preset_exe = self._seed(c, created=777)
        # 同 PID 被其他 EXE 复用：实际 exe 与 state/目标都不一致
        self._reject(c, self._ident(exe=r"C:\Windows\System32\notepad.exe", created=777),
                     "EXE")
        self.assertEqual(c.st.get("kernel_exe"), preset_exe)

    def test_existing_pid_reused_by_same_exe_new_instance_rejected(self):
        c = self.make()
        preset_exe = self._seed(c, created=777)
        self._reject(c, self._ident(exe=preset_exe, created=999), "创建时间")

    def test_existing_kernel_old_preset_inconsistent_rejected(self):
        c = self.make()
        # 让旧 preset 的目标 EXE 与当前实际进程不一致，无法证明旧内核来源
        preset_exe = self._seed(c, preset="psiphon", created=777)
        other = self.tmp / "xray.exe"
        other.write_bytes(b"stub")
        for k in c.config["kernels"]:
            if k["id"] == "psiphon":
                k["exe"] = str(other)
                k["work_dir"] = str(self.tmp)
        self._reject(c, self._ident(exe=preset_exe, created=777),
                     "旧 kernel_preset", preset="singbox")

    def test_existing_kernel_preset_mismatch_same_exe_rejected(self):
        c = self.make()
        preset_exe = self._seed(c, preset="psiphon", created=777)
        self._reject(c, self._ident(exe=preset_exe, created=777),
                     "旧 kernel_preset", preset="singbox")

    def test_preset_change_with_verified_old_kernel_uses_controlled_stop_then_start(self):
        c = self.make()
        old_exe_file = self.tmp / "old-preset.exe"
        old_exe_file.write_bytes(b"stub")
        for k in c.config["kernels"]:
            if k["id"] == "psiphon":
                k["exe"] = str(old_exe_file)
                k["work_dir"] = str(self.tmp)
        self._seed(c, preset="psiphon", exe=str(old_exe_file), created=777)
        ident = self._ident(exe=str(old_exe_file), created=777)
        with mock.patch.object(core, "proc_identity", return_value=ident), \
                mock.patch.object(core.Core, "port_open",
                                  staticmethod(lambda port, timeout=0.5: False)), \
                mock.patch.object(core.Core, "_probe_endpoint", return_value="http"), \
                mock.patch.object(core.Core, "stop_kernel_only",
                                  return_value={"ok": True}) as stop_mock, \
                mock.patch.object(core.Core, "start",
                                  return_value={"ok": True, "pid": 999}) as start_mock:
            ctx = c.tun_ctx("singbox", ensure_kernel=True)
        self.assertTrue(ctx.get("ok"), ctx.get("error"))
        stop_mock.assert_called_once()
        start_mock.assert_called_once()

    def test_preset_change_stop_failure_blocks_new_start(self):
        c = self.make()
        old_exe_file = self.tmp / "old-preset.exe"
        old_exe_file.write_bytes(b"stub")
        for k in c.config["kernels"]:
            if k["id"] == "psiphon":
                k["exe"] = str(old_exe_file)
                k["work_dir"] = str(self.tmp)
        self._seed(c, preset="psiphon", exe=str(old_exe_file), created=777)
        before = {k: c.st.get(k) for k in ("kernel_pid", "kernel_exe", "kernel_created",
                                           "kernel_preset")}
        ident = self._ident(exe=str(old_exe_file), created=777)
        with mock.patch.object(core, "proc_identity", return_value=ident), \
                mock.patch.object(core.Core, "port_open",
                                  staticmethod(lambda port, timeout=0.5: False)), \
                mock.patch.object(core.Core, "_probe_endpoint", return_value="http"), \
                mock.patch.object(core.Core, "stop_kernel_only",
                                  return_value={"ok": False,
                                                "error": "旧内核未能终止"}) as stop_mock, \
                mock.patch.object(core.Core, "start",
                                  return_value={"ok": True, "pid": 999}) as start_mock:
            ctx = c.tun_ctx("singbox", ensure_kernel=True)
        self.assertFalse(ctx.get("ok"))
        self.assertIn("旧内核未能终止", ctx.get("error", ""))
        stop_mock.assert_called_once()
        start_mock.assert_not_called()
        after = {k: c.st.get(k) for k in ("kernel_pid", "kernel_exe", "kernel_created",
                                          "kernel_preset")}
        self.assertEqual(after, before)


class TestLegacyMigrationLifecycle(CoreTunCase):
    """旧 tun_enabled=true 的迁移标记只在用户明确启用成功且落盘后清除。"""

    def _legacy_make(self, tun_enabled=True):
        cfg = json.loads(json.dumps(MINIMAL))
        fake_exe = self.tmp / "sing-box.exe"
        for k in cfg["kernels"]:
            k["exe"] = str(fake_exe)
            k["work_dir"] = str(self.tmp)
        if tun_enabled is not None:
            cfg["tun_enabled"] = tun_enabled
        self.write_config(cfg)
        return self.make()

    def _disk_cfg(self):
        return json.loads(core.CONFIG_PATH.read_text(encoding="utf-8"))

    def _recover_wants_tun(self):
        with mock.patch.object(recover, "ROOT", self.tmp):
            return recover._read_tun_enabled()

    def test_legacy_migration_keeps_marker_and_recover_does_not_auto_enable(self):
        c = self._legacy_make(True)
        self.assertTrue(c.config["tun"]["enabled"])
        self.assertEqual(c.config["tun"].get("_migrated_from"), "tun_enabled")
        disk = self._disk_cfg()
        self.assertEqual(disk["tun"].get("_migrated_from"), "tun_enabled")
        want, stage, err = self._recover_wants_tun()
        self.assertIs(want, False)
        self.assertEqual(err, "")

    def test_explicit_enable_success_clears_marker_and_recover_sees_true(self):
        c = self._legacy_make(True)
        c.tun_start = mock.Mock(return_value={"ok": True, "state": "running", "pid": 123})
        r = c.tun_set_enabled(True)
        self.assertTrue(r["ok"], r.get("error"))
        self.assertTrue(r.get("saved"))
        self.assertTrue(r.get("migration_marker_cleared"))
        disk = self._disk_cfg()
        self.assertTrue(disk["tun"]["enabled"])
        self.assertNotIn("_migrated_from", disk["tun"])
        self.assertNotIn("_migrated_from", c.config["tun"])
        want, stage, err = self._recover_wants_tun()
        self.assertIs(want, True)
        self.assertEqual(err, "")

    def test_enable_failure_keeps_marker_and_config_unchanged(self):
        c = self._legacy_make(True)
        before = core.CONFIG_PATH.read_bytes()
        c.tun_start = mock.Mock(return_value={"ok": False, "error": "预检未通过"})
        r = c.tun_set_enabled(True)
        self.assertFalse(r["ok"])
        self.assertEqual(core.CONFIG_PATH.read_bytes(), before)
        self.assertEqual(self._disk_cfg()["tun"].get("_migrated_from"), "tun_enabled")
        self.assertEqual(c.config["tun"].get("_migrated_from"), "tun_enabled")
        self.assertIs(self._recover_wants_tun()[0], False)

    def test_enable_success_but_save_failure_keeps_marker_and_warns(self):
        c = self._legacy_make(True)
        c.tun_start = mock.Mock(return_value={"ok": True, "state": "running", "pid": 123})
        c.save_config = mock.Mock(return_value={"ok": False, "error": "磁盘只读"})
        r = c.tun_set_enabled(True)
        self.assertTrue(r["ok"])
        self.assertIs(r.get("saved"), False)
        self.assertIs(r.get("migration_marker_cleared"), False)
        self.assertTrue(any("迁移标记" in w and "磁盘只读" in w
                            for w in (r.get("warnings") or [])))
        self.assertEqual(self._disk_cfg()["tun"].get("_migrated_from"), "tun_enabled")
        self.assertEqual(c.config["tun"].get("_migrated_from"), "tun_enabled")
        self.assertIs(self._recover_wants_tun()[0], False)

    def test_idempotent_enable_when_running_clears_marker(self):
        c = self._legacy_make(True)
        exe = str(self.tmp / "sing-box.exe")
        c.tun.st.update({"state": "running", "pid": 123, "engine_exe": exe,
                         "pid_created": 777})
        ident = {"status": "running", "alive": True, "exe": exe, "created": 777,
                 "winerror": 0, "error": ""}
        with mock.patch.object(core, "proc_identity", return_value=ident):
            r = c.tun_set_enabled(True)
        self.assertTrue(r["ok"])
        self.assertTrue(r.get("already"))
        self.assertTrue(r.get("saved"))
        self.assertTrue(r.get("migration_marker_cleared"))
        disk = self._disk_cfg()
        self.assertTrue(disk["tun"]["enabled"])
        self.assertNotIn("_migrated_from", disk["tun"])
        self.assertNotIn("_migrated_from", c.config["tun"])
        self.assertIs(self._recover_wants_tun()[0], True)

    def test_idempotent_enable_save_failure_reports_warning_and_keeps_marker(self):
        c = self._legacy_make(True)
        exe = str(self.tmp / "sing-box.exe")
        c.tun.st.update({"state": "running", "pid": 123, "engine_exe": exe,
                         "pid_created": 777})
        c.save_config = mock.Mock(side_effect=OSError("拒绝写入"))
        ident = {"status": "running", "alive": True, "exe": exe, "created": 777,
                 "winerror": 0, "error": ""}
        with mock.patch.object(core, "proc_identity", return_value=ident):
            r = c.tun_set_enabled(True)
        self.assertTrue(r["ok"])
        self.assertTrue(r.get("already"))
        self.assertIs(r.get("saved"), False)
        self.assertIs(r.get("migration_marker_cleared"), False)
        self.assertTrue(any("拒绝写入" in w and "迁移标记" in w
                            for w in (r.get("warnings") or [])))
        self.assertEqual(self._disk_cfg()["tun"].get("_migrated_from"), "tun_enabled")
        self.assertEqual(c.config["tun"].get("_migrated_from"), "tun_enabled")
        self.assertIs(self._recover_wants_tun()[0], False)

    def test_new_complete_config_behavior_unchanged(self):
        cfg = json.loads(json.dumps(MINIMAL))
        fake_exe = self.tmp / "sing-box.exe"
        for k in cfg["kernels"]:
            k["exe"] = str(fake_exe)
            k["work_dir"] = str(self.tmp)
        cfg["tun"] = {"enabled": True, "exe": str(fake_exe), "work_dir": str(self.tmp)}
        self.write_config(cfg)
        c = self.make()
        self.assertNotIn("_migrated_from", c.config["tun"])
        want, stage, err = self._recover_wants_tun()
        self.assertIs(want, True)
        self.assertEqual(err, "")
        # 关闭成功仍写 enabled=false，且不会因为关闭而错误修改其它配置
        with mock.patch.object(core.Core, "tun_stop", return_value={"ok": True}):
            c.tun_set_enabled(False)
        self.assertFalse(c.config["tun"]["enabled"])


if __name__ == "__main__":
    unittest.main()

class TestNodesStateAndPoolSelect(CoreTunCase):
    """节点库读取加锁/一致快照 + pool_select 锁内事务、读回校验与补偿。"""

    def setUp(self):
        super().setUp()
        self.pools = core.RUNTIME / "pools"
        self.pools.mkdir(parents=True, exist_ok=True)
        self.active_dir = core.RUNTIME / "active"
        self.active_dir.mkdir(parents=True, exist_ok=True)
        self.nodes_json = self.pools / "nodes.json"
        self.pool_json = self.pools / "pool.json"
        self.active_pool = self.active_dir / "pool.json"
        self.lock_file = self.pools / ".nodes.lock"
        for name, val in (
            ("POOL_DIR", str(self.pools)),
            ("NODES_JSON", str(self.nodes_json)),
            ("POOL_JSON", str(self.pool_json)),
            ("ACTIVE_POOL", str(self.active_pool)),
            ("LOCK_FILE", str(self.lock_file)),
        ):
            patcher = mock.patch.object(N, name, val)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _node(self, tag="n1", enabled=True):
        return {"tag": tag, "remark": "R-" + tag, "enabled": enabled,
                "type": "vless", "server": "example.com", "port": 443,
                "source": "test", "delay_ms": 100, "raw_uri": "vless://hidden"}

    def _write_library(self, nodes, meta=None):
        self.nodes_json.write_text(json.dumps(
            {"meta": meta if meta is not None else {}, "nodes": list(nodes)},
            ensure_ascii=False), encoding="utf-8")

    def _pool_kernel(self, c):
        c.st.update({"kernel_preset": "pool", "kernel_pid": 4242})
        c._kernel_alive = mock.Mock(return_value=True)

    def test_nodes_state_lock_busy_returns_locked_not_empty_library(self):
        c = self.make()
        self._write_library([self._node()], {"manual_tag": "n1"})
        before = self.nodes_json.read_bytes()
        with N.nodes_lock(timeout=0.0, lock_path=str(self.lock_file)):
            st = c.nodes_state()
        self.assertIs(st["ok"], False)
        self.assertEqual(st["status"], "locked")
        self.assertIs(st.get("locked"), True)
        self.assertIn("被占用", st.get("error", ""))
        self.assertEqual(st.get("nodes"), [])
        self.assertEqual(self.nodes_json.read_bytes(), before)

    def test_nodes_state_corrupt_file_is_read_error_not_normal_empty(self):
        c = self.make()
        self.nodes_json.write_text("{not json", encoding="utf-8")
        before = self.nodes_json.read_bytes()
        st = c.nodes_state()
        self.assertIs(st["ok"], False)
        self.assertEqual(st["status"], "read_error")
        self.assertIn("读取节点库失败", st.get("error", ""))
        self.assertEqual(st.get("nodes"), [])
        self.assertEqual(self.nodes_json.read_bytes(), before)

    def test_nodes_state_missing_file_is_legitimately_empty(self):
        c = self.make()
        if self.nodes_json.exists():
            self.nodes_json.unlink()
        st = c.nodes_state()
        self.assertIs(st["ok"], True)
        self.assertEqual(st["status"], "ok")
        self.assertEqual(st["nodes"], [])
        self.assertIs(st.get("empty"), True)

    def test_nodes_state_recovery_failure_is_distinct_status(self):
        c = self.make()
        self._write_library([self._node()], {"manual_tag": "n1"})
        journal = self.pools / ".commit-journal.json"
        journal.write_text("{broken journal", encoding="utf-8")
        before = self.nodes_json.read_bytes()
        st = c.nodes_state()
        self.assertIs(st["ok"], False)
        self.assertEqual(st["status"], "recovery_error")
        self.assertIs(st["recovery_ok"], False)
        self.assertIn("提交记录", st.get("recovery_error", ""))
        self.assertEqual(st.get("nodes"), [])
        self.assertEqual(self.nodes_json.read_bytes(), before)
        self.assertTrue(journal.is_file())

    def test_nodes_state_reader_never_mixes_generations_under_lock(self):
        c = self.make()
        self._write_library([self._node("n1")], {"gen": "old", "manual_tag": "n1"})
        with N.nodes_lock(timeout=0.0, lock_path=str(self.lock_file)):
            locked = c.nodes_state()
            self.assertEqual(locked.get("status"), "locked")
            # 写者持锁期间把 nodes 与 meta 一起换成新一代
            self._write_library([self._node("n1"), self._node("n2")],
                                {"gen": "new", "manual_tag": "n2"})
        st = c.nodes_state()
        self.assertIs(st["ok"], True, st)
        self.assertEqual([n["tag"] for n in st["nodes"]], ["n1", "n2"])
        self.assertEqual(st["meta"].get("gen"), "new")
        self.assertEqual(st["manual_tag"], "n2")

    def test_nodes_add_corrupt_library_returns_read_error_and_preserves_file(self):
        c = self.make()
        self.nodes_json.write_text("{broken", encoding="utf-8")
        before = self.nodes_json.read_bytes()
        r = c.nodes_add({"uri": "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#x"})
        self.assertIs(r["ok"], False)
        self.assertEqual(r["status"], "read_error")
        self.assertIn("读取节点库失败", r.get("error", ""))
        self.assertEqual(self.nodes_json.read_bytes(), before)

    def test_pool_select_lock_busy_never_calls_clash_api(self):
        c = self.make()
        self._pool_kernel(c)
        self._write_library([self._node("n1")], {"manual_tag": None})
        c._clash_api = mock.Mock()

        class Busy:
            def __enter__(self):
                raise N.LockError("另一个进程正在写节点库")
            def __exit__(self, *a):
                return False

        with mock.patch.object(N, "nodes_lock", return_value=Busy()):
            r = c.pool_select("n1")
        self.assertIs(r["ok"], False)
        self.assertEqual(r.get("status"), "locked")
        c._clash_api.assert_not_called()

    def test_pool_select_recovery_failure_never_calls_clash_api(self):
        c = self.make()
        self._pool_kernel(c)
        self._write_library([self._node("n1")], {"manual_tag": None})
        (self.pools / ".commit-journal.json").write_text("{broken", encoding="utf-8")
        before = self.nodes_json.read_bytes()
        c._clash_api = mock.Mock()
        r = c.pool_select("n1")
        self.assertIs(r["ok"], False)
        self.assertEqual(r.get("status"), "recovery_error")
        c._clash_api.assert_not_called()
        self.assertEqual(self.nodes_json.read_bytes(), before)

    def test_pool_select_node_disabled_while_waiting_for_lock_is_rejected(self):
        c = self.make()
        self._pool_kernel(c)
        self._write_library([self._node("n1", enabled=True)], {"manual_tag": None})
        c._clash_api = mock.Mock()
        result = {}
        with N.nodes_lock(timeout=0.0, lock_path=str(self.lock_file)):
            t = threading.Thread(target=lambda: result.__setitem__("r", c.pool_select("n1")))
            t.start()
            time.sleep(0.15)
            self._write_library([self._node("n1", enabled=False)], {"manual_tag": None})
        t.join(timeout=5)
        self.assertFalse(t.is_alive())
        r = result.get("r") or {}
        self.assertIs(r.get("ok"), False)
        self.assertEqual(r.get("status"), "disabled")
        c._clash_api.assert_not_called()
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), None)

    def test_pool_select_missing_node_rejected_without_clash_api(self):
        c = self.make()
        self._pool_kernel(c)
        self._write_library([self._node("other")], {"manual_tag": None})
        c._clash_api = mock.Mock()
        r = c.pool_select("missing")
        self.assertIs(r["ok"], False)
        self.assertEqual(r.get("status"), "not_found")
        c._clash_api.assert_not_called()

    def test_pool_select_readback_mismatch_is_not_success_and_does_not_persist(self):
        c = self.make()
        self._pool_kernel(c)
        self._write_library([self._node("n1")], {"manual_tag": "old"})
        state = {"cur": "old", "gets": 0}
        calls = []
        def api(method, path="/proxies/proxy", body=None, timeout=3.0):
            calls.append((method, path, body))
            if method == "GET":
                state["gets"] += 1
                if state["gets"] == 1:
                    return {"now": "old"}
                if state["gets"] == 2:
                    state["cur"] = "other"
                    return {"now": "other"}
                return {"now": state["cur"]}
            if method == "PUT":
                state["cur"] = body.get("name")
                return {}
            raise AssertionError(method)
        c._clash_api = mock.Mock(side_effect=api)
        with mock.patch.object(N, "set_manual") as sm:
            r = c.pool_select("n1")
        self.assertIs(r["ok"], False)
        self.assertEqual(r.get("status"), "readback_mismatch")
        self.assertEqual(r.get("readback_now"), "other")
        self.assertIn("期望", r.get("error", ""))
        self.assertEqual(r["runtime"]["current"], "old")
        self.assertIs(r["runtime"]["switched"], False)
        self.assertIs(r["runtime"]["restored"], True)
        self.assertEqual(r["persisted"], {"written": False, "manual_tag": "old"})
        sm.assert_not_called()
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "old")
        self.assertEqual([x[0] for x in calls], ["GET", "PUT", "GET", "PUT", "GET"])
        self.assertEqual([x[2] for x in calls if x[0] == "PUT"],
                         [{"name": "n1"}, {"name": "old"}])

    def test_pool_select_put_exception_actual_unchanged_reports_restored(self):
        c = self.make()
        self._pool_kernel(c)
        self._write_library([self._node("n1")], {"manual_tag": "old"})
        calls = []
        def api(method, path="/proxies/proxy", body=None, timeout=3.0):
            calls.append((method, path, body))
            if method == "GET":
                return {"now": "old"}
            raise RuntimeError("PUT refused")
        c._clash_api = mock.Mock(side_effect=api)
        with mock.patch.object(N, "set_manual") as sm:
            r = c.pool_select("n1")
        self.assertIs(r["ok"], False)
        self.assertEqual(r.get("status"), "clash_api_failed")
        self.assertEqual(r["runtime"]["current"], "old")
        self.assertIs(r["runtime"]["switched"], False)
        self.assertIs(r["runtime"]["restored"], True)
        self.assertEqual(r["persisted"], {"written": False, "manual_tag": "old"})
        sm.assert_not_called()
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "old")
        self.assertEqual([x[0] for x in calls], ["GET", "PUT", "GET"])

    def test_pool_select_success_verifies_readback_and_persists_under_lock(self):
        c = self.make()
        self._pool_kernel(c)
        self._write_library([self._node("n1")], {"manual_tag": None})
        state = {"cur": "old"}
        calls = []
        def api(method, path="/proxies/proxy", body=None, timeout=3.0):
            calls.append((method, path, body))
            if method == "GET":
                return {"now": state["cur"]}
            if method == "PUT":
                state["cur"] = body.get("name")
                return {}
            raise AssertionError(method)
        c._clash_api = mock.Mock(side_effect=api)
        real_set = N.set_manual
        def set_under_lock(tag):
            with self.assertRaises(N.LockError):
                with N.nodes_lock(timeout=0.0, lock_path=str(self.lock_file)):
                    pass
            return real_set(tag)
        with mock.patch.object(N, "set_manual", side_effect=set_under_lock):
            r = c.pool_select("n1")
        self.assertIs(r["ok"], True, r)
        self.assertEqual(r.get("status"), "ok")
        self.assertEqual(r.get("now"), "n1")
        self.assertEqual(state["cur"], "n1")
        self.assertEqual([x[0] for x in calls], ["GET", "PUT", "GET"])
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "n1")

    def test_pool_select_persist_failure_restores_previous_runtime_selection(self):
        c = self.make()
        self._pool_kernel(c)
        self._write_library([self._node("n1")], {"manual_tag": "oldtag"})
        state = {"cur": "oldtag"}
        calls = []
        def api(method, path="/proxies/proxy", body=None, timeout=3.0):
            calls.append((method, path, body))
            if method == "GET":
                return {"now": state["cur"]}
            if method == "PUT":
                state["cur"] = body.get("name")
                return {}
            raise AssertionError(method)
        c._clash_api = mock.Mock(side_effect=api)
        with mock.patch.object(N, "set_manual", side_effect=OSError("disk full")):
            r = c.pool_select("n1")
        self.assertIs(r["ok"], False)
        self.assertEqual(r.get("status"), "persist_failed_runtime_restored")
        self.assertIs(r.get("partial_failure"), False)
        self.assertIs(r.get("runtime_restored"), True)
        self.assertEqual(r.get("runtime_now"), "oldtag")
        self.assertEqual(r.get("manual_tag"), "oldtag")
        self.assertEqual(state["cur"], "oldtag")
        self.assertEqual([x[0] for x in calls], ["GET", "PUT", "GET", "PUT", "GET"])
        self.assertEqual([x[2] for x in calls if x[0] == "PUT"],
                         [{"name": "n1"}, {"name": "oldtag"}])
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "oldtag")

    def test_pool_select_persist_and_restore_both_fail_reports_partial_failure(self):
        c = self.make()
        self._pool_kernel(c)
        self._write_library([self._node("n1")], {"manual_tag": "oldtag"})
        state = {"cur": "oldtag"}
        calls = []
        def api(method, path="/proxies/proxy", body=None, timeout=3.0):
            calls.append((method, path, body))
            if method == "GET":
                return {"now": state["cur"]}
            if method == "PUT":
                name = body.get("name")
                if name == "oldtag" and state["cur"] == "n1":
                    raise RuntimeError("restore refused")
                state["cur"] = name
                return {}
            raise AssertionError(method)
        c._clash_api = mock.Mock(side_effect=api)
        with mock.patch.object(N, "set_manual", side_effect=OSError("disk full")):
            r = c.pool_select("n1")
        self.assertIs(r["ok"], False)
        self.assertEqual(r.get("status"), "partial_failure")
        self.assertIs(r.get("partial_failure"), True)
        self.assertIs(r.get("runtime_switched"), True)
        self.assertIs(r.get("runtime_restored"), False)
        self.assertEqual(r.get("runtime_now"), "n1")
        self.assertEqual(r.get("manual_tag"), "oldtag")
        self.assertEqual(r["runtime"].get("target"), "n1")
        self.assertEqual(r["runtime"].get("before"), "oldtag")
        self.assertEqual(r["persisted"].get("manual_tag"), "oldtag")
        self.assertIs(r["persisted"].get("written"), False)
        self.assertIn("恢复原运行时选择失败", r.get("error", ""))
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "oldtag")

    def test_pool_select_initial_get_failure_never_puts(self):
        c = self.make()
        self._pool_kernel(c)
        self._write_library([self._node("n1")], {"manual_tag": "old"})
        c._clash_api = mock.Mock(side_effect=RuntimeError("GET down"))
        with mock.patch.object(N, "set_manual") as sm:
            r = c.pool_select("n1")
        self.assertIs(r["ok"], False)
        self.assertEqual(r["status"], "clash_api_failed")
        self.assertEqual(r["runtime"]["state"], "unknown")
        self.assertIs(r["runtime"]["current"], None)
        self.assertIs(r["runtime"]["current_known"], False)
        self.assertIs(r["runtime"]["switched"], None)
        self.assertIs(r["runtime"]["restored"], False)
        self.assertEqual(r["persisted"], {"written": False, "manual_tag": "old"})
        self.assertEqual([x.args[0] for x in c._clash_api.call_args_list], ["GET"])
        sm.assert_not_called()
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "old")

    def test_pool_select_put_exception_actual_switched_restores_prev(self):
        c = self.make()
        self._pool_kernel(c)
        self._write_library([self._node("n1")], {"manual_tag": "old"})
        state = {"cur": "old", "put_calls": 0}
        calls = []
        def api(method, path="/proxies/proxy", body=None, timeout=3.0):
            calls.append((method, body))
            if method == "GET":
                return {"now": state["cur"]}
            if method == "PUT":
                state["put_calls"] += 1
                name = body.get("name")
                if state["put_calls"] == 1:
                    # 模拟 PUT 已生效但客户端收到异常
                    state["cur"] = name
                    raise RuntimeError("timeout after apply")
                state["cur"] = name
                return {}
            raise AssertionError(method)
        c._clash_api = mock.Mock(side_effect=api)
        with mock.patch.object(N, "set_manual") as sm:
            r = c.pool_select("n1")
        self.assertIs(r["ok"], False)
        self.assertEqual(r["status"], "clash_api_failed")
        self.assertIs(r["partial_failure"], False)
        self.assertEqual(r["runtime"]["before"], "old")
        self.assertEqual(r["runtime"]["target"], "n1")
        self.assertEqual(r["runtime"]["current"], "old")
        self.assertIs(r["runtime"]["switched"], True)
        self.assertIs(r["runtime"]["restored"], True)
        self.assertEqual(r["persisted"], {"written": False, "manual_tag": "old"})
        self.assertEqual(state["cur"], "old")
        self.assertEqual([x[0] for x in calls], ["GET", "PUT", "GET", "PUT", "GET"])
        self.assertEqual([x[1].get("name") for x in calls if x[0] == "PUT"],
                         ["n1", "old"])
        sm.assert_not_called()
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "old")

    def test_pool_select_put_success_get_failure_restores_prev(self):
        c = self.make()
        self._pool_kernel(c)
        self._write_library([self._node("n1")], {"manual_tag": "old"})
        state = {"cur": "old", "read_fail_left": 0}
        calls = []
        def api(method, path="/proxies/proxy", body=None, timeout=3.0):
            calls.append((method, body))
            if method == "GET":
                if state["cur"] == "n1" and state["read_fail_left"] < 2:
                    state["read_fail_left"] += 1
                    raise RuntimeError("readback failed")
                return {"now": state["cur"]}
            if method == "PUT":
                state["cur"] = body.get("name")
                return {}
            raise AssertionError(method)
        c._clash_api = mock.Mock(side_effect=api)
        with mock.patch.object(N, "set_manual") as sm:
            r = c.pool_select("n1")
        self.assertIs(r["ok"], False)
        self.assertEqual(r["status"], "clash_api_failed")
        self.assertEqual(r.get("stage"), "readback")
        self.assertIs(r["partial_failure"], False)
        self.assertEqual(r["runtime"]["current"], "old")
        self.assertIs(r["runtime"]["restored"], True)
        self.assertIs(r["runtime"]["switched"], None)
        self.assertEqual(r["persisted"], {"written": False, "manual_tag": "old"})
        self.assertEqual(state["cur"], "old")
        self.assertEqual([x[0] for x in calls], ["GET", "PUT", "GET", "GET", "PUT", "GET"])
        sm.assert_not_called()
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "old")

    def test_pool_select_put_success_get_failure_restore_fails_partial_unknown(self):
        c = self.make()
        self._pool_kernel(c)
        self._write_library([self._node("n1")], {"manual_tag": "old"})
        state = {"cur": "old", "put_done": False, "puts": 0}
        calls = []
        def api(method, path="/proxies/proxy", body=None, timeout=3.0):
            calls.append((method, body))
            if method == "GET":
                if state["put_done"]:
                    raise RuntimeError("runtime unreadable")
                return {"now": state["cur"]}
            if method == "PUT":
                state["puts"] += 1
                if state["puts"] == 1:
                    state["put_done"] = True
                    state["cur"] = body.get("name")
                    return {}
                raise RuntimeError("restore put failed")
            raise AssertionError(method)
        c._clash_api = mock.Mock(side_effect=api)
        with mock.patch.object(N, "set_manual") as sm:
            r = c.pool_select("n1")
        self.assertIs(r["ok"], False)
        self.assertEqual(r["status"], "partial_failure")
        self.assertIs(r["partial_failure"], True)
        self.assertEqual(r["runtime"]["state"], "unknown")
        self.assertIs(r["runtime"]["current"], None)
        self.assertIs(r["runtime"]["current_known"], False)
        self.assertIs(r["runtime"]["switched"], None)
        self.assertIs(r["runtime"]["restored"], False)
        self.assertEqual(r["persisted"], {"written": False, "manual_tag": "old"})
        self.assertEqual([x[0] for x in calls], ["GET", "PUT", "GET", "GET", "PUT", "GET", "GET"])
        sm.assert_not_called()
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "old")

    def test_pool_select_readback_mismatch_restore_failure_is_partial_failure(self):
        c = self.make()
        self._pool_kernel(c)
        self._write_library([self._node("n1")], {"manual_tag": "old"})
        state = {"cur": "old", "gets": 0, "puts": 0}
        calls = []
        def api(method, path="/proxies/proxy", body=None, timeout=3.0):
            calls.append((method, body))
            if method == "GET":
                state["gets"] += 1
                if state["gets"] == 1:
                    return {"now": "old"}
                if state["gets"] == 2:
                    state["cur"] = "other"
                    return {"now": "other"}
                return {"now": state["cur"]}
            if method == "PUT":
                state["puts"] += 1
                if state["puts"] == 1:
                    return {}
                raise RuntimeError("restore refused")
            raise AssertionError(method)
        c._clash_api = mock.Mock(side_effect=api)
        with mock.patch.object(N, "set_manual") as sm:
            r = c.pool_select("n1")
        self.assertIs(r["ok"], False)
        self.assertEqual(r["status"], "partial_failure")
        self.assertIs(r["partial_failure"], True)
        self.assertEqual(r.get("readback_now"), "other")
        self.assertEqual(r["runtime"]["current"], "other")
        self.assertIs(r["runtime"]["current_known"], True)
        self.assertIs(r["runtime"]["switched"], False)
        self.assertIs(r["runtime"]["restored"], False)
        self.assertEqual(r["persisted"], {"written": False, "manual_tag": "old"})
        self.assertEqual(state["cur"], "other")
        sm.assert_not_called()
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "old")

    def test_pool_select_retry_get_confirms_target_allows_persist(self):
        c = self.make()
        self._pool_kernel(c)
        self._write_library([self._node("n1")], {"manual_tag": "old"})
        state = {"cur": "old", "gets": 0}
        calls = []
        def api(method, path="/proxies/proxy", body=None, timeout=3.0):
            calls.append((method, body))
            if method == "GET":
                state["gets"] += 1
                if state["cur"] == "n1" and state["gets"] == 2:
                    raise RuntimeError("transient readback error")
                return {"now": state["cur"]}
            if method == "PUT":
                state["cur"] = body.get("name")
                return {}
            raise AssertionError(method)
        c._clash_api = mock.Mock(side_effect=api)
        r = c.pool_select("n1")
        self.assertIs(r["ok"], True, r)
        self.assertEqual(r["status"], "ok")
        self.assertEqual(r["runtime"]["before"], "old")
        self.assertEqual(r["runtime"]["target"], "n1")
        self.assertEqual(r["runtime"]["current"], "n1")
        self.assertIs(r["runtime"]["switched"], True)
        self.assertIs(r["runtime"]["restored"], False)
        self.assertEqual(r["persisted"], {"written": True, "manual_tag": "n1"})
        self.assertEqual([x[0] for x in calls], ["GET", "PUT", "GET", "GET"])
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "n1")


    def test_pool_select_none_and_empty_string_select_auto(self):
        for value in (None, ""):
            with self.subTest(tag=value):
                c = self.make()
                self._pool_kernel(c)
                self._write_library([self._node("n1")], {"manual_tag": "old"})
                state = {"cur": "n1"}
                calls = []
                def api(method, path="/proxies/proxy", body=None, timeout=3.0):
                    calls.append((method, body))
                    if method == "GET":
                        return {"now": state["cur"]}
                    if method == "PUT":
                        state["cur"] = body.get("name")
                        return {}
                    raise AssertionError(method)
                c._clash_api = mock.Mock(side_effect=api)
                r = c.pool_select(value)
                self.assertIs(r["ok"], True, r)
                self.assertEqual(r["status"], "ok")
                self.assertIsNone(r["tag"])
                self.assertEqual(r["runtime"]["target"], "auto")
                self.assertEqual(r["runtime"]["current"], "auto")
                self.assertIs(r["runtime"]["switched"], True)
                self.assertEqual(r["persisted"], {"written": True, "manual_tag": None})
                self.assertEqual(state["cur"], "auto")
                self.assertEqual([x[0] for x in calls], ["GET", "PUT", "GET"])
                self.assertEqual(calls[1][1], {"name": "auto"})
                saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
                self.assertIsNone(saved["meta"].get("manual_tag"))

    def test_pool_select_invalid_tag_types_rejected_without_api_or_disk_changes(self):
        c = self.make()
        self._pool_kernel(c)
        self._write_library([self._node("n1")], {"manual_tag": "old"})
        before = self.nodes_json.read_bytes()
        c._clash_api = mock.Mock(side_effect=AssertionError("非法 tag 不得调用 Clash API"))
        for bad in (False, True, 0, 1, 1.5, ["n1"], {"tag": "n1"}, "bad tag"):
            with self.subTest(tag=bad):
                r = c.pool_select(bad)
                self.assertIs(r["ok"], False)
                self.assertEqual(r.get("status"), "invalid_input")
                self.assertIn("tag", r.get("error", ""))
                c._clash_api.assert_not_called()
                self.assertEqual(self.nodes_json.read_bytes(), before)
                saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
                self.assertEqual(saved["meta"].get("manual_tag"), "old")


class TestNodesPatchAndStructuralValidation(CoreTunCase):
    """nodes_patch 严格输入校验 + 结构非法节点库的读取/写入保护。"""

    def setUp(self):
        super().setUp()
        self.pools = core.RUNTIME / "pools"
        self.pools.mkdir(parents=True, exist_ok=True)
        self.active_dir = core.RUNTIME / "active"
        self.active_dir.mkdir(parents=True, exist_ok=True)
        self.nodes_json = self.pools / "nodes.json"
        self.pool_json = self.pools / "pool.json"
        self.active_pool = self.active_dir / "pool.json"
        self.lock_file = self.pools / ".nodes.lock"
        for name, val in (
            ("POOL_DIR", str(self.pools)),
            ("NODES_JSON", str(self.nodes_json)),
            ("POOL_JSON", str(self.pool_json)),
            ("ACTIVE_POOL", str(self.active_pool)),
            ("LOCK_FILE", str(self.lock_file)),
        ):
            patcher = mock.patch.object(N, name, val)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _node(self, tag="n1", enabled=True):
        return {"tag": tag, "remark": "R-" + tag, "enabled": enabled,
                "type": "vless", "server": "example.com", "port": 443,
                "source": "test", "delay_ms": 100, "raw_uri": "vless://hidden"}

    def _write_library(self, nodes, meta=None):
        self.nodes_json.write_text(json.dumps(
            {"meta": meta if meta is not None else {}, "nodes": list(nodes)},
            ensure_ascii=False), encoding="utf-8")

    def test_nodes_patch_accepts_strict_bool_and_strings(self):
        c = self.make()
        self._write_library([self._node("n1", enabled=True)], {"manual_tag": None})
        r = c.nodes_patch("n1", {"enabled": False})
        self.assertTrue(r["ok"], r.get("error"))
        data = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertIs(data["nodes"][0]["enabled"], False)
        r = c.nodes_patch("n1", {"enabled": True, "remark": "新备注", "note": "说明"})
        self.assertTrue(r["ok"], r.get("error"))
        data = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertIs(data["nodes"][0]["enabled"], True)
        self.assertEqual(data["nodes"][0]["remark"], "新备注")
        self.assertEqual(data["nodes"][0]["note"], "说明")

    def test_nodes_patch_rejects_non_bool_enabled_and_preserves_file(self):
        c = self.make()
        self._write_library([self._node("n1", enabled=False)], {"manual_tag": None})
        before = self.nodes_json.read_bytes()
        for bad in ("false", "true", 0, 1, None, 2, [], {}):
            with self.subTest(enabled=bad):
                r = c.nodes_patch("n1", {"enabled": bad})
                self.assertIs(r["ok"], False, repr(bad))
                self.assertEqual(r.get("status"), "invalid_input")
                self.assertIn("enabled", r.get("error", ""))
                self.assertEqual(self.nodes_json.read_bytes(), before)
                data = json.loads(self.nodes_json.read_text(encoding="utf-8"))
                self.assertIs(data["nodes"][0]["enabled"], False)

    def test_nodes_patch_rejects_invalid_patch_metadata_tag_and_preserves_file(self):
        c = self.make()
        self._write_library([self._node("n1", enabled=True)], {"manual_tag": None})
        before = self.nodes_json.read_bytes()
        bad_patches = (None, "enabled=false", ["enabled"], 123, {},
                       {"foo": 1}, {"remark": 123}, {"remark": None},
                       {"note": False}, {"note": {"x": 1}},
                       {"remark": "x" * 501}, {"note": "x" * 2001})
        for bad in bad_patches:
            with self.subTest(patch=bad):
                r = c.nodes_patch("n1", bad)
                self.assertIs(r["ok"], False)
                self.assertEqual(r.get("status"), "invalid_input")
                self.assertEqual(self.nodes_json.read_bytes(), before)
        for bad_tag in (123, None, "", "bad tag", "a" * 65):
            with self.subTest(tag=bad_tag):
                r = c.nodes_patch(bad_tag, {"enabled": True})
                self.assertIs(r["ok"], False)
                self.assertEqual(r.get("status"), "invalid_input")
                self.assertIn("tag", r.get("error", ""))
                self.assertEqual(self.nodes_json.read_bytes(), before)

    def test_structural_invalid_library_nodes_state_read_error_and_writes_refuse(self):
        c = self.make()
        valid = self._node("n1")
        invalids = {
            "meta_list": {"meta": [], "nodes": [valid]},
            "meta_str": {"meta": "x", "nodes": [valid]},
            "nodes_str": {"meta": {}, "nodes": "bad"},
            "nodes_dict": {"meta": {}, "nodes": {"a": 1}},
            "member_str": {"meta": {}, "nodes": ["str"]},
            "member_null": {"meta": {}, "nodes": [None]},
            "missing_required": {"meta": {}, "nodes": [{"tag": "n1"}]},
            "tag_bad_type": {"meta": {}, "nodes": [dict(valid, tag=123)]},
            "enabled_bad_type": {"meta": {}, "nodes": [dict(valid, enabled="true")]},
            "duplicate_tag": {"meta": {}, "nodes": [valid, dict(valid)]},
        }
        for label, data in invalids.items():
            with self.subTest(case=label):
                self.nodes_json.write_text(json.dumps(data, ensure_ascii=False),
                                           encoding="utf-8")
                before = self.nodes_json.read_bytes()
                st = c.nodes_state()
                self.assertIs(st["ok"], False)
                self.assertEqual(st.get("status"), "read_error")
                self.assertIn("结构不合法", st.get("error", ""))
                self.assertEqual(self.nodes_json.read_bytes(), before)

        # 写入路径同样必须拒绝结构非法库，不覆盖正式文件
        bad_data = {"meta": {}, "nodes": [{"tag": "n1"}]}
        self.nodes_json.write_text(json.dumps(bad_data, ensure_ascii=False),
                                   encoding="utf-8")
        before = self.nodes_json.read_bytes()
        _uri = ("vless://11111111-1111-1111-1111-111111111111@example.com:443"
                "?security=tls#x")
        actions = (
            ("nodes_add", lambda: c.nodes_add({"uri": _uri})),
            ("nodes_delete", lambda: c.nodes_delete("n1")),
            ("nodes_patch", lambda: c.nodes_patch("n1", {"enabled": False})),
            ("pool_build", lambda: c.pool_build()),
        )
        for name, fn in actions:
            with self.subTest(action=name):
                r = fn()
                self.assertIs(r["ok"], False, name)
                self.assertEqual(r.get("status"), "read_error")
                self.assertEqual(self.nodes_json.read_bytes(), before)


    def _pool_kernel(self, c):
        c.st.update({"kernel_preset": "pool", "kernel_pid": 4242})
        c._kernel_alive = mock.Mock(return_value=True)
        c._clash_api = mock.Mock(return_value={"now": "n1"})

    def test_nodes_delete_manual_node_clears_manual_tag_single_save(self):
        c = self.make()
        self._write_library([self._node("n1"), self._node("n2")],
                            {"manual_tag": "n1", "keep": 1})
        with mock.patch.object(N, "save_nodes", wraps=N.save_nodes) as sv, \
                mock.patch.object(c, "stop") as stop, \
                mock.patch.object(c, "start") as start:
            r = c.nodes_delete("n1")
        self.assertIs(r["ok"], True, r)
        self.assertEqual(sv.call_count, 1, "nodes/meta 必须单次受锁写入")
        stop.assert_not_called()
        start.assert_not_called()
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual([n["tag"] for n in saved["nodes"]], ["n2"])
        self.assertIsNone(saved["meta"].get("manual_tag"))
        cleared = saved["meta"].get("manual_tag_cleared") or {}
        self.assertEqual(cleared.get("tag"), "n1")
        self.assertEqual(cleared.get("reason"), "节点已不存在")
        self.assertTrue(cleared.get("at"))
        self.assertEqual(saved["meta"].get("keep"), 1)

    def test_nodes_delete_non_manual_does_not_touch_manual_tag(self):
        c = self.make()
        self._write_library([self._node("n1"), self._node("n2")],
                            {"manual_tag": "n1"})
        r = c.nodes_delete("n2")
        self.assertIs(r["ok"], True, r)
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "n1")
        self.assertNotIn("manual_tag_cleared", saved["meta"])
        self.assertEqual([n["tag"] for n in saved["nodes"]], ["n1"])

    def test_nodes_patch_disable_manual_node_clears_manual_tag_single_save(self):
        c = self.make()
        self._write_library([self._node("n1", enabled=True), self._node("n2")],
                            {"manual_tag": "n1"})
        with mock.patch.object(N, "save_nodes", wraps=N.save_nodes) as sv, \
                mock.patch.object(c, "stop") as stop, \
                mock.patch.object(c, "start") as start:
            r = c.nodes_patch("n1", {"enabled": False})
        self.assertIs(r["ok"], True, r)
        self.assertEqual(sv.call_count, 1)
        stop.assert_not_called()
        start.assert_not_called()
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        n1 = next(n for n in saved["nodes"] if n["tag"] == "n1")
        self.assertIs(n1["enabled"], False)
        self.assertIsNone(saved["meta"].get("manual_tag"))
        cleared = saved["meta"].get("manual_tag_cleared") or {}
        self.assertEqual(cleared.get("tag"), "n1")
        self.assertEqual(cleared.get("reason"), "被用户禁用")
        self.assertTrue(cleared.get("at"))

    def test_nodes_patch_disable_non_manual_does_not_touch_manual_tag(self):
        c = self.make()
        self._write_library([self._node("n1"), self._node("n2", enabled=True)],
                            {"manual_tag": "n1"})
        r = c.nodes_patch("n2", {"enabled": False})
        self.assertIs(r["ok"], True, r)
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "n1")
        self.assertNotIn("manual_tag_cleared", saved["meta"])
        n2 = next(n for n in saved["nodes"] if n["tag"] == "n2")
        self.assertIs(n2["enabled"], False)

    def test_nodes_patch_remark_and_enable_keep_manual_tag(self):
        c = self.make()
        self._write_library([self._node("n1", enabled=True)], {"manual_tag": "n1"})
        r = c.nodes_patch("n1", {"remark": "新名", "enabled": True})
        self.assertIs(r["ok"], True, r)
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "n1")
        self.assertNotIn("manual_tag_cleared", saved["meta"])

    def test_manual_tag_cleanup_save_failure_keeps_files_unchanged(self):
        c = self.make()
        for kind in ("delete", "patch"):
            with self.subTest(kind=kind):
                self._write_library([self._node("n1", enabled=True)],
                                    {"manual_tag": "n1"})
                before = self.nodes_json.read_bytes()
                with mock.patch.object(N, "save_nodes", side_effect=OSError("disk full")):
                    if kind == "delete":
                        r = c.nodes_delete("n1")
                    else:
                        r = c.nodes_patch("n1", {"enabled": False})
                self.assertIs(r["ok"], False)
                self.assertEqual(r.get("status"), "persist_failed")
                self.assertIn("disk full", r.get("error", ""))
                self.assertEqual(self.nodes_json.read_bytes(), before)
                saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
                self.assertEqual(saved["meta"].get("manual_tag"), "n1")

    def test_nodes_state_does_not_report_stale_manual_tag_as_manual_mode(self):
        c = self.make()
        self._pool_kernel(c)
        # 禁用节点：节点库中仍存在但 enabled=false
        self._write_library([self._node("n1", enabled=False), self._node("n2")],
                            {"manual_tag": "n1"})
        st = c.nodes_state()
        self.assertEqual(st["mode"], "auto")
        self.assertIsNone(st["manual_tag"])
        self.assertEqual(st["manual_tag_stored"], "n1")
        self.assertIs(st["manual_tag_valid"], False)
        self.assertEqual(st["manual_tag_stale_reason"], "被用户禁用")
        self.assertEqual(st["current"], "n1", "运行时仍是旧节点，不能被误报成节点库手动模式")
        # 删除节点：manual_tag 指向不存在的节点
        self._write_library([self._node("n2")], {"manual_tag": "n1"})
        st = c.nodes_state()
        self.assertEqual(st["mode"], "auto")
        self.assertIsNone(st["manual_tag"])
        self.assertEqual(st["manual_tag_stored"], "n1")
        self.assertIs(st["manual_tag_valid"], False)
        self.assertEqual(st["manual_tag_stale_reason"], "节点已不存在")
        # 有效手动节点
        self._write_library([self._node("n1", enabled=True), self._node("n2")],
                            {"manual_tag": "n1"})
        st = c.nodes_state()
        self.assertEqual(st["mode"], "manual")
        self.assertEqual(st["manual_tag"], "n1")
        self.assertIs(st["manual_tag_valid"], True)
        self.assertEqual(st["manual_tag_stale_reason"], "")

    def test_build_pool_and_commit_clear_stale_manual_tag_consistently(self):
        raw_uri = ("vless://11111111-1111-1111-1111-111111111111@example.com:443"
                   "?security=tls#x")
        nodes_ok = [self._node("n1", enabled=False), self._node("n2", enabled=True)]
        nodes_ok[0]["raw_uri"] = raw_uri
        nodes_ok[1].update({"last_ok": True, "delay_ms": 80, "raw_uri": raw_uri})
        self._write_library(nodes_ok, {"manual_tag": "n1"})
        pool = N.build_pool(nodes_ok, write_picked=True)
        sel = next(o for o in pool["outbounds"] if o.get("tag") == "proxy")
        self.assertEqual(sel["default"], "n2")
        self.assertNotEqual(sel["default"], "n1")
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertIsNone(saved["meta"].get("manual_tag"))
        self.assertEqual(saved["meta"].get("manual_tag_cleared", {}).get("reason"), "被用户禁用")
        # commit_library 路径同样不能把失效 manual_tag 写回
        self._write_library([self._node("n2", enabled=True)],
                            {"manual_tag": "ghost"})
        n2 = self._node("n2", enabled=True)
        n2.update({"last_ok": True, "delay_ms": 70, "raw_uri": raw_uri})
        _pool, meta = N.commit_library([n2], {"manual_tag": "ghost"}, validate=False)
        self.assertIsNone(meta.get("manual_tag"))
        self.assertEqual(meta.get("manual_tag_cleared", {}).get("reason"), "节点已不存在")
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertIsNone(saved["meta"].get("manual_tag"))
        sel2 = next(o for o in json.loads(self.pool_json.read_text(encoding="utf-8"))["outbounds"]
                    if o.get("tag") == "proxy")
        self.assertEqual(sel2["default"], "n2")


class TestNodesTestAndHeal(CoreTunCase):
    """测速后自动纠偏：heal_exit GET 验证且不写盘；_nodes_test_locked 单次保存 meta。"""

    def setUp(self):
        super().setUp()
        self.pools = core.RUNTIME / "pools"
        self.pools.mkdir(parents=True, exist_ok=True)
        self.active_dir = core.RUNTIME / "active"
        self.active_dir.mkdir(parents=True, exist_ok=True)
        self.nodes_json = self.pools / "nodes.json"
        self.pool_json = self.pools / "pool.json"
        self.active_pool = self.active_dir / "pool.json"
        self.lock_file = self.pools / ".nodes.lock"
        for name, val in (
            ("POOL_DIR", str(self.pools)),
            ("NODES_JSON", str(self.nodes_json)),
            ("POOL_JSON", str(self.pool_json)),
            ("ACTIVE_POOL", str(self.active_pool)),
            ("LOCK_FILE", str(self.lock_file)),
        ):
            patcher = mock.patch.object(N, name, val)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _node(self, tag, enabled=True, last_ok=None, delay=None):
        return {"tag": tag, "remark": "R-" + tag, "enabled": enabled,
                "type": "vless", "server": "example.com", "port": 443,
                "source": "test", "delay_ms": delay, "last_ok": last_ok,
                "raw_uri": "vless://hidden-" + tag}

    def _write_library(self, nodes, meta=None):
        self.nodes_json.write_text(json.dumps(
            {"meta": meta if meta is not None else {}, "nodes": list(nodes)},
            ensure_ascii=False), encoding="utf-8")

    def _delay(self, mapping):
        return lambda tag, url=None, timeout=None, api=None: mapping.get(tag)

    def test_heal_exit_switches_and_verifies_without_persisting(self):
        nodes = [self._node("old", last_ok=False, delay=100),
                 self._node("fast", last_ok=True, delay=120)]
        state = {"cur": "old"}
        calls = []
        def api(path, method="GET", body=None, timeout=3.0):
            calls.append((method, path, body))
            if method == "GET":
                return {"now": state["cur"]}
            if method == "PUT":
                state["cur"] = body.get("name")
                return {}
            raise AssertionError(method)
        with mock.patch.object(N, "_api", side_effect=api), \
                mock.patch.object(N, "set_manual") as sm, \
                mock.patch.object(N, "save_nodes") as sv:
            r = N.heal_exit(nodes=nodes)
        self.assertIs(r["ok"], True, r)
        self.assertIs(r["changed"], True)
        self.assertIs(r["verified"], True)
        self.assertEqual(r["from"], "old")
        self.assertEqual(r["to"], "fast")
        self.assertEqual(r["current"], "fast")
        self.assertEqual(state["cur"], "fast")
        self.assertEqual([x[0] for x in calls], ["GET", "PUT", "GET"])
        sm.assert_not_called()
        sv.assert_not_called()

    def test_heal_exit_put_exception_not_success(self):
        nodes = [self._node("old", last_ok=False, delay=100),
                 self._node("fast", last_ok=True, delay=120)]
        calls = []
        def api(path, method="GET", body=None, timeout=3.0):
            calls.append(method)
            if method == "GET":
                return {"now": "old"}
            raise RuntimeError("put refused")
        with mock.patch.object(N, "_api", side_effect=api), \
                mock.patch.object(N, "set_manual") as sm:
            r = N.heal_exit(nodes=nodes)
        self.assertIs(r["ok"], False)
        self.assertIs(r["changed"], False)
        self.assertIs(r["verified"], False)
        self.assertIs(r["restored"], False)
        self.assertEqual(r["status"], "clash_api_failed")
        self.assertEqual(r["current"], "old")
        self.assertIs(r["current_known"], True)
        self.assertEqual(r["state"], "known")
        self.assertIn("失败", r.get("error", ""))
        self.assertEqual(calls, ["GET", "PUT", "GET"])
        sm.assert_not_called()

    def test_heal_exit_readback_mismatch_not_success(self):
        nodes = [self._node("old", last_ok=False, delay=100),
                 self._node("fast", last_ok=True, delay=120)]
        state = {"cur": "old", "gets": 0, "puts": 0}
        def api(path, method="GET", body=None, timeout=3.0):
            if method == "GET":
                state["gets"] += 1
                if state["gets"] == 1:
                    return {"now": "old"}
                if state["gets"] == 2:
                    state["cur"] = "other"
                    return {"now": "other"}
                return {"now": state["cur"]}
            state["puts"] += 1
            state["cur"] = body.get("name")
            return {}
        with mock.patch.object(N, "_api", side_effect=api), \
                mock.patch.object(N, "set_manual") as sm:
            r = N.heal_exit(nodes=nodes)
        self.assertIs(r["ok"], False)
        self.assertIs(r["changed"], False)
        self.assertIs(r["verified"], False)
        self.assertIs(r["restored"], True)
        self.assertEqual(r["status"], "readback_mismatch")
        self.assertEqual(r.get("actual"), "other")
        self.assertEqual(r["current"], "old")
        self.assertIs(r["current_known"], True)
        self.assertIn("不一致", r.get("error", ""))
        self.assertEqual(state["cur"], "old")
        sm.assert_not_called()

    def test_heal_exit_readback_exception_not_success(self):
        nodes = [self._node("old", last_ok=False, delay=100),
                 self._node("fast", last_ok=True, delay=120)]
        state2 = {"cur": "old", "gets": 0, "puts": 0}
        def api2(path, method="GET", body=None, timeout=3.0):
            if method == "GET":
                state2["gets"] += 1
                if state2["puts"] >= 1 and state2["cur"] == "fast":
                    raise RuntimeError("readback failed")
                return {"now": state2["cur"]}
            state2["puts"] += 1
            state2["cur"] = body.get("name")
            return {}
        with mock.patch.object(N, "_api", side_effect=api2), \
                mock.patch.object(N, "set_manual") as sm:
            r = N.heal_exit(nodes=nodes)
        self.assertIs(r["ok"], False)
        self.assertIs(r["changed"], False)
        self.assertIs(r["verified"], False)
        self.assertIs(r["restored"], True)
        self.assertEqual(r["status"], "clash_api_failed")
        self.assertEqual(r["current"], "old")
        self.assertIs(r["current_known"], True)
        self.assertIn("读回失败", r.get("error", ""))
        self.assertEqual(state2["puts"], 2)
        sm.assert_not_called()

    def test_nodes_test_auto_heal_verifies_and_saves_manual_tag_once(self):
        c = self.make()
        self._write_library([self._node("n1", last_ok=False, delay=None),
                             self._node("n2", last_ok=False, delay=None)],
                            {"manual_tag": "oldtag"})
        state = {"cur": "n1"}
        def api(path, method="GET", body=None, timeout=3.0):
            if method == "GET":
                return {"now": state["cur"]}
            if method == "PUT":
                state["cur"] = body.get("name")
                return {}
            raise AssertionError(method)
        with mock.patch.object(core.Core, "port_open",
                               staticmethod(lambda port, timeout=0.5: True)), \
                mock.patch.object(N, "clash_delay",
                                  side_effect=self._delay({"n1": None, "n2": 80})), \
                mock.patch.object(N, "_api", side_effect=api), \
                mock.patch.object(N, "set_manual") as sm, \
                mock.patch.object(N, "save_nodes", wraps=N.save_nodes) as sv:
            r = c.nodes_test(workers=1)
        self.assertIs(r["ok"], True, r)
        self.assertEqual(state["cur"], "n2")
        self.assertEqual(sv.call_count, 1, "节点库只允许统一保存一次")
        sm.assert_not_called()
        self.assertIs(r["auto_exit"]["changed"], True)
        self.assertIs(r["auto_exit"]["verified"], True)
        self.assertEqual(r["auto_exit"]["from"], "n1")
        self.assertEqual(r["auto_exit"]["to"], "n2")
        self.assertEqual(r["auto_exit"]["current"], "n2")
        self.assertIs(r["auto_exit"]["manual_tag_updated"], True)
        self.assertEqual(r["runtime"]["current"], "n2")
        self.assertIs(r["runtime"]["switched"], True)
        self.assertIs(r["persisted"]["written"], True)
        self.assertEqual(r["persisted"]["manual_tag"], "n2")
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "n2")
        self.assertEqual(saved["meta"]["auto_exit"]["to"], "n2")
        self.assertTrue(saved["meta"]["auto_exit"]["verified"])
        by_tag = {n["tag"]: n for n in saved["nodes"]}
        self.assertEqual(by_tag["n2"]["delay_ms"], 80)

    def test_nodes_test_heal_readback_mismatch_keeps_original_manual_tag(self):
        c = self.make()
        self._write_library([self._node("n1", last_ok=False, delay=None),
                             self._node("n2", last_ok=False, delay=None)],
                            {"manual_tag": "keep"})
        state = {"cur": "n1", "gets": 0}
        def api(path, method="GET", body=None, timeout=3.0):
            if method == "GET":
                state["gets"] += 1
                if state["gets"] == 1:
                    return {"now": "n1"}
                if state["gets"] == 2:
                    return {"now": "other"}
                return {"now": state["cur"]}
            if method == "PUT":
                state["cur"] = body.get("name")
                return {}
            raise AssertionError(method)
        with mock.patch.object(core.Core, "port_open",
                               staticmethod(lambda port, timeout=0.5: True)), \
                mock.patch.object(N, "clash_delay",
                                  side_effect=self._delay({"n1": None, "n2": 80})), \
                mock.patch.object(N, "_api", side_effect=api), \
                mock.patch.object(N, "set_manual") as sm, \
                mock.patch.object(N, "save_nodes", wraps=N.save_nodes) as sv:
            r = c.nodes_test(workers=1)
        self.assertIs(r["ok"], True, r)
        self.assertEqual(sv.call_count, 1)
        sm.assert_not_called()
        self.assertIs(r["auto_exit"]["changed"], False)
        self.assertIs(r["auto_exit"]["verified"], False)
        self.assertIs(r["auto_exit"]["restored"], True)
        self.assertEqual(r["auto_exit"]["status"], "readback_mismatch")
        self.assertEqual(r["auto_exit"]["current"], "n1")
        self.assertEqual(r["auto_exit"]["actual"], "other")
        self.assertIs(r["auto_exit"]["manual_tag_updated"], False)
        self.assertEqual(r["runtime"]["current"], "n1")
        self.assertIs(r["runtime"]["current_known"], True)
        self.assertIs(r["runtime"]["switched"], False)
        self.assertIs(r["runtime"]["restored"], True)
        self.assertEqual(r["persisted"]["manual_tag"], "keep")
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "keep")
        self.assertEqual(saved["meta"]["auto_exit"]["actual"], "other")

    def test_nodes_test_no_heal_preserves_original_manual_tag(self):
        c = self.make()
        self._write_library([self._node("n1", last_ok=False, delay=None)],
                            {"manual_tag": "keep"})
        state = {"cur": "n1"}
        def api(path, method="GET", body=None, timeout=3.0):
            if method == "GET":
                return {"now": state["cur"]}
            raise AssertionError("不应发生自动切换 PUT")
        with mock.patch.object(core.Core, "port_open",
                               staticmethod(lambda port, timeout=0.5: True)), \
                mock.patch.object(N, "clash_delay",
                                  side_effect=self._delay({"n1": 50})), \
                mock.patch.object(N, "_api", side_effect=api), \
                mock.patch.object(N, "set_manual") as sm, \
                mock.patch.object(N, "save_nodes", wraps=N.save_nodes) as sv:
            r = c.nodes_test(workers=1)
        self.assertIs(r["ok"], True, r)
        self.assertEqual(sv.call_count, 1)
        sm.assert_not_called()
        self.assertIs(r["auto_exit"]["changed"], False)
        self.assertEqual(r["auto_exit"]["status"], "unchanged")
        self.assertIs(r["runtime"]["switched"], False)
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "keep")

    def test_nodes_test_heal_api_failure_preserves_manual_tag(self):
        c = self.make()
        self._write_library([self._node("n1", last_ok=False, delay=None)],
                            {"manual_tag": "keep"})
        with mock.patch.object(core.Core, "port_open",
                               staticmethod(lambda port, timeout=0.5: True)), \
                mock.patch.object(N, "clash_delay",
                                  side_effect=self._delay({"n1": None})), \
                mock.patch.object(N, "_api", side_effect=RuntimeError("api down")), \
                mock.patch.object(N, "set_manual") as sm:
            r = c.nodes_test(workers=1)
        self.assertIs(r["ok"], True, r)
        sm.assert_not_called()
        self.assertIs(r["auto_exit"]["ok"], False)
        self.assertIs(r["auto_exit"]["changed"], False)
        self.assertIs(r["auto_exit"]["verified"], False)
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "keep")

    def test_nodes_test_save_failure_reports_runtime_and_persisted_state(self):
        c = self.make()
        self._write_library([self._node("n1", last_ok=False, delay=None),
                             self._node("n2", last_ok=False, delay=None)],
                            {"manual_tag": "oldtag"})
        before = self.nodes_json.read_bytes()
        state = {"cur": "n1"}
        def api(path, method="GET", body=None, timeout=3.0):
            if method == "GET":
                return {"now": state["cur"]}
            if method == "PUT":
                state["cur"] = body.get("name")
                return {}
            raise AssertionError(method)
        with mock.patch.object(core.Core, "port_open",
                               staticmethod(lambda port, timeout=0.5: True)), \
                mock.patch.object(N, "clash_delay",
                                  side_effect=self._delay({"n1": None, "n2": 80})), \
                mock.patch.object(N, "_api", side_effect=api), \
                mock.patch.object(N, "set_manual") as sm, \
                mock.patch.object(N, "save_nodes", side_effect=OSError("disk full")):
            r = c.nodes_test(workers=1)
        self.assertIs(r["ok"], False)
        self.assertEqual(r["status"], "partial_failure")
        self.assertIs(r["partial_failure"], True)
        self.assertIn("disk full", r.get("error", ""))
        self.assertIs(r["runtime"]["switched"], True)
        self.assertEqual(r["runtime"]["current"], "n2")
        self.assertEqual(r["runtime"]["target"], "n2")
        self.assertEqual(r["persisted"]["written"], False)
        self.assertEqual(r["persisted"]["manual_tag"], "oldtag")
        self.assertIn("disk full", r["persisted"]["error"])
        self.assertEqual(r["meta"].get("manual_tag"), "oldtag")
        self.assertIs(r["auto_exit"].get("manual_tag_updated"), False)
        self.assertIs(r["auto_exit"].get("manual_tag_update_failed"), True)
        self.assertEqual(state["cur"], "n2")
        sm.assert_not_called()
        self.assertEqual(self.nodes_json.read_bytes(), before)

    def test_heal_exit_put_timeout_but_target_effective_reports_changed(self):
        nodes = [self._node("old", last_ok=False, delay=100),
                 self._node("fast", last_ok=True, delay=120)]
        state = {"cur": "old"}
        calls = []
        def api(path, method="GET", body=None, timeout=3.0):
            calls.append(method)
            if method == "GET":
                return {"now": state["cur"]}
            state["cur"] = body.get("name")
            raise RuntimeError("timeout after apply")
        with mock.patch.object(N, "_api", side_effect=api), \
                mock.patch.object(N, "set_manual") as sm:
            r = N.heal_exit(nodes=nodes)
        self.assertIs(r["ok"], True, r)
        self.assertIs(r["changed"], True)
        self.assertIs(r["verified"], True)
        self.assertIs(r["restored"], False)
        self.assertEqual(r["status"], "changed")
        self.assertEqual(r["from"], "old")
        self.assertEqual(r["to"], "fast")
        self.assertEqual(r["current"], "fast")
        self.assertIs(r["current_known"], True)
        self.assertEqual(state["cur"], "fast")
        self.assertIn("timeout", r.get("put_error", ""))
        self.assertEqual(calls, ["GET", "PUT", "GET"])
        sm.assert_not_called()

    def test_heal_exit_put_exception_get_unreadable_is_partial_unknown(self):
        nodes = [self._node("old", last_ok=False, delay=100),
                 self._node("fast", last_ok=True, delay=120)]
        state = {"put_done": False}
        calls = []
        def api(path, method="GET", body=None, timeout=3.0):
            calls.append(method)
            if method == "GET":
                if state["put_done"]:
                    raise RuntimeError("runtime unreadable")
                return {"now": "old"}
            state["put_done"] = True
            raise RuntimeError("put timeout")
        with mock.patch.object(N, "_api", side_effect=api):
            r = N.heal_exit(nodes=nodes)
        self.assertIs(r["ok"], False)
        self.assertIs(r["changed"], False)
        self.assertIs(r["verified"], False)
        self.assertIs(r["restored"], False)
        self.assertIs(r["partial_failure"], True)
        self.assertEqual(r["status"], "partial_failure")
        self.assertIsNone(r["current"])
        self.assertIs(r["current_known"], False)
        self.assertEqual(r["state"], "unknown")
        self.assertEqual(r["from"], "old")
        self.assertEqual(r["to"], "fast")
        self.assertEqual(calls, ["GET", "PUT", "GET", "GET"])

    def test_heal_exit_put_ok_get_fails_retry_confirms_target(self):
        nodes = [self._node("old", last_ok=False, delay=100),
                 self._node("fast", last_ok=True, delay=120)]
        state = {"cur": "old", "put_done": False, "failed_once": False}
        calls = []
        def api(path, method="GET", body=None, timeout=3.0):
            calls.append(method)
            if method == "GET":
                if state["put_done"] and not state["failed_once"]:
                    state["failed_once"] = True
                    raise RuntimeError("transient readback")
                return {"now": state["cur"]}
            state["put_done"] = True
            state["cur"] = body.get("name")
            return {}
        with mock.patch.object(N, "_api", side_effect=api):
            r = N.heal_exit(nodes=nodes)
        self.assertIs(r["ok"], True, r)
        self.assertIs(r["changed"], True)
        self.assertIs(r["verified"], True)
        self.assertIs(r["restored"], False)
        self.assertEqual(r["status"], "changed")
        self.assertEqual(r["current"], "fast")
        self.assertIs(r["current_known"], True)
        self.assertEqual(calls, ["GET", "PUT", "GET", "GET"])

    def test_heal_exit_unexpected_readback_restore_fails_reports_final_current(self):
        nodes = [self._node("old", last_ok=False, delay=100),
                 self._node("fast", last_ok=True, delay=120)]
        state = {"cur": "old", "gets": 0, "puts": 0}
        def api(path, method="GET", body=None, timeout=3.0):
            if method == "GET":
                state["gets"] += 1
                if state["gets"] == 1:
                    return {"now": "old"}
                if state["gets"] == 2:
                    state["cur"] = "other"
                    return {"now": "other"}
                return {"now": state["cur"]}
            state["puts"] += 1
            if state["puts"] == 1:
                return {}
            raise RuntimeError("restore refused")
        with mock.patch.object(N, "_api", side_effect=api):
            r = N.heal_exit(nodes=nodes)
        self.assertIs(r["ok"], False)
        self.assertIs(r["changed"], False)
        self.assertIs(r["verified"], False)
        self.assertIs(r["restored"], False)
        self.assertIs(r["partial_failure"], True)
        self.assertEqual(r["status"], "partial_failure")
        self.assertEqual(r["actual"], "other")
        self.assertEqual(r["current"], "other")
        self.assertIs(r["current_known"], True)
        self.assertEqual(r["state"], "known")
        self.assertIn("restore refused", r.get("restore_error", ""))

    def test_heal_exit_restore_verification_get_fails_reports_unknown(self):
        nodes = [self._node("old", last_ok=False, delay=100),
                 self._node("fast", last_ok=True, delay=120)]
        state = {"cur": "old", "phase": "initial"}
        def api(path, method="GET", body=None, timeout=3.0):
            if method == "GET":
                if state["phase"] == "initial":
                    return {"now": "old"}
                raise RuntimeError("get dead")
            if state["phase"] == "initial":
                state["cur"] = body.get("name")
                state["phase"] = "afterput"
                return {}
            return {}
        with mock.patch.object(N, "_api", side_effect=api):
            r = N.heal_exit(nodes=nodes)
        self.assertIs(r["ok"], False)
        self.assertIs(r["changed"], False)
        self.assertIs(r["verified"], False)
        self.assertIs(r["restored"], False)
        self.assertIs(r["partial_failure"], True)
        self.assertEqual(r["status"], "partial_failure")
        self.assertIsNone(r["current"])
        self.assertIs(r["current_known"], False)
        self.assertEqual(r["state"], "unknown")
        self.assertIn("读回失败", r.get("error", ""))

    def test_nodes_test_put_timeout_target_effective_persists_manual_tag(self):
        c = self.make()
        self._write_library([self._node("n1", last_ok=False, delay=None),
                             self._node("n2", last_ok=False, delay=None)],
                            {"manual_tag": "oldtag"})
        state = {"cur": "n1"}
        def api(path, method="GET", body=None, timeout=3.0):
            if method == "GET":
                return {"now": state["cur"]}
            state["cur"] = body.get("name")
            raise RuntimeError("timeout after apply")
        with mock.patch.object(core.Core, "port_open",
                               staticmethod(lambda port, timeout=0.5: True)), \
                mock.patch.object(N, "clash_delay",
                                  side_effect=self._delay({"n1": None, "n2": 80})), \
                mock.patch.object(N, "_api", side_effect=api), \
                mock.patch.object(N, "save_nodes", wraps=N.save_nodes) as sv:
            r = c.nodes_test(workers=1)
        self.assertIs(r["ok"], True, r)
        self.assertEqual(sv.call_count, 1)
        self.assertIs(r["auto_exit"]["changed"], True)
        self.assertIs(r["auto_exit"]["verified"], True)
        self.assertEqual(r["auto_exit"]["current"], "n2")
        self.assertIs(r["auto_exit"]["manual_tag_updated"], True)
        self.assertEqual(r["runtime"]["current"], "n2")
        self.assertIs(r["runtime"]["switched"], True)
        self.assertEqual(r["persisted"]["manual_tag"], "n2")
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "n2")

    def test_nodes_test_restore_failure_runtime_current_matches_actual(self):
        c = self.make()
        self._write_library([self._node("n1", last_ok=False, delay=None),
                             self._node("n2", last_ok=False, delay=None)],
                            {"manual_tag": "keep"})
        state = {"cur": "n1", "gets": 0}
        def api(path, method="GET", body=None, timeout=3.0):
            if method == "GET":
                state["gets"] += 1
                if state["gets"] == 1:
                    return {"now": "n1"}
                if state["gets"] == 2:
                    state["cur"] = "other"
                    return {"now": "other"}
                return {"now": state["cur"]}
            if body.get("name") == "n1":
                raise RuntimeError("restore refused")
            return {}
        with mock.patch.object(core.Core, "port_open",
                               staticmethod(lambda port, timeout=0.5: True)), \
                mock.patch.object(N, "clash_delay",
                                  side_effect=self._delay({"n1": None, "n2": 80})), \
                mock.patch.object(N, "_api", side_effect=api), \
                mock.patch.object(N, "save_nodes", wraps=N.save_nodes):
            r = c.nodes_test(workers=1)
        self.assertIs(r["ok"], True, r)
        self.assertEqual(r["auto_exit"]["status"], "partial_failure")
        self.assertEqual(r["auto_exit"]["current"], "other")
        self.assertIs(r["auto_exit"]["current_known"], True)
        self.assertEqual(r["auto_exit"]["actual"], "other")
        self.assertEqual(r["runtime"]["current"], "other")
        self.assertIs(r["runtime"]["current_known"], True)
        self.assertEqual(r["runtime"]["state"], "known")
        self.assertIs(r["runtime"]["switched"], False)
        self.assertIs(r["runtime"]["restored"], False)
        self.assertIs(r["auto_exit"]["manual_tag_updated"], False)
        self.assertEqual(r["persisted"]["manual_tag"], "keep")
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "keep")

    def test_nodes_test_unknown_runtime_returns_null_not_from(self):
        c = self.make()
        self._write_library([self._node("n1", last_ok=False, delay=None),
                             self._node("n2", last_ok=False, delay=None)],
                            {"manual_tag": "keep"})
        state = {"put_done": False}
        def api(path, method="GET", body=None, timeout=3.0):
            if method == "GET":
                if state["put_done"]:
                    raise RuntimeError("runtime unreadable")
                return {"now": "n1"}
            state["put_done"] = True
            return {}
        with mock.patch.object(core.Core, "port_open",
                               staticmethod(lambda port, timeout=0.5: True)), \
                mock.patch.object(N, "clash_delay",
                                  side_effect=self._delay({"n1": None, "n2": 80})), \
                mock.patch.object(N, "_api", side_effect=api), \
                mock.patch.object(N, "save_nodes", wraps=N.save_nodes):
            r = c.nodes_test(workers=1)
        self.assertIs(r["ok"], True, r)
        self.assertEqual(r["auto_exit"]["status"], "partial_failure")
        self.assertIsNone(r["auto_exit"]["current"])
        self.assertIs(r["auto_exit"]["current_known"], False)
        self.assertEqual(r["auto_exit"]["state"], "unknown")
        self.assertIsNone(r["runtime"]["current"])
        self.assertIs(r["runtime"]["current_known"], False)
        self.assertEqual(r["runtime"]["state"], "unknown")
        self.assertIs(r["runtime"]["switched"], False)
        self.assertIs(r["runtime"]["restored"], False)
        self.assertEqual(r["runtime"]["before"], "n1")
        self.assertIs(r["auto_exit"]["manual_tag_updated"], False)
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("manual_tag"), "keep")
