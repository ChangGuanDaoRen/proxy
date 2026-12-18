"""运行可靠性回归：失败路径、回滚、出口健康、路由恢复、端点与规则映射。

这一批用例全部针对「出错时会发生什么」，不重复正常路径。
不启真进程、不碰真注册表；管理器用假探针与假 spawn。
"""
from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
ENGINE_EXE = str(ROOT / "kernels" / "singbox" / "sing-box.exe")

import adapters  # noqa: E402
import core  # noqa: E402
import rules  # noqa: E402
from tun import config_builder as cb  # noqa: E402
from tun import manager as manager_mod  # noqa: E402
from tun.manager import TunManager  # noqa: E402

_REAL_WAIT_PORT_OPEN = core.Core._wait_port_open


class Probe:
    def __init__(self, admin=True, wintun=True, listening=(17890,), adapter=False):
        self.admin = admin
        self.wintun = "/fake/wintun.dll" if wintun else ""
        self.listening = set(listening)
        self.adapter = adapter
        self.adapter_disabled = False
        self.adapter_desc = "sing-tun Tunnel"
        self.adapter_pnp = r"SWD\Wintun\{FAKE-ADAPTER}"
        self.routes = [{"gateway": "10.23.0.1", "interface": "10.23.2.143", "metric": 45}]
        self.routes_v6 = [{"gateway": "fe80::1", "interface": "WLAN", "metric": 256}]
        self.tun_routes = [{"prefix": "0.0.0.0/1", "next_hop": "172.19.0.2"}]
        self.disabled = []
        self.disable_fails = False

    def is_admin(self):
        return self.admin

    def wintun_dll(self, *dirs):
        return self.wintun

    def port_listening(self, port, host="127.0.0.1", timeout=0.4):
        return int(port) in self.listening

    def adapter_exists(self, name):
        return self.adapter

    def adapter_has_address(self, name, address):
        return self.adapter

    def adapter_details(self, name):
        if not self.adapter:
            return {"status": "absent", "name": name, "desc": "", "pnp": "",
                    "admin_status": "", "link_status": "", "detail": "fake absent"}
        dis = bool(getattr(self, "adapter_disabled", False))
        return {"status": "disabled" if dis else "enabled", "name": name,
                "desc": getattr(self, "adapter_desc", "sing-tun Tunnel"),
                "pnp": getattr(self, "adapter_pnp", r"SWD\Wintun\{FAKE-ADAPTER}"),
                "admin_status": "Down" if dis else "Up",
                "link_status": "Disabled" if dis else "Up",
                "detail": "fake disabled" if dis else "fake enabled"}

    def wait_adapter(self, name, want_up=True, address="", timeout=12.0):
        if want_up:
            up = self.adapter and not self.adapter_disabled
            return up, 0.1, ("up" if up else ("disabled" if self.adapter else ""))
        return not self.adapter, 0.1, ("exists" if self.adapter else "")

    def default_v4_routes(self):
        return list(self.routes)

    def default_routes(self, version=4):
        return list(self.routes) if version == 4 else list(self.routes_v6)

    def routes_on_interface(self, alias):
        return list(self.tun_routes) if self.adapter else []

    def active_adapter(self):
        return "WLAN"

    def dns_servers(self, name):
        return ["223.5.5.5"]

    def wintun_service_state(self):
        return {"status": "Running", "start_type": "Manual", "detail": "Running（Manual）"}

    def disable_adapter(self, name):
        self.disabled.append(name)
        if self.disable_fails:
            return False, "拒绝访问"
        if getattr(self, "disable_keeps_device", False):
            self.adapter_disabled = True
            self.adapter = True
        else:
            self.adapter = False
            self.adapter_disabled = False
        return True, "ok"


class FakeProc:
    def __init__(self, pid):
        self.pid = pid
        self._log_fp = None


def ctx(tun=None, outlet=None):
    rs = rules.build_rule_set({"use_builtin_rules": True}, outlet_procs=["sing-box.exe"])
    return {"tun": tun or {}, "rule_set": rs,
            "outlet": outlet or {"type": "socks", "host": "127.0.0.1", "port": 17890},
            "udp_capable": True, "warnings": [], "outlet_preset": "singbox",
            "outlet_label": "sing-box",
            "engine": {"exe": str(ENGINE_EXE), "work_dir": str(Path(ENGINE_EXE).parent)}}


class ManagerCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="tunrel-"))
        self.probe = Probe()
        self.spawned = []
        self.killed = set()

        def spawn(cmd, cwd):
            self.probe.adapter = True
            p = FakeProc(pid=5000 + len(self.spawned))
            self.spawned.append({"cmd": cmd, "cwd": cwd, "pid": p.pid})
            return p

        self.fake_engine = self.tmp / "sing-box.exe"
        self.fake_engine.write_bytes(b"stub")
        p_exe = mock.patch.object(sys.modules[__name__], "ENGINE_EXE", str(self.fake_engine))
        self.addCleanup(p_exe.stop)
        p_exe.start()
        self.m = TunManager(self.tmp, probe=self.probe, spawn=spawn)
        def fake_alive(pid):
            return bool(pid) and any(s["pid"] == pid for s in self.spawned) and int(pid) not in self.killed
        def fake_identity(pid):
            if not fake_alive(pid):
                return {"alive": False, "exe": None, "created": None}
            return {"alive": True, "exe": str(ENGINE_EXE),
                    "created": 133000000000000000 + int(pid)}
        for patcher in (
            mock.patch.object(manager_mod, "_proc_alive", side_effect=fake_alive),
            mock.patch.object(manager_mod, "_proc_identity", side_effect=fake_identity),
            mock.patch.object(manager_mod, "engine_version", return_value=("1.13.13", (1, 13, 13))),
            mock.patch.object(TunManager, "check_config", return_value=(True, "ok")),
            mock.patch.object(manager_mod.subprocess, "run",
                              side_effect=self._fake_run),
            mock.patch.object(manager_mod.time, "sleep", return_value=None),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _fake_run(self, cmd, **kw):
        try:
            if cmd and str(cmd[0]).lower().endswith("taskkill") and not getattr(self, "kill_fails", False):
                self.killed.add(int(cmd[cmd.index("/PID") + 1]))
        except Exception:
            pass
        return mock.Mock(returncode=0, stdout=b"", stderr=b"")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestStopFailures(ManagerCase):
    def test_kill_failure_keeps_state_degraded_and_skips_adapter_disable(self):
        self.m.start(ctx())
        self.kill_fails = True                       # taskkill 不起作用
        r = self.m.stop()
        self.assertFalse(r["ok"])
        self.assertTrue(any("未能终止" in p for p in r["problems"]), r["problems"])
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertEqual(self.probe.disabled, [])    # 进程还在就别去禁用它的网卡
        self.assertIsNotNone(self.m.st["pid"])       # 保留 pid 供下次再杀

    def test_kill_exception_is_reported(self):
        self.m.start(ctx())
        with mock.patch.object(manager_mod.subprocess, "run", side_effect=OSError("denied")):
            r = self.m.stop()
        self.assertFalse(r["ok"])
        self.assertEqual(self.m.st["state"], "degraded")

    def test_adapter_gone_but_process_alive_still_fails(self):
        self.m.start(ctx())
        self.kill_fails = True
        self.probe.adapter = False                   # 网卡没了，但进程还活着
        r = self.m.stop()
        self.assertFalse(r["ok"])
        self.assertTrue(any("未能终止" in p for p in r["problems"]))

    def test_leftover_tun_routes_block_success(self):
        self.m.start(ctx())
        self.probe.adapter = True                    # 进程退出、网卡还在 → 路由也还在
        self.probe.disable_fails = True
        self.probe.tun_routes = [{"prefix": "0.0.0.0/1", "next_hop": "172.19.0.2"}]
        r = self.m.stop()
        self.assertFalse(r["ok"])
        self.assertTrue(any("路由仍残留" in p or "网卡" in p for p in r["problems"]), r["problems"])

    def test_external_default_route_change_is_not_residual(self):
        self.m.start(ctx())
        self.probe.adapter = False
        self.probe.routes = [{"gateway": "10.26.0.1", "interface": "10.26.165.100", "metric": 55}]
        r = self.m.stop()
        self.assertTrue(r["ok"], r.get("problems"))

    def test_default_route_tun_residue_is_detected(self):
        self.m.start(ctx())
        self.probe.adapter = False
        self.probe.routes = [{"gateway": "172.19.0.2", "interface": "172.19.0.1", "metric": 0}]
        r = self.m.stop()
        self.assertFalse(r["ok"])
        self.assertTrue(any("IPv4 默认路由" in p for p in r["problems"]))

    def test_default_route_v6_tun_residue_is_detected(self):
        self.m.start(ctx())
        self.probe.adapter = False
        self.probe.routes_v6 = [{"gateway": "fe80::2", "interface": "proxy-tun", "metric": 256}]
        r = self.m.stop()
        self.assertFalse(r["ok"])
        self.assertTrue(any("IPv6 默认路由" in p for p in r["problems"]))

    def test_unreadable_routes_is_not_success(self):
        # 网卡还在（引擎没退干净）却读不到它的路由表 → 不能当成功
        self.m.start(ctx())
        self.kill_fails = False
        self.probe.adapter = True
        self.probe.disable_fails = True      # 网卡禁不掉 → 网卡留在原地
        with mock.patch.object(Probe, "routes_on_interface", return_value=None):
            r = self.m.stop()
        self.assertFalse(r["ok"])
        self.assertTrue(any("无法确认" in p for p in r["problems"]), r["problems"])

    def test_adapter_gone_skips_its_route_table(self):
        # 网卡已经消失：Windows 会随接口删路由，-InterfaceAlias 报错不算「读不到」
        self.m.start(ctx())
        self.probe.adapter = False
        with mock.patch.object(Probe, "routes_on_interface",
                               side_effect=AssertionError("网卡没了就不该再查它")):
            r = self.m.stop()
        self.assertTrue(r["ok"], r.get("problems"))


class CoreHarness(unittest.TestCase):
    def _arm_dead_track(self, c, host="127.0.0.1", port=8080, seconds_ago=5.0):
        """把防抖状态推成「已持续无监听 seconds_ago 秒、已确认 1 次」。

        下一次诊断就真实达到 PROXY_DEAD_CONFIRM_SECONDS 门槛；不 sleep、不改生产阈值。
        """
        now = time.time()
        c._proxy_dead_track = {"key": f"{host}:{port}", "first_at": now - seconds_ago,
                               "count": 1, "last_at": now - 1.0}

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
            {"id": "xray", "label": "Xray", "exe": "kernels\\xray\\xray.exe",
             "args_template": "-c {config}", "port": 17890,
             "config_path": "kernels\\xray\\config.json", "work_dir": "kernels\\xray",
             "port_path": "", "protocol": "http", "prepare_commands": []},
        ],
        "sources": [], "templates": [], "update": {"min_size": 64, "max_size": 2097152},
    }

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="tunrelcore-"))
        self.saved = {n: getattr(core, n) for n in
                      ("RUNTIME", "ACTIVE", "RUN", "STAGING", "SNAPSHOTS",
                       "STATE_PATH", "LOG_PATH", "KERNEL_LOG", "CONFIG_PATH")}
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
        self.fake_engine = self.tmp / "sing-box.exe"
        self.fake_engine.write_bytes(b"stub")
        cfg = json.loads(json.dumps(self.MINIMAL))
        for k in cfg.get("kernels") or []:
            k["exe"] = str(self.fake_engine)
            k["work_dir"] = str(self.tmp)
        cfg["tun"] = {"exe": str(self.fake_engine), "work_dir": str(self.tmp)}
        core.CONFIG_PATH.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
        self.probe = Probe()
        self._real_start = core.Core.start        # 打桩前抓住真实实现
        self._real_stop = core.Core.stop          # 打桩前抓住真实实现
        self.hkcu_writes = []                     # 记录「本会写到注册表」的值，绝不真写
        self.reg = {"enable": 0, "server": "", "autoconfig": "",
                    "has_enable": True, "has_server": False, "has_autoconfig": False}

        def _fake_read():
            return dict(self.reg)

        def _fake_write_legacy(en, sv, ac=None):
            self.hkcu_writes.append((en, sv, ac))
            self.reg = {"enable": int(en), "server": str(sv), "autoconfig": str(ac or ""),
                        "has_enable": True, "has_server": True,
                        "has_autoconfig": bool(ac)}

        def _fake_write_exact(f):
            self.hkcu_writes.append(dict(f or {}))
            nf = dict(f or {})
            for k in ("enable", "server", "autoconfig"):
                if ("has_" + k) not in nf:
                    nf["has_" + k] = bool(nf.get(k)) if k == "autoconfig" else True
            self.reg = nf

        for patcher in (
            mock.patch.object(core.Core, "_read_proxy_fields", staticmethod(_fake_read)),
            mock.patch.object(core.Core, "_write_proxy", staticmethod(_fake_write_legacy)),
            mock.patch.object(core.Core, "_write_proxy_fields_exact", staticmethod(_fake_write_exact)),
            mock.patch.object(core.Core, "start", return_value={"ok": True, "pid": 999, "port": 17890}),
            mock.patch.object(core.Core, "stop", return_value={"ok": True}),
            mock.patch.object(core.Core, "stop_kernel_only", return_value={"ok": True}),
            mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: True)),
            mock.patch.object(core.Core, "_wait_port_open", staticmethod(lambda port, timeout=12.0: True)),
            mock.patch.object(core.Core, "_probe_endpoint", return_value="socks"),
            mock.patch.object(manager_mod, "engine_version",
                              return_value=("1.13.13", (1, 13, 13))),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self):
        for n, v in self.saved.items():
            setattr(core, n, v)
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def make(self):
        c = core.Core()
        if c.tun is not None:
            c.tun.probe = self.probe
        return c


class TestStartRollback(CoreHarness):
    def test_static_preflight_failure_changes_nothing(self):
        c = self.make()
        c.tun.probe = Probe(admin=False)
        before = core.CONFIG_PATH.read_text(encoding="utf-8")
        with mock.patch.object(core.Core, "start") as start_mock:
            ctxd = c.tun_ctx(ensure_kernel=True)
        self.assertFalse(ctxd.get("ok"))
        self.assertEqual(ctxd.get("phase"), "preflight")
        self.assertFalse(start_mock.called)                      # 没起内核
        self.assertFalse(c.st.get("system_proxy_modified"))      # 没动系统代理
        self.assertEqual(core.CONFIG_PATH.read_text(encoding="utf-8"), before)

    def test_outlet_phase_failure_rolls_back_started_kernel(self):
        c = self.make()
        c.tun.probe = Probe(listening=())                        # 端口始终不通
        with mock.patch.object(core.Core, "port_open",
                               staticmethod(lambda port, timeout=0.5: False)), \
                mock.patch.object(core.Core, "_resolve_outlet_endpoint",
                                  return_value=(None, "端口没通，候选也没一个能握手")), \
                mock.patch.object(core.Core, "stop_kernel_only") as stop_only:
            ctxd = c.tun_ctx(ensure_kernel=True)
        self.assertFalse(ctxd.get("ok"))
        self.assertEqual(ctxd.get("phase"), "outlet")
        self.assertTrue(stop_only.called)                        # 自己起的自己收
        self.assertTrue(any("已停掉" in x for x in ctxd.get("rolled_back") or []))

    def test_proxy_restore_is_undone_when_engine_fails(self):
        c = self.make()
        c.st["system_proxy_modified"] = True
        c.st["proxy_original"] = {"enable": 1, "server": "127.0.0.1:8080", "autoconfig": ""}
        c._save_state()
        c.tun = mock.Mock()
        c.tun.preflight_static.return_value = {"ok": True, "checks": [], "failed": []}
        c.tun.st = {"state": "off"}
        with mock.patch.object(core.Core, "port_open",
                               staticmethod(lambda port, timeout=0.5: False)), \
                mock.patch.object(core.Core, "_resolve_outlet_endpoint",
                                  return_value=({"type": "socks", "host": "127.0.0.1", "port": 17890}, "")):
            ctxd = c.tun_ctx(ensure_kernel=True)
        self.assertTrue(ctxd.get("ok"), ctxd.get("error"))
        self.assertFalse(c.st.get("system_proxy_modified"))       # 进 TUN 前已还原
        c._tun_rollback(ctxd["_rollback"], "模拟引擎启动失败")
        self.assertTrue(c.st.get("system_proxy_modified"))        # 回滚后恢复原状
        self.assertEqual(c.st["proxy_original"]["server"], "127.0.0.1:8080")

    def test_rollback_case_never_touches_real_registry(self):
        import winreg
        def read():
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as k:
                en = winreg.QueryValueEx(k, "ProxyEnable")[0]
                try:
                    sv = winreg.QueryValueEx(k, "ProxyServer")[0]
                except FileNotFoundError:
                    sv = ""
                return int(en or 0), str(sv or "")
        before = read()
        c = self.make()
        c.st["system_proxy_modified"] = True
        c.st["proxy_original"] = {"enable": 1, "server": "127.0.0.1:8080", "autoconfig": ""}
        c._save_state()
        c.tun = mock.Mock()
        c.tun.preflight_static.return_value = {"ok": True, "checks": [], "failed": []}
        c.tun.st = {"state": "off"}
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)), \
                mock.patch.object(core.Core, "_resolve_outlet_endpoint",
                                  return_value=({"type": "socks", "host": "127.0.0.1", "port": 17890}, "")):
            ctxd = c.tun_ctx(ensure_kernel=True)
        c._tun_rollback(ctxd["_rollback"], "模拟失败")
        self.assertEqual(read(), before, "测试写到了真实 HKCU 系统代理")
        self.assertTrue(any(w[1] == "127.0.0.1:8080" for w in self.hkcu_writes),
                        "该用例应该只写进打桩记录")

    def test_failure_before_proxy_touch_does_not_restore_it(self):
        c = self.make()
        c.st["system_proxy_modified"] = True
        c._save_state()
        c.tun.probe = Probe(listening=())
        with mock.patch.object(core.Core, "_resolve_outlet_endpoint",
                               return_value=(None, "端口没通，候选也没一个能握手")):
            c.tun_ctx(ensure_kernel=True)
        self.assertTrue(c.st.get("system_proxy_modified"))        # 失败发生在还原之前，原值不动


class TestPreflightWhileRunning(CoreHarness):
    def test_api_port_and_adapter_occupied_by_own_engine_pass(self):
        m = TunManager(self.tmp, probe=self.probe)
        m.st = {"state": "running", "pid": 4242, "interface_name": "proxy-tun"}
        self.probe.listening = {9091}
        self.probe.adapter = True
        with mock.patch.object(manager_mod, "_proc_identity",
                               side_effect=lambda pid: {"status": "running" if int(pid) == 4242 else "exited",
                                                        "alive": int(pid) == 4242,
                                                        "exe": "sing-box.exe",
                                                        "created": 123 if int(pid) == 4242 else None,
                                                        "winerror": 0, "error": ""}):
            r = m.preflight_static({
                "tun": {"api_port": 9091, "interface_name": "proxy-tun", "address": "172.19.0.1/30"},
                "engine": {"exe": "", "work_dir": ""},
                "outlet": {"port": 17890}})
        checks = {c["key"]: c for c in r["checks"]}
        self.assertTrue(checks["api_port"]["ok"], checks["api_port"]["detail"])
        self.assertIn("运行中", checks["api_port"]["detail"])
        self.assertTrue(checks["adapter_clean"]["ok"], checks["adapter_clean"]["detail"])
        self.assertIn("运行中", checks["adapter_clean"]["detail"])


class TestBadProxyHeal(CoreHarness):
    def _fake_proxy(self, c, fields, listening=False, writes=None):
        """给 Core 装一份内存版 HKCU 代理三键（绝不碰真实注册表）。"""
        store = {"fields": dict(fields)}
        if writes is None:
            writes = []
        def read():
            return dict(store["fields"])
        def write_exact(f):
            writes.append(dict(f or {}))
            store["fields"] = dict(f or {})
        c._read_proxy_fields = read
        c._write_proxy_fields_exact = write_exact
        c._write_proxy = lambda en, sv, ac=None: writes.append((en, sv, ac))
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: bool(listening))):
            pass
        return store, writes

    def _fields(self, en=1, sv="127.0.0.1:8080", ac="", has_server=True, has_ac=False):
        return {"enable": en, "server": sv, "autoconfig": ac,
                "has_enable": True, "has_server": has_server, "has_autoconfig": has_ac}

    def test_dead_local_proxy_diagnostic_only_never_writes(self):
        c = self.make()
        store, writes = self._fake_proxy(c, self._fields())
        self._arm_dead_track(c)
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)):
            c.proxy_diagnostic()
            st = c.state()
            st2 = c.state()
        self.assertEqual(writes, [], "状态读取不得写注册表")
        self.assertEqual(store["fields"]["server"], "127.0.0.1:8080")
        d = st["proxy_diag"]
        self.assertEqual(d["current"]["server"], "127.0.0.1:8080")
        self.assertEqual(d["port"], 8080)
        self.assertFalse(d["listening"])
        self.assertEqual(d["conclusion"], "unreachable")
        self.assertTrue(d["checked_at"])
        self.assertTrue(d["suggested_action"])
        self.assertEqual(st2["proxy_diag"]["current"]["server"], "127.0.0.1:8080")

    def test_live_local_proxy_is_left_alone(self):
        c = self.make()
        store, writes = self._fake_proxy(c, self._fields())
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: True)):
            d = c.proxy_diagnostic()
            r = c.disable_dead_local_proxy(True, dict(store["fields"]))
        self.assertEqual(d["conclusion"], "ok")
        self.assertFalse(d["can_disable"])
        self.assertFalse(r["ok"])
        self.assertEqual(writes, [])

    def test_remote_proxy_and_pac_are_never_touched(self):
        c = self.make()
        cases = (
            ("remote", self._fields(sv="10.0.0.1:8080"), "remote_or_other"),
            ("pac", self._fields(ac="http://192.168.1.5/proxy.pac", has_ac=True), "pac"),
            ("off", self._fields(en=0), "disabled"),
        )
        for name, fields, want in cases:
            store, writes = self._fake_proxy(c, fields)
            self._arm_dead_track(c)
            with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)):
                d = c.proxy_diagnostic()
                r = c.disable_dead_local_proxy(True, dict(store["fields"]))
            self.assertEqual(d["conclusion"], want, name)
            self.assertFalse(d["can_disable"], name)
            self.assertFalse(r["ok"], name)
            self.assertEqual(writes, [], name)
        store, writes = self._fake_proxy(c, self._fields())
        c.st["system_proxy_modified"] = True
        self._arm_dead_track(c)
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)):
            d = c.proxy_diagnostic()
            r = c.disable_dead_local_proxy(True, dict(store["fields"]))
        self.assertEqual(d["conclusion"], "managed_by_panel")
        self.assertFalse(r["ok"])
        self.assertEqual(writes, [])

    def test_transient_unreachable_needs_confirmation_window(self):
        c = self.make()
        store, writes = self._fake_proxy(c, self._fields())
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)):
            d1 = c.proxy_diagnostic()
            self.assertEqual(d1["conclusion"], "unverified")
            self.assertFalse(d1["can_disable"])
            # 让「第一次发现无监听」发生在 5 秒前，模拟真实复检窗口已经过去
            c._proxy_dead_track["first_at"] = time.time() - 5.0
            d2 = c.proxy_diagnostic()
            self.assertEqual(d2["conclusion"], "unreachable")
            self.assertTrue(d2["can_disable"])
        self.assertEqual(writes, [])

    def test_disable_requires_confirm_and_preserves_original(self):
        c = self.make()
        f = self._fields(sv="127.0.0.1:8080", has_server=True)
        store, writes = self._fake_proxy(c, f)
        self._arm_dead_track(c)
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)):
            r0 = c.disable_dead_local_proxy(False)
            self.assertFalse(r0["ok"])
            self.assertEqual(writes, [])
            r = c.disable_dead_local_proxy(True, dict(store["fields"]))
        self.assertTrue(r["ok"], r.get("error"))
        self.assertFalse(store["fields"]["enable"])
        self.assertEqual(store["fields"]["server"], "127.0.0.1:8080")       # 不再丢失 ProxyServer
        self.assertFalse(store["fields"]["has_autoconfig"])
        self.assertEqual(c.st["proxy_repair"]["original"]["server"], "127.0.0.1:8080")
        # 恢复：逐字段还原原始值（包括原始存在性）
        rr = c.restore_repaired_proxy()
        self.assertTrue(rr["ok"], rr.get("error"))
        self.assertEqual(store["fields"]["enable"], 1)
        self.assertEqual(store["fields"]["server"], "127.0.0.1:8080")
        self.assertFalse(store["fields"]["has_autoconfig"])
        self.assertIsNone(c.st.get("proxy_repair"))

    def test_restore_exact_when_original_field_absent(self):
        c = self.make()
        store, writes = self._fake_proxy(c, self._fields())
        c.st["proxy_repair"] = {
            "at": "2026-12-14 18:00:00",
            "original": {"enable": 1, "server": "", "autoconfig": "",
                         "has_enable": True, "has_server": False, "has_autoconfig": False},
            "state": "applied",
        }
        rr = c.restore_repaired_proxy()
        self.assertTrue(rr["ok"], rr.get("error"))
        self.assertFalse(store["fields"]["has_server"])
        self.assertEqual(store["fields"]["enable"], 1)

    def test_disable_write_failure_is_reported_and_no_lie(self):
        c = self.make()
        store, writes = self._fake_proxy(c, self._fields())
        def boom(f):
            raise OSError("拒绝访问")
        c._write_proxy_fields_exact = boom
        self._arm_dead_track(c)
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)):
            r = c.disable_dead_local_proxy(True, dict(store["fields"]))
        self.assertFalse(r["ok"])
        self.assertIn("写入系统代理失败", r["error"])
        self.assertIsNone(c.st.get("proxy_repair"))
        self.assertEqual(store["fields"]["enable"], 1)

    def test_restore_failure_keeps_record_for_retry(self):
        c = self.make()
        store, writes = self._fake_proxy(c, self._fields())
        self._arm_dead_track(c)
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)):
            self.assertTrue(c.disable_dead_local_proxy(True, dict(store["fields"]))["ok"])
        orig_write = c._write_proxy_fields_exact
        c._write_proxy_fields_exact = lambda f: (_ for _ in ()).throw(OSError("写入失败"))
        rr = c.restore_repaired_proxy()
        self.assertFalse(rr["ok"])
        self.assertIsNotNone(c.st.get("proxy_repair"))
        c._write_proxy_fields_exact = orig_write
        rr2 = c.restore_repaired_proxy()
        self.assertTrue(rr2["ok"], rr2.get("error"))
        self.assertIsNone(c.st.get("proxy_repair"))


class TestStopGuard(CoreHarness):
    def test_core_stop_aborts_when_tun_cannot_close(self):
        c = self.make()
        c.tun = mock.Mock()
        c.tun.st = {"state": "running", "pid": 4242}
        c.tun.stop.return_value = {"ok": False, "problems": ["引擎进程未能终止"]}
        with mock.patch.object(core.Core, "_kill_owned") as kill:
            r = self._real_stop(c)
        self.assertFalse(r["ok"])
        self.assertFalse(kill.called)                             # 出口内核不能被关
        self.assertIn("未能终止", r["error"])

    def test_set_active_objects_cancel_tun_failure_keeps_selection(self):
        c = self.make()
        c.config["proxy"]["active_objects"] = ["tun"]
        c.tun = mock.Mock()
        c.tun.st = {"state": "running"}
        c.tun.stop.return_value = {"ok": False, "problems": ["网卡残留"]}
        r = c.set_active_objects([])
        self.assertFalse(r["ok"])
        self.assertEqual(c.config["proxy"]["active_objects"], ["tun"])

    def test_tun_flag_syncs_only_on_success(self):
        c = self.make()
        c.config["tun"]["enabled"] = True
        c.tun = mock.Mock()
        c.tun.stop.return_value = {"ok": True}
        c.tun_stop("测试")
        self.assertFalse(c.config["tun"]["enabled"])
        c.config["tun"]["enabled"] = True
        c.tun.stop.return_value = {"ok": False, "problems": ["杀不掉"]}
        c.tun_stop("测试")
        self.assertTrue(c.config["tun"]["enabled"])                # 没关掉就别谎报

    def test_closing_tun_drops_it_from_the_selection(self):
        c = self.make()
        c.config["proxy"]["active_objects"] = ["tun"]
        c.config["proxy"]["scope"] = "tun"
        c.tun = mock.Mock()
        c.tun.stop.return_value = {"ok": True}
        c.tun_stop("测试")
        self.assertFalse(c.config["tun"]["enabled"])
        self.assertEqual(c.config["proxy"]["active_objects"], [])
        self.assertEqual(c.config["proxy"]["scope"], "none")

    def test_outlet_dead_marks_degraded_and_triggers_stop(self):
        c = self.make()
        c.tun = mock.Mock()
        c.tun.status.return_value = {"state": "running", "pid": 4242,
                                     "outlet": {"type": "socks", "port": 17890},
                                     "warnings": []}
        c.tun.st = {"state": "running", "pid": 4242}
        c.st["kernel_pid"] = None                                  # 出口内核已死
        c._adapter = lambda *a, **k: None
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)), \
                mock.patch.object(core.Core, "tun_stop", return_value={"ok": True}) as ts, \
                mock.patch.object(core.Core, "tun_rule_set", return_value={"rules": [], "warnings": []}):
            st = c.tun_status(force=True)
            # 读取状态只报 degraded，不自己关 TUN
            import time as _t
            _t.sleep(0.2)
            self.assertFalse(ts.called, "tun_status 只读，不应自己触发 tun_stop")
            c.tun_outlet_guard()
            _t.sleep(0.2)
        self.assertEqual(st["state"], "degraded")
        self.assertFalse(st["outlet_health"]["kernel_alive"])
        self.assertTrue(ts.called)                                 # 看门狗触发 → 关 TUN


    def test_outlet_guard_treats_reused_kernel_pid_as_dead(self):
        c = self.make()
        c.tun = mock.Mock()
        c.tun.status.return_value = {"state": "running", "pid": 4242,
                                     "outlet": {"type": "socks", "port": 17890},
                                     "warnings": []}
        c.tun.st = {"state": "running", "pid": 4242}
        c.st.update({"kernel_pid": 4321, "kernel_exe": r"C:\fake\sing-box.exe",
                     "kernel_created": 111, "kernel_preset": "singbox"})
        ident = {"status": "running", "alive": True,
                 "exe": r"C:\Windows\System32\notepad.exe", "created": 111,
                 "winerror": 0, "error": ""}
        c._adapter = lambda *a, **k: None
        with mock.patch.object(core, "proc_identity", return_value=ident), \
                mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)), \
                mock.patch.object(core.Core, "tun_stop", return_value={"ok": True}) as ts, \
                mock.patch.object(core.Core, "tun_rule_set", return_value={"rules": [], "warnings": []}):
            st = c.tun_status(force=True)
            self.assertFalse(st["outlet_health"]["kernel_alive"])
            self.assertEqual(st["state"], "degraded")
            c.tun_outlet_guard()
            import time as _t
            _t.sleep(0.2)
        self.assertTrue(ts.called)


class TestCoreStopTransactions(CoreHarness):
    """Core.stop 事务：任何关键步骤失败都不能继续破坏后续依赖，也不能谎报已停止。"""

    KEXE = r"C:\fake\sing-box.exe"

    @staticmethod
    def _ident(exe="", status="exited", created=None, error=""):
        return {"status": status, "alive": status == "running", "exe": exe,
                "created": created, "winerror": 0, "error": error}

    def _prep(self, c, browsers=None):
        c.st.update({"kernel_pid": 4321, "kernel_exe": self.KEXE, "kernel_created": 111,
                     "kernel_preset": "singbox", "protocol": "mixed",
                     "run_copy": str(core.RUN / "run-keep.json"),
                     "browser_pids": browsers or [], "clean_exit": False,
                     "system_proxy_modified": False})
        (core.RUN / "run-keep.json").write_text("{}", encoding="utf-8")
        c._save_state()

    def test_proxy_restore_failure_aborts_before_kernel_kill(self):
        c = self.make()
        self._prep(c)
        c.st["system_proxy_modified"] = True
        c.st["proxy_original"] = {"enable": 0, "server": "", "autoconfig": "",
                                  "has_enable": True, "has_server": False, "has_autoconfig": False}
        c._save_state()
        c._write_proxy_fields_exact = lambda f: (_ for _ in ()).throw(OSError("拒绝访问"))
        calls = []
        with mock.patch.object(core, "proc_identity",
                               return_value=self._ident(self.KEXE, "running", 111)), \
                mock.patch.object(core.subprocess, "run", side_effect=lambda *a, **k: calls.append(a)):
            r = self._real_stop(c)
        self.assertFalse(r["ok"])
        self.assertEqual(r["stage"], "proxy")
        self.assertIn("系统代理还原失败", r["error"])
        self.assertEqual(calls, [], "系统代理仍指向本机端口时不得关闭内核")
        self.assertTrue(c.st.get("system_proxy_modified"))
        self.assertEqual(c.st.get("kernel_pid"), 4321)
        self.assertEqual(c.st.get("kernel_exe"), self.KEXE)
        self.assertFalse(c.st.get("clean_exit"))
        self.assertTrue((core.RUN / "run-keep.json").exists(), "内核还在，不能删它的运行副本")

    def test_browser_kill_failure_aborts_before_kernel_kill(self):
        c = self.make()
        b = {"pid": 5555, "obj_id": "A", "name": "浏览器A", "exe": r"C:\fake\chrome.exe",
             "created": 222}
        self._prep(c, [b])
        calls = []

        def proc_identity(pid):
            if int(pid) == 5555:
                return self._ident(r"C:\fake\chrome.exe", "running", 222)
            if int(pid) == 4321:
                return self._ident(self.KEXE, "running", 111)
            return self._ident()

        def fake_run(cmd, **kw):
            calls.append(list(cmd))
            return mock.Mock(returncode=1, stdout=b"", stderr=b"denied")

        with mock.patch.object(core, "proc_identity", side_effect=proc_identity), \
                mock.patch.object(core.subprocess, "run", side_effect=fake_run), \
                mock.patch.object(core.time, "sleep", return_value=None):
            r = self._real_stop(c)
        self.assertFalse(r["ok"])
        self.assertEqual(r["stage"], "browser")
        self.assertIn("浏览器", r["error"])
        self.assertTrue(any("5555" in c for c in calls))
        self.assertFalse(any("4321" in c for c in calls), "浏览器停不掉时不能先停内核")
        self.assertEqual(c.st.get("kernel_pid"), 4321)
        self.assertEqual([x.get("pid") for x in c.st.get("browser_pids") or []], [5555])
        self.assertFalse(c.st.get("clean_exit"))
        self.assertTrue((core.RUN / "run-keep.json").exists())

    def test_kernel_still_alive_after_taskkill_keeps_record_and_copy(self):
        c = self.make()
        self._prep(c)
        with mock.patch.object(core, "proc_identity",
                               return_value=self._ident(self.KEXE, "running", 111)), \
                mock.patch.object(core.subprocess, "run",
                                  return_value=mock.Mock(returncode=0, stdout=b"", stderr=b"")), \
                mock.patch.object(core.time, "sleep", return_value=None):
            r = self._real_stop(c)
        self.assertFalse(r["ok"])
        self.assertEqual(r["stage"], "kernel")
        self.assertIn("未能终止", r["error"])
        self.assertEqual(c.st.get("kernel_pid"), 4321)
        self.assertEqual(c.st.get("kernel_exe"), self.KEXE)
        self.assertFalse(c.st.get("clean_exit"))
        self.assertTrue((core.RUN / "run-keep.json").exists(), "内核仍运行时不得删配置副本")
        self.assertEqual(c.st.get("run_copy"), str(core.RUN / "run-keep.json"))

    def test_kernel_taskkill_nonzero_reported(self):
        c = self.make()
        self._prep(c)
        with mock.patch.object(core, "proc_identity",
                               return_value=self._ident(self.KEXE, "running", 111)), \
                mock.patch.object(core.subprocess, "run",
                                  return_value=mock.Mock(returncode=5, stdout=b"", stderr=b"denied")), \
                mock.patch.object(core.time, "sleep", return_value=None):
            r = self._real_stop(c)
        self.assertFalse(r["ok"])
        self.assertEqual(r["stage"], "kernel")
        self.assertIn("taskkill", r["error"])
        self.assertEqual(c.st.get("kernel_pid"), 4321)
        self.assertFalse(c.st.get("clean_exit"))

    def test_kernel_exe_mismatch_never_taskkills(self):
        c = self.make()
        self._prep(c)
        calls = []
        with mock.patch.object(core, "proc_identity",
                               return_value=self._ident(r"C:\Windows\System32\notepad.exe",
                                                        "running", 999)), \
                mock.patch.object(core.subprocess, "run", side_effect=lambda *a, **k: calls.append(a)):
            r = self._real_stop(c)
        self.assertFalse(r["ok"])
        self.assertEqual(calls, [], "PID 已属于其他程序时绝不 taskkill")
        self.assertEqual(c.st.get("kernel_pid"), 4321)
        self.assertFalse(c.st.get("clean_exit"))

    def test_kernel_taskkill_exception_reported(self):
        c = self.make()
        self._prep(c)
        with mock.patch.object(core, "proc_identity",
                               return_value=self._ident(self.KEXE, "running", 111)), \
                mock.patch.object(core.subprocess, "run", side_effect=OSError("boom")), \
                mock.patch.object(core.time, "sleep", return_value=None):
            r = self._real_stop(c)
        self.assertFalse(r["ok"])
        self.assertEqual(r["stage"], "kernel")
        self.assertEqual(c.st.get("kernel_pid"), 4321)
        self.assertFalse(c.st.get("clean_exit"))

    def test_stop_success_closes_log_handle_and_failure_keeps_it(self):
        class Handle:
            closed = False
            def close(self):
                self.closed = True
        c = self.make()
        self._prep(c)
        h = Handle()
        c._log_handle = h
        with mock.patch.object(core, "proc_identity",
                               return_value=self._ident(self.KEXE, "running", 111)), \
                mock.patch.object(core.subprocess, "run",
                                  return_value=mock.Mock(returncode=0, stdout=b"", stderr=b"")), \
                mock.patch.object(core.time, "sleep", return_value=None):
            r = self._real_stop(c)
        self.assertFalse(r["ok"])
        self.assertFalse(h.closed, "内核仍未确认退出时不能提前关闭它的日志句柄")

        c2 = self.make()
        self._prep(c2)
        h2 = Handle()
        c2._log_handle = h2
        alive = {"kernel": True}
        def ident(pid):
            return self._ident(self.KEXE, "running" if alive["kernel"] else "exited", 111)
        def fake_run(cmd, **kw):
            alive["kernel"] = False
            return mock.Mock(returncode=0, stdout=b"", stderr=b"")
        with mock.patch.object(core, "proc_identity", side_effect=ident), \
                mock.patch.object(core.subprocess, "run", side_effect=fake_run):
            r2 = self._real_stop(c2)
        self.assertTrue(r2["ok"], r2.get("error"))
        self.assertTrue(h2.closed, "内核正常停止后必须关闭日志句柄")

    def test_start_popen_failure_and_immediate_exit_close_log_handle(self):
        import builtins
        real_open = builtins.open
        handles = []

        def tracking_open(file, mode="r", *a, **kw):
            h = real_open(file, mode, *a, **kw)
            if str(file) == str(core.KERNEL_LOG):
                handles.append(h)
            return h

        c = self.make()
        c._make_port_copy = lambda preset, port: (str(core.RUN / "run-log.json"), [], "")
        (core.RUN / "run-log.json").write_text("{}", encoding="utf-8")
        with mock.patch.object(builtins, "open", side_effect=tracking_open), \
                mock.patch.object(core.Core, "port_open", staticmethod(lambda *a, **k: False)), \
                mock.patch.object(core.subprocess, "Popen", side_effect=OSError("boom")):
            r = self._real_start(c, "singbox", apply_scope=False)
        self.assertFalse(r["ok"])
        self.assertTrue(handles and handles[-1].closed, "Popen 失败必须关闭日志句柄")
        self.assertIsNone(c._log_handle)

        handles.clear()
        class _P:
            pid = 8802
        with mock.patch.object(builtins, "open", side_effect=tracking_open), \
                mock.patch.object(core.Core, "port_open", staticmethod(lambda *a, **k: False)), \
                mock.patch.object(core.subprocess, "Popen", return_value=_P()), \
                mock.patch.object(core, "proc_identity",
                                  return_value=self._ident("", "exited", None)), \
                mock.patch.object(core, "_job_assign", return_value=False):
            r2 = self._real_start(c, "singbox", apply_scope=False)
        self.assertFalse(r2["ok"])
        self.assertIn("立即退出", r2.get("error", ""))
        self.assertTrue(handles and handles[-1].closed, "进程启动后立即退出必须关闭日志句柄")
        self.assertIsNone(c._log_handle)

    def test_stop_success_clears_records_and_deletes_copy(self):
        c = self.make()
        self._prep(c)
        alive = {"kernel": True}
        calls = []

        def proc_identity(pid):
            if int(pid) == 4321:
                return self._ident(self.KEXE, "running" if alive["kernel"] else "exited", 111)
            return self._ident()

        def fake_run(cmd, **kw):
            calls.append(list(cmd))
            alive["kernel"] = False
            return mock.Mock(returncode=0, stdout=b"", stderr=b"")

        with mock.patch.object(core, "proc_identity", side_effect=proc_identity), \
                mock.patch.object(core.subprocess, "run", side_effect=fake_run):
            r = self._real_stop(c)
        self.assertTrue(r["ok"], r.get("error"))
        self.assertTrue(r.get("kernel_stopped"))
        self.assertTrue(c.st.get("clean_exit"))
        self.assertIsNone(c.st.get("kernel_pid"))
        self.assertEqual(c.st.get("kernel_exe"), "")
        self.assertIsNone(c.st.get("kernel_created"))
        self.assertEqual(c.st.get("run_copy"), "")
        self.assertFalse((core.RUN / "run-keep.json").exists())

    def test_browser_pid_reused_is_protected_and_dropped(self):
        c = self.make()
        b = {"pid": 5555, "obj_id": "A", "name": "浏览器A", "exe": r"C:\fake\chrome.exe",
             "created": 222}
        self._prep(c, [b])
        alive = {"kernel": True}
        calls = []

        def proc_identity(pid):
            if int(pid) == 5555:
                return self._ident(r"C:\Windows\System32\notepad.exe", "running", 999)
            if int(pid) == 4321:
                return self._ident(self.KEXE, "running" if alive["kernel"] else "exited", 111)
            return self._ident()

        def fake_run(cmd, **kw):
            calls.append(list(cmd))
            if "5555" in cmd:
                raise AssertionError("不能杀被其他程序复用的 PID")
            alive["kernel"] = False
            return mock.Mock(returncode=0, stdout=b"", stderr=b"")

        with mock.patch.object(core, "proc_identity", side_effect=proc_identity), \
                mock.patch.object(core.subprocess, "run", side_effect=fake_run):
            r = self._real_stop(c)
        self.assertTrue(r["ok"], r.get("error"))
        self.assertFalse(any("5555" in x for x in calls))
        self.assertEqual(c.st.get("browser_pids"), [])
        self.assertIsNone(c.st.get("kernel_pid"))

    def test_same_exe_new_created_pid_reuse_never_taskkills(self):
        c = self.make()
        self._prep(c)
        calls = []
        with mock.patch.object(core, "proc_identity",
                               return_value=self._ident(self.KEXE, "running", 222)), \
                mock.patch.object(core.subprocess, "run", side_effect=lambda *a, **k: calls.append(a)):
            r = self._real_stop(c)
        self.assertFalse(r["ok"])
        self.assertEqual(calls, [], "同一 EXE 的另一进程（创建时间不符）绝不能杀")
        self.assertEqual(r["kill"]["status"], "identity_mismatch")
        self.assertIn("创建时间", r["kill"]["detail"])
        self.assertEqual(c.st.get("kernel_pid"), 4321)
        self.assertFalse(c.st.get("clean_exit"))

    def test_kernel_unknown_status_no_kill_keeps_record(self):
        c = self.make()
        self._prep(c)
        calls = []
        with mock.patch.object(core, "proc_identity",
                               return_value=self._ident("", "unknown", None,
                                                        "OpenProcess 拒绝访问（ERROR_ACCESS_DENIED）")), \
                mock.patch.object(core.subprocess, "run", side_effect=lambda *a, **k: calls.append(a)):
            r = self._real_stop(c)
        self.assertFalse(r["ok"])
        self.assertEqual(r["stage"], "kernel")
        self.assertEqual(calls, [], "进程状态未知时不得 taskkill")
        self.assertEqual(r["kill"]["status"], "unknown")
        self.assertEqual(c.st.get("kernel_pid"), 4321)
        self.assertFalse(c.st.get("clean_exit"))

    def test_legacy_missing_kernel_created_refuses_to_kill(self):
        c = self.make()
        self._prep(c)
        c.st["kernel_created"] = None
        c._save_state()
        calls = []
        with mock.patch.object(core, "proc_identity",
                               return_value=self._ident(self.KEXE, "running", 111)), \
                mock.patch.object(core.subprocess, "run", side_effect=lambda *a, **k: calls.append(a)):
            r = self._real_stop(c)
        self.assertFalse(r["ok"])
        self.assertEqual(calls, [], "旧状态缺创建时间不能仅凭 EXE 路径就杀")
        self.assertEqual(r["kill"]["status"], "unverified")
        self.assertIn("创建时间", r["kill"]["detail"])
        self.assertEqual(c.st.get("kernel_pid"), 4321)
        self.assertFalse(c.st.get("clean_exit"))

    def test_core_start_records_complete_identity_or_refuses_incomplete(self):
        # Core 启动路径身份字段完整性不允许「启动时缺字段、停止时杀不掉」
        c = self.make()
        target = str(self.fake_engine)
        run_copy = core.RUN / "run-core-identity.json"
        run_copy.write_text("{}", encoding="utf-8")
        c._make_port_copy = lambda preset, port: (str(run_copy), [], "")
        popen_calls = []

        class _P:
            pid = 8801

        def real_start(identity):
            popen_calls.clear()
            with mock.patch.object(core.Core, "port_open",
                                   staticmethod(lambda port, timeout=0.5: False)), \
                    mock.patch.object(core, "proc_identity", side_effect=identity), \
                    mock.patch.object(core.subprocess, "Popen",
                                      side_effect=lambda *a, **k: popen_calls.append(a) or _P()), \
                    mock.patch.object(core, "_job_assign", return_value=False), \
                    mock.patch.object(core.subprocess, "run",
                                      side_effect=AssertionError("启动失败不得 taskkill")):
                return self._real_start(c, "singbox", apply_scope=False)

        r = real_start(lambda pid: self._ident(target, "running", 777, ""))
        self.assertTrue(r["ok"], r.get("error"))
        self.assertEqual(c.st.get("kernel_pid"), 8801)
        self.assertEqual(c.st.get("kernel_exe"), target)
        self.assertEqual(c.st.get("kernel_created"), 777)
        self.assertFalse(c.st.get("clean_exit"))
        self.assertEqual(len(popen_calls), 1)

        for desc, ident in (
            ("image unreadable", lambda pid: self._ident("", "running", 777,
                                                         "QueryFullProcessImageName 失败")),
            ("created unreadable", lambda pid: self._ident(target, "running", None,
                                                           "GetProcessTimes 失败")),
            ("image mismatch", lambda pid: self._ident(r"C:\other\evil.exe", "running", 777, "")),
            ("status unknown", lambda pid: self._ident("", "unknown", None,
                                                       "OpenProcess 拒绝访问（ERROR_ACCESS_DENIED）")),
        ):
            core.STATE_PATH.unlink(missing_ok=True)
            c2 = self.make()
            run_copy.write_text("{}", encoding="utf-8")
            c2._make_port_copy = lambda preset, port: (str(run_copy), [], "")
            popen_calls.clear()
            with mock.patch.object(core.Core, "port_open",
                                   staticmethod(lambda port, timeout=0.5: False)), \
                    mock.patch.object(core, "proc_identity", side_effect=ident), \
                    mock.patch.object(core.subprocess, "Popen",
                                      side_effect=lambda *a, **k: popen_calls.append(a) or _P()), \
                    mock.patch.object(core, "_job_assign", return_value=False), \
                    mock.patch.object(core.subprocess, "run",
                                      side_effect=AssertionError("启动失败不得 taskkill")):
                r2 = self._real_start(c2, "singbox", apply_scope=False)
            self.assertFalse(r2["ok"], desc)
            self.assertEqual(c2.st.get("state", "degraded"), "degraded", desc)
            self.assertEqual(c2.st.get("kernel_pid"), 8801, desc)
            self.assertEqual(c2.st.get("kernel_exe"), target, desc)
            self.assertFalse(c2.st.get("clean_exit"), desc)
            self.assertTrue(run_copy.is_file(), f"{desc}: 进程可能仍存活，必须保留配置副本")
            self.assertIn("身份校验失败", r2.get("error", ""), desc)

    def test_terminate_rechecks_identity_before_kill_other_exe(self):
        c = self.make()
        self._prep(c)
        calls = []
        seen = {"n": 0}
        def ident(pid):
            seen["n"] += 1
            if seen["n"] == 1:
                return self._ident(self.KEXE, "running", 111)
            return self._ident(r"C:\Windows\System32\notepad.exe", "running", 111)
        with mock.patch.object(core, "proc_identity", side_effect=ident), \
                mock.patch.object(core.subprocess, "run", side_effect=lambda *a, **k: calls.append(a)):
            res = c._kill_owned("kernel_pid", "kernel_exe", "内核")
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "identity_mismatch")
        self.assertEqual(calls, [], "终止前复核发现 PID 被其他 EXE 复用，绝不能 taskkill")
        self.assertEqual(c.st.get("kernel_pid"), 4321)
        self.assertEqual(c.st.get("kernel_exe"), self.KEXE)

    def test_terminate_rechecks_identity_before_kill_same_exe_new_created(self):
        c = self.make()
        self._prep(c)
        calls = []
        seen = {"n": 0}
        def ident(pid):
            seen["n"] += 1
            if seen["n"] == 1:
                return self._ident(self.KEXE, "running", 111)
            return self._ident(self.KEXE, "running", 222)
        with mock.patch.object(core, "proc_identity", side_effect=ident), \
                mock.patch.object(core.subprocess, "run", side_effect=lambda *a, **k: calls.append(a)):
            res = c._kill_owned("kernel_pid", "kernel_exe", "内核")
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "identity_mismatch")
        self.assertIn("创建时间", res["detail"])
        self.assertEqual(calls, [])
        self.assertEqual(c.st.get("kernel_pid"), 4321)

    def test_terminate_rechecks_identity_before_kill_unknown(self):
        c = self.make()
        self._prep(c)
        calls = []
        seen = {"n": 0}
        def ident(pid):
            seen["n"] += 1
            if seen["n"] == 1:
                return self._ident(self.KEXE, "running", 111)
            return self._ident("", "unknown", None, "OpenProcess 拒绝访问")
        with mock.patch.object(core, "proc_identity", side_effect=ident), \
                mock.patch.object(core.subprocess, "run", side_effect=lambda *a, **k: calls.append(a)):
            res = c._kill_owned("kernel_pid", "kernel_exe", "内核")
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "unknown")
        self.assertEqual(calls, [])
        self.assertEqual(c.st.get("kernel_pid"), 4321)

    def test_identity_reused_after_taskkill_counts_original_exited_without_second_kill(self):
        c = self.make()
        self._prep(c)
        calls = []
        flag = {"killed": False}
        def ident(pid):
            if flag["killed"]:
                return self._ident(r"C:\Windows\System32\notepad.exe", "running", 999)
            return self._ident(self.KEXE, "running", 111)
        def fake_run(cmd, **kw):
            calls.append(list(cmd))
            flag["killed"] = True
            return mock.Mock(returncode=0, stdout=b"", stderr=b"")
        with mock.patch.object(core, "proc_identity", side_effect=ident), \
                mock.patch.object(core.subprocess, "run", side_effect=fake_run):
            res = c._kill_owned("kernel_pid", "kernel_exe", "内核")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["status"], "terminated")
        self.assertIn("复用", res.get("detail", ""))
        self.assertEqual(len(calls), 1, "只允许对核验过的原进程执行一次 taskkill")
        self.assertIsNone(c.st.get("kernel_pid"))
        self.assertTrue(any("身份核验" in line or "复核" in line for line in c.logs))

    def test_kill_owned_without_exe_record_refuses_to_kill(self):
        c = self.make()
        c.st.update({"kernel_pid": 4321, "kernel_exe": "", "kernel_created": 111})
        with mock.patch.object(core, "proc_identity",
                               return_value=self._ident(self.KEXE, "running", 111)), \
                mock.patch.object(core.subprocess, "run") as run_mock:
            res = c._kill_owned("kernel_pid", "kernel_exe", "内核")
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "unverified")
        self.assertFalse(run_mock.called)
        self.assertEqual(c.st.get("kernel_pid"), 4321)


XRAY_CFG = ROOT / "kernels" / "xray" / "config.json"
CLASH_CFG = ROOT / "kernels" / "clash-meta" / "config.yaml"


class TestAdapterEndpoints(unittest.TestCase):
    @unittest.skipUnless(XRAY_CFG.is_file(), "需要本机 kernels/xray/config.json")
    def test_xray_prefers_its_real_socks_port(self):
        cfg = json.loads((ROOT / "config.example.json").read_text(encoding="utf-8"))
        preset = next(k for k in cfg["kernels"] if k["id"] == "xray")
        a = adapters.KernelAdapter(preset)
        cands = a.inbound_candidates(str(ROOT / "kernels" / "xray" / "config.json"))
        ports = {c["port"]: c["type"] for c in cands}
        self.assertEqual(ports.get(1080), "socks")      # 原始 socks 入站仍在
        self.assertEqual(ports.get(17890), "http")      # 被改写的是 http 入站
        self.assertNotEqual(ports.get(17890), "socks")  # 不能把 17890 当 socks

    def test_every_kernel_exposes_at_least_one_candidate(self):
        cfg = json.loads((ROOT / "config.example.json").read_text(encoding="utf-8"))
        for preset in cfg["kernels"]:
            a = adapters.KernelAdapter(preset)
            cands = a.inbound_candidates("")
            self.assertTrue(cands, preset["id"])
            self.assertTrue(all(c["type"] in ("socks", "http") for c in cands), preset["id"])

    @unittest.skipUnless(CLASH_CFG.is_file(), "需要本机 kernels/clash-meta/config.yaml")
    def test_clash_yaml_does_not_mistake_proxy_port_for_inbound(self):
        cfg = json.loads((ROOT / "config.example.json").read_text(encoding="utf-8"))
        preset = next(k for k in cfg["kernels"] if k["id"] == "clash-meta")
        a = adapters.KernelAdapter(preset)
        cands = a.inbound_candidates(str(ROOT / "kernels" / "clash-meta" / "config.yaml"))
        ports = [c["port"] for c in cands]
        self.assertIn(7890, ports)
        self.assertNotIn(24667, ports)                  # 那是节点端口，不是入站


class TestUdpPolicy(unittest.TestCase):
    def test_three_states(self):
        cfg = json.loads((ROOT / "config.example.json").read_text(encoding="utf-8"))
        def adapter(kid):
            return adapters.KernelAdapter(next(k for k in cfg["kernels"] if k["id"] == kid))
        self.assertEqual(adapter("singbox").udp_policy("auto")[0], "auto")      # 已验证可用
        self.assertEqual(adapter("naiveproxy").udp_policy("auto")[0], "block")  # 明确不支持
        self.assertEqual(adapter("hysteria2").udp_policy("auto")[0], "auto")    # 未验证 → auto + 提示
        self.assertIn("未验证", adapter("hysteria2").udp_policy("auto")[1])

    def test_block_really_rejects_udp(self):
        rs = rules.build_rule_set({"use_builtin_rules": True}, outlet_procs=["sing-box.exe"])
        cfg = cb.build(rs, {"udp": "block"}, {"type": "socks", "host": "127.0.0.1", "port": 17890})
        self.assertEqual(cfg["route"]["rules"][-1], {"network": ["udp"], "action": "reject"})
        auto = cb.build(rs, {"udp": "auto"}, {"type": "socks", "host": "127.0.0.1", "port": 17890})
        self.assertNotIn({"network": ["udp"], "action": "reject"}, auto["route"]["rules"])

    def test_describe_states_the_effective_policy(self):
        rs = rules.build_rule_set({"use_builtin_rules": True})
        notes = cb.describe(rs, {"udp": "block"}, {"type": "socks", "host": "127.0.0.1", "port": 17890})
        self.assertTrue(any("显式拒绝" in n for n in notes))
        notes2 = cb.describe(rs, {"udp": "auto"}, {"type": "socks", "host": "127.0.0.1", "port": 17890},
                             udp_capable=None)
        self.assertTrue(any("未验证" in n for n in notes2))


class TestDnsMapping(unittest.TestCase):
    def test_keyword_is_mapped_into_dns_rules(self):
        rs = rules.build_rule_set({"use_builtin_rules": False, "rules": [
            {"action": "direct", "domain_keyword": ["intranet"]}]})
        cfg = cb.build(rs, {}, {"type": "socks", "host": "127.0.0.1", "port": 17890})
        self.assertTrue(any(r.get("domain_keyword") == ["intranet"] for r in cfg["dns"]["rules"]))

    def test_unmappable_fields_are_reported(self):
        rs = rules.build_rule_set({"use_builtin_rules": False, "rules": [
            {"action": "direct", "ip_cidr": ["10.0.0.0/8"], "port": [8080]}]})
        notes = cb.dns_mapping_notes(rs)
        self.assertTrue(notes)
        self.assertIn("ip_cidr", notes[0])
        self.assertIn("只影响连接", notes[0])

    def test_private_network_switch_is_honoured(self):
        on = rules.build_rule_set({"use_builtin_rules": False, "exclude_private_networks": True})
        off = rules.build_rule_set({"use_builtin_rules": False, "exclude_private_networks": False})
        self.assertTrue(any(r["id"] == "exclude-private" for r in on["rules"]))
        self.assertFalse(any(r["id"] == "exclude-private" for r in off["rules"]))
        self.assertTrue(any(r["id"] == "exclude-loopback" for r in off["rules"]))


if __name__ == "__main__":
    unittest.main()
