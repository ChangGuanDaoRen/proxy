"""TUN管理器状态机与故障回落的单元测试。

用假的探针与假的引擎进程，不建网卡、不改路由、不碰注册表。
真机的Windows接管测试必须人工在管理员会话里做（见docs/TUN.md）。
"""
from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
ENGINE_EXE = str(ROOT / "kernels" / "singbox" / "sing-box.exe")

import core  # noqa: E402
import rules  # noqa: E402
from tun import config_builder as cb  # noqa: E402
from tun import manager as manager_mod  # noqa: E402
from tun.manager import TunManager  # noqa: E402


class FakeProbe:
    """# adapter是「此刻网卡存不存在」；result_adapter是「引擎拉起后网卡会不会出现」。"""

    def __init__(self, admin=True, wintun=True, listening=(17890,), adapter=False,
                 routes=None, result_adapter=True):
        self.admin = admin
        self.wintun = "/fake/wintun.dll" if wintun else ""
        self.listening = set(listening)
        self.adapter = adapter
        self.adapter_disabled = False
        self.adapter_desc = "sing-tun Tunnel"
        self.adapter_pnp = r"SWD\Wintun\{FAKE-ADAPTER}"
        self.result_adapter = result_adapter
        self.routes = routes if routes is not None else [
            {"gateway": "10.23.0.1", "interface": "10.23.2.143", "metric": 45}]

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
        dis = bool(getattr(self, "adapter_disabled", False))
        up_ok = self.adapter and not dis
        ok = up_ok if want_up else not self.adapter
        last = "up" if up_ok else ("disabled" if (self.adapter and dis) else ("exists" if self.adapter else ""))
        return ok, 0.1, last

    def disable_adapter(self, name):
        self.disabled = getattr(self, "disabled", []) + [name]
        if getattr(self, "disable_fails", False):
            return False, "拒绝访问"
        if getattr(self, "disable_keeps_device", False):
            self.adapter_disabled = True
            self.adapter = True
        else:
            self.adapter = False
            self.adapter_disabled = False
        return True, "ok"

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


class FakeProc:
    def __init__(self, pid=4242):
        self.pid = pid
        self._log_fp = None

    def poll(self):
        return None

    def terminate(self):
        pass


def ctx(tun=None, outlet=None):
    rs = rules.build_rule_set({"use_builtin_rules": True}, outlet_procs=["sing-box.exe"])
    return {
        "tun": tun or {},
        "rule_set": rs,
        "outlet": outlet or {"type": "socks", "host": "127.0.0.1", "port": 17890},
        "udp_capable": True,
        "warnings": [],
        "outlet_preset": "singbox",
        "outlet_label": "sing-box",
        "engine": {"exe": str(ENGINE_EXE),
                   "work_dir": str(Path(ENGINE_EXE).parent)},
    }


class TunCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="tunmgr-"))
        self.probe = FakeProbe()
        self.spawned = []
        self.killed = set()

        def spawn(cmd, cwd):
            self.probe.adapter = self.probe.result_adapter   # 引擎一拉起，网卡就按预期出现/不出现
            self.probe.adapter_disabled = False
            p = FakeProc(pid=4000 + len(self.spawned))
            self.spawned.append({"cmd": cmd, "cwd": cwd, "pid": p.pid})
            return p

        self.fake_engine = self.tmp / "sing-box.exe"
        self.fake_engine.write_bytes(b"stub")
        patcher_exe = mock.patch.object(sys.modules[__name__], "ENGINE_EXE", str(self.fake_engine))
        self.addCleanup(patcher_exe.stop)
        patcher_exe.start()
        self.make = lambda: TunManager(self.tmp, probe=self.probe, spawn=spawn)
        self.m = self.make()
        self.taskkills = []
        def fake_alive(pid):
            if not pid:
                return False
            live = {s["pid"] for s in self.spawned} - self.killed
            return int(pid) in live

        def fake_identity(pid):
            if not fake_alive(pid):
                return {"alive": False, "exe": None, "created": None}
            return {"alive": True, "exe": str(ENGINE_EXE),
                    "created": 133000000000000000 + int(pid)}

        patcher_alive = mock.patch.object(manager_mod, "_proc_alive", side_effect=fake_alive)
        self.addCleanup(patcher_alive.stop)
        patcher_alive.start()
        patcher_ident = mock.patch.object(manager_mod, "_proc_identity", side_effect=fake_identity)
        self.addCleanup(patcher_ident.stop)
        patcher_ident.start()

        def fake_run(cmd, **kw):
            # taskkill：把假进程标成已结束（不真的去杀PID）
            try:
                if cmd and str(cmd[0]).lower().endswith("taskkill"):
                    self.taskkills.append(list(cmd))
                    self.killed.add(int(cmd[cmd.index("/PID") + 1]))
            except Exception:
                pass
            return mock.Mock(returncode=0, stdout=b"", stderr=b"")

        patcher_run = mock.patch.object(manager_mod.subprocess, "run", side_effect=fake_run)
        self.addCleanup(patcher_run.stop)
        patcher_run.start()
        patcher_ver = mock.patch.object(manager_mod, "engine_version",
                                        return_value=("1.13.13", (1, 13, 13)))
        self.addCleanup(patcher_ver.stop)
        patcher_ver.start()
        patcher_check = mock.patch.object(TunManager, "check_config",
                                          return_value=(True, "ok"))
        self.addCleanup(patcher_check.stop)
        patcher_check.start()

    def tearDown(self):
        for x in self.tmp.rglob("*"):
            if x.is_file():
                x.unlink()
        for x in sorted(self.tmp.rglob("*"), reverse=True):
            if x.is_dir():
                x.rmdir()
        self.tmp.rmdir()


class TestPreflight(TunCase):
    def test_no_admin_blocks(self):
        self.probe.admin = False
        pre = self.m.preflight(ctx())
        self.assertFalse(pre["ok"])
        self.assertIn("admin", pre["failed"])

    def test_no_wintun_blocks(self):
        self.probe.wintun = ""
        pre = self.m.preflight(ctx())
        self.assertFalse(pre["ok"])
        self.assertIn("wintun", pre["failed"])

    def test_no_outlet_blocks(self):
        self.probe.listening = set()
        pre = self.m.preflight(ctx())
        self.assertFalse(pre["ok"])
        self.assertIn("outlet", pre["failed"])

    def test_leftover_adapter_blocks(self):
        """预检必须只读：残留网卡只报告、不自行禁用（清理走 tun.recover/reset_state）。"""
        self.probe.adapter = True
        self.m.st.update({"state": "off", "pid": None})
        pre = self.m.preflight(ctx())
        self.assertFalse(pre["ok"])
        self.assertIn("adapter_clean", pre["failed"])
        self.assertEqual(getattr(self.probe, "disabled", []), [], "预检不得执行禁用网卡")

    def test_leftover_adapter_blocks_when_disable_fails(self):
        self.probe.adapter = True
        self.probe.sticky = True          # 禁不掉，也不会自己消失
        self.probe.disable_fails = True
        self.m.st.update({"state": "off", "pid": None})
        pre = self.m.preflight(ctx())
        self.assertFalse(pre["ok"])
        self.assertIn("adapter_clean", pre["failed"])
        self.assertEqual(getattr(self.probe, "disabled", []), [])
    def test_all_good(self):
        pre = self.m.preflight(ctx())
        self.assertTrue(pre["ok"], pre["failed"])
        keys = {c["key"] for c in pre["checks"]}
        self.assertTrue({"admin", "wintun", "engine", "engine_version",
                         "api_port", "outlet", "adapter_clean"} <= keys)


class TestStartStop(TunCase):
    def test_start_success(self):
        r = self.m.start(ctx())
        self.assertTrue(r["ok"], r.get("error"))
        self.assertEqual(self.m.st["state"], "running")
        self.assertEqual(self.m.st["interface"], "proxy-tun")
        self.assertEqual(len(self.spawned), 1)
        self.assertIn("run", self.spawned[0]["cmd"])

    @unittest.skipUnless((ROOT / "kernels" / "singbox" / "sing-box.exe").is_file(),
                         "需要仓库里的 sing-box 二进制才能跑官方校验器")
    def test_generated_config_passes_official_check(self):
        self.m.start(ctx())
        ok, msg = TunManager.check_config(self.m, self.m.conf_path,
                                          str(ROOT / "kernels" / "singbox" / "sing-box.exe"))
        self.assertTrue(ok, msg)

    def test_start_fails_when_no_adapter(self):
        """失败后回到 off 并带 last_error（而不是留 error 让人误以为要手动收拾）。"""
        self.probe.result_adapter = False
        r = self.m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertEqual(r.get("state"), "off")
        self.assertTrue(r.get("retryable"))
        self.assertEqual(self.m.st["state"], "off")
        self.assertIn("没建出网卡", self.m.st["last_error"])

    def test_start_refuses_when_already_running(self):
        self.assertTrue(self.m.start(ctx())["ok"])
        r2 = self.m.start(ctx())
        self.assertFalse(r2["ok"])
        self.assertIn("已在运行", r2["error"])

    def test_bad_config_never_spawns(self):
        with mock.patch.object(TunManager, "check_config", return_value=(False, "boom")):
            r = self.m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertEqual(self.spawned, [])   # 配置被拒时绝不拉起进程
        self.assertEqual(self.m.st["state"], "error")

    def test_stop_clean(self):
        self.m.start(ctx())
        self.probe.adapter = False   # 引擎退出后网卡消失
        r = self.m.stop()
        self.assertTrue(r["ok"], r.get("problems"))
        self.assertEqual(self.m.st["state"], "off")
        self.assertTrue(self.m.st["clean_exit"])

    def test_spawn_default_closes_log_handle_when_popen_fails(self):
        class Handle:
            closed = False
            def close(self):
                self.closed = True
        h = Handle()
        with mock.patch("builtins.open", return_value=h), \
                mock.patch.object(manager_mod.subprocess, "Popen", side_effect=OSError("boom")):
            with self.assertRaises(OSError):
                self.m._spawn_default(["x"], str(self.tmp))
        self.assertTrue(h.closed, "Popen 失败后必须关闭已打开的日志句柄")

    def test_stop_closes_engine_log_handle(self):
        self.m.start(ctx())
        class Handle:
            closed = False
            def close(self):
                self.closed = True
        h = Handle()
        self.m._proc._log_fp = h
        self.probe.adapter = False
        r = self.m.stop()
        self.assertTrue(r["ok"], r.get("problems"))
        self.assertTrue(h.closed, "停止 TUN 后必须关闭引擎日志文件句柄")

    def test_stop_reports_degrated_when_adapter_remains(self):
        self.probe.sticky = True     # 模拟 wintun 没卸载：网卡不自己消失
        self.m.start(ctx())
        r = self.m.stop()
        self.assertTrue(r["ok"], r.get("problems"))
        self.assertIn("proxy-tun", getattr(self.probe, "disabled", []))

    def test_stop_reports_degrated_when_disable_also_fails(self):
        self.probe.sticky = True
        self.probe.disable_fails = True
        self.m.start(ctx())
        r = self.m.stop()
        self.assertFalse(r["ok"])
        self.assertEqual(self.m.st["state"], "degraded")
    def test_stop_reports_route_change(self):
        self.m.start(ctx())
        self.probe.adapter = False
        self.probe.routes = [{"gateway": "10.23.0.1", "interface": "proxy-tun", "metric": 5}]
        r = self.m.stop()
        self.assertFalse(r["ok"])
        self.assertTrue(any("默认路由" in p for p in r["problems"]))

    def test_stop_when_off_is_idempotent(self):
        r = self.m.stop()
        self.assertTrue(r["ok"])
        self.assertTrue(r.get("already"))

    def test_state_persists_across_instances(self):
        self.m.start(ctx())
        m2 = self.make()
        self.assertEqual(m2.st["state"], "running")
        self.assertEqual(m2.st["interface"], "proxy-tun")


class TestSwitchAndRecover(TunCase):
    def test_switch_requires_running(self):
        r = self.m.switch_outlet("http")
        self.assertFalse(r["ok"])
        self.assertIn("未运行", r["error"])

    def test_switch_same_type_is_noop(self):
        self.m.start(ctx())
        # 必须打桩：本机可能真有一个 TUN 引擎在 9091 上跑，不打桩就会去改真引擎的 selector
        with mock.patch.object(TunManager, "_api", side_effect=ConnectionError("no api")):
            r = self.m.switch_outlet("socks")
        self.assertTrue(r["ok"])
        self.assertFalse(r["changed"])

    def test_switch_api_down_without_restart_gives_hint(self):
        self.m.start(ctx())
        with mock.patch.object(TunManager, "_api", side_effect=ConnectionError("no api")):
            r = self.m.switch_outlet("http")
        self.assertFalse(r["ok"])
        self.assertIn("受控重启", r.get("hint", ""))

    def test_switch_api_down_with_restart(self):
        self.m.start(ctx())
        # 受控重启用的是新出口端点（core.tun_outlet_sync就是这样构造ctx的）
        with mock.patch.object(TunManager, "_api", side_effect=ConnectionError("no api")):
            r = self.m.switch_outlet("http", restart=True,
                                     ctx=ctx(outlet={"type": "http", "host": "127.0.0.1",
                                                     "port": 17890}))
        self.assertTrue(r["ok"], r.get("error"))
        self.assertEqual(self.m.st["outlet"]["type"], "http")

    def test_switch_refuses_when_engine_process_gone(self):
        self.m.start(ctx())
        self.spawned.clear()          # 引擎进程消失，但状态文件还写着 running
        with mock.patch.object(TunManager, "_api") as api:
            r = self.m.switch_outlet("http")
        self.assertFalse(r["ok"])
        self.assertIn("已不存在", r["error"])
        self.assertFalse(api.called)  # 绝不能去碰 9091 上别人的引擎

    def test_switch_via_api(self):
        self.m.start(ctx())

        def fake_api(method, path, body=None, timeout=4.0):
            return {"now": (body or {}).get("name")} if method == "PUT" else {"now": "http-out"}

        with mock.patch.object(TunManager, "_api", side_effect=fake_api):
            r = self.m.switch_outlet("http")
        self.assertTrue(r["ok"], r.get("error"))
        self.assertEqual(self.m.st["switches"], 1)

    def test_recover_off_when_engine_dead_and_adapter_gone(self):
        self.m.start(ctx())
        self.spawned.clear()        # 模拟进程消失
        self.probe.adapter = False  # 网卡随之消失
        m2 = self.make()
        r = m2.recover()
        self.assertEqual(r["state"], "off")
        self.assertFalse(r["problems"])

    def test_recover_degrated_when_adapter_left(self):
        self.m.start(ctx())
        self.spawned.clear()        # 进程没了，但网卡还在
        m2 = self.make()
        r = m2.recover()
        self.assertEqual(r["state"], "off")          # 自动收拾，而不是只报 degraded
        self.assertIn("proxy-tun", getattr(self.probe, "disabled", []))

    def test_recover_stays_degrated_when_disable_fails(self):
        self.m.start(ctx())
        self.spawned.clear()
        self.probe.disable_fails = True
        self.probe.wait_adapter = lambda *a, **k: (False, 8.0, "exists")
        m2 = self.make()
        r = m2.recover()
        self.assertEqual(r["state"], "degraded")
        self.assertTrue(r["problems"])
    def test_recover_adopts_running_engine(self):
        self.m.start(ctx())
        m2 = self.make()
        r = m2.recover()
        self.assertEqual(r["state"], "running")
        self.assertTrue(r["adopted"])


class FlakyProbe(FakeProbe):
    """第一次建网卡失败、第二次成功：复现 Wintun 驱动刚释放时的超时。"""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.up_calls = 0

    def wait_adapter(self, name, want_up=True, address="", timeout=12.0):
        if not want_up:
            self.adapter = False
            return True, 0.1, ""
        self.up_calls += 1
        if self.up_calls == 1:
            self.adapter = False
            return False, 12.0, ""
        self.adapter = True
        return True, 0.1, "up"


class TestAdapterRetry(TunCase):
    def _spawner(self, base):
        def spawn(cmd, cwd):
            p = FakeProc(pid=base + len(self.spawned))
            self.spawned.append({"cmd": cmd, "cwd": cwd, "pid": p.pid})
            return p
        return spawn

    def test_retries_once_when_adapter_does_not_come_up(self):
        probe = FlakyProbe()
        m = TunManager(self.tmp, probe=probe, spawn=self._spawner(7000))
        with mock.patch.object(manager_mod, "engine_version", return_value=("1.13.13", (1, 13, 13))), \
                mock.patch.object(TunManager, "check_config", return_value=(True, "ok")):
            r = m.start(ctx())
        self.assertTrue(r["ok"], r.get("error"))
        self.assertEqual(probe.up_calls, 2)
        self.assertEqual(m.st["state"], "running")
        keys = [(x["key"], x["detail"][:3]) for x in m.st["steps"] if x["key"] == "adapter"]
        self.assertEqual(len(keys), 2)

    def test_gives_up_after_two_attempts(self):
        class NeverUp(FakeProbe):
            def wait_adapter(self, name, want_up=True, address="", timeout=12.0):
                self.adapter = False
                return (True, 0.1, "") if not want_up else (False, 12.0, "")

        m = TunManager(self.tmp, probe=NeverUp(), spawn=self._spawner(7100))
        with mock.patch.object(manager_mod, "engine_version", return_value=("1.13.13", (1, 13, 13))), \
                mock.patch.object(TunManager, "check_config", return_value=(True, "ok")):
            r = m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertEqual(m.st["state"], "off")


class TestAutoRepair(TunCase):
    """「上次没退干净」必须能自动收拾，而不是只报 degraded 让人手动处理。"""

    def _dirty(self):
        """伪造一个「状态说 running、进程没了、网卡还残留」的现场。"""
        self.m.st.update({"state": "running", "pid": 999999,
                          "interface": "proxy-tun",
                          "routes_before": [{"gateway": "10.23.0.1",
                                             "interface": "10.23.2.143", "metric": 45}],
                          "routes_before_v6": []})
        self.m._save()
        self.probe.adapter = True

    def test_reset_state_disables_leftover_adapter(self):
        self._dirty()
        r = self.m.reset_state("单测")
        self.assertTrue(r["ok"], r["problems"])
        self.assertEqual(self.m.st["state"], "off")
        self.assertIn("proxy-tun", getattr(self.probe, "disabled", []))
        self.assertFalse(self.probe.adapter)

    def test_reset_state_reports_when_disable_fails(self):
        self._dirty()
        self.probe.disable_fails = True
        self.probe.wait_adapter = lambda *a, **k: (False, 8.0, "exists")
        r = self.m.reset_state("单测")
        self.assertFalse(r["ok"])
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertIn("netsh interface set interface", self.m.st["last_error"])

    def test_recover_auto_repairs_dirty_state(self):
        self._dirty()
        r = self.m.recover()
        self.assertEqual(r["state"], "off")
        self.assertFalse(r["adopted"])
        self.assertFalse(self.probe.adapter)

    def test_start_cleans_dirty_state_first(self):
        self._dirty()
        r = self.m.start(ctx())
        self.assertTrue(r["ok"], r.get("error"))
        self.assertEqual(self.m.st["state"], "running")
        self.assertIn("proxy-tun", getattr(self.probe, "disabled", []))

    def test_preflight_does_not_disable_leftover_adapter(self):
        self.probe.adapter = True
        self.m.st.update({"state": "off", "pid": None})
        pre = self.m.preflight(ctx())
        keys = {c["key"]: c["ok"] for c in pre["checks"]}
        self.assertFalse(keys["adapter_clean"])
        self.assertEqual(getattr(self.probe, "disabled", []), [])

    def test_stop_tries_disable_when_adapter_stays(self):
        self.probe.sticky = True      # 进程退了但网卡不消失
        self.m.start(ctx())
        self.probe.adapter = True
        r = self.m.stop()
        self.assertTrue(r["ok"], r.get("problems"))
        self.assertIn("proxy-tun", getattr(self.probe, "disabled", []))


class TestProcessIdentity(TunCase):
    """_stop_proc 必须先核对进程身份（映像+创建时间），PID 被复用后绝不能误杀。"""

    def _running(self):
        self.assertTrue(self.m.start(ctx())["ok"])
        return self.m.st["pid"]

    def test_exe_mismatch_never_taskkills_and_cleans_verified_adapter(self):
        pid = self._running()
        with mock.patch.object(manager_mod, "_proc_identity",
                               return_value={"alive": True, "exe": r"C:\Windows\notepad.exe",
                                             "created": self.m.st["pid_created"]}):
            r = self.m.stop()
        self.assertTrue(r["ok"], r.get("problems"))
        self.assertEqual(self.taskkills, [], "映像不符不得 taskkill 新进程")
        self.assertEqual(r["killed"]["status"], "identity_mismatch")
        self.assertEqual(self.m.st["state"], "off")
        self.assertIsNone(self.m.st["pid"])
        self.assertTrue(self.m.st["clean_exit"])

    def test_created_time_mismatch_never_taskkills_and_cleans_verified_adapter(self):
        self._running()
        with mock.patch.object(manager_mod, "_proc_identity",
                               return_value={"alive": True, "exe": str(ENGINE_EXE),
                                             "created": self.m.st["pid_created"] + 1}):
            r = self.m.stop()
        self.assertTrue(r["ok"], r.get("problems"))
        self.assertEqual(r["killed"]["status"], "identity_mismatch")
        self.assertIn("创建时间", r["killed"]["detail"])
        self.assertEqual(self.taskkills, [])
        self.assertEqual(self.m.st["state"], "off")

    def test_exited_proc_closes_engine_log_handle(self):
        class Handle:
            closed = False
            def close(self):
                self.closed = True
        h = Handle()
        proc = FakeProc(pid=9999)
        proc._log_fp = h
        with mock.patch.object(manager_mod, "_proc_identity",
                               return_value={"status": "exited", "alive": False,
                                             "exe": None, "created": None}):
            r = self.m._stop_proc(proc)
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["status"], "already_exited")
        self.assertTrue(h.closed, "进程启动后立即退出也必须关闭日志句柄")

    def test_unreadable_identity_never_taskkills(self):
        self._running()
        with mock.patch.object(manager_mod, "_proc_identity",
                               return_value={"alive": True, "exe": None, "created": None}):
            r = self.m.stop()
        self.assertFalse(r["ok"])
        self.assertEqual(self.taskkills, [])
        self.assertEqual(self.m.st["state"], "degraded")

    def test_taskkill_nonzero_keeps_degraded_and_pid(self):
        pid = self._running()
        with mock.patch.object(manager_mod.subprocess, "run",
                               return_value=mock.Mock(returncode=1, stdout=b"", stderr=b"denied")):
            r = self.m.stop()
        self.assertFalse(r["ok"])
        self.assertEqual(r["killed"]["status"], "failed")
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertEqual(self.m.st["pid"], pid)

    def test_taskkill_success_but_still_alive_is_failure(self):
        pid = self._running()
        with mock.patch.object(manager_mod.subprocess, "run",
                               return_value=mock.Mock(returncode=0, stdout=b"", stderr=b"")):
            r = self.m.stop()
        self.assertFalse(r["ok"])
        self.assertEqual(r["killed"]["status"], "still_running")
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertEqual(self.m.st["pid"], pid)

    def test_taskkill_exception_is_reported(self):
        self._running()
        with mock.patch.object(manager_mod.subprocess, "run", side_effect=OSError("boom")):
            r = self.m.stop()
        self.assertFalse(r["ok"])
        self.assertEqual(r["killed"]["status"], "failed")
        self.assertEqual(self.m.st["state"], "degraded")

    def _race_ident(self, second):
        target = str(ENGINE_EXE)
        created = self.m.st["pid_created"]
        calls = {"n": 0}
        def ident(pid):
            calls["n"] += 1
            if calls["n"] == 1:
                return {"status": "running", "alive": True, "exe": target,
                        "created": created, "winerror": 0, "error": ""}
            return second
        return ident

    def test_recheck_before_taskkill_catches_reused_pid_other_exe(self):
        self._running()
        second = {"status": "running", "alive": True,
                  "exe": r"C:\Windows\System32\notepad.exe",
                  "created": self.m.st["pid_created"], "winerror": 0, "error": ""}
        with mock.patch.object(manager_mod, "_proc_identity",
                               side_effect=self._race_ident(second)):
            r = self.m.stop()
        self.assertEqual(r["killed"]["status"], "identity_mismatch")
        self.assertEqual(self.taskkills, [], "复核发现 PID 被其他 EXE 复用，绝不能 taskkill")

    def test_recheck_before_taskkill_catches_same_exe_new_created(self):
        self._running()
        second = {"status": "running", "alive": True, "exe": str(ENGINE_EXE),
                  "created": int(self.m.st["pid_created"]) + 1,
                  "winerror": 0, "error": ""}
        with mock.patch.object(manager_mod, "_proc_identity",
                               side_effect=self._race_ident(second)):
            r = self.m.stop()
        self.assertEqual(r["killed"]["status"], "identity_mismatch")
        self.assertIn("创建时间", r["killed"]["detail"])
        self.assertEqual(self.taskkills, [])

    def test_recheck_before_taskkill_unknown_keeps_pid_and_never_kills(self):
        pid = self._running()
        second = {"status": "unknown", "alive": False, "exe": None, "created": None,
                  "winerror": 5, "error": "OpenProcess 拒绝访问"}
        with mock.patch.object(manager_mod, "_proc_identity",
                               side_effect=self._race_ident(second)):
            r = self.m.stop()
        self.assertEqual(r["killed"]["status"], "unknown")
        self.assertEqual(self.taskkills, [])
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertEqual(self.m.st["pid"], pid)
        self.assertFalse(self.m.st["clean_exit"])

    def test_identity_reused_after_taskkill_counts_original_exited_once(self):
        self._running()
        created = self.m.st["pid_created"]
        target = str(ENGINE_EXE)
        def ident(pid):
            if int(pid) in self.killed:
                return {"status": "running", "alive": True,
                        "exe": r"C:\Windows\System32\notepad.exe",
                        "created": created, "winerror": 0, "error": ""}
            return {"status": "running", "alive": True, "exe": target,
                    "created": created, "winerror": 0, "error": ""}
        with mock.patch.object(manager_mod, "_proc_identity", side_effect=ident):
            r = self.m.stop()
        self.assertTrue(r["ok"], r.get("problems"))
        self.assertEqual(r["killed"]["status"], "terminated")
        self.assertIn("复用", r["killed"].get("detail", ""))
        self.assertEqual(len(self.taskkills), 1)
        self.assertEqual(self.m.st["state"], "off")
        self.assertIsNone(self.m.st["pid"])

    def test_normal_stop_records_identity_and_taskkills_pid(self):
        pid = self._running()
        self.assertTrue(self.m.st.get("pid_created"))
        r = self.m.stop()
        self.assertTrue(r["ok"], r.get("problems"))
        self.assertEqual(len(self.taskkills), 1)
        self.assertIn(str(pid), self.taskkills[0])
        self.assertEqual(self.m.st["state"], "off")
        self.assertTrue(self.m.st["clean_exit"])


class TestResetStateStrict(TunCase):
    """reset_state 与 stop 共用同一安全标准：身份、网卡、残留路由、v4/v6 默认路由。"""

    def _dirty(self):
        self.m.st.update({"state": "degraded", "pid": 999999, "interface": "proxy-tun",
                          "address": "172.19.0.1/30",
                          "routes_before": [{"gateway": "10.23.0.1", "interface": "10.23.2.143",
                                             "metric": 45}],
                          "routes_before_v6": [{"gateway": "fe80::1", "interface": "WLAN",
                                                 "metric": 256}]})
        self.m._save()
        self.probe.adapter = True

    def test_identity_mismatch_skips_adapter_disable_and_keeps_pid(self):
        self._dirty()
        self.probe.sticky = True
        with mock.patch.object(manager_mod, "_proc_identity",
                               return_value={"alive": True, "exe": r"C:\Windows\notepad.exe",
                                             "created": 123}):
            r = self.m.reset_state("单测")
        self.assertFalse(r["ok"])
        self.assertEqual(getattr(self.probe, "disabled", []), [], "进程身份不明时不得禁用网卡")
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertEqual(self.m.st["pid"], 999999)
        self.assertFalse(self.m.st["clean_exit"])
        self.assertEqual(self.taskkills, [])

    def test_v6_tun_residue_blocks_off(self):
        self._dirty()
        self.probe.routes_v6 = [{"gateway": "fe80::2", "interface": "proxy-tun", "metric": 256}]
        r = self.m.reset_state("单测")
        self.assertFalse(r["ok"])
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertFalse(self.m.st["clean_exit"])
        self.assertIn("IPv6 默认路由", self.m.st["last_error"])

    def test_external_network_switch_is_not_residual(self):
        """换 Wi-Fi 后网关/接口变化（10.23 -> 10.26），但 TUN 网卡已消失无残留：应回 off。"""
        self._dirty()
        self.probe.routes = [{"gateway": "10.26.0.1", "interface": "10.26.165.100",
                              "metric": 55}]
        self.probe.routes_v6 = []
        r = self.m.reset_state("单测")
        self.assertTrue(r["ok"], r.get("problems"))
        self.assertEqual(self.m.st["state"], "off")
        self.assertTrue(self.m.st["clean_exit"])

    def test_missing_v6_snapshot_is_unknown_not_success(self):
        self._dirty()
        self.m.st.pop("routes_before_v6", None)
        self.m._save()
        r = self.m.reset_state("单测")
        self.assertFalse(r["ok"])
        self.assertIn("IPv6 默认路由快照", self.m.st["last_error"])

    def test_unreadable_routes_are_unknown(self):
        self._dirty()
        with mock.patch.object(self.probe, "default_v4_routes", return_value=None):
            r = self.m.reset_state("单测")
        self.assertFalse(r["ok"])
        self.assertIn("读不到 IPv4", self.m.st["last_error"])
        self.assertEqual(self.m.st["state"], "degraded")

    def test_metric_change_is_not_residual(self):
        """Windows 自动调整接口 metric 不代表 TUN 路由残留：同网关/接口应判恢复。"""
        self._dirty()
        self.probe.routes = [{"gateway": "10.23.0.1", "interface": "10.23.2.143", "metric": 55}]
        self.probe.routes_v6 = [{"gateway": "fe80::1", "interface": "WLAN", "metric": 512}]
        r = self.m.reset_state("单测")
        self.assertTrue(r["ok"], r.get("problems"))
        self.assertEqual(self.m.st["state"], "off")
        self.assertTrue(self.m.st["clean_exit"])
        self.assertEqual(self.m.st["last_error"], "")

    def test_success_only_when_everything_verified(self):
        self._dirty()
        self.probe.routes_v6 = [{"gateway": "fe80::1", "interface": "WLAN", "metric": 256}]
        r = self.m.reset_state("单测")
        self.assertTrue(r["ok"], r.get("problems"))
        self.assertEqual(self.m.st["state"], "off")
        self.assertTrue(self.m.st["clean_exit"])
        self.assertIsNone(self.m.st["pid"])


class TestStatus(TunCase):
    def test_status_reports_off_when_process_gone(self):
        """引擎进程没了 = 接管已经结束：如实报 off，并在后台收拾残留（不再显示「上次未完整退出」）。"""
        self.m.start(ctx())
        self.spawned.clear()
        s = self.m.status()
        self.assertEqual(s["state"], "off")
        self.assertFalse(s["running"])
        # 后台复位会写一条日志
        import time as _t
        for _ in range(20):
            if "复位" in (self.tmp / "tun" / "manager.log").read_text(encoding="utf-8"):
                break
            _t.sleep(0.1)
        self.assertIn("复位", (self.tmp / "tun" / "manager.log").read_text(encoding="utf-8"))

    def test_status_off_shape(self):
        s = self.m.status()
        for key in ("state", "running", "interface", "adapter_present", "outlet",
                    "warnings", "routes_now", "history"):
            self.assertIn(key, s)
        self.assertEqual(s["state"], "off")

    def test_status_does_not_schedule_reset_while_starting(self):
        """启动中（starting）不能因旧 pid 不存活就触发后台复位，否则会跟 start 并发写乱状态。"""
        self.m.st.update({"state": "starting", "pid": 4242})
        self.m._save()
        s = self.m.status()
        self.assertEqual(s["state"], "starting")
        import time as _t
        _t.sleep(0.2)
        log_path = self.tmp / "tun" / "manager.log"
        self.assertFalse(log_path.exists() and "复位" in log_path.read_text(encoding="utf-8"))



class TestStartRollback(TunCase):
    """启动失败后的回滚：进程未确认终止/现场未清理时绝不重试、绝不假装 off。"""

    def test_first_attempt_taskkill_fails_no_second_spawn(self):
        self.probe.result_adapter = False
        with mock.patch.object(manager_mod.subprocess, "run",
                               return_value=mock.Mock(returncode=1, stdout=b"", stderr=b"denied")):
            r = self.m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertEqual(len(self.spawned), 1, "第一轮进程未能终止时不得进行第二次 spawn")
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertFalse(self.m.st["clean_exit"])
        self.assertEqual(self.m.st["pid"], self.spawned[0]["pid"])
        self.assertTrue(self.m.st.get("engine_exe"))
        self.assertEqual(self.m.st.get("config"), str(self.m.conf_path))
        self.assertIn("未能确认终止", r["error"])
        self.assertEqual(getattr(self.probe, "disabled", []), [])

    def test_first_attempt_taskkill_success_but_alive_no_second_spawn(self):
        self.probe.result_adapter = False
        with mock.patch.object(manager_mod.subprocess, "run",
                               return_value=mock.Mock(returncode=0, stdout=b"", stderr=b"")), \
                mock.patch.object(manager_mod.time, "sleep", return_value=None):
            r = self.m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertEqual(len(self.spawned), 1, "taskkill 返回成功但进程仍存活时不得重试")
        self.assertEqual(r["kill"]["status"], "still_running")
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertFalse(self.m.st["clean_exit"])
        self.assertEqual(self.m.st["pid"], self.spawned[0]["pid"])
        self.assertEqual(len(self.m.st.get("attempts") or []), 1)

    def test_identity_unknown_does_not_disable_adapter(self):
        with mock.patch.object(manager_mod, "_proc_identity",
                               return_value={"status": "unknown", "alive": False, "exe": None,
                                             "created": None, "winerror": 5,
                                             "error": "OpenProcess 拒绝访问（ERROR_ACCESS_DENIED），无法确认进程状态"}):
            r = self.m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertEqual(len(self.spawned), 1)
        self.assertEqual(getattr(self.probe, "disabled", []), [], "身份未知时不得禁用网卡")
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertFalse(self.m.st["clean_exit"])
        self.assertIsNotNone(self.m.st["pid"])
        self.assertIn("未能确认终止", r["error"])

    def test_first_attempt_cleanup_fails_no_retry(self):
        self.probe.result_adapter = True
        orig_wait = self.probe.wait_adapter

        def wait(name, want_up=True, address="", timeout=12.0):
            if want_up:
                self.probe.adapter = True
                self.probe.adapter_disabled = False
                return False, 25.0, "exists"
            return orig_wait(name, want_up, address, timeout)

        self.probe.wait_adapter = wait
        self.probe.disable_fails = True
        with mock.patch.object(manager_mod.time, "sleep", return_value=None):
            r = self.m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertEqual(len(self.spawned), 1, "网卡清理失败时不得进行第二次启动")
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertFalse(self.m.st["clean_exit"])
        self.assertIsNone(self.m.st["pid"])
        self.assertIn("未能清理", r["error"])
        self.assertIn("禁用", r["error"])

    def test_second_attempt_cleanup_fails_stays_degraded(self):
        probe = FakeProbe(admin=True, wintun=True, result_adapter=False)
        probe.disable_fails = True
        orig_wait = probe.wait_adapter

        def wait(name, want_up=True, address="", timeout=12.0):
            if want_up and len(self.spawned) >= 2:
                probe.adapter = True
                probe.adapter_disabled = False
                return False, 25.0, "exists"
            return orig_wait(name, want_up, address, timeout)

        probe.wait_adapter = wait

        def spawn(cmd, cwd):
            p = FakeProc(pid=4500 + len(self.spawned))
            self.spawned.append({"cmd": cmd, "cwd": cwd, "pid": p.pid})
            probe.adapter = False
            probe.adapter_disabled = False
            return p

        m = manager_mod.TunManager(self.tmp, probe=probe, spawn=spawn)
        with mock.patch.object(manager_mod.time, "sleep", return_value=None):
            r = m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertEqual(len(self.spawned), 2)
        self.assertEqual(m.st["state"], "degraded")
        self.assertFalse(m.st["clean_exit"])
        self.assertIn("未能清理", r["error"])
        self.assertEqual(len(m.st.get("attempts") or []), 2)

    def test_two_clean_attempts_without_adapter_only_then_off(self):
        self.probe.result_adapter = False
        with mock.patch.object(manager_mod.time, "sleep", return_value=None):
            r = self.m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertEqual(len(self.spawned), 2)
        self.assertEqual(self.m.st["state"], "off")
        self.assertTrue(self.m.st["clean_exit"])
        self.assertIsNone(self.m.st["pid"])
        attempts = self.m.st.get("attempts") or []
        self.assertEqual(len(attempts), 2)
        self.assertTrue(attempts[0].get("log_copy"))
        self.assertTrue(Path(attempts[0]["log_copy"]).is_file())
        self.assertEqual(attempts[0]["cleanup_problems"], [])

    def test_no_clean_exit_true_while_process_alive(self):
        self.probe.result_adapter = False
        with mock.patch.object(manager_mod.subprocess, "run",
                               return_value=mock.Mock(returncode=1, stdout=b"", stderr=b"denied")):
            r = self.m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertTrue(any((a.get("attempts") or []) for a in [self.m.st]))
        self.assertNotEqual(self.m.st["state"], "off")
        self.assertFalse(self.m.st["clean_exit"])
        self.assertNotEqual(self.m.st["pid"], None)


class TestProcessIdentityMore(TunCase):
    def test_unknown_status_no_kill_keeps_pid(self):
        self.assertTrue(self.m.start(ctx())["ok"])
        pid = self.m.st["pid"]
        with mock.patch.object(manager_mod, "_proc_identity",
                               return_value={"status": "unknown", "alive": False, "exe": None,
                                             "created": None, "winerror": 5,
                                             "error": "OpenProcess 拒绝访问（ERROR_ACCESS_DENIED）"}):
            r = self.m.stop()
        self.assertFalse(r["ok"])
        self.assertEqual(self.taskkills, [])
        self.assertEqual(r["killed"]["status"], "unknown")
        self.assertIn("ACCESS_DENIED", r["killed"]["detail"])
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertEqual(self.m.st["pid"], pid)
        self.assertFalse(self.m.st["clean_exit"])

    def test_legacy_state_without_pid_created_refuses_to_kill(self):
        self.assertTrue(self.m.start(ctx())["ok"])
        pid = self.m.st["pid"]
        self.m.st.pop("pid_created", None)
        self.m._save()
        r = self.m.stop()
        self.assertFalse(r["ok"])
        self.assertEqual(r["killed"]["status"], "unverified")
        self.assertEqual(self.taskkills, [])
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertEqual(self.m.st["pid"], pid)
        self.assertFalse(self.m.st["clean_exit"])


class TestStateIdentityReuse(TunCase):
    def test_status_does_not_report_reused_pid_as_running_engine(self):
        self.assertTrue(self.m.start(ctx())["ok"])
        pid = self.m.st["pid"]
        reused = {"status": "running", "alive": True,
                  "exe": r"C:\Windows\System32\notepad.exe",
                  "created": self.m.st["pid_created"], "winerror": 0, "error": ""}
        with mock.patch.object(manager_mod, "_proc_identity", return_value=reused), \
                mock.patch.object(TunManager, "_schedule_reset") as sched:
            st = self.m.status()
        self.assertFalse(st["running"])
        self.assertEqual(st["state"], "degraded")
        self.assertEqual(st["pid"], pid)
        self.assertEqual(st["process_status"], "identity_mismatch")
        self.assertTrue(any("复用" in w for w in st["warnings"]), st["warnings"])
        self.assertTrue(sched.called)
        self.assertEqual(self.m.st["state"], "degraded")

    def test_recover_does_not_adopt_reused_pid(self):
        self.assertTrue(self.m.start(ctx())["ok"])
        pid = self.m.st["pid"]
        reused = {"status": "running", "alive": True,
                  "exe": r"C:\Windows\System32\notepad.exe",
                  "created": self.m.st["pid_created"], "winerror": 0, "error": ""}
        with mock.patch.object(manager_mod, "_proc_identity", return_value=reused), \
                mock.patch.object(TunManager, "reset_state",
                                  return_value={"ok": False, "state": "degraded",
                                                "problems": ["身份不匹配"]}) as reset:
            r = self.m.recover()
        self.assertFalse(r.get("adopted"))
        self.assertEqual(r.get("pid"), None)
        self.assertTrue(reset.called)
        self.assertEqual(self.m.st["pid"], pid, "不杀也不覆盖被复用的 PID 记录")

    def test_identity_unknown_is_fail_closed_in_status(self):
        self.assertTrue(self.m.start(ctx())["ok"])
        pid = self.m.st["pid"]
        unknown = {"status": "unknown", "alive": False, "exe": None, "created": None,
                   "winerror": 5, "error": "OpenProcess 拒绝访问"}
        with mock.patch.object(manager_mod, "_proc_identity", return_value=unknown):
            st = self.m.status()
        self.assertFalse(st["running"])
        self.assertEqual(st["process_status"], "unknown")
        self.assertEqual(st["pid"], pid)
        self.assertIn("拒绝访问", st["process_error"])


class TestStateIdentityReset(TunCase):
    """PID 复用后的真实后台复位决策：不误杀新进程，清理残留前不虚假报 off。"""

    def _wait_reset_done(self, m, timeout=5.0):
        import time as _t
        end = _t.time() + timeout
        # status() 会同步置 _resetting=True 再起线程；等它完成
        while _t.time() < end:
            with m._reset_lock:
                if not m._resetting:
                    return True
            _t.sleep(0.02)
        return False

    def _reused_other(self):
        return {"status": "running", "alive": True,
                "exe": r"C:\Windows\System32\notepad.exe",
                "created": self.m.st["pid_created"], "winerror": 0, "error": ""}

    def _reused_same_exe_new_created(self):
        return {"status": "running", "alive": True, "exe": str(ENGINE_EXE),
                "created": int(self.m.st["pid_created"]) + 1, "winerror": 0, "error": ""}

    def _state_file(self):
        return json.loads((self.tmp / "tun" / "state.json").read_text(encoding="utf-8"))

    def test_reused_pid_other_exe_background_reset_cleans_verified_adapter_without_taskkill(self):
        self.assertTrue(self.m.start(ctx())["ok"])
        pid = self.m.st["pid"]
        reused = self._reused_other()
        with mock.patch.object(manager_mod, "_proc_identity", return_value=reused):
            st = self.m.status()
            self.assertEqual(st["state"], "degraded")
            self.assertFalse(st["running"])
            self.assertEqual(st["pid"], pid)
            self.assertEqual(st["process_status"], "identity_mismatch")
            self.assertTrue(self._wait_reset_done(self.m), "后台复位线程未结束")
            self.assertEqual(self.taskkills, [], "PID 复用绝不能 taskkill 新进程")
            self.assertIn("proxy-tun", getattr(self.probe, "disabled", []),
                          "网卡归属明确时应按安全规则清理")
            self.assertEqual(self.m.st["state"], "off")
            self.assertTrue(self.m.st["clean_exit"])
            self.assertIsNone(self.m.st["pid"])
            sf = self._state_file()
            self.assertEqual(sf["state"], "off")
            self.assertIsNone(sf["pid"])
            st2 = self.m.status()
            self.assertEqual(st2["state"], "off")
            self.assertFalse(st2["running"])
        txt = (self.tmp / "tun" / "manager.log").read_text(encoding="utf-8")
        self.assertIn("复用", txt)
        self.assertIn("复位", txt)

    def test_reused_pid_same_exe_new_created_cleans_without_taskkill(self):
        self.assertTrue(self.m.start(ctx())["ok"])
        pid = self.m.st["pid"]
        self.probe.adapter = False
        reused = self._reused_same_exe_new_created()
        with mock.patch.object(manager_mod, "_proc_identity", return_value=reused):
            st = self.m.status()
            self.assertEqual(st["state"], "degraded")
            self.assertEqual(st["process_status"], "identity_mismatch")
            self.assertIn("创建时间", st["process_error"])
            self.assertTrue(self._wait_reset_done(self.m))
            self.assertEqual(self.taskkills, [])
            self.assertEqual(self.m.st["state"], "off")
            self.assertIsNone(self.m.st["pid"])
            self.assertEqual(self._state_file()["state"], "off")

    def test_reused_pid_adapter_identity_unknown_keeps_degraded_and_never_disables(self):
        self.assertTrue(self.m.start(ctx())["ok"])
        pid = self.m.st["pid"]
        self.m.st["adapter_identity"] = None
        self.m._save()
        self.probe.adapter = True
        self.probe.adapter_desc = ""
        self.probe.adapter_pnp = ""
        reused = self._reused_other()
        with mock.patch.object(manager_mod, "_proc_identity", return_value=reused):
            st = self.m.status()
            self.assertEqual(st["state"], "degraded")
            self.assertTrue(self._wait_reset_done(self.m))
            self.assertEqual(self.taskkills, [])
            self.assertEqual(getattr(self.probe, "disabled", []), [],
                             "网卡归属不明确时绝不禁用网卡")
            self.assertTrue(self.probe.adapter)
            self.assertEqual(self.m.st["state"], "degraded")
            self.assertEqual(self.m.st["pid"], pid)
            self.assertFalse(self.m.st["clean_exit"])
            self.assertIn("无法确认网卡归属", self.m.st["last_error"])
            sf = self._state_file()
            self.assertEqual(sf["state"], "degraded")
            self.assertEqual(sf["pid"], pid)
            st2 = self.m.status()
            self.assertEqual(st2["state"], "degraded")
            self.assertFalse(st2["running"])

    def test_mismatch_status_not_off_while_cleanup_pending(self):
        self.assertTrue(self.m.start(ctx())["ok"])
        pid = self.m.st["pid"]
        entered = threading.Event()
        release = threading.Event()
        orig_disable = self.probe.disable_adapter

        def slow_disable(name):
            entered.set()
            release.wait(3)
            return orig_disable(name)

        self.probe.disable_adapter = slow_disable
        reused = self._reused_other()
        try:
            with mock.patch.object(manager_mod, "_proc_identity", return_value=reused):
                st = self.m.status()
                self.assertEqual(st["state"], "degraded")
                self.assertEqual(st["pid"], pid)
                self.assertTrue(entered.wait(2), "后台复位未进入网卡清理步骤")
                sf = self._state_file()
                self.assertEqual(sf["state"], "degraded", "清理完成前 state 文件不得写 off")
                self.assertEqual(sf["pid"], pid)
                st_mid = self.m.status()
                self.assertEqual(st_mid["state"], "degraded")
                release.set()
                self.assertTrue(self._wait_reset_done(self.m))
                self.assertEqual(self.m.st["state"], "off")
        finally:
            release.set()

    def test_unknown_and_unverified_are_distinct_and_persisted_degraded(self):
        self.assertTrue(self.m.start(ctx())["ok"])
        pid = self.m.st["pid"]
        unknown = {"status": "unknown", "alive": False, "exe": None, "created": None,
                   "winerror": 5, "error": "OpenProcess 拒绝访问"}
        with mock.patch.object(manager_mod, "_proc_identity", return_value=unknown):
            st = self.m.status()
        self.assertEqual(st["state"], "degraded")
        self.assertEqual(st["process_status"], "unknown")
        self.assertEqual(st["pid"], pid)
        self.assertEqual(self._state_file()["state"], "degraded")
        self.assertEqual(self._state_file()["pid"], pid)
        # 查询恢复且身份匹配后，状态恢复 running
        st_back = self.m.status()
        self.assertEqual(st_back["state"], "running")
        self.assertTrue(st_back["running"])
        # 身份无法验证（旧记录缺创建时间）：保持 degraded 并保留 pid，不自动清理
        self.m.st.pop("pid_created", None)
        self.m.st["state"] = "running"
        self.m._save()
        st2 = self.m.status()
        self.assertEqual(st2["state"], "degraded")
        self.assertEqual(st2["process_status"], "unverified")
        self.assertEqual(st2["pid"], pid)
        self.assertEqual(self._state_file()["state"], "degraded")
        self.assertEqual(self.taskkills, [])


class TestAdapterStates(TunCase):
    """残留网卡禁用后的真实状态判断（存在但已禁用 != 设备消失）。"""

    def _dirty(self, **probe_kw):
        self.m.st.update({"state": "degraded", "pid": 999999, "interface": "proxy-tun",
                          "routes_before": [{"gateway": "10.23.0.1", "interface": "10.23.2.143",
                                             "metric": 45}],
                          "routes_before_v6": [{"gateway": "fe80::1", "interface": "WLAN",
                                                 "metric": 256}],
                          "ipv6_managed": True})
        self.m._save()
        self.probe.adapter = True
        self.probe.routes_v6 = [{"gateway": "fe80::1", "interface": "WLAN", "metric": 256}]
        for k, v in probe_kw.items():
            setattr(self.probe, k, v)

    def test_disable_succeeds_but_device_still_present_disabled_is_safe(self):
        self.probe.disable_keeps_device = True
        self.assertTrue(self.m.start(ctx())["ok"])
        r = self.m.stop()
        self.assertTrue(r["ok"], r.get("problems"))
        self.assertEqual(r["adapter_state"], "disabled")
        self.assertTrue(self.probe.adapter, "设备仍在（不清除）")
        self.assertTrue(self.probe.adapter_disabled)
        self.assertIn("proxy-tun", getattr(self.probe, "disabled", []))
        self.assertEqual(self.m.st["state"], "off")
        self.assertTrue(self.m.st["clean_exit"])

    def test_already_disabled_with_no_routes_is_safe_without_disable_command(self):
        self._dirty(adapter_disabled=True)
        r = self.m.reset_state("单测")
        self.assertTrue(r["ok"], r.get("problems"))
        self.assertEqual(r["adapter_state"], "disabled")
        self.assertEqual(getattr(self.probe, "disabled", []), [])
        self.assertEqual(self.m.st["state"], "off")
        self.assertTrue(self.m.st["clean_exit"])

    def test_disable_command_succeeds_but_adapter_still_enabled_is_failure(self):
        self._dirty()
        self.probe.disable_adapter = lambda name: (True, "ok")
        with mock.patch.object(manager_mod.time, "sleep", return_value=None):
            r = self.m.reset_state("单测")
        self.assertFalse(r["ok"])
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertFalse(self.m.st["clean_exit"])
        self.assertIn("仍处于启用状态", self.m.st["last_error"])

    def test_adapter_identity_mismatch_refuses_disable(self):
        self._dirty(adapter_desc="Realtek PCIe FE Family Controller",
                    adapter_pnp=r"PCI\VEN_10EC&DEV_8136")
        r = self.m.reset_state("单测")
        self.assertFalse(r["ok"])
        self.assertEqual(getattr(self.probe, "disabled", []), [], "身份不匹配不得禁用网卡")
        self.assertTrue(self.probe.adapter)
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertFalse(self.m.st["clean_exit"])

    def test_adapter_identity_unknown_refuses_disable(self):
        self._dirty(adapter_desc="", adapter_pnp="")
        r = self.m.reset_state("单测")
        self.assertFalse(r["ok"])
        self.assertEqual(getattr(self.probe, "disabled", []), [], "身份无法确认不得禁用网卡")
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertFalse(self.m.st["clean_exit"])

    def test_recorded_identity_mismatch_refuses_disable(self):
        self.assertTrue(self.m.start(ctx())["ok"])
        self.probe.adapter_pnp = r"SWD\Wintun\{ANOTHER-DEVICE}"
        self.probe.disable_keeps_device = True
        r = self.m.stop()
        self.assertFalse(r["ok"])
        self.assertEqual(getattr(self.probe, "disabled", []), [])
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertIn("设备身份与启动记录不一致", self.m.st["last_error"])

    def test_adapter_query_unknown_refuses_disable(self):
        self._dirty()
        self.probe.adapter_details = lambda name: {"status": "unknown", "name": name,
                                                   "detail": "Get-NetAdapter 查询失败"}
        r = self.m.reset_state("单测")
        self.assertFalse(r["ok"])
        self.assertEqual(getattr(self.probe, "disabled", []), [])
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertIn("无法确认网卡", self.m.st["last_error"])

    def test_disabled_adapter_with_residual_routes_fails(self):
        self._dirty(adapter_disabled=True,
                    tun_routes=[{"prefix": "0.0.0.0/1", "next_hop": "172.19.0.2"}])
        r = self.m.reset_state("单测")
        self.assertFalse(r["ok"])
        self.assertIn("TUN 路由仍残留", self.m.st["last_error"])
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertFalse(self.m.st["clean_exit"])

    def test_disabled_adapter_with_external_ipv4_change_is_not_residual(self):
        self._dirty(adapter_disabled=True)
        self.probe.routes = [{"gateway": "10.26.0.1", "interface": "10.26.165.100",
                              "metric": 55}]
        r = self.m.reset_state("单测")
        self.assertTrue(r["ok"], r.get("problems"))
        self.assertEqual(self.m.st["state"], "off")

    def test_disabled_adapter_with_ipv4_tun_residue_fails(self):
        self._dirty(adapter_disabled=True)
        self.probe.routes = [{"gateway": "172.19.0.2", "interface": "proxy-tun", "metric": 0}]
        r = self.m.reset_state("单测")
        self.assertFalse(r["ok"])
        self.assertIn("IPv4 默认路由", self.m.st["last_error"])
        self.assertEqual(self.m.st["state"], "degraded")

    def test_disabled_adapter_with_external_ipv6_change_is_not_residual(self):
        self._dirty(adapter_disabled=True)
        self.probe.routes_v6 = [{"gateway": "fe80::2", "interface": "WLAN", "metric": 256}]
        r = self.m.reset_state("单测")
        self.assertTrue(r["ok"], r.get("problems"))
        self.assertEqual(self.m.st["state"], "off")

    def test_disabled_adapter_with_ipv6_tun_residue_fails(self):
        self._dirty(adapter_disabled=True)
        self.probe.routes_v6 = [{"gateway": "fe80::2", "interface": "proxy-tun", "metric": 256}]
        r = self.m.reset_state("单测")
        self.assertFalse(r["ok"])
        self.assertIn("IPv6 默认路由", self.m.st["last_error"])
        self.assertEqual(self.m.st["state"], "degraded")


class TestRouteSnapshotPreflight(TunCase):
    """启动前必须有完整路由快照；缺失时拒绝启动且不得 spawn。"""

    def test_missing_v4_snapshot_refuses_before_spawn(self):
        with mock.patch.object(self.probe, "default_v4_routes", return_value=None):
            r = self.m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertEqual(r.get("phase"), "snapshot")
        self.assertEqual(r.get("route_snapshot"), "v4")
        self.assertIn("IPv4", r["error"])
        self.assertEqual(self.spawned, [])
        self.assertEqual(self.m.st["state"], "off")
        self.assertFalse(self.m.conf_path.exists(), "拒绝启动时不应生成引擎配置")

    def test_empty_v4_snapshot_refuses_before_spawn(self):
        with mock.patch.object(self.probe, "default_v4_routes", return_value=[]):
            r = self.m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertEqual(r.get("route_snapshot"), "v4")
        self.assertEqual(self.spawned, [])
        self.assertFalse(self.m.conf_path.exists())

    def test_missing_v6_snapshot_required_when_ipv6_true(self):
        with mock.patch.object(self.probe, "default_routes", return_value=None):
            r = self.m.start(ctx(tun={"ipv6": True}))
        self.assertFalse(r["ok"])
        self.assertEqual(r.get("route_snapshot"), "v6")
        self.assertIn("IPv6", r["error"])
        self.assertEqual(self.spawned, [])
        self.assertFalse(self.m.conf_path.exists())

    def test_ipv6_false_does_not_require_v6_snapshot(self):
        def routes(version=4):
            return [] if version == 4 else None

        with mock.patch.object(self.probe, "default_routes", side_effect=routes):
            r = self.m.start(ctx(tun={"ipv6": False}))
        self.assertTrue(r["ok"], r.get("error"))
        self.assertEqual(len(self.spawned), 1)
        self.assertFalse(self.m.st.get("ipv6_managed"))
        with mock.patch.object(self.probe, "default_routes", side_effect=routes):
            r2 = self.m.stop()
        self.assertTrue(r2["ok"], r2.get("problems"))
        self.assertEqual(self.m.st["state"], "off")
        self.assertTrue(self.m.st["clean_exit"])



class TestEngineIdentityStartup(TunCase):
    """启动成功必须同时满足：running + 映像可读且等于目标 EXE + 创建时间可读并落盘 + 网卡建立。"""

    CREATED = 133000000000000777

    def _ident(self, status="running", exe=None, created=None, error="", exe_error="",
               created_error=""):
        d = {"status": status, "alive": status == "running", "exe": exe,
             "created": created, "winerror": 0, "error": error}
        if exe_error:
            d["exe_error"] = exe_error
        if created_error:
            d["created_error"] = created_error
        return d

    def _force_identity(self, fn):
        p = mock.patch.object(manager_mod, "_proc_identity", side_effect=fn)
        p.start()
        self.addCleanup(p.stop)

    def test_complete_identity_and_adapter_marks_running(self):
        target = str(ENGINE_EXE)
        self._force_identity(lambda pid: self._ident("running", target, self.CREATED))
        r = self.m.start(ctx())
        self.assertTrue(r["ok"], r.get("error"))
        self.assertEqual(self.m.st["state"], "running")
        self.assertEqual(self.m.st["engine_exe"], target)
        self.assertEqual(self.m.st.get("engine_exe_actual"), target)
        self.assertEqual(self.m.st.get("pid_created"), self.CREATED)
        self.assertEqual(self.m.st.get("engine_identity_status"), "running")
        self.assertFalse(self.m.st.get("clean_exit"))
        self.assertEqual(len(self.spawned), 1)

    def _assert_degraded_scene(self, r, reason_part):
        self.assertFalse(r["ok"])
        self.assertEqual(r.get("state"), "degraded")
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertFalse(self.m.st["clean_exit"])
        self.assertEqual(len(self.spawned), 1)
        self.assertEqual(self.m.st["pid"], self.spawned[0]["pid"])
        self.assertEqual(self.m.st["engine_exe"], str(ENGINE_EXE))
        self.assertEqual(self.m.st["config"], str(self.m.conf_path))
        self.assertTrue(self.m.conf_path.is_file())
        self.assertIn(reason_part, self.m.st["last_error"])
        self.assertEqual(self.taskkills, [], "身份不完整不得直接 taskkill")
        self.assertEqual(getattr(self.probe, "disabled", []), [], "进程可能仍存活不得禁用网卡")

    def test_running_but_image_unreadable_fails_closed(self):
        self._force_identity(lambda pid: self._ident(
            "running", None, self.CREATED, exe_error="QueryFullProcessImageName 失败"))
        r = self.m.start(ctx())
        self._assert_degraded_scene(r, "映像")
        self.assertEqual(self.m.st.get("pid_created"), self.CREATED, "已读到的创建时间应保留")
        self.assertEqual(self.m.st.get("engine_exe_actual"), "")

    def test_running_but_created_unreadable_fails_closed(self):
        self._force_identity(lambda pid: self._ident(
            "running", str(ENGINE_EXE), None, created_error="GetProcessTimes 失败"))
        r = self.m.start(ctx())
        self._assert_degraded_scene(r, "创建时间")
        self.assertIsNone(self.m.st.get("pid_created"))

    def test_image_mismatch_fails_closed_and_keeps_target_not_actual(self):
        other = r"C:\other\not-our-engine.exe"
        self._force_identity(lambda pid: self._ident("running", other, self.CREATED))
        r = self.m.start(ctx())
        self._assert_degraded_scene(r, "不一致")
        self.assertEqual(self.m.st["engine_exe"], str(ENGINE_EXE),
                         "engine_exe 保留本次目标，停止校验才会因不一致拒绝 taskkill")
        self.assertEqual(self.m.st.get("engine_exe_actual"), other)
        self.assertIn(other, self.m.st["last_error"])
        self.assertEqual(self.m.st.get("pid_created"), self.CREATED)

    def test_created_missing_fails_closed(self):
        self._force_identity(lambda pid: self._ident("running", str(ENGINE_EXE), None))
        r = self.m.start(ctx())
        self._assert_degraded_scene(r, "创建时间")
        self.assertIsNone(self.m.st.get("pid_created"))

    def test_incomplete_at_launch_but_identity_verified_at_stop_rolls_back_to_off(self):
        target = str(ENGINE_EXE)
        calls = {"n": 0}

        def ident(pid):
            if int(pid) in self.killed:
                return self._ident("exited")
            calls["n"] += 1
            if calls["n"] <= 2:
                return self._ident("running", None, self.CREATED,
                                   exe_error="QueryFullProcessImageName 失败")
            return self._ident("running", target, self.CREATED)

        self._force_identity(ident)
        r = self.m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertEqual(r.get("state"), "off")
        self.assertEqual(self.m.st["state"], "off")
        self.assertTrue(self.m.st["clean_exit"])
        self.assertIsNone(self.m.st["pid"])
        self.assertEqual(len(self.spawned), 1, "身份失败不应再冷启动重试")
        self.assertEqual(len(self.taskkills), 1, "停止时身份已可核对，才允许 taskkill")
        self.assertIn("身份校验失败", self.m.st["last_error"])
        att = self.m.st.get("attempts") or []
        self.assertEqual(len(att), 1)
        self.assertIn("映像", att[0].get("identity_problem", ""))
        self.assertTrue(self.probe.disabled, "确认进程终止后才允许禁用网卡")



class TestStartPidStateSafety(TunCase):
    """启动前只要状态记录有 PID，就与 state 字段无关地按真实三态处理。"""

    def _ident(self, status="running", exe=None, created=None, error="",
               exe_error="", created_error=""):
        d = {"status": status, "alive": status == "running", "exe": exe,
             "created": created, "winerror": 0, "error": error}
        if exe_error:
            d["exe_error"] = exe_error
        if created_error:
            d["created_error"] = created_error
        return d

    def _case(self, state, status, old_pid=4242, old_info=None, extra=None, probe=None,
              allow_preflight=False):
        probe = probe or FakeProbe()
        calls = {"spawn": 0}

        def spawn(cmd, cwd):
            calls["spawn"] += 1
            probe.adapter = probe.result_adapter
            probe.adapter_disabled = False
            return FakeProc(pid=8000 + calls["spawn"])

        d = self.tmp / f"pidcase-{state}-{status}-{len(list(self.tmp.iterdir()))}"
        m = TunManager(d, probe=probe, spawn=spawn)
        m.st.update({
            "state": state, "pid": old_pid,
            "engine_exe": r"C:\old\engine.exe",
            "engine_exe_actual": r"C:\old\engine.exe",
            "pid_created": 111, "config": str(d / "engine.json"),
            "last_error": "旧错误X", "clean_exit": True,
            "interface": "proxy-tun",
            "routes_before": list(probe.routes),
            "routes_before_v6": list(getattr(probe, "routes_v6", [])),
            "ipv6_managed": True,
        })
        if extra:
            m.st.update(extra)
        m._save()
        if old_info is None:
            old_info = self._ident(
                status,
                exe=(r"C:\old\engine.exe" if status == "running" else None),
                created=(111 if status == "running" else None),
                error=("OpenProcess 拒绝访问" if status == "unknown" else ""))

        def ident(pid):
            if old_pid is not None and int(pid) == int(old_pid):
                return dict(old_info)
            if calls["spawn"] and int(pid) == 8000 + calls["spawn"]:
                return self._ident("running", exe=str(ENGINE_EXE), created=222)
            return self._ident("exited")

        if not allow_preflight:
            m.preflight = mock.Mock(side_effect=AssertionError("存在未确认 PID 时不得进入预检"))
        return m, probe, calls, ident

    def _assert_preserved(self, m, extra_config):
        self.assertEqual(m.st.get("pid"), 4242)
        self.assertEqual(m.st.get("engine_exe"), r"C:\old\engine.exe")
        self.assertEqual(m.st.get("pid_created"), 111)
        self.assertEqual(m.st.get("config"), extra_config)
        self.assertEqual(m.st.get("state"), "degraded")
        self.assertFalse(m.st.get("clean_exit"))

    def test_abnormal_state_with_running_pid_refuses_and_preserves_scene(self):
        for state in ("degraded", "error", "off", "stopping"):
            with self.subTest(state=state):
                m, probe, calls, ident = self._case(state, "running")
                with mock.patch.object(manager_mod, "_proc_identity", side_effect=ident):
                    r = m.start(ctx())
                self.assertFalse(r["ok"])
                self.assertEqual(calls["spawn"], 0)
                self._assert_preserved(m, m.st["config"])
                self.assertIn("旧错误X", m.st["last_error"])
                self.assertIn("仍然在运行", m.st["last_error"])
                self.assertEqual(self.taskkills, [])
                self.assertEqual(getattr(probe, "disabled", []), [])

    def test_normal_running_state_keeps_existing_already_running_behavior(self):
        for state in ("starting", "running"):
            with self.subTest(state=state):
                m, probe, calls, ident = self._case(state, "running")
                with mock.patch.object(manager_mod, "_proc_identity", side_effect=ident):
                    r = m.start(ctx())
                self.assertFalse(r["ok"])
                self.assertIn("已在运行", r["error"])
                self.assertEqual(calls["spawn"], 0)
                self.assertEqual(m.st.get("state"), state)
                self.assertEqual(m.st.get("pid"), 4242)

    def test_unknown_pid_refuses_for_every_state(self):
        for state in ("off", "starting", "running", "stopping", "degraded", "error"):
            with self.subTest(state=state):
                m, probe, calls, ident = self._case(state, "unknown")
                with mock.patch.object(manager_mod, "_proc_identity", side_effect=ident):
                    r = m.start(ctx())
                self.assertFalse(r["ok"])
                self.assertEqual(calls["spawn"], 0)
                self._assert_preserved(m, m.st["config"])
                self.assertIn("状态无法确认", m.st["last_error"])
                self.assertIn("旧错误X", m.st["last_error"])
                self.assertEqual(self.taskkills, [])
                self.assertEqual(getattr(probe, "disabled", []), [])

    def test_exited_pid_requires_successful_reset_before_new_start(self):
        for state in ("off", "starting", "running", "stopping", "degraded", "error"):
            with self.subTest(state=state):
                m, probe, calls, ident = self._case(state, "exited", allow_preflight=True)
                with mock.patch.object(manager_mod, "_proc_identity", side_effect=ident):
                    r = m.start(ctx())
                self.assertTrue(r["ok"], r.get("error"))
                self.assertEqual(calls["spawn"], 1)
                self.assertEqual(m.st.get("state"), "running")
                self.assertEqual(m.st.get("pid"), 8001)
                self.assertEqual(m.st.get("engine_exe"), str(ENGINE_EXE))

    def test_exited_pid_cleanup_failure_stays_degraded_without_spawn(self):
        probe = FakeProbe()
        probe.adapter = True
        probe.disable_fails = True
        m, probe, calls, ident = self._case("degraded", "exited", probe=probe)
        with mock.patch.object(manager_mod, "_proc_identity", side_effect=ident):
            r = m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertEqual(calls["spawn"], 0)
        self.assertEqual(m.st.get("state"), "degraded")
        self.assertFalse(m.st.get("clean_exit"))
        self.assertIn("没清干净", r["error"])

    def test_no_pid_but_degraded_or_error_must_cleanup_before_start(self):
        # 无 PID 的 degraded 也先检查残留网卡/路由并验证；清理失败不得 spawn
        probe = FakeProbe()
        probe.adapter = True
        probe.disable_fails = True
        m, probe, calls, ident = self._case("degraded", "exited", old_pid=None, probe=probe)
        with mock.patch.object(manager_mod, "_proc_identity", side_effect=ident):
            r = m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertEqual(calls["spawn"], 0)
        self.assertEqual(m.st.get("state"), "degraded")
        self.assertFalse(m.st.get("clean_exit"))

    def test_no_pid_degraded_cleanup_success_then_normal_start(self):
        m, probe, calls, ident = self._case("error", "exited", old_pid=None,
                                            allow_preflight=True)
        with mock.patch.object(manager_mod, "_proc_identity", side_effect=ident):
            r = m.start(ctx())
        self.assertTrue(r["ok"], r.get("error"))
        self.assertEqual(calls["spawn"], 1)
        self.assertEqual(m.st.get("state"), "running")


class TestStartFailureBranchWrites(TunCase):
    def test_preflight_failure_with_residual_adapter_marks_degraded_not_off(self):
        self.m.st.update({"state": "off", "clean_exit": True, "pid": None})
        self.probe.adapter = True
        r = self.m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertEqual(self.spawned, [])
        self.assertEqual(self.m.st["state"], "degraded")
        self.assertFalse(self.m.st["clean_exit"])
        self.assertIn("adapter_clean", r["preflight"]["failed"])

    def test_preflight_failure_without_residual_does_not_claim_clean_exit(self):
        self.m.st.update({"state": "off", "clean_exit": True, "pid": None})
        self.probe.admin = False
        r = self.m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertEqual(self.spawned, [])
        self.assertEqual(self.m.st["state"], "off")
        self.assertFalse(self.m.st["clean_exit"])

    def test_snapshot_failure_does_not_claim_clean_exit(self):
        self.m.st.update({"state": "off", "clean_exit": True, "pid": None})
        with mock.patch.object(self.probe, "default_v4_routes", return_value=None):
            r = self.m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertEqual(self.spawned, [])
        self.assertEqual(self.m.st["state"], "off")
        self.assertFalse(self.m.st["clean_exit"])

    def test_config_generation_failure_marks_error_not_off(self):
        with mock.patch.object(cb, "build", side_effect=cb.ConfigError("bad rule")):
            r = self.m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertEqual(self.spawned, [])
        self.assertEqual(self.m.st["state"], "error")
        self.assertFalse(self.m.st["clean_exit"])
        self.assertIn("配置生成失败", self.m.st["last_error"])

    def test_spawn_failure_marks_error_and_not_clean_exit(self):
        d = self.tmp / "spawnraise"

        def boom(cmd, cwd):
            raise RuntimeError("spawn boom")

        m = TunManager(d, probe=FakeProbe(), spawn=boom)
        r = m.start(ctx())
        self.assertFalse(r["ok"])
        self.assertEqual(m.st["state"], "error")
        self.assertFalse(m.st["clean_exit"])
        self.assertIn("拉起引擎失败", m.st["last_error"])


class TestControlledRestartStopChecks(TunCase):
    """两个受控重启入口：stop 不是 dict 且 ok is not True 时绝不调用 start。"""

    STOP_FAIL_CASES = [
        ("ok_false", {"ok": False, "state": "degraded", "problems": ["旧停止失败"]}),
        ("identity_unknown", {"ok": False, "state": "degraded",
                              "problems": ["引擎进程未能终止：无法确认进程状态：ACCESS_DENIED"]}),
        ("identity_mismatch", {"ok": False, "state": "degraded",
                               "problems": ["引擎进程未能终止：映像是别的程序/创建时间不符"]}),
        ("taskkill_failed", {"ok": False, "state": "degraded",
                             "problems": ["引擎进程未能终止：taskkill 返回码 1"]}),
        ("adapter_cleanup_failed", {"ok": False, "state": "degraded",
                                    "problems": ["禁用残留网卡失败"]}),
        ("route_restore_failed", {"ok": False, "state": "degraded",
                                  "problems": ["IPv4 默认路由与启用前不一致"]}),
        ("non_dict", "not-a-dict"),
    ]

    def _fresh_running_manager(self, tag):
        d = self.tmp / f"restart-{tag}-{len(list(self.tmp.iterdir()))}"
        probe = FakeProbe()
        self.probe = probe
        self.spawned = []
        self.killed = set()
        self.taskkills = []

        def spawn(cmd, cwd):
            probe.adapter = probe.result_adapter
            probe.adapter_disabled = False
            p = FakeProc(pid=4000 + len(self.spawned))
            self.spawned.append({"cmd": cmd, "cwd": cwd, "pid": p.pid})
            return p

        m = TunManager(d, probe=probe, spawn=spawn)
        r = m.start(ctx())
        self.assertTrue(r["ok"], r.get("error"))
        return m

    def _fake_core_for_sync(self, m, target_port=17891):
        class Adapter:
            id = "target"
            preset = {"port": target_port, "label": "Target", "protocol": "mixed"}

            def preferred_endpoint(self, port):
                return {"type": "http", "port": port}

        class FakeCore:
            def __init__(self):
                self.lock = threading.RLock()
                self.tun = m
                self.adapter_obj = Adapter()

            def _adapter(self, preset_id=None):
                return self.adapter_obj

            def tun_ctx(self, preset_id=None, ensure_kernel=False):
                return {"ok": True, "outlet": {"type": "http", "host": "127.0.0.1",
                                               "port": target_port}}

            def log(self, msg):
                pass

            def _probe_endpoint(self, port):
                return "http"

        return FakeCore()

    def test_switch_outlet_never_starts_when_stop_not_ok(self):
        for name, stop_res in self.STOP_FAIL_CASES:
            with self.subTest(case=name):
                m = self._fresh_running_manager("switch-" + name)
                with mock.patch.object(m, "_api", side_effect=ConnectionError("no api")), \
                        mock.patch.object(m, "stop", return_value=stop_res), \
                        mock.patch.object(TunManager, "start",
                                          return_value={"ok": True, "called": True}) as start_spy:
                    r = m.switch_outlet("http", restart=True,
                                        ctx=ctx(outlet={"type": "http", "host": "127.0.0.1",
                                                        "port": 17890}))
                self.assertFalse(r["ok"], name)
                start_spy.assert_not_called()
                self.assertFalse(r.get("called"))
                self.assertIn("受控重启失败", r["error"])
                self.assertEqual(m.st.get("state"), "running", "失败时保留旧状态")

    def test_switch_outlet_never_starts_when_stop_raises(self):
        m = self._fresh_running_manager("switch-exc")
        with mock.patch.object(m, "_api", side_effect=ConnectionError("no api")), \
                mock.patch.object(m, "stop", side_effect=RuntimeError("stop boom")), \
                mock.patch.object(TunManager, "start",
                                  return_value={"ok": True, "called": True}) as start_spy:
            r = m.switch_outlet("http", restart=True,
                                ctx=ctx(outlet={"type": "http", "host": "127.0.0.1",
                                                "port": 17890}))
        self.assertFalse(r["ok"])
        start_spy.assert_not_called()
        self.assertIn("stop boom", r["error"])

    def test_switch_outlet_starts_only_after_stop_ok(self):
        m = self._fresh_running_manager("switch-ok")
        with mock.patch.object(m, "_api", side_effect=ConnectionError("no api")), \
                mock.patch.object(m, "stop", return_value={"ok": True, "state": "off"}), \
                mock.patch.object(TunManager, "start",
                                  return_value={"ok": True, "called": True}) as start_spy:
            r = m.switch_outlet("http", restart=True,
                                ctx=ctx(outlet={"type": "http", "host": "127.0.0.1",
                                                "port": 17890}))
        self.assertTrue(r.get("called"))
        start_spy.assert_called_once()

    def test_core_tun_outlet_sync_never_starts_when_stop_not_ok(self):
        for name, stop_res in self.STOP_FAIL_CASES:
            with self.subTest(case=name):
                m = self._fresh_running_manager("sync-" + name)
                fc = self._fake_core_for_sync(m)
                with mock.patch.object(m, "stop", return_value=stop_res), \
                        mock.patch.object(m, "start",
                                          return_value={"ok": True, "called": True}) as start_spy:
                    r = core.Core.tun_outlet_sync(fc, "target")
                self.assertFalse(r["ok"], name)
                start_spy.assert_not_called()
                self.assertFalse(r.get("called"))
                self.assertIn("受控重启失败", r["error"])
                self.assertEqual(m.st.get("state"), "running")
                self.assertEqual(m.st.get("outlet_label"), "sing-box",
                                 "停止失败不得提前改掉旧出口标签")

    def test_core_tun_outlet_sync_never_starts_when_stop_raises(self):
        m = self._fresh_running_manager("sync-exc")
        fc = self._fake_core_for_sync(m)
        with mock.patch.object(m, "stop", side_effect=RuntimeError("stop boom")), \
                mock.patch.object(m, "start",
                                  return_value={"ok": True, "called": True}) as start_spy:
            r = core.Core.tun_outlet_sync(fc, "target")
        self.assertFalse(r["ok"])
        start_spy.assert_not_called()
        self.assertIn("stop boom", r["error"])

    def test_core_tun_outlet_sync_starts_only_after_stop_ok(self):
        m = self._fresh_running_manager("sync-ok")
        fc = self._fake_core_for_sync(m)
        with mock.patch.object(m, "stop", return_value={"ok": True, "state": "off"}), \
                mock.patch.object(m, "start",
                                  return_value={"ok": True, "called": True}) as start_spy:
            r = core.Core.tun_outlet_sync(fc, "target")
        self.assertTrue(r.get("called"))
        start_spy.assert_called_once()


if __name__ == "__main__":
    unittest.main()
