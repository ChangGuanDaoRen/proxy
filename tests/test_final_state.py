"""最终收尾回归：读取状态只读、失效本地代理人工修复、对象应用真实状态、服务端串行。

所有用例都不碰真实 HKCU / 真实内核进程：注册表读写一律用内存替身，
进程存活用 core.proc_info 打桩，路径常量指向临时目录。
"""
from __future__ import annotations

import http.client
import importlib.util
import io
import json
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import core  # noqa: E402


MINIMAL = {
    "version": 1,
    "service": {"bind": "127.0.0.1", "port": 8801, "allow_lan": False,
                "auth_enabled": False, "auth_token": ""},
    "proxy": {"unified_port": 17890, "scope": "none", "browsers": [],
              "objects": [
                  {"id": "A", "name": "浏览器 A", "kind": "browser",
                   "path": "C:/does/not/exist/browser-a.exe", "profile": "",
                   "proxy_server": "", "extra_args": "", "home_url": "about:blank"},
                  {"id": "B", "name": "浏览器 B", "kind": "browser",
                   "path": "C:/does/not/exist/browser-b.exe", "profile": "",
                   "proxy_server": "", "extra_args": "", "home_url": "about:blank"},
              ],
              "active_objects": []},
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
    "sources": [], "templates": [],
    "update": {"min_size": 64, "max_size": 2097152},
}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="finalstate-"))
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
        self.write_config(json.loads(json.dumps(MINIMAL)))
        self.writes = []          # 注册表写入记录（真实写入一律被拦截）
        self.reg = {"enable": 0, "server": "", "autoconfig": "",
                    "has_enable": True, "has_server": False, "has_autoconfig": False}
        for patcher in (
            mock.patch.object(core.Core, "_make_tun_manager", lambda self: None),
            mock.patch.object(core.Core, "_write_proxy",
                              staticmethod(lambda en, sv, ac=None: self.writes.append(("legacy", en, sv, ac)))),
            mock.patch.object(core.Core, "_write_proxy_fields_exact",
                              staticmethod(lambda f: self._write_exact(f))),
            mock.patch.object(core.Core, "_read_proxy_fields",
                              staticmethod(lambda: dict(self.reg))),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self):
        for n, v in self.saved.items():
            setattr(core, n, v)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write_exact(self, f):
        self.writes.append(("exact", dict(f or {})))
        self.reg = dict(f or {})

    def write_config(self, cfg):
        core.CONFIG_PATH.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")

    def set_reg(self, **kw):
        base = {"enable": 1, "server": "127.0.0.1:8080", "autoconfig": "",
                "has_enable": True, "has_server": True, "has_autoconfig": False}
        base.update(kw)
        self.reg = base

    def make(self):
        return core.Core()

    def arm_dead_track(self, c, host="127.0.0.1", port=8080, seconds_ago=5.0):
        """把防抖状态推成「无监听已持续 seconds_ago 秒、已确认 1 次」。

        这样下一次诊断就真实达到 PROXY_DEAD_CONFIRM_SECONDS 门槛：
        不 sleep、不改生产阈值，只改「第一次发现无监听的时间」。
        """
        now = time.time()
        c._proxy_dead_track = {"key": f"{host}:{port}",
                               "first_at": now - seconds_ago,
                               "count": 1, "last_at": now - 1.0}

    def snap(self):
        """当前注册表代理快照（与诊断回给前端的那份同形）。"""
        return dict(self.reg)

    def alive_proc(self, alive_pids):
        def fake(pid):
            try:
                p = int(pid)
            except Exception:
                return {"status": "exited", "alive": False, "exe": None, "created": None,
                        "winerror": 0, "error": ""}
            alive = p in alive_pids
            return {"status": "running" if alive else "exited", "alive": alive,
                    "exe": "fake.exe", "created": 111, "winerror": 0, "error": ""}
        return fake


class TestStateReadOnly(Base):
    def test_repeated_core_state_never_writes_registry(self):
        self.set_reg()
        c = self.make()
        before_state = core.STATE_PATH.read_bytes() if core.STATE_PATH.is_file() else b""
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)):
            states = [c.state() for _ in range(5)]
            self.assertEqual(self.writes, [], "Core.state() 不得写注册表")
        for st in states:
            d = st["proxy_diag"]
            self.assertEqual(d["current"]["server"], "127.0.0.1:8080")   # ProxyServer 未被清掉
            self.assertEqual(d["port"], 8080)
            self.assertIs(d["listening"], False)
            self.assertTrue(d["checked_at"])
            self.assertTrue(d["suggested_action"])
            self.assertIn(d["conclusion"], ("unverified", "unreachable"))
        after_state = core.STATE_PATH.read_bytes() if core.STATE_PATH.is_file() else b""
        self.assertEqual(before_state, after_state, "Core.state() 不得改 state.json")
        self.assertEqual(self.reg["server"], "127.0.0.1:8080")
        self.assertEqual(self.reg["enable"], 1)

    def test_confirmed_unreachable_is_diagnostic_only(self):
        self.set_reg()
        c = self.make()
        self.arm_dead_track(c)          # 无监听已持续 5 秒，下一次诊断即过门槛
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)):
            d = c.proxy_diagnostic()
            st = c.state()
        self.assertEqual(d["conclusion"], "unreachable")
        self.assertTrue(d["can_disable"])
        self.assertIn("关闭失效本地代理", d["suggested_action"])
        self.assertEqual(st["proxy_diag"]["conclusion"], "unreachable")
        self.assertEqual(self.writes, [])
        self.assertEqual(self.reg["enable"], 1)
        self.assertEqual(self.reg["server"], "127.0.0.1:8080")

    def test_state_does_not_cleanup_dead_kernel(self):
        cfg = json.loads(json.dumps(MINIMAL))
        cfg["proxy"]["active_objects"] = ["A"]
        self.write_config(cfg)
        self.set_reg(enable=0, server="", has_server=False)
        c = self.make()
        c.st["kernel_pid"] = 4242
        c.st["kernel_exe"] = "fake.exe"
        c.st["kernel_created"] = 111
        c.st["system_proxy_modified"] = True
        c.st["proxy_original"] = {"enable": 0, "server": "", "autoconfig": "",
                                  "has_enable": True, "has_server": False, "has_autoconfig": False}
        c._save_state()
        with mock.patch.object(core, "proc_identity", self.alive_proc(set())):
            st = c.state()
        self.assertTrue(st["kernel_dead"])
        self.assertTrue(c.st.get("system_proxy_modified"), "state() 不应还原本项目代理")
        self.assertEqual(c.config["proxy"]["active_objects"], ["A"], "state() 不应清空选择")
        self.assertEqual(self.writes, [], "state() 不应写注册表")
        # 看门狗走的 reconcile_dead_kernel 才做清理
        with mock.patch.object(core, "proc_identity", self.alive_proc(set())):
            r = c.reconcile_dead_kernel()
        self.assertTrue(r["changed"])
        self.assertFalse(c.st.get("system_proxy_modified"))
        self.assertEqual(c.config["proxy"]["active_objects"], [])

    def test_http_get_state_never_writes_registry(self):
        """在隔离子进程同进程环境里加载 server.py，多次 GET /api/state 验证只读。"""
        self.set_reg()
        c_pre = self.make()
        self.assertEqual(self.writes, [])
        # 写一份干净 state（没有 kernel pid），让 import server 时不会触发自愈
        c_pre._save_state()
        state_before = core.STATE_PATH.read_bytes()
        mod_name = "server_readonly_test_mod"
        spec = importlib.util.spec_from_file_location(mod_name, ROOT / "server.py")
        srv_mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = srv_mod
        try:
            with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)):
                spec.loader.exec_module(srv_mod)
                import http.server
                server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), srv_mod.Handler)
                port = server.server_address[1]
                t = threading.Thread(target=server.serve_forever, daemon=True)
                t.start()
                try:
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    for _ in range(3):
                        with opener.open(f"http://127.0.0.1:{port}/api/state", timeout=5) as resp:
                            data = json.loads(resp.read().decode("utf-8"))
                        self.assertTrue(data.get("ok"))
                        d = data["state"]["proxy_diag"]
                        self.assertEqual(d["current"]["server"], "127.0.0.1:8080")
                        self.assertEqual(d["port"], 8080)
                        self.assertIs(d["listening"], False)
                        self.assertTrue(d["checked_at"])
                    self.assertEqual(self.writes, [], "GET /api/state 不得写注册表")
                    self.assertEqual(self.reg["enable"], 1)
                    self.assertEqual(self.reg["server"], "127.0.0.1:8080")
                finally:
                    server.shutdown()
                    server.server_close()
                    t.join(timeout=3)
        finally:
            sys.modules.pop(mod_name, None)


class TestCoreProcessIdentity(Base):
    def _seed(self, c, created=111, exe="fake.exe"):
        c.st.update({"kernel_pid": 4321, "kernel_exe": exe, "kernel_created": created,
                     "kernel_preset": "singbox", "protocol": "mixed"})
        c._save_state()

    def _ident(self, exe="fake.exe", created=111, status="running"):
        return {"status": status, "alive": status == "running", "exe": exe,
                "created": created, "winerror": 0, "error": ""}

    def test_pid_reused_by_other_exe_is_not_kernel_alive_and_reconciles_without_kill(self):
        c = self.make()
        self._seed(c)
        ident = self._ident(exe=r"C:\Windows\System32\notepad.exe")
        with mock.patch.object(core, "proc_identity", return_value=ident), \
                mock.patch.object(core.subprocess, "run",
                                  side_effect=AssertionError("不得杀被复用的 PID")):
            st = c.state()
            mode = c.mode()
            r = c.reconcile_dead_kernel()
        self.assertIsNone(st["pid"])
        self.assertTrue(st["kernel_dead"])
        self.assertEqual(st["kernel_process_status"], "exited")
        self.assertIn("复用", st["kernel_process_error"])
        self.assertEqual(mode["mode"], "off")
        self.assertTrue(r.get("changed"))
        self.assertIsNone(c.st.get("kernel_pid"))

    def test_pid_reused_by_same_exe_new_created_is_not_alive(self):
        c = self.make()
        self._seed(c, created=111)
        ident = self._ident(created=999)
        with mock.patch.object(core, "proc_identity", return_value=ident):
            st = c.state()
            mode = c.mode()
        self.assertIsNone(st["pid"])
        self.assertTrue(st["kernel_dead"], "身份不匹配按原进程已退出处理")
        self.assertEqual(mode["mode"], "off")
        self.assertIn("创建时间", st["kernel_process_error"])

    def test_legacy_missing_created_is_unknown_and_preserved(self):
        c = self.make()
        self._seed(c, created=None)
        ident = self._ident(created=111)
        with mock.patch.object(core, "proc_identity", return_value=ident), \
                mock.patch.object(core.subprocess, "run",
                                  side_effect=AssertionError("身份不完整不得杀")):
            st = c.state()
            r = c.reconcile_dead_kernel()
        self.assertEqual(st["kernel_process_status"], "unknown")
        self.assertIsNone(st["pid"])
        self.assertFalse(st["kernel_dead"])
        self.assertIn("创建时间", st["kernel_process_error"])
        self.assertTrue(r.get("unknown"))
        self.assertEqual(c.st.get("kernel_pid"), 4321)

    def test_identity_query_unknown_is_fail_closed(self):
        c = self.make()
        self._seed(c)
        ident = {"status": "unknown", "alive": False, "exe": None, "created": None,
                 "winerror": 5, "error": "OpenProcess 拒绝访问（ERROR_ACCESS_DENIED）"}
        with mock.patch.object(core, "proc_identity", return_value=ident), \
                mock.patch.object(core.subprocess, "run",
                                  side_effect=AssertionError("状态未知不得杀")):
            st = c.state()
            r = c.reconcile_dead_kernel()
        self.assertEqual(st["kernel_process_status"], "unknown")
        self.assertIsNone(st["pid"])
        self.assertIn("ACCESS_DENIED", st["kernel_process_error"])
        self.assertTrue(r.get("unknown"))
        self.assertEqual(c.st.get("kernel_pid"), 4321)


class TestProxyRepair(Base):
    """关闭失效本地代理的确认链：门槛、快照核对、写前复检，失败一律注册表零写入。

    原来的写法靠「一次无监听检测 + confirm=True」就直接成功，等于把生产环境的
    1.5 秒复检门槛压掉来迁就测试；这里改成用 arm_dead_track() 把「第一次发现
    无监听的时间」推到过去，让真实门槛自己满足。
    """

    def _closed_ref(self):
        return mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False))

    def test_disable_and_restore_exact_fields(self):
        self.set_reg(enable=1, server="127.0.0.1:8080", autoconfig="",
                     has_enable=True, has_server=True, has_autoconfig=False)
        c = self.make()
        self.arm_dead_track(c)
        with self._closed_ref():
            self.assertFalse(c.disable_dead_local_proxy(False)["ok"])
            self.assertEqual(self.writes, [])
            r = c.disable_dead_local_proxy(True, self.snap())
        self.assertTrue(r["ok"], r.get("error"))
        self.assertEqual(self.reg["enable"], 0)
        self.assertEqual(self.reg["server"], "127.0.0.1:8080")     # 保留原值
        self.assertFalse(self.reg["has_autoconfig"])
        self.assertEqual(c.st["proxy_repair"]["original"]["server"], "127.0.0.1:8080")
        rr = c.restore_repaired_proxy()
        self.assertTrue(rr["ok"], rr.get("error"))
        self.assertEqual(self.reg["enable"], 1)
        self.assertEqual(self.reg["server"], "127.0.0.1:8080")
        self.assertFalse(self.reg["has_autoconfig"])
        self.assertIsNone(c.st["proxy_repair"])

    def test_single_check_below_threshold_refuses(self):
        """只有一次无监听检测（未满 1.5 秒）：confirm + 快照齐全也不许写注册表。"""
        self.set_reg()
        c = self.make()
        with self._closed_ref():
            r = c.disable_dead_local_proxy(True, self.snap())
        self.assertFalse(r["ok"], r)
        self.assertIn("连续两次", r["error"])
        self.assertIn("未修改系统代理", r["error"])
        self.assertEqual(self.writes, [], "未达门槛时注册表必须零写入")
        self.assertEqual(self.reg["enable"], 1)
        self.assertIsNone(c.st.get("proxy_repair"), "未达门槛时也不得留下修复记录")

    def test_confirmed_track_allows_disable(self):
        """连续检测无监听且超过确认门槛：允许关闭，且只动 ProxyEnable。"""
        self.set_reg()
        c = self.make()
        self.arm_dead_track(c, seconds_ago=float(core.Core.PROXY_DEAD_CONFIRM_SECONDS) + 1.0)
        with self._closed_ref():
            r = c.disable_dead_local_proxy(True, self.snap())
        self.assertTrue(r["ok"], r.get("error"))
        self.assertEqual(self.reg["enable"], 0)
        self.assertEqual(self.reg["server"], "127.0.0.1:8080")
        self.assertEqual(len(self.writes), 1, "只写一次，且只改 ProxyEnable")
        self.assertEqual(self.writes[0][0], "exact")
        self.assertEqual(self.writes[0][1]["enable"], 0)
        self.assertTrue(self.writes[0][1]["has_server"])
        self.assertFalse(self.writes[0][1]["has_autoconfig"])

    def test_missing_snapshot_refuses(self):
        """confirm=True 不能代替快照：没有快照就无从核对，直接拒绝。"""
        self.set_reg()
        c = self.make()
        self.arm_dead_track(c)
        with self._closed_ref():
            r = c.disable_dead_local_proxy(True)
        self.assertFalse(r["ok"])
        self.assertIn("快照", r["error"])
        self.assertEqual(self.writes, [])
        self.assertEqual(self.reg["enable"], 1)

    def test_snapshot_rewritten_by_outside_program_refuses(self):
        """弹窗展示的是 127.0.0.1:8080，确认期间被外部程序改成 9099：拒绝执行。

        这里把新目标的防抖状态也推过门槛（外部改写早于 1.5 秒发生），
        好让拒绝真的发生在「快照比对」这一步，而不是因为门槛不足。
        """
        self.set_reg()
        c = self.make()
        shown = self.snap()                                 # 用户看到并确认的那一份
        self.reg = dict(shown, server="127.0.0.1:9099")     # 外部程序改写
        self.arm_dead_track(c, port=9099)
        with self._closed_ref():
            d = c.proxy_diagnostic()
            self.assertEqual(d["conclusion"], "unreachable", d.get("reason"))
            r = c.disable_dead_local_proxy(True, shown)
        self.assertFalse(r["ok"], r)
        self.assertIn("确认期间被改动", r["error"])
        self.assertIn("127.0.0.1:9099", r["error"])
        self.assertEqual(self.writes, [], "快照不一致时注册表零写入")
        self.assertEqual(self.reg["enable"], 1)
        self.assertIsNone(c.st.get("proxy_repair"))

    def test_port_relistened_during_confirm_refuses(self):
        """诊断那一刻无监听，写前复检时端口又活了：取消，注册表零写入。"""
        self.set_reg()
        c = self.make()
        self.arm_dead_track(c)
        probes = {"n": 0}

        def fake_open(port, timeout=0.5):
            probes["n"] += 1
            return probes["n"] > 1          # 第 1 次（诊断）无监听，第 2 次（写前）有监听

        with mock.patch.object(core.Core, "port_open", staticmethod(fake_open)):
            r = c.disable_dead_local_proxy(True, self.snap())
        self.assertEqual(probes["n"], 2, "必须真的在写前又探了一次")
        self.assertFalse(r["ok"], r)
        self.assertIn("恢复监听", r["error"])
        self.assertEqual(self.writes, [])
        self.assertEqual(self.reg["enable"], 1)

    def test_restore_exact_when_original_server_missing(self):
        c = self.make()
        c.st["proxy_repair"] = {
            "at": "2026-12-14 18:00:00",
            "original": {"enable": 1, "server": "", "autoconfig": "",
                         "has_enable": True, "has_server": False, "has_autoconfig": False},
            "state": "applied",
        }
        self.reg = {"enable": 0, "server": "127.0.0.1:8080", "autoconfig": "",
                    "has_enable": True, "has_server": True, "has_autoconfig": False}
        rr = c.restore_repaired_proxy()
        self.assertTrue(rr["ok"], rr.get("error"))
        self.assertFalse(self.reg["has_server"])
        self.assertEqual(self.reg["server"], "")
        self.assertEqual(self.reg["enable"], 1)

    def test_save_state_failure_aborts_before_registry_write(self):
        self.set_reg()
        c = self.make()
        self.arm_dead_track(c)
        with self._closed_ref(), mock.patch.object(c, "_save_state", side_effect=OSError("磁盘满")):
            r = c.disable_dead_local_proxy(True, self.snap())
        self.assertFalse(r["ok"])
        self.assertIn("保存原始系统代理失败", r["error"])
        self.assertEqual(self.writes, [])
        self.assertEqual(self.reg["enable"], 1)
        self.assertIsNone(c.st.get("proxy_repair"))

    def test_write_failure_reports_and_keeps_original(self):
        self.set_reg()
        c = self.make()
        self.arm_dead_track(c)

        def boom(f):
            raise OSError("拒绝访问")

        c._write_proxy_fields_exact = boom
        with self._closed_ref():
            r = c.disable_dead_local_proxy(True, self.snap())
        self.assertFalse(r["ok"])
        self.assertIn("写入系统代理失败", r["error"])
        self.assertIsNone(c.st.get("proxy_repair"))
        self.assertEqual(self.reg["enable"], 1)
        self.assertEqual(self.reg["server"], "127.0.0.1:8080")

    def test_restore_failure_keeps_record(self):
        self.set_reg()
        c = self.make()
        self.arm_dead_track(c)
        with self._closed_ref():
            self.assertTrue(c.disable_dead_local_proxy(True, self.snap())["ok"])
        real = c._write_proxy_fields_exact
        c._write_proxy_fields_exact = lambda f: (_ for _ in ()).throw(OSError("写不进去"))
        rr = c.restore_repaired_proxy()
        self.assertFalse(rr["ok"])
        self.assertIsNotNone(c.st.get("proxy_repair"))
        c._write_proxy_fields_exact = real
        self.assertTrue(c.restore_repaired_proxy()["ok"])
        self.assertEqual(self.reg["enable"], 1)

    def test_remote_pac_modified_not_actionable(self):
        """外部 PAC、远程代理、本项目自设的代理都不能被误处理。"""
        c = self.make()
        for kw, want in (
            (dict(server="10.0.0.1:8080"), "remote_or_other"),
            (dict(autoconfig="http://192.168.1.5/proxy.pac", has_autoconfig=True), "pac"),
            (dict(enable=0), "disabled"),
        ):
            self.set_reg(**kw)
            self.arm_dead_track(c)
            with self._closed_ref():
                d = c.proxy_diagnostic()
                r = c.disable_dead_local_proxy(True, self.snap())
            self.assertEqual(d["conclusion"], want)
            self.assertFalse(d["can_disable"])
            self.assertFalse(r["ok"])
            self.assertEqual(self.writes, [])
            self.assertEqual(self.reg.get("enable"), kw.get("enable", 1))
        self.set_reg()
        self.arm_dead_track(c)
        c.st["system_proxy_modified"] = True
        with self._closed_ref():
            d = c.proxy_diagnostic()
            r = c.disable_dead_local_proxy(True, self.snap())
        self.assertEqual(d["conclusion"], "managed_by_panel")
        self.assertFalse(r["ok"])
        self.assertEqual(self.writes, [])

    def test_diagnostic_exposes_presence_snapshot(self):
        """诊断要带回快照（含存在性），前端才能把「用户看到的」原样交回后端。"""
        self.set_reg()
        c = self.make()
        with self._closed_ref():
            d = c.proxy_diagnostic()
        snap = d["snapshot"]
        self.assertEqual(snap["server"], "127.0.0.1:8080")
        self.assertTrue(snap["has_server"])
        self.assertFalse(snap["has_autoconfig"])
        self.assertEqual(d["current"]["has_server"], True)
        self.assertEqual(self.writes, [])


class TestSetActiveRealState(Base):
    def _fake_start(self, c):
        def fake(preset_id, *a, **k):
            c.st.update({"kernel_pid": 4242, "kernel_exe": "fake.exe",
                         "kernel_created": 111, "kernel_preset": preset_id,
                         "protocol": "mixed"})
            c._save_state()
            return {"ok": True, "pid": 4242, "port": 17890}
        return fake

    def test_no_kernel_rolls_back_selection(self):
        c = self.make()
        with mock.patch.object(core.Core, "_selected_kernel_id", return_value=""), \
                mock.patch.object(core, "proc_identity", self.alive_proc(set())), \
                mock.patch.object(core.Core, "start") as start:
            r = c.set_active_objects(["A"])
        self.assertFalse(r["ok"])
        self.assertEqual(r["status"], "failed")
        self.assertFalse(r["saved"])
        self.assertEqual(r["active_objects"], [])
        self.assertEqual(c.config["proxy"]["active_objects"], [])
        self.assertIn("没有可用内核", r["error"])
        self.assertFalse(start.called)

    def test_kernel_start_failure_rolls_back_and_reports_failure(self):
        cfg = json.loads(json.dumps(MINIMAL))
        cfg["proxy"]["active_objects"] = ["A"]
        self.write_config(cfg)
        c = self.make()
        with mock.patch.object(core.Core, "start", return_value={"ok": False, "error": "boom"}), \
                mock.patch.object(core, "proc_identity", self.alive_proc(set())):
            r = c.set_active_objects(["A", "B"])
        self.assertFalse(r["ok"])
        self.assertTrue(r["rolled_back"])
        self.assertFalse(r["saved"])
        self.assertFalse(r["applied"])
        self.assertEqual(r["status"], "failed")
        self.assertIn("内核启动失败", r["error"])
        self.assertEqual(c.config["proxy"]["active_objects"], ["A"])
        self.assertEqual(r["active_objects"], ["A"])

    def test_kernel_runs_but_browser_apply_fails_is_partial_not_applied(self):
        c = self.make()
        c.start = self._fake_start(c)
        with mock.patch.object(core, "proc_identity", self.alive_proc({4242})):
            r = c.set_active_objects(["A"])
        self.assertTrue(r["ok"])
        self.assertTrue(r["saved"])
        self.assertTrue(r["kernel_running"])
        self.assertFalse(r["applied"], "浏览器没启动不能报 applied")
        self.assertEqual(r["status"], "partial")
        self.assertFalse(r["browser_running"])
        self.assertIn("A", r["missing"])
        self.assertIn("已记住选择", r["status_text"])
        self.assertEqual(c.config["proxy"]["active_objects"], ["A"])

    def test_kernel_switch_failure_is_partial_with_warning(self):
        cfg = json.loads(json.dumps(MINIMAL))
        cfg["proxy"]["active_objects"] = ["A"]
        self.write_config(cfg)
        c = self.make()
        c.st.update({"kernel_pid": 4242, "kernel_exe": "fake.exe",
                     "kernel_created": 111, "kernel_preset": "singbox",
                     "protocol": "mixed"})
        c._save_state()
        with mock.patch.object(core.Core, "_selected_kernel_id", return_value="xray"), \
                mock.patch.object(core.Core, "switch_kernel", return_value={"ok": False, "error": "切不过去"}), \
                mock.patch.object(core, "proc_identity", self.alive_proc({4242})):
            r = c.set_active_objects(["A"])
        self.assertTrue(r["ok"])
        self.assertEqual(r["status"], "partial")
        self.assertIn("切换到选中内核失败", r["warning"])
        self.assertFalse(r["applied"])

    def test_state_lock_serializes_concurrent_mutations(self):
        c = self.make()
        entered = threading.Event()
        release = threading.Event()
        def slow_start(preset_id, *a, **k):
            entered.set()
            release.wait(3)
            c.st.update({"kernel_pid": 4242, "kernel_exe": "fake.exe",
                         "kernel_created": 111, "kernel_preset": preset_id,
                         "protocol": "mixed"})
            return {"ok": True, "pid": 4242, "port": 17890}
        c.start = slow_start
        out = {}
        with mock.patch.object(core, "proc_identity", self.alive_proc({4242})):
            t1 = threading.Thread(target=lambda: out.__setitem__("r1", c.set_active_objects(["A"])))
            t1.start()
            self.assertTrue(entered.wait(2), "第一个操作应进入 start")
            t2 = threading.Thread(target=lambda: out.__setitem__("r2", c.set_active_objects([])))
            t2.start()
            time.sleep(0.25)
            self.assertTrue(t2.is_alive(), "第二个变更必须等第一个事务结束（服务端锁）")
            release.set()
            t1.join(timeout=5)
            t2.join(timeout=5)
        self.assertTrue(out["r1"]["ok"])
        self.assertTrue(out["r2"]["ok"])
        self.assertEqual(c.config["proxy"]["active_objects"], [])


class TestObjectIdValidation(Base):
    def test_object_add_rejects_unsafe_id_and_accepts_safe_id(self):
        c = self.make()
        exe = self.tmp / "browser.exe"
        exe.write_text("stub", encoding="utf-8")
        bad = c.object_add({"id": "x');alert(1);//", "name": "测试", "path": str(exe)})
        self.assertFalse(bad.get("ok"))
        self.assertIn("ID", bad.get("error", ""))
        good = c.object_add({"id": "obj-safe_1:a", "name": "测试", "path": str(exe)})
        self.assertTrue(good.get("ok"), good.get("error"))
        self.assertEqual(good.get("id"), "obj-safe_1:a")
        self.assertFalse(c.object_add({"id": "obj-2", "name": "bad\nname", "path": str(exe)}).get("ok"))
        self.assertFalse(c.object_update("obj-safe_1:a", "not-a-dict").get("ok"))

    def test_nodes_api_rejects_unsafe_tag(self):
        c = self.make()
        bad = c.nodes_patch("t');alert(1)//", {"enabled": True})
        self.assertFalse(bad.get("ok"))
        self.assertIn("tag", bad.get("error", ""))
        self.assertFalse(c.nodes_delete("bad tag").get("ok"))
        self.assertFalse(c.pool_select("bad tag").get("ok"))


class TestServiceSecurity(Base):
    """LAN 安全边界：allow_lan=false 只能绑回环；allow_lan=true 必须有令牌认证。"""

    def _cfg(self, c):
        return json.loads(json.dumps(c.config))

    def test_allow_lan_requires_token_auth(self):
        c = self.make()
        cfg = self._cfg(c)
        cfg["service"].update({"allow_lan": True, "auth_enabled": False, "auth_token": ""})
        r = c.save_config(cfg)
        self.assertFalse(r.get("ok"))
        self.assertIn("认证", r.get("error", ""))
        cfg["service"].update({"auth_enabled": True, "auth_token": ""})
        self.assertFalse(c.save_config(cfg).get("ok"))
        cfg["service"].update({"auth_enabled": True, "auth_token": "tok123"})
        r = c.save_config(cfg)
        self.assertTrue(r.get("ok"), r.get("error"))
        self.assertTrue(r.get("restart_required"))
        self.assertIn("重启", r.get("restart_hint", ""))

    def test_cannot_downgrade_lan_to_no_auth(self):
        c = self.make()
        cfg = self._cfg(c)
        cfg["service"].update({"allow_lan": True, "auth_enabled": True, "auth_token": "tok123"})
        self.assertTrue(c.save_config(cfg).get("ok"))
        cfg2 = self._cfg(c)
        cfg2["service"]["auth_enabled"] = False
        r = c.save_config(cfg2)
        self.assertFalse(r.get("ok"))
        cfg3 = self._cfg(c)
        cfg3["service"]["auth_token"] = ""
        self.assertFalse(c.save_config(cfg3).get("ok"))

    def test_auth_enabled_requires_token_even_when_lan_disabled(self):
        c = self.make()
        cfg = self._cfg(c)
        cfg["service"].update({"allow_lan": False, "auth_enabled": True, "auth_token": ""})
        r = c.save_config(cfg)
        self.assertFalse(r.get("ok"))
        self.assertIn("auth_token", r.get("error", ""))
        cfg["service"]["auth_token"] = "local-token"
        r2 = c.save_config(cfg)
        self.assertTrue(r2.get("ok"), r2.get("error"))

    def test_bind_must_be_loopback_when_lan_disabled(self):
        c = self.make()
        for bad in ("0.0.0.0", "192.168.1.5"):
            cfg = self._cfg(c)
            cfg["service"].update({"bind": bad, "allow_lan": False})
            r = c.save_config(cfg)
            self.assertFalse(r.get("ok"), bad)
            self.assertIn("回环", r.get("error", ""))
        cfg = self._cfg(c)
        cfg["service"]["bind"] = "127.0.0.1"
        r = c.save_config(cfg)
        self.assertTrue(r.get("ok"), r.get("error"))
        self.assertFalse(r.get("restart_required"))


class TestServiceSecurityStrict(Base):
    """第二轮：service 配置严格类型 + LAN 认证持久化 fail-closed。"""

    def _cfg(self, c):
        return json.loads(json.dumps(c.config))

    def test_service_bool_fields_reject_strings_and_port_reject_bool(self):
        c = self.make()
        cases = [
            ("allow_lan_string_false", {"allow_lan": "false"}),
            ("allow_lan_string_true", {"allow_lan": "true"}),
            ("auth_enabled_string_false", {"auth_enabled": "false"}),
            ("auth_enabled_string_true", {"auth_enabled": "true"}),
            ("auth_token_non_string", {"auth_token": 123}),
            ("port_bool_true", {"port": True}),
            ("port_bool_false", {"port": False}),
            ("port_string", {"port": "8801"}),
            ("port_zero", {"port": 0}),
        ]
        for label, patch_svc in cases:
            with self.subTest(case=label):
                cfg = self._cfg(c)
                cfg["service"].update(patch_svc)
                r = c.save_config(cfg)
                self.assertFalse(r.get("ok"), label)
                self.assertIn("service", str(r.get("error") or ""), label)

    def test_ensure_lan_auth_save_failure_raises_and_does_not_claim_success(self):
        c = self.make()
        cfg = self._cfg(c)
        cfg["service"].update({"allow_lan": True, "auth_enabled": False, "auth_token": ""})
        self.write_config(cfg)
        c.config = json.loads(json.dumps(cfg))
        with mock.patch.object(c, "save_config",
                               return_value={"ok": False, "error": "disk full"}) as sc:
            with self.assertRaises(RuntimeError) as cm:
                c.ensure_lan_auth()
        self.assertIn("LAN 认证保存失败", str(cm.exception))
        self.assertIn("disk full", str(cm.exception))
        self.assertTrue(sc.called)
        self.assertIs(c.config["service"].get("auth_enabled"), False)
        self.assertEqual(c.config["service"].get("auth_token"), "")
        disk = json.loads(core.CONFIG_PATH.read_text(encoding="utf-8"))
        self.assertIs(disk["service"].get("auth_enabled"), False)
        self.assertEqual(disk["service"].get("auth_token"), "")

    def test_ensure_lan_auth_save_config_exception_wrapped(self):
        c = self.make()
        cfg = self._cfg(c)
        cfg["service"].update({"allow_lan": True, "auth_enabled": False, "auth_token": ""})
        self.write_config(cfg)
        c.config = json.loads(json.dumps(cfg))
        with mock.patch.object(c, "save_config", side_effect=OSError("拒绝访问")):
            with self.assertRaises(RuntimeError) as cm:
                c.ensure_lan_auth()
        self.assertIn("LAN 认证保存失败", str(cm.exception))
        self.assertIn("OSError", str(cm.exception))

    def test_ensure_lan_auth_success_persists_token_and_memory_matches_disk(self):
        c = self.make()
        cfg = self._cfg(c)
        cfg["service"].update({"allow_lan": True, "auth_enabled": False, "auth_token": ""})
        self.write_config(cfg)
        c.config = json.loads(json.dumps(cfg))
        token, created = c.ensure_lan_auth()
        self.assertTrue(created)
        self.assertTrue(isinstance(token, str) and token.strip())
        self.assertIs(c.config["service"].get("allow_lan"), True)
        self.assertIs(c.config["service"].get("auth_enabled"), True)
        self.assertEqual(c.config["service"].get("auth_token"), token)
        disk = json.loads(core.CONFIG_PATH.read_text(encoding="utf-8"))
        self.assertIs(disk["service"].get("allow_lan"), True)
        self.assertIs(disk["service"].get("auth_enabled"), True)
        self.assertEqual(disk["service"].get("auth_token"), token)
        self.assertNotIn(token, "\n".join(c.logs), "令牌不得进入 Core.log")
        token2, created2 = c.ensure_lan_auth()
        self.assertEqual(token2, token)
        self.assertFalse(created2)

    def test_ensure_lan_auth_existing_token_repairs_missing_disk_config(self):
        c = self.make()
        cfg = self._cfg(c)
        cfg["service"].update({"allow_lan": True, "auth_enabled": True, "auth_token": "keep-me"})
        self.write_config(cfg)
        c.config = json.loads(json.dumps(cfg))
        core.CONFIG_PATH.unlink()
        token, created = c.ensure_lan_auth()
        self.assertEqual(token, "keep-me")
        self.assertFalse(created)
        disk = json.loads(core.CONFIG_PATH.read_text(encoding="utf-8"))
        self.assertEqual(disk["service"]["auth_token"], "keep-me")
        self.assertIs(disk["service"]["auth_enabled"], True)

    def test_unified_port_rejects_bool_string_and_out_of_range_without_side_effects(self):
        c = self.make()
        before_disk = core.CONFIG_PATH.read_bytes()
        before_cfg = json.loads(json.dumps(c.config))
        for bad in (True, False, "17890", 0, -1, 65536):
            with self.subTest(bad=bad):
                cfg = json.loads(json.dumps(c.config))
                cfg["proxy"]["unified_port"] = bad
                r = c.save_config(cfg)
                self.assertFalse(r.get("ok"), f"unified_port={bad!r} 不应被接受")
                self.assertIn("统一代理端口", str(r.get("error") or ""))
                self.assertEqual(core.CONFIG_PATH.read_bytes(), before_disk)
                self.assertEqual(c.config, before_cfg)
        cfg = json.loads(json.dumps(c.config))
        cfg["proxy"]["unified_port"] = 17890
        r = c.save_config(cfg)
        self.assertTrue(r.get("ok"), r.get("error"))


class TestServerOriginSecurity(Base):
    """Host/Origin/Content-Type/认证安全边界。"""

    def _load_server(self):
        self.set_reg()
        c = self.make()
        c._save_state()
        name = "server_sec_test_mod"
        spec = importlib.util.spec_from_file_location(name, ROOT / "server.py")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        self.addCleanup(lambda: sys.modules.pop(name, None))
        spec.loader.exec_module(mod)
        return mod

    @staticmethod
    def _handler(mod, peer, host="127.0.0.1:8801", auth=None, **headers):
        h = object.__new__(mod.Handler)
        h.client_address = (peer, 12345)
        h.headers = {"Host": host}
        if auth is not None:
            h.headers["Authorization"] = auth
        h.headers.update(headers)
        return h

    def _service(self, **kw):
        svc = {"bind": "127.0.0.1", "port": 8801, "allow_lan": False,
               "auth_enabled": False, "auth_token": ""}
        svc.update(kw)
        return svc

    def test_forged_host_from_remote_peer_rejected(self):
        mod = self._load_server()
        mod.C.config = {"service": self._service()}
        h = self._handler(mod, "192.168.1.50", host="localhost:8801")
        self.assertFalse(mod.Handler._host_ok(h), "非回环来源伪造 Host 不得绕过")
        h2 = self._handler(mod, "10.0.0.8", host="127.0.0.1:8801")
        self.assertFalse(mod.Handler._host_ok(h2))

    def test_valid_local_hosts_allowed_and_evil_hosts_rejected(self):
        mod = self._load_server()
        mod.C.config = {"service": self._service()}
        for host in ("localhost:8801", "127.0.0.1:8801", "[::1]:8801"):
            h = self._handler(mod, "127.0.0.1", host=host)
            self.assertTrue(mod.Handler._host_ok(h), host)
        for host in ("evil.example:8801", "localhost:9999", "127.0.0.1:9999",
                     "127.0.0.1", "", "localhost:8801,evil.example"):
            h = self._handler(mod, "127.0.0.1", host=host)
            self.assertFalse(mod.Handler._host_ok(h), host)

    def test_allow_lan_allows_remote_peer_with_matching_host_port(self):
        mod = self._load_server()
        mod.C.config = {"service": self._service(allow_lan=True, auth_enabled=True, auth_token="t")}
        self.assertTrue(mod.Handler._host_ok(self._handler(mod, "192.168.1.50",
                                                           host="192.168.1.50:8801")))
        self.assertFalse(mod.Handler._host_ok(self._handler(mod, "192.168.1.50",
                                                            host="192.168.1.50:9999")))

    def test_auth_ok_compare_and_fail_closed(self):
        mod = self._load_server()
        mod.C.config = {"service": self._service(auth_enabled=True, auth_token="secret")}
        self.assertTrue(mod.Handler._auth_ok(self._handler(mod, "127.0.0.1", auth="Bearer secret")))
        self.assertFalse(mod.Handler._auth_ok(self._handler(mod, "127.0.0.1", auth="Bearer wrong")))
        mod.C.config = {"service": self._service(auth_enabled=True, auth_token="")}
        self.assertFalse(mod.Handler._auth_ok(self._handler(mod, "127.0.0.1", auth="Bearer ")))

    def test_origin_and_sec_fetch_rules(self):
        mod = self._load_server()
        mod.C.config = {"service": self._service()}
        h = self._handler(mod, "127.0.0.1", **{"Origin": "http://127.0.0.1:8801"})
        self.assertTrue(mod.Handler._origin_ok(h))
        bad = self._handler(mod, "127.0.0.1", **{"Origin": "http://evil.example:8801"})
        self.assertFalse(mod.Handler._origin_ok(bad))
        bad_port = self._handler(mod, "127.0.0.1", **{"Origin": "http://127.0.0.1:9999"})
        self.assertFalse(mod.Handler._origin_ok(bad_port))
        no_origin = self._handler(mod, "127.0.0.1")
        self.assertTrue(mod.Handler._origin_ok(no_origin), "本地非浏览器客户端没有 Origin 仍允许")
        cross = self._handler(mod, "127.0.0.1", **{"Sec-Fetch-Site": "cross-site"})
        self.assertFalse(mod.Handler._sec_fetch_ok(cross))
        same = self._handler(mod, "127.0.0.1", **{"Sec-Fetch-Site": "same-origin"})
        self.assertTrue(mod.Handler._sec_fetch_ok(same))

    def _start_server(self, service=None):
        mod = self._load_server()
        svc = self._service(**(service or {}))
        mod.C.config = {"service": svc}
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
        port = srv.server_address[1]
        svc["port"] = port
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()

        def stop():
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3)
        self.addCleanup(stop)
        return mod, port

    @staticmethod
    def _req(port, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read().decode("utf-8", "replace")
            return resp.status, data
        finally:
            conn.close()

    def test_lan_without_auth_enabled_or_token_is_rejected(self):
        mod = self._load_server()
        for svc in (
            self._service(allow_lan=True, auth_enabled=False, auth_token=""),
            self._service(allow_lan=True, auth_enabled=True, auth_token=""),
            self._service(allow_lan=True, auth_enabled=True, auth_token="   "),
            self._service(allow_lan=True, auth_enabled="false", auth_token="tok"),
            self._service(allow_lan="false", auth_enabled=False, auth_token=""),
            self._service(auth_enabled="false", auth_token=""),
            self._service(allow_lan=False, auth_enabled=True, auth_token=""),
        ):
            mod.C.config = {"service": svc}
            h = self._handler(mod, "192.168.1.50", host="192.168.1.50:8801",
                              auth="Bearer tok")
            self.assertFalse(mod.Handler._auth_ok(h), svc)
            h2 = self._handler(mod, "127.0.0.1", host="127.0.0.1:8801",
                               auth="Bearer tok")
            self.assertFalse(mod.Handler._auth_ok(h2), svc)
        # 合法 LAN + Bearer 仍可用
        mod.C.config = {"service": self._service(allow_lan=True, auth_enabled=True,
                                                 auth_token="tok")}
        h3 = self._handler(mod, "192.168.1.50", host="192.168.1.50:8801",
                           auth="Bearer tok")
        self.assertTrue(mod.Handler._auth_ok(h3))
        # 本机无认证模式继续可用
        mod.C.config = {"service": self._service()}
        h4 = self._handler(mod, "127.0.0.1", host="127.0.0.1:8801")
        self.assertTrue(mod.Handler._auth_ok(h4))

    def test_invalid_service_types_fail_host_and_origin_checks_closed(self):
        mod = self._load_server()
        for svc in (
            self._service(allow_lan="false"),
            self._service(auth_enabled="false"),
            self._service(port=True),
            self._service(port="8801"),
            self._service(auth_token=123),
        ):
            mod.C.config = {"service": svc}
            h = self._handler(mod, "127.0.0.1", host="127.0.0.1:8801",
                              **{"Origin": "http://127.0.0.1:8801"})
            self.assertFalse(mod.Handler._host_ok(h), svc)
            self.assertFalse(mod.Handler._origin_ok(h), svc)

    def test_http_lan_without_auth_always_401(self):
        _mod, port = self._start_server({"allow_lan": True, "auth_enabled": False,
                                         "auth_token": ""})
        st, _ = self._req(port, "GET", "/api/state")
        self.assertEqual(st, 401)
        st2, _ = self._req(port, "GET", "/api/state",
                           headers={"Authorization": "Bearer anything"})
        self.assertEqual(st2, 401)

    def test_http_state_changing_requests_enforce_origin_fetch_site_and_content_type(self):
        _mod, port = self._start_server()
        body = json.dumps({"action": "log.tail", "params": {"n": 1}})
        # 合法本地 Python 客户端（无 Origin，application/json）仍可正常访问
        st, data = self._req(port, "POST", "/api/action", body,
                             {"Content-Type": "application/json"})
        self.assertEqual(st, 200, data)
        # Origin 不匹配
        st, _ = self._req(port, "POST", "/api/action", body,
                          {"Content-Type": "application/json",
                           "Origin": "http://evil.example"})
        self.assertEqual(st, 403)
        # 跨站 Sec-Fetch-Site
        st, _ = self._req(port, "POST", "/api/action", body,
                          {"Content-Type": "application/json",
                           "Sec-Fetch-Site": "cross-site"})
        self.assertEqual(st, 403)
        # text/plain 里的 JSON 不得绕过
        st, _ = self._req(port, "POST", "/api/action", body,
                          {"Content-Type": "text/plain"})
        self.assertEqual(st, 415)
        # PUT 同样检查 Content-Type
        st, _ = self._req(port, "PUT", "/api/config", "{}",
                          {"Content-Type": "text/plain"})
        self.assertEqual(st, 415)

    def test_http_lan_bearer_still_works(self):
        _mod, port = self._start_server({"allow_lan": True, "auth_enabled": True,
                                         "auth_token": "lan-secret"})
        body = json.dumps({"action": "log.tail", "params": {"n": 1}})
        st, _ = self._req(port, "POST", "/api/action", body,
                          {"Content-Type": "application/json"})
        self.assertEqual(st, 401)
        st, data = self._req(port, "POST", "/api/action", body,
                             {"Content-Type": "application/json",
                              "Authorization": "Bearer lan-secret"})
        self.assertEqual(st, 200, data)



class TestServerStartupBoundaries(Base):
    """单实例锁/绑定失败不得误停现有面板；启动副作用延迟到 bind 成功后。"""

    def _load_server(self):
        self.set_reg()
        c = self.make()
        c._save_state()
        name = "server_startup_test_mod"
        spec = importlib.util.spec_from_file_location(name, ROOT / "server.py")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        self.addCleanup(lambda: sys.modules.pop(name, None))
        spec.loader.exec_module(mod)
        return mod

    def _svc(self, **kw):
        svc = {"bind": "127.0.0.1", "port": 8801, "allow_lan": False,
               "auth_enabled": False, "auth_token": ""}
        svc.update(kw)
        return {"service": svc}

    def test_second_instance_lock_blocks_before_any_side_effect(self):
        mod = self._load_server()
        lock_path = self.tmp / ".panel.lock"
        held = mod._InstanceLock(lock_path)
        self.assertTrue(held.acquire())
        self.addCleanup(held.release)
        mod.C = mock.Mock()
        mod.C.config = self._svc()
        with mock.patch.object(mod, "_instance_lock_path", return_value=lock_path), \
                mock.patch.object(mod, "_make_server", side_effect=AssertionError("不得 bind")), \
                mock.patch.object(mod, "_start_watchdog", side_effect=AssertionError("不得起看门狗")), \
                mock.patch.object(mod.atexit, "register", side_effect=AssertionError("不得注册退出")), \
                mock.patch.object(sys, "argv", ["server.py"]):
            rc = mod.main()
        self.assertEqual(rc, 1)
        mod.C.startup.assert_not_called()
        mod.C.shutdown.assert_not_called()

    def test_bind_failure_does_not_shutdown_or_start_watchdog_and_releases_lock(self):
        mod = self._load_server()
        lock_path = self.tmp / ".panel.lock"
        mod.C = mock.Mock()
        mod.C.config = self._svc()
        with mock.patch.object(mod, "_instance_lock_path", return_value=lock_path), \
                mock.patch.object(mod, "_make_server", side_effect=OSError("port in use")), \
                mock.patch.object(mod, "_start_watchdog") as wd, \
                mock.patch.object(mod.atexit, "register") as reg, \
                mock.patch.object(sys, "argv", ["server.py"]):
            rc = mod.main()
        self.assertEqual(rc, 1)
        mod.C.startup.assert_not_called()
        mod.C.shutdown.assert_not_called()
        wd.assert_not_called()
        reg.assert_not_called()
        # 失败后必须释放锁，下一次启动才能继续
        l2 = mod._InstanceLock(lock_path)
        self.assertTrue(l2.acquire())
        l2.release()

    def test_normal_startup_runs_after_bind_and_shutdown_once(self):
        mod = self._load_server()
        lock_path = self.tmp / ".panel.lock"
        order = []
        mod.C = mock.Mock()
        mod.C.config = self._svc()
        mod.C.startup.side_effect = lambda: (order.append("startup"), {"ok": True})[1]
        mod.C.local_ensure.side_effect = lambda: order.append("local")
        mod.C.shutdown.side_effect = lambda: order.append("shutdown")
        srv = mock.Mock()
        srv.serve_forever.side_effect = KeyboardInterrupt
        with mock.patch.object(mod, "_instance_lock_path", return_value=lock_path), \
                mock.patch.object(mod, "_make_server", return_value=srv), \
                mock.patch.object(mod, "_start_watchdog",
                                  side_effect=lambda c: order.append("watchdog")), \
                mock.patch.object(mod.atexit, "register",
                                  side_effect=lambda fn: order.append("atexit")), \
                mock.patch.object(sys, "argv", ["server.py"]):
            rc = mod.main()
        self.assertEqual(rc, 0)
        self.assertEqual(order, ["startup", "local", "atexit", "watchdog", "shutdown"])
        mod.C.shutdown.assert_called_once()
        srv.server_close.assert_called_once()
        l2 = mod._InstanceLock(lock_path)
        self.assertTrue(l2.acquire())
        l2.release()


    def test_invalid_service_config_refuses_startup_before_bind_or_lock(self):
        mod = self._load_server()
        lock_path = self.tmp / ".panel.lock"
        for bad in ({"allow_lan": "false"}, {"allow_lan": True, "auth_enabled": "false"},
                    {"allow_lan": False, "auth_enabled": False, "port": True},
                    {"allow_lan": False, "auth_enabled": False, "port": "8801"}):
            with self.subTest(bad=bad):
                svc = {"bind": "127.0.0.1", "port": 8801, "allow_lan": False,
                       "auth_enabled": False, "auth_token": ""}
                svc.update(bad)
                mod.C = mock.Mock()
                mod.C.config = {"service": svc}
                with mock.patch.object(mod, "_instance_lock_path", return_value=lock_path), \
                        mock.patch.object(mod, "_make_server",
                                          side_effect=AssertionError("非法配置不得 bind")), \
                        mock.patch.object(sys, "argv", ["server.py"]):
                    rc = mod.main()
                self.assertNotEqual(rc, 0)
                mod.C.startup.assert_not_called()
                mod.C.shutdown.assert_not_called()

    def test_ensure_lan_auth_save_failure_closes_socket_and_releases_lock(self):
        mod = self._load_server()
        lock_path = self.tmp / ".panel.lock"
        mod.C = mock.Mock()
        mod.C.config = self._svc(allow_lan=True, auth_enabled=False, auth_token="")
        mod.C.ensure_lan_auth.side_effect = RuntimeError("LAN 认证保存失败：disk full")
        srv = mock.Mock()
        with mock.patch.object(mod, "_instance_lock_path", return_value=lock_path), \
                mock.patch.object(mod, "_make_server", return_value=srv), \
                mock.patch.object(mod, "_start_watchdog") as wd, \
                mock.patch.object(mod.atexit, "register") as reg, \
                mock.patch.object(sys, "argv", ["server.py"]):
            rc = mod.main()
        self.assertEqual(rc, 3)
        srv.serve_forever.assert_not_called()
        srv.server_close.assert_called_once()
        mod.C.startup.assert_not_called()
        mod.C.shutdown.assert_not_called()
        wd.assert_not_called()
        reg.assert_not_called()
        l2 = mod._InstanceLock(lock_path)
        self.assertTrue(l2.acquire(), "认证初始化失败后必须释放单实例锁")
        l2.release()

    def test_save_config_ok_false_blocks_lan_serve_and_releases_resources(self):
        mod = self._load_server()
        c = self.make()
        cfg = json.loads(json.dumps(c.config))
        cfg["service"].update({"allow_lan": True, "auth_enabled": False, "auth_token": ""})
        self.write_config(cfg)
        c.config = json.loads(json.dumps(cfg))
        c.save_config = mock.Mock(return_value={"ok": False, "error": "磁盘只读"})
        mod.C = c
        lock_path = self.tmp / ".panel.lock"
        srv = mock.Mock()
        with mock.patch.object(mod, "_instance_lock_path", return_value=lock_path), \
                mock.patch.object(mod, "_make_server", return_value=srv), \
                mock.patch.object(mod, "_start_watchdog") as wd, \
                mock.patch.object(mod.atexit, "register") as reg, \
                mock.patch.object(sys, "argv", ["server.py"]):
            rc = mod.main()
        self.assertEqual(rc, 3)
        srv.serve_forever.assert_not_called()
        srv.server_close.assert_called_once()
        wd.assert_not_called()
        reg.assert_not_called()
        self.assertIs(c.config["service"].get("auth_enabled"), False)
        l2 = mod._InstanceLock(lock_path)
        self.assertTrue(l2.acquire(), "认证保存失败后必须释放单实例锁")
        l2.release()

    def test_ensure_lan_auth_token_not_reflected_in_config_aborts(self):
        mod = self._load_server()
        lock_path = self.tmp / ".panel.lock"
        mod.C = mock.Mock()
        mod.C.config = self._svc(allow_lan=True, auth_enabled=False, auth_token="")
        mod.C.ensure_lan_auth.return_value = ("new-token", True)
        srv = mock.Mock()
        with mock.patch.object(mod, "_instance_lock_path", return_value=lock_path), \
                mock.patch.object(mod, "_make_server", return_value=srv), \
                mock.patch.object(sys, "argv", ["server.py"]):
            rc = mod.main()
        self.assertEqual(rc, 3)
        srv.serve_forever.assert_not_called()
        srv.server_close.assert_called_once()
        mod.C.startup.assert_not_called()
        l2 = mod._InstanceLock(lock_path)
        self.assertTrue(l2.acquire())
        l2.release()

    def test_core_startup_failure_aborts_before_serve_and_releases_lock(self):
        mod = self._load_server()
        lock_path = self.tmp / ".panel.lock"
        mod.C = mock.Mock()
        mod.C.config = self._svc()
        mod.C.startup.return_value = {"ok": False, "stage": "config",
                                      "cleanup_required": False,
                                      "error": "首次配置写入失败"}
        srv = mock.Mock()
        with mock.patch.object(mod, "_instance_lock_path", return_value=lock_path), \
                mock.patch.object(mod, "_make_server", return_value=srv), \
                mock.patch.object(mod, "_start_watchdog") as wd, \
                mock.patch.object(mod.atexit, "register") as reg, \
                mock.patch.object(sys, "argv", ["server.py"]):
            rc = mod.main()
        self.assertEqual(rc, 4)
        srv.serve_forever.assert_not_called()
        srv.server_close.assert_called_once()
        mod.C.shutdown.assert_not_called()
        wd.assert_not_called()
        reg.assert_not_called()
        l2 = mod._InstanceLock(lock_path)
        self.assertTrue(l2.acquire(), "核心初始化失败后必须释放单实例锁")
        l2.release()

    def test_core_startup_exception_aborts_before_serve_and_releases_lock(self):
        mod = self._load_server()
        lock_path = self.tmp / ".panel.lock"
        mod.C = mock.Mock()
        mod.C.config = self._svc()
        mod.C.startup.side_effect = RuntimeError("boom")
        srv = mock.Mock()
        with mock.patch.object(mod, "_instance_lock_path", return_value=lock_path), \
                mock.patch.object(mod, "_make_server", return_value=srv), \
                mock.patch.object(sys, "argv", ["server.py"]):
            rc = mod.main()
        self.assertEqual(rc, 4)
        srv.serve_forever.assert_not_called()
        srv.server_close.assert_called_once()
        mod.C.shutdown.assert_called_once()
        l2 = mod._InstanceLock(lock_path)
        self.assertTrue(l2.acquire())
        l2.release()

    def test_core_startup_failure_after_side_effects_still_shuts_down_once(self):
        mod = self._load_server()
        lock_path = self.tmp / ".panel.lock"
        mod.C = mock.Mock()
        mod.C.config = self._svc()
        mod.C.startup.return_value = {"ok": False, "stage": "side_effects",
                                      "cleanup_required": True,
                                      "error": "启动期副作用失败"}
        srv = mock.Mock()
        with mock.patch.object(mod, "_instance_lock_path", return_value=lock_path), \
                mock.patch.object(mod, "_make_server", return_value=srv), \
                mock.patch.object(mod, "_start_watchdog") as wd, \
                mock.patch.object(mod.atexit, "register") as reg, \
                mock.patch.object(sys, "argv", ["server.py"]):
            rc = mod.main()
        self.assertEqual(rc, 4)
        srv.server_close.assert_called_once()
        mod.C.shutdown.assert_called_once()
        wd.assert_not_called()
        reg.assert_not_called()
        l2 = mod._InstanceLock(lock_path)
        self.assertTrue(l2.acquire())
        l2.release()

    def test_real_core_config_persist_failure_does_not_touch_existing_proxy_chain(self):
        mod = self._load_server()
        lock_path = self.tmp / ".panel.lock"
        self.write_config(json.loads(json.dumps(MINIMAL)))
        c = core.Core(defer_startup=True)
        c.st.update({"kernel_pid": 4242, "kernel_exe": "fake.exe",
                     "kernel_created": 111, "kernel_preset": "singbox"})
        c._save_state()
        before_state = core.STATE_PATH.read_bytes()
        c._deferred_config = ("migrate", json.loads(json.dumps(c.config)))
        c._persist_deferred_config = mock.Mock(
            return_value={"ok": False, "error": "disk full"})
        mod.C = c
        srv = mock.Mock()
        with mock.patch.object(mod, "_instance_lock_path", return_value=lock_path), \
                mock.patch.object(mod, "_make_server", return_value=srv), \
                mock.patch.object(sys, "argv", ["server.py"]), \
                mock.patch.object(c, "shutdown") as shut, \
                mock.patch.object(c, "stop") as stop:
            rc = mod.main()
        self.assertEqual(rc, 4)
        self.assertEqual(c.startup_phase, "config_failed")
        self.assertFalse(c.startup_cleanup_required)
        shut.assert_not_called()
        stop.assert_not_called()
        self.assertIsNotNone(c._deferred_config)
        self.assertEqual(core.STATE_PATH.read_bytes(), before_state)
        srv.server_close.assert_called_once()
        l2 = mod._InstanceLock(lock_path)
        self.assertTrue(l2.acquire())
        l2.release()

    def test_real_core_side_effect_exception_cleans_up_and_exposes_failed_phase(self):
        mod = self._load_server()
        lock_path = self.tmp / ".panel.lock"
        self.write_config(json.loads(json.dumps(MINIMAL)))
        c = core.Core(defer_startup=True)
        c._startup_side_effects = mock.Mock(side_effect=RuntimeError("boom"))
        mod.C = c
        srv = mock.Mock()
        with mock.patch.object(mod, "_instance_lock_path", return_value=lock_path), \
                mock.patch.object(mod, "_make_server", return_value=srv), \
                mock.patch.object(sys, "argv", ["server.py"]), \
                mock.patch.object(c, "shutdown") as shut:
            rc = mod.main()
        self.assertEqual(rc, 4)
        self.assertEqual(c.startup_phase, "failed")
        self.assertTrue(c.startup_cleanup_required)
        shut.assert_called_once()
        srv.server_close.assert_called_once()
        l2 = mod._InstanceLock(lock_path)
        self.assertTrue(l2.acquire())
        l2.release()

    def test_lan_token_not_printed_but_auth_remains_working(self):
        mod = self._load_server()
        lock_path = self.tmp / ".panel.lock"
        token = "LAN-SECRET-TOKEN-DO-NOT-PRINT-9f3a"
        mod.C = mock.Mock()
        mod.C.config = self._svc(allow_lan=True, auth_enabled=False, auth_token="")

        def _ensure():
            mod.C.config["service"].update({"auth_enabled": True, "auth_token": token})
            return token, True

        mod.C.ensure_lan_auth.side_effect = _ensure
        mod.C.startup.return_value = {"ok": True}
        srv = mock.Mock()
        srv.serve_forever.side_effect = KeyboardInterrupt
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(mod, "_instance_lock_path", return_value=lock_path), \
                mock.patch.object(mod, "_make_server", return_value=srv), \
                mock.patch.object(mod, "_start_watchdog"), \
                mock.patch.object(mod.atexit, "register"), \
                mock.patch.object(sys, "argv", ["server.py"]), \
                mock.patch.object(sys, "stdout", out), \
                mock.patch.object(sys, "stderr", err):
            rc = mod.main()
        self.assertEqual(rc, 0)
        self.assertNotIn(token, out.getvalue())
        self.assertNotIn(token, err.getvalue())
        self.assertIn("open LAN: token auth", out.getvalue())
        self.assertIn("config.json", out.getvalue())
        self.assertEqual(mod.public_config(mod.C.config)["service"]["auth_token"], "***")
        h = object.__new__(mod.Handler)
        h.client_address = ("127.0.0.1", 12345)
        h.headers = {"Host": "127.0.0.1:8801", "Authorization": "Bearer " + token}
        self.assertTrue(mod.Handler._auth_ok(h))
        h2 = object.__new__(mod.Handler)
        h2.client_address = ("127.0.0.1", 12345)
        h2.headers = {"Host": "127.0.0.1:8801", "Authorization": "Bearer wrong"}
        self.assertFalse(mod.Handler._auth_ok(h2))
        l2 = mod._InstanceLock(lock_path)
        self.assertTrue(l2.acquire())
        l2.release()


class TestStaticPathSecurity(Base):
    """静态资源只能访问 STATIC 内部与明确的 panel.html，越界统一 404。"""

    def _load_server(self):
        self.set_reg()
        c = self.make()
        c._save_state()
        name = "server_static_sec_test_mod"
        spec = importlib.util.spec_from_file_location(name, ROOT / "server.py")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        self.addCleanup(lambda: sys.modules.pop(name, None))
        spec.loader.exec_module(mod)
        return mod

    def _start(self):
        mod = self._load_server()
        root = self.tmp / "webtest"
        static = root / "static"
        (static / "sub").mkdir(parents=True)
        (root / "panel.html").write_text("<html><body>PANEL-OK</body></html>", encoding="utf-8")
        (root / "config.json").write_text("SECRET-ROOT-CONFIG", encoding="utf-8")
        (self.tmp / "core.py").write_text("SECRET-OUTSIDE-CORE", encoding="utf-8")
        (static / "app.js").write_text("console.log('ok');", encoding="utf-8")
        (static / "sub" / "nested.css").write_text("body{color:red}", encoding="utf-8")
        mod.HERE = root
        mod.STATIC = static
        mod.C.config = {"service": {"allow_lan": False, "auth_enabled": False,
                                    "auth_token": "", "port": 8801, "bind": "127.0.0.1"}}
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()

        def stop():
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3)
        self.addCleanup(stop)
        return mod, port

    @staticmethod
    def _get(port, path):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", "replace")
            return resp.status, body
        finally:
            conn.close()

    def test_normal_static_and_root_and_nested(self):
        _mod, port = self._start()
        status, body = self._get(port, "/")
        self.assertEqual(status, 200)
        self.assertIn("PANEL-OK", body)
        status2, body2 = self._get(port, "/static/app.js")
        self.assertEqual(status2, 200)
        self.assertIn("console.log", body2)
        status3, body3 = self._get(port, "/static/sub/nested.css")
        self.assertEqual(status3, 200)
        self.assertIn("color:red", body3)

    def test_traversal_paths_return_404_and_never_leak(self):
        _mod, port = self._start()
        for path in ("/static/../config.json",
                     "/static/../../core.py",
                     "/static/%2e%2e/config.json",
                     "/static/%2e%2e%2fconfig.json",
                     "/static/..%5cconfig.json",
                     "/static/sub/../../config.json",
                     "/static/",
                     "/static//app.js",
                     "/static/./app.js"):
            status, body = self._get(port, path)
            self.assertEqual(status, 404, path)
            self.assertNotIn("SECRET", body, path)

    def test_safe_resolve_rejects_unsafe_forms(self):
        mod = self._load_server()
        base = self.tmp
        for bad in ("../x", "a/../../x", "/etc/passwd", "a\\..\\x", "", "a//b", "a\x00b",
                    "C:/Windows/win.ini", "C:\\Windows\\win.ini"):
            self.assertIsNone(mod.Handler._safe_resolve(base, bad), repr(bad))


class TestSmokeConfigSource(Base):
    """smoke.py 只读：有本机 config.json 用本机，没有则安全读取模板且不覆盖。"""

    def test_smoke_prefers_local_config_and_falls_back_to_template_without_writing(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("smoke_test_mod", ROOT / "smoke.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        smoke_dir = self.tmp / "smoke-dir"
        smoke_dir.mkdir()
        mod.HERE = smoke_dir
        tpl = smoke_dir / "config.example.json"
        tpl.write_text(json.dumps({"service": {"port": 8801}}), encoding="utf-8")
        cfg, path = mod.load_config_for_smoke()
        self.assertEqual(path.name, "config.example.json")
        self.assertEqual(cfg["service"]["port"], 8801)
        self.assertFalse((smoke_dir / "config.json").exists(), "读取模板不得自动创建/覆盖本地配置")
        local = smoke_dir / "config.json"
        local.write_text(json.dumps({"service": {"port": 8802}}), encoding="utf-8")
        cfg2, path2 = mod.load_config_for_smoke()
        self.assertEqual(path2.name, "config.json")
        self.assertEqual(cfg2["service"]["port"], 8802)
        with mock.patch.object(mod, "HERE", smoke_dir):
            mod.load_config_for_smoke()
        # 两者都缺失时明确失败
        local.unlink()
        tpl.unlink()
        with self.assertRaises(FileNotFoundError):
            mod.load_config_for_smoke()


if __name__ == "__main__":
    unittest.main()
