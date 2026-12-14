"""最终收尾回归：读取状态只读、失效本地代理人工修复、对象应用真实状态、服务端串行。

所有用例都不碰真实 HKCU / 真实内核进程：注册表读写一律用内存替身，
进程存活用 core.proc_info 打桩，路径常量指向临时目录。
"""
from __future__ import annotations

import importlib.util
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
            mock.patch.object(core.Core, "_ensure_pac", lambda self: True),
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

    def alive_proc(self, alive_pids):
        def fake(pid):
            try:
                p = int(pid)
            except Exception:
                return "", False
            return ("fake.exe", p in alive_pids)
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
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)), \
                mock.patch.object(core.Core, "PROXY_DEAD_CONFIRM_SECONDS", 0):
            c.proxy_diagnostic()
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
        c.st["system_proxy_modified"] = True
        c.st["proxy_original"] = {"enable": 0, "server": "", "autoconfig": "",
                                  "has_enable": True, "has_server": False, "has_autoconfig": False}
        c._save_state()
        with mock.patch.object(core, "proc_info", self.alive_proc(set())):
            st = c.state()
        self.assertTrue(st["kernel_dead"])
        self.assertTrue(c.st.get("system_proxy_modified"), "state() 不应还原本项目代理")
        self.assertEqual(c.config["proxy"]["active_objects"], ["A"], "state() 不应清空选择")
        self.assertEqual(self.writes, [], "state() 不应写注册表")
        # 看门狗走的 reconcile_dead_kernel 才做清理
        with mock.patch.object(core, "proc_info", self.alive_proc(set())):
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


class TestProxyRepair(Base):
    def test_disable_and_restore_exact_fields(self):
        self.set_reg(enable=1, server="127.0.0.1:8080", autoconfig="",
                     has_enable=True, has_server=True, has_autoconfig=False)
        c = self.make()
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)):
            self.assertFalse(c.disable_dead_local_proxy(False)["ok"])
            self.assertEqual(self.writes, [])
            r = c.disable_dead_local_proxy(True)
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
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)), \
                mock.patch.object(c, "_save_state", side_effect=OSError("磁盘满")):
            r = c.disable_dead_local_proxy(True)
        self.assertFalse(r["ok"])
        self.assertIn("保存原始系统代理失败", r["error"])
        self.assertEqual(self.writes, [])
        self.assertEqual(self.reg["enable"], 1)
        self.assertIsNone(c.st.get("proxy_repair"))

    def test_write_failure_reports_and_keeps_original(self):
        self.set_reg()
        c = self.make()
        def boom(f):
            raise OSError("拒绝访问")
        c._write_proxy_fields_exact = boom
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)):
            r = c.disable_dead_local_proxy(True)
        self.assertFalse(r["ok"])
        self.assertIn("写入系统代理失败", r["error"])
        self.assertIsNone(c.st.get("proxy_repair"))
        self.assertEqual(self.reg["enable"], 1)
        self.assertEqual(self.reg["server"], "127.0.0.1:8080")

    def test_restore_failure_keeps_record(self):
        self.set_reg()
        c = self.make()
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)):
            self.assertTrue(c.disable_dead_local_proxy(True)["ok"])
        real = c._write_proxy_fields_exact
        c._write_proxy_fields_exact = lambda f: (_ for _ in ()).throw(OSError("写不进去"))
        rr = c.restore_repaired_proxy()
        self.assertFalse(rr["ok"])
        self.assertIsNotNone(c.st.get("proxy_repair"))
        c._write_proxy_fields_exact = real
        self.assertTrue(c.restore_repaired_proxy()["ok"])
        self.assertEqual(self.reg["enable"], 1)

    def test_remote_pac_modified_not_actionable(self):
        c = self.make()
        for kw, want in (
            (dict(server="10.0.0.1:8080"), "remote_or_other"),
            (dict(autoconfig="http://127.0.0.1:8767/x.pac", has_autoconfig=True), "pac"),
            (dict(enable=0), "disabled"),
        ):
            self.set_reg(**kw)
            with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)):
                d = c.proxy_diagnostic()
                r = c.disable_dead_local_proxy(True)
            self.assertEqual(d["conclusion"], want)
            self.assertFalse(d["can_disable"])
            self.assertFalse(r["ok"])
            self.assertEqual(self.writes, [])
        self.set_reg()
        c.st["system_proxy_modified"] = True
        with mock.patch.object(core.Core, "port_open", staticmethod(lambda port, timeout=0.5: False)):
            d = c.proxy_diagnostic()
            r = c.disable_dead_local_proxy(True)
        self.assertEqual(d["conclusion"], "managed_by_panel")
        self.assertFalse(r["ok"])
        self.assertEqual(self.writes, [])


class TestSetActiveRealState(Base):
    def _fake_start(self, c):
        def fake(preset_id, *a, **k):
            c.st.update({"kernel_pid": 4242, "kernel_exe": "fake.exe",
                         "kernel_preset": preset_id, "protocol": "mixed"})
            c._save_state()
            return {"ok": True, "pid": 4242, "port": 17890}
        return fake

    def test_no_kernel_rolls_back_selection(self):
        c = self.make()
        with mock.patch.object(core.Core, "_selected_kernel_id", return_value=""), \
                mock.patch.object(core, "proc_info", self.alive_proc(set())), \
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
                mock.patch.object(core, "proc_info", self.alive_proc(set())):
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
        with mock.patch.object(core, "proc_info", self.alive_proc({4242})):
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
                     "kernel_preset": "singbox", "protocol": "mixed"})
        c._save_state()
        with mock.patch.object(core.Core, "_selected_kernel_id", return_value="xray"), \
                mock.patch.object(core.Core, "switch_kernel", return_value={"ok": False, "error": "切不过去"}), \
                mock.patch.object(core, "proc_info", self.alive_proc({4242})):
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
                         "kernel_preset": preset_id, "protocol": "mixed"})
            return {"ok": True, "pid": 4242, "port": 17890}
        c.start = slow_start
        out = {}
        with mock.patch.object(core, "proc_info", self.alive_proc({4242})):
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


if __name__ == "__main__":
    unittest.main()
