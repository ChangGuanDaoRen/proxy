"""最终收尾回归：读取状态只读、失效本地代理人工修复、对象应用真实状态、服务端串行。

所有用例都不碰真实 HKCU / 真实内核进程：注册表读写一律用内存替身，
进程存活用 core.proc_info 打桩，路径常量指向临时目录。
"""
from __future__ import annotations

import http.client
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


class TestServerOriginSecurity(Base):
    """来源校验按真实 socket peer 地址，不信任 Host 头；认证 fail-closed。"""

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
    def _handler(mod, peer, host="localhost", auth=None):
        h = object.__new__(mod.Handler)
        h.client_address = (peer, 12345)
        h.headers = {"Host": host}
        if auth is not None:
            h.headers["Authorization"] = auth
        return h

    def test_forged_host_from_remote_peer_rejected(self):
        mod = self._load_server()
        mod.C.config = {"service": {"allow_lan": False, "auth_enabled": False}}
        h = self._handler(mod, "192.168.1.50", host="localhost")
        self.assertFalse(mod.Handler._host_ok(h), "非回环来源伪造 Host: localhost 不得绕过")
        h2 = self._handler(mod, "10.0.0.8", host="127.0.0.1")
        self.assertFalse(mod.Handler._host_ok(h2))

    def test_loopback_peer_allowed_regardless_of_host_header(self):
        mod = self._load_server()
        mod.C.config = {"service": {"allow_lan": False, "auth_enabled": False}}
        for peer in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            h = self._handler(mod, peer, host="evil.example")
            self.assertTrue(mod.Handler._host_ok(h), peer)

    def test_allow_lan_allows_remote_peer(self):
        mod = self._load_server()
        mod.C.config = {"service": {"allow_lan": True, "auth_enabled": True, "auth_token": "t"}}
        self.assertTrue(mod.Handler._host_ok(self._handler(mod, "192.168.1.50")))

    def test_auth_ok_compare_and_fail_closed(self):
        mod = self._load_server()
        mod.C.config = {"service": {"auth_enabled": True, "auth_token": "secret"}}
        self.assertTrue(mod.Handler._auth_ok(self._handler(mod, "127.0.0.1", auth="Bearer secret")))
        self.assertFalse(mod.Handler._auth_ok(self._handler(mod, "127.0.0.1", auth="Bearer wrong")))
        mod.C.config = {"service": {"auth_enabled": True, "auth_token": ""}}
        self.assertFalse(mod.Handler._auth_ok(self._handler(mod, "127.0.0.1", auth="Bearer ")))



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


if __name__ == "__main__":
    unittest.main()
