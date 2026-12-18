"""窗口隐藏与后台轮询回归：无控制台父进程拉起控制台程序不得闪黑窗。"""
from __future__ import annotations

import ast
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import core  # noqa: E402
import nodes as N  # noqa: E402
import recover  # noqa: E402
from lib import spawn  # noqa: E402

CREATE_NO_WINDOW = getattr(sys.modules["subprocess"], "CREATE_NO_WINDOW", 0x08000000)


class TestSpawnHelper(unittest.TestCase):
    def test_hidden_flags_sets_no_window_and_preserves_existing(self):
        flags = spawn.hidden_flags(0x00000200)
        self.assertEqual(flags & CREATE_NO_WINDOW, CREATE_NO_WINDOW)
        self.assertEqual(flags & 0x00000200, 0x00000200)
        self.assertEqual(spawn.hidden_flags() & CREATE_NO_WINDOW, CREATE_NO_WINDOW)

    def test_all_product_subprocess_calls_pass_creationflags(self):
        methods = {"run", "Popen", "check_output", "call", "check_call"}
        skip = {"temp", "runtime", "kernels", "__pycache__", ".git"}
        missing = []
        for p in ROOT.rglob("*.py"):
            if any(part in skip for part in p.relative_to(ROOT).parts):
                continue
            tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"), filename=str(p))
            for n in ast.walk(tree):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
                    v = n.func.value
                    if isinstance(v, ast.Name) and v.id == "subprocess" \
                            and n.func.attr in methods:
                        vals = {k.arg: ast.unparse(k.value) for k in n.keywords
                                if k.arg == "creationflags"}
                        if "creationflags" not in vals:
                            missing.append(f"{p.relative_to(ROOT)}:{n.lineno} {n.func.attr}")
                        elif ("hidden_flags" not in vals["creationflags"]
                              and "CREATE_NO_WINDOW" not in vals["creationflags"]):
                            missing.append(f"{p.relative_to(ROOT)}:{n.lineno} {n.func.attr} "
                                           f"creationflags={vals['creationflags']}")
        self.assertEqual(missing, [], "以下 subprocess 调用缺少 creationflags/CREATE_NO_WINDOW")


class TestCoreHiddenFlags(unittest.TestCase):
    def test_port_owner_netstat_hides_window(self):
        captured = {}

        def fake_run(cmd, **kw):
            captured["cmd"] = cmd
            captured["kw"] = kw
            return mock.Mock(stdout=b"")

        with mock.patch.object(core.subprocess, "run", side_effect=fake_run):
            r = core.Core.port_owner(17890)
        self.assertEqual(r["pid"], None)
        self.assertTrue(captured["kw"]["creationflags"] & CREATE_NO_WINDOW)

    def test_exe_running_unowned_tasklist_hides_window(self):
        captured = {}

        def fake_run(cmd, **kw):
            captured["kw"] = kw
            return mock.Mock(stdout="")

        with mock.patch.object(core.subprocess, "run", side_effect=fake_run):
            r = core.Core._exe_running_unowned(object(), r"C:\fake\browser.exe", [])
        self.assertFalse(r)
        self.assertTrue(captured["kw"]["creationflags"] & CREATE_NO_WINDOW)

    def test_browser_popen_has_new_process_group_and_no_window(self):
        tmp = Path(tempfile.mkdtemp(prefix="spawnflag-"))
        try:
            fake_browser = tmp / "browser.exe"
            fake_browser.write_bytes(b"stub")
            profile = tmp / "profile"
            obj = object.__new__(core.Core)
            obj.config = {"proxy": {
                "active_objects": ["obj1"],
                "objects": [{"id": "obj1", "name": "测试浏览器", "path": str(fake_browser),
                             "profile": str(profile),
                             "proxy_server": "http://127.0.0.1:17890"}],
            }}
            obj.st = {"browser_pids": [], "system_proxy_modified": False}
            obj._default_proxy_server = lambda port, protocol: "http://127.0.0.1:17890"
            obj._tun_running = lambda: False
            obj._exe_running_unowned = lambda exe, keep: False
            obj._save_state = lambda: None
            obj.log = lambda msg: None
            captured = {}

            def fake_popen(args, **kw):
                captured["args"] = args
                captured["kw"] = kw
                return mock.Mock(pid=7777)

            with mock.patch.object(core, "RUNTIME", tmp), \
                    mock.patch.object(core.subprocess, "Popen", side_effect=fake_popen), \
                    mock.patch.object(core, "proc_identity",
                                      return_value={"status": "running", "created": 111,
                                                    "exe": str(fake_browser)}):
                core.Core._apply_scope(obj, 17890, "mixed")
            flags = captured["kw"]["creationflags"]
            self.assertTrue(flags & CREATE_NO_WINDOW)
            self.assertTrue(flags & core.CREATE_NEW_PROCESS_GROUP)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestNodesHiddenFlags(unittest.TestCase):
    def test_validate_pool_text_singbox_check_hides_window(self):
        tmp = Path(tempfile.mkdtemp(prefix="spawnnode-"))
        try:
            fake_sb = tmp / "sing-box.exe"
            fake_sb.write_bytes(b"stub")
            captured = {}

            def fake_run(cmd, **kw):
                captured["kw"] = kw
                return mock.Mock(returncode=0, stdout=b"", stderr=b"")

            with mock.patch.object(N, "SINGBOX_EXE", str(fake_sb)), \
                    mock.patch.object(N.subprocess, "run", side_effect=fake_run):
                self.assertTrue(N._validate_pool_text("{}"))
            self.assertTrue(captured["kw"]["creationflags"] & CREATE_NO_WINDOW)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestRecoverHiddenFlags(unittest.TestCase):
    def _assert_run_hidden(self, fn, stdout="", out_bytes=b""):
        captured = {}

        def fake_run(cmd, **kw):
            captured["kw"] = kw
            if kw.get("text"):
                return mock.Mock(stdout=stdout, returncode=0)
            return mock.Mock(stdout=out_bytes, returncode=0)

        with mock.patch.object(recover.subprocess, "run", side_effect=fake_run):
            fn()
        self.assertTrue(captured["kw"]["creationflags"] & CREATE_NO_WINDOW)

    def test_panel_pid_netstat_hides_window(self):
        self._assert_run_hidden(lambda: recover._panel_pid(8801), stdout="")

    def test_proc_start_epoch_powershell_hides_window(self):
        self._assert_run_hidden(lambda: recover._proc_start_epoch(1234),
                                stdout="116444736000000000\n")

    def test_pid_alive_uses_exact_proc_identity(self):
        with mock.patch.object(recover, "query_process",
                               return_value={"status": "exited"}) as q:
            self.assertFalse(recover._pid_alive(1234))
        q.assert_called_once_with(1234)

    def test_proc_cmdline_powershell_hides_window(self):
        self._assert_run_hidden(lambda: recover._proc_cmdline(1234), stdout="")

    def test_spawn_detached_popen_hides_window(self):
        captured = {}

        def fake_popen(args, **kw):
            captured["kw"] = kw
            return mock.Mock(pid=4321)

        with mock.patch.object(recover.subprocess, "Popen", side_effect=fake_popen):
            pid = recover.spawn_detached(["pythonw", "server.py"], str(ROOT))
        self.assertEqual(pid, 4321)
        flags = captured["kw"]["creationflags"]
        self.assertTrue(flags & CREATE_NO_WINDOW)
        self.assertTrue(flags & 0x00000008)  # DETACHED_PROCESS
        self.assertTrue(flags & 0x00000200)  # CREATE_NEW_PROCESS_GROUP


class TestFrontendRefreshTimer(unittest.TestCase):
    def test_refresh_state_timer_skips_when_document_hidden(self):
        js = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        idx = js.rindex("setInterval(function () {")
        block = js[idx:idx + 220]
        self.assertIn("if (document.hidden) return;", block)
        self.assertIn("refreshState();", block)


if __name__ == "__main__":
    unittest.main()
