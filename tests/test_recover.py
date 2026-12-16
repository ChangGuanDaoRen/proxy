"""开机恢复链路的回归：认证头、旧面板重启校验、源码过期检测、健康检查。"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import recover  # noqa: E402


class _Resp:
    def __init__(self, payload, status=200):
        self.payload = payload
        self.status = status

    def read(self):
        return json.dumps(self.payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _Opener:
    def __init__(self, captured, payload=None, error=None):
        self.captured = captured
        self.payload = payload
        self.error = error

    def open(self, req, timeout=None):
        self.captured.append(req)
        if self.error:
            raise self.error
        return _Resp(self.payload)


class RecoverCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="recovertest-"))
        for name, val in (("ROOT", self.tmp), ("LOG_PATH", self.tmp / "recover.log"),
                          ("PANEL_PORT", 18801)):
            p = mock.patch.object(recover, name, val)
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_config(self, **service):
        svc = {"bind": "127.0.0.1", "port": 8801, "allow_lan": False,
               "auth_enabled": False, "auth_token": ""}
        svc.update(service)
        (self.tmp / "config.json").write_text(json.dumps({"service": svc}), encoding="utf-8")


class TestAuth(RecoverCase):
    def test_auth_headers_variants(self):
        self.assertEqual(recover._auth_headers({"allow_lan": False, "auth_enabled": False})[0], {})
        h, err = recover._auth_headers({"allow_lan": True, "auth_enabled": True, "auth_token": "tok"})
        self.assertEqual(h, {"Authorization": "Bearer tok"})
        self.assertEqual(err, "")
        h2, err2 = recover._auth_headers({"allow_lan": True, "auth_enabled": True, "auth_token": ""})
        self.assertIsNone(h2)
        self.assertIn("auth_token", err2)

    def test_action_sends_bearer_and_bypasses_env_proxy(self):
        self.write_config(allow_lan=True, auth_enabled=True, auth_token="secret-token")
        captured = []
        opener_kwargs = {}

        def fake_build_opener(*handlers):
            opener_kwargs["handlers"] = handlers
            return _Opener(captured, payload={"ok": True})

        with mock.patch.object(recover.urllib.request, "build_opener", side_effect=fake_build_opener):
            r = recover.action("tun.status")
        self.assertEqual(r, {"ok": True})
        self.assertEqual(captured[0].get_header("Authorization"), "Bearer secret-token")
        self.assertEqual(len(opener_kwargs["handlers"]), 1,
                         "必须显式挂 ProxyHandler({}) 绕开环境代理")
        self.assertIsInstance(opener_kwargs["handlers"][0], recover.urllib.request.ProxyHandler)

    def test_action_reports_auth_failure_without_leaking_token(self):
        self.write_config(allow_lan=True, auth_enabled=True, auth_token="secret-token")
        err = urllib.error.HTTPError("http://127.0.0.1/api/action", 401, "Unauthorized", {}, None)
        with mock.patch.object(recover.urllib.request, "build_opener",
                               return_value=_Opener([], error=err)):
            with self.assertRaises(RuntimeError) as cm:
                recover.action("tun.status")
        self.assertIn("401", str(cm.exception))
        self.assertNotIn("secret-token", str(cm.exception))

    def test_action_reports_config_read_failure(self):
        # 没有 config.json
        with self.assertRaises(RuntimeError) as cm:
            recover.action("tun.status")
        self.assertIn("config.json", str(cm.exception))

    def test_panel_health_requires_ok_and_state(self):
        self.write_config()
        with mock.patch.object(recover.urllib.request, "build_opener",
                               return_value=_Opener([], payload={"ok": True, "state": {"preset": "x"}})):
            ok, detail = recover.panel_health()
        self.assertTrue(ok, detail)
        with mock.patch.object(recover.urllib.request, "build_opener",
                               return_value=_Opener([], payload={"ok": False})):
            ok, detail = recover.panel_health()
        self.assertFalse(ok)


class TestRestartLogic(RecoverCase):
    def test_refuses_foreign_listener_and_does_not_kill(self):
        with mock.patch.object(recover, "port_open", return_value=True), \
                mock.patch.object(recover, "_panel_pid", return_value=4321), \
                mock.patch.object(recover, "_is_our_panel", return_value=(False, "不是本项目")), \
                mock.patch.object(recover, "spawn_detached", side_effect=AssertionError("不得启动第二个实例")), \
                mock.patch.object(recover.subprocess, "run") as run_mock:
            rc = recover.main()
        self.assertEqual(rc, 6)
        self.assertFalse(run_mock.called, "不得 taskkill 不明进程")

    def test_aborts_when_old_panel_will_not_die(self):
        self.write_config()
        with mock.patch.object(recover, "port_open", return_value=True), \
                mock.patch.object(recover, "_panel_pid", return_value=4321), \
                mock.patch.object(recover, "_is_our_panel", return_value=(True, "server.py")), \
                mock.patch.object(recover, "_proc_start_epoch", return_value=1.0), \
                mock.patch.object(recover, "_newest_source_mtime", return_value=999999.0), \
                mock.patch.object(recover, "action", return_value={"ok": True}), \
                mock.patch.object(recover.time, "sleep", return_value=None), \
                mock.patch.object(recover, "_pid_alive", return_value=True), \
                mock.patch.object(recover.subprocess, "run",
                                  return_value=mock.Mock(returncode=0, stdout="", stderr="")), \
                mock.patch.object(recover, "spawn_detached", side_effect=AssertionError("不得启动第二个实例")) as spawn:
            rc = recover.main()
        self.assertEqual(rc, 7)
        self.assertFalse(spawn.called)

    def test_wait_new_panel_requires_same_listener_pid_and_health(self):
        with mock.patch.object(recover, "_pid_alive", return_value=True), \
                mock.patch.object(recover, "port_open", return_value=True), \
                mock.patch.object(recover, "_panel_pid", return_value=9999), \
                mock.patch.object(recover, "panel_health", return_value=(True, "ok")), \
                mock.patch.object(recover.time, "sleep", return_value=None):
            ok, detail = recover._wait_new_panel(1234, timeout=0.05)
        self.assertFalse(ok, "监听者不是新拉起的 pid 时不能算就绪")
        self.assertIn("9999", detail)
        with mock.patch.object(recover, "_pid_alive", return_value=True), \
                mock.patch.object(recover, "port_open", return_value=True), \
                mock.patch.object(recover, "_panel_pid", return_value=1234), \
                mock.patch.object(recover, "panel_health", return_value=(True, "ok")):
            ok2, detail2 = recover._wait_new_panel(1234, timeout=1.0)
        self.assertTrue(ok2, detail2)

    def test_is_our_panel_requires_matching_commandline(self):
        with mock.patch.object(recover, "_proc_cmdline",
                               return_value=f'"{sys.executable}" "{self.tmp / "server.py"}"'):
            ok, _ = recover._is_our_panel(1234)
        self.assertTrue(ok)
        with mock.patch.object(recover, "_proc_cmdline",
                               return_value='"C:\\other\\server.py"'):
            ok2, why = recover._is_our_panel(1234)
        self.assertFalse(ok2)
        self.assertIn("不是本项目", why)
        with mock.patch.object(recover, "_proc_cmdline", return_value=""):
            self.assertFalse(recover._is_our_panel(1234)[0])


class TestSourceMtime(RecoverCase):
    def test_scans_runtime_py_tree_and_excludes_others(self):
        (self.tmp / "a.py").write_text("", encoding="utf-8")
        for sub in ("lib", "tun", "runtime", "tests", "__pycache__", "kernels"):
            (self.tmp / sub).mkdir()
        (self.tmp / "lib" / "b.py").write_text("", encoding="utf-8")
        (self.tmp / "tun" / "c.py").write_text("", encoding="utf-8")
        (self.tmp / "runtime" / "old.py").write_text("", encoding="utf-8")
        (self.tmp / "tests" / "t.py").write_text("", encoding="utf-8")
        (self.tmp / "__pycache__" / "x.py").write_text("", encoding="utf-8")
        (self.tmp / "kernels" / "k.py").write_text("", encoding="utf-8")
        (self.tmp / "config.json").write_text("{}", encoding="utf-8")
        os.utime(self.tmp / "a.py", (1000, 1000))
        os.utime(self.tmp / "lib" / "b.py", (2000, 2000))
        os.utime(self.tmp / "tun" / "c.py", (3000, 3000))
        os.utime(self.tmp / "config.json", (1500, 1500))
        for sub, fn in (("runtime", "old.py"), ("tests", "t.py"),
                        ("__pycache__", "x.py"), ("kernels", "k.py")):
            os.utime(self.tmp / sub / fn, (99999, 99999))
        self.assertEqual(recover._newest_source_mtime(), 3000.0)


if __name__ == "__main__":
    unittest.main()
