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

    def write_full_config(self, tun_enabled=True, **service):
        svc = {"bind": "127.0.0.1", "port": 8801, "allow_lan": False,
               "auth_enabled": False, "auth_token": ""}
        svc.update(service)
        cfg = {"service": svc, "tun": {"enabled": bool(tun_enabled)}}
        (self.tmp / "config.json").write_text(json.dumps(cfg), encoding="utf-8")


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


class TestConfigFallback(RecoverCase):
    """首次安装：config.json 缺失时安全读取模板；已存在损坏则 fail-closed。"""

    def _cfg(self, tun_enabled=False, service=None):
        svc = {"bind": "127.0.0.1", "port": 8801, "allow_lan": False,
               "auth_enabled": False, "auth_token": ""}
        if service:
            svc.update(service)
        return {"service": svc, "tun": {"enabled": bool(tun_enabled)}}

    def _write_example(self, cfg):
        (self.tmp / "config.example.json").write_text(json.dumps(cfg), encoding="utf-8")

    def test_missing_config_with_valid_example_uses_template_and_skips_kernel_tun(self):
        self._write_example(self._cfg(tun_enabled=False))
        want, stage, err = recover._read_tun_enabled()
        self.assertIs(want, False)
        self.assertEqual(err, "")
        self.assertFalse((self.tmp / "config.json").exists())
        action_mock = mock.Mock(side_effect=AssertionError("首次安装不得调用 action"))
        spawn_mock = mock.Mock(side_effect=AssertionError("已有面板时不得再拉起"))
        with mock.patch.object(recover, "port_open", return_value=True), \
                mock.patch.object(recover, "_panel_pid", return_value=4321), \
                mock.patch.object(recover, "_is_our_panel", return_value=(True, "server.py")), \
                mock.patch.object(recover, "_proc_start_epoch", return_value=1.0), \
                mock.patch.object(recover, "_newest_source_mtime", return_value=0.0), \
                mock.patch.object(recover, "panel_health", return_value=(True, "ok")), \
                mock.patch.object(recover, "action", action_mock), \
                mock.patch.object(recover, "spawn_detached", spawn_mock), \
                mock.patch.object(recover, "probe", side_effect=AssertionError("首次安装不得探测出网")):
            rc = recover.main()
        self.assertEqual(rc, 0)
        self.assertFalse(action_mock.called)
        self.assertFalse(spawn_mock.called)
        txt = Path(self.tmp / "recover.log").read_text(encoding="utf-8")
        self.assertIn("通用模板", txt)
        self.assertIn("首次安装", txt)
        self.assertIn("未自动启用出口内核或 TUN", txt)
        self.assertFalse((self.tmp / "config.json").exists(), "recover 不得自行覆盖/创建用户配置")

    def test_missing_config_example_starts_panel_only_and_never_starts_kernel(self):
        self._write_example(self._cfg(tun_enabled=False))
        state = {"ready": False, "spawns": []}

        def fake_port_open(port, host="127.0.0.1", timeout=0.6):
            if port == recover.PANEL_PORT:
                return state["ready"]
            return False

        def fake_spawn(args, cwd):
            state["spawns"].append([str(a) for a in args])
            state["ready"] = True
            return 5555

        with mock.patch.object(recover, "port_open", side_effect=fake_port_open), \
                mock.patch.object(recover, "_panel_pid",
                                  side_effect=lambda port: 5555 if state["ready"] else None), \
                mock.patch.object(recover, "_wait_new_panel", return_value=(True, "ok")), \
                mock.patch.object(recover, "spawn_detached", side_effect=fake_spawn), \
                mock.patch.object(recover, "action",
                                  side_effect=AssertionError("首次安装不得启动内核/TUN")), \
                mock.patch.object(recover, "probe",
                                  side_effect=AssertionError("首次安装不得探测")):
            rc = recover.main()
        self.assertEqual(rc, 0)
        self.assertEqual(len(state["spawns"]), 1)
        self.assertTrue(any("server.py" in a for a in state["spawns"][0]))
        self.assertFalse(any("nodes.py" in " ".join(a) for a in state["spawns"]))
        txt = Path(self.tmp / "recover.log").read_text(encoding="utf-8")
        self.assertIn("首次安装", txt)
        self.assertNotIn("阶段2 代理内核恢复", txt)

    def test_missing_config_and_missing_example_fails_closed(self):
        want, stage, err = recover._read_tun_enabled()
        self.assertIsNone(want)
        self.assertEqual(stage, "读取")
        self.assertIn("config.json", err)
        self.assertIn("config.example.json", err)
        action_mock = mock.Mock(side_effect=AssertionError("不得调用 action"))
        spawn_mock = mock.Mock(side_effect=AssertionError("不得启动"))
        with mock.patch.object(recover, "port_open", return_value=True), \
                mock.patch.object(recover, "_panel_pid", return_value=4321), \
                mock.patch.object(recover, "action", action_mock), \
                mock.patch.object(recover, "spawn_detached", spawn_mock):
            rc = recover.main()
        self.assertEqual(rc, 10)
        self.assertFalse(action_mock.called)
        self.assertFalse(spawn_mock.called)

    def test_corrupt_config_does_not_fall_back_to_valid_example(self):
        (self.tmp / "config.json").write_text("{not valid json", encoding="utf-8")
        self._write_example(self._cfg(tun_enabled=True))
        want, stage, err = recover._read_tun_enabled()
        self.assertIsNone(want)
        self.assertEqual(stage, "解析")
        self.assertIn("config.json", err)
        action_mock = mock.Mock(side_effect=AssertionError("损坏配置不得调用 action"))
        run_mock = mock.Mock(side_effect=AssertionError("损坏配置不得 taskkill"))
        spawn_mock = mock.Mock(side_effect=AssertionError("损坏配置不得启动面板"))
        with mock.patch.object(recover, "port_open", return_value=True), \
                mock.patch.object(recover, "_panel_pid", return_value=4321), \
                mock.patch.object(recover, "_is_our_panel", return_value=(True, "server.py")), \
                mock.patch.object(recover, "_proc_start_epoch", return_value=1.0), \
                mock.patch.object(recover, "_newest_source_mtime", return_value=999999.0), \
                mock.patch.object(recover, "action", action_mock), \
                mock.patch.object(recover.subprocess, "run", run_mock), \
                mock.patch.object(recover, "spawn_detached", spawn_mock):
            rc = recover.main()
        self.assertEqual(rc, 10)
        self.assertFalse(action_mock.called)
        self.assertFalse(run_mock.called)
        self.assertFalse(spawn_mock.called)

    def test_unreadable_config_does_not_fall_back_to_example(self):
        self.write_full_config(tun_enabled=True)
        self._write_example(self._cfg(tun_enabled=False))
        cfg_path = self.tmp / "config.json"
        orig = Path.read_text

        def deny(self_path, *a, **k):
            if self_path == cfg_path:
                raise PermissionError("拒绝访问")
            return orig(self_path, *a, **k)

        with mock.patch.object(Path, "read_text", deny):
            want, stage, err = recover._read_tun_enabled()
        self.assertIsNone(want)
        self.assertEqual(stage, "读取")
        self.assertIn("config.json", err)

    def test_template_tun_enabled_true_never_auto_enables(self):
        self._write_example(self._cfg(tun_enabled=True))
        want, stage, err = recover._read_tun_enabled()
        self.assertIs(want, False, "模板只提供安全默认值，不代表用户运行意图")
        self.assertEqual(err, "")
        want2, stage2, err2 = recover._tun_enabled_from_cfg(
            self._cfg(tun_enabled=True), "config.example.json", from_example=True)
        self.assertIs(want2, False)
        self.assertEqual(err2, "")

    def test_valid_local_config_preferred_over_example(self):
        self.write_full_config(tun_enabled=True)
        self._write_example(self._cfg(tun_enabled=False))
        want, stage, err = recover._read_tun_enabled()
        self.assertIs(want, True)
        self.assertEqual(err, "")
        svc, serr = recover._read_service_cfg()
        self.assertEqual(serr, "")
        self.assertEqual(svc["port"], 8801)

    def test_action_and_panel_health_read_newly_generated_local_config_auth(self):
        self._write_example(self._cfg(tun_enabled=False, service={
            "allow_lan": True, "auth_enabled": False, "auth_token": ""}))
        ok0, detail0 = recover.panel_health()
        self.assertFalse(ok0)
        self.assertIn("auth_token", detail0)
        # 面板启动后生成/保存了本地配置（带令牌），后续读取必须用本地配置而不是模板
        self.write_config(allow_lan=True, auth_enabled=True, auth_token="generated-token")
        captured = []

        def fake_build_opener(*handlers):
            return _Opener(captured, payload={"ok": True, "state": {"preset": "x"}})

        with mock.patch.object(recover.urllib.request, "build_opener",
                               side_effect=fake_build_opener):
            ok, detail = recover.panel_health()
            r = recover.action("tun.status")
        self.assertTrue(ok, detail)
        self.assertEqual(r, {"ok": True, "state": {"preset": "x"}})
        self.assertEqual(len(captured), 2)
        for req in captured:
            self.assertEqual(req.get_header("Authorization"), "Bearer generated-token")


class TestRestartLogic(RecoverCase):
    def test_refuses_foreign_listener_and_does_not_kill(self):
        self.write_full_config(tun_enabled=False)
        with mock.patch.object(recover, "port_open", return_value=True), \
                mock.patch.object(recover, "_panel_pid", return_value=4321), \
                mock.patch.object(recover, "_is_our_panel", return_value=(False, "不是本项目")), \
                mock.patch.object(recover, "spawn_detached", side_effect=AssertionError("不得启动第二个实例")), \
                mock.patch.object(recover.subprocess, "run") as run_mock:
            rc = recover.main()
        self.assertEqual(rc, 6)
        self.assertFalse(run_mock.called, "不得 taskkill 不明进程")

    def test_aborts_when_old_panel_will_not_die(self):
        self.write_full_config(tun_enabled=False)
        actions = []

        def fake_action(name, params=None, timeout=180):
            actions.append(name)
            if name == "tun.stop":
                return {"ok": True}
            if name == "tun.status":
                return {"state": "off"}
            return {"ok": True}

        with mock.patch.object(recover, "port_open", return_value=True), \
                mock.patch.object(recover, "_panel_pid", return_value=4321), \
                mock.patch.object(recover, "_is_our_panel", return_value=(True, "server.py")), \
                mock.patch.object(recover, "_panel_identity",
                                  return_value=({"pid": 4321, "exe": sys.executable,
                                                 "created": 111}, "")), \
                mock.patch.object(recover, "_proc_start_epoch", return_value=1.0), \
                mock.patch.object(recover, "_newest_source_mtime", return_value=999999.0), \
                mock.patch.object(recover, "action", side_effect=fake_action), \
                mock.patch.object(recover.time, "sleep", return_value=None), \
                mock.patch.object(recover, "_pid_alive", return_value=True), \
                mock.patch.object(recover.subprocess, "run",
                                  return_value=mock.Mock(returncode=0, stdout="", stderr="")), \
                mock.patch.object(recover, "spawn_detached", side_effect=AssertionError("不得启动第二个实例")) as spawn:
            rc = recover.main()
        self.assertEqual(rc, 7)
        self.assertEqual(actions, ["tun.stop", "tun.status"])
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

    def _panel_ident(self, exe=None, created=111, status="running"):
        return {"status": status, "alive": status == "running",
                "exe": exe if exe is not None else sys.executable,
                "created": created, "winerror": 0, "error": ""}

    def test_is_our_panel_requires_identity_exe_created_and_commandline(self):
        ident = self._panel_ident()
        with mock.patch.object(recover, "query_process", return_value=ident), \
                mock.patch.object(recover, "_proc_cmdline",
                                  return_value=f'"{sys.executable}" "{self.tmp / "server.py"}"'):
            ok, _ = recover._is_our_panel(1234)
        self.assertTrue(ok)
        with mock.patch.object(recover, "query_process", return_value=ident), \
                mock.patch.object(recover, "_proc_cmdline",
                                  return_value='"C:\\other\\server.py"'):
            ok2, why = recover._is_our_panel(1234)
        self.assertFalse(ok2)
        self.assertIn("不是本项目", why)
        with mock.patch.object(recover, "query_process", return_value=ident), \
                mock.patch.object(recover, "_proc_cmdline", return_value=""):
            self.assertFalse(recover._is_our_panel(1234)[0])
        # PID 被非 Python 进程复用 / 创建时间不可读 / 状态未知都不得认成面板
        for bad in (
            self._panel_ident(exe=r"C:\Windows\System32\notepad.exe"),
            self._panel_ident(created=None),
            self._panel_ident(status="unknown"),
            self._panel_ident(status="exited"),
        ):
            with mock.patch.object(recover, "query_process", return_value=bad), \
                    mock.patch.object(recover, "_proc_cmdline",
                                      return_value=f'"{sys.executable}" "{self.tmp / "server.py"}"'):
                self.assertFalse(recover._is_our_panel(1234)[0], bad)
        # expected 快照不一致（EXE 或创建时间变化）必须拒绝
        with mock.patch.object(recover, "query_process", return_value=ident), \
                mock.patch.object(recover, "_proc_cmdline",
                                  return_value=f'"{sys.executable}" "{self.tmp / "server.py"}"'):
            self.assertFalse(recover._is_our_panel(
                1234, expected={"exe": sys.executable, "created": 222})[0])
            self.assertFalse(recover._is_our_panel(
                1234, expected={"exe": r"C:\other\pythonw.exe", "created": 111})[0])

    def test_panel_original_gone_distinguishes_reused_exe_created_unknown(self):
        snap = {"pid": 1234, "exe": sys.executable, "created": 111}
        cases = [
            ({"status": "exited"}, True),
            ({"status": "running", "exe": r"C:\Windows\notepad.exe", "created": 111}, True),
            ({"status": "running", "exe": sys.executable, "created": 222}, True),
            ({"status": "running", "exe": sys.executable, "created": 111}, False),
            ({"status": "running", "exe": None, "created": 111}, False),
            ({"status": "running", "exe": sys.executable, "created": None}, False),
            ({"status": "unknown", "error": "ACCESS_DENIED"}, False),
        ]
        for info, expected in cases:
            with self.subTest(info=info):
                with mock.patch.object(recover, "query_process", return_value=info):
                    self.assertIs(recover._panel_original_gone(1234, snap), expected)

    def test_pid_alive_uses_exact_proc_identity(self):
        with mock.patch.object(recover, "query_process",
                               return_value={"status": "exited"}) as q:
            self.assertFalse(recover._pid_alive(123))
        q.assert_called_once_with(123)
        with mock.patch.object(recover, "query_process",
                               return_value={"status": "running"}):
            self.assertTrue(recover._pid_alive(1234))
        with mock.patch.object(recover, "query_process",
                               return_value={"status": "unknown", "error": "ACCESS_DENIED"}):
            self.assertTrue(recover._pid_alive(1234), "状态未知保守当作存活")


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



class TestRecoverPhaseResults(RecoverCase):
    """恢复结果判定：每个阶段都要检查返回值，TUN 未运行不能返回 0。"""

    def _write_full(self, tun_enabled=True):
        cfg = {"service": {"bind": "127.0.0.1", "port": 8801, "allow_lan": False,
                           "auth_enabled": False, "auth_token": ""},
               "tun": {"enabled": bool(tun_enabled)}}
        (self.tmp / "config.json").write_text(json.dumps(cfg), encoding="utf-8")

    def _run_main(self, tun_enabled=True, set_active=None, enable=None, status=None,
                  probes=None, spawn_nodes=None, write_config=True, config_text=None,
                  extra_patches=None):
        if write_config:
            if config_text is None:
                self._write_full(tun_enabled)
            else:
                (self.tmp / "config.json").write_text(config_text, encoding="utf-8")
        actions = []
        spawned = []

        def fake_action(name, params=None, timeout=180):
            actions.append(name)
            if name == "kernel.ensure":
                return set_active if set_active is not None else {"ok": True, "kernel_running": True}
            if name == "tun.enable":
                return enable if enable is not None else {"ok": True, "state": "running", "pid": 123}
            if name == "tun.status":
                return status if status is not None else {"state": "running", "pid": 123}
            return {"ok": True}

        pv = {"www.google.com": "HTTP/1.1 204 No Content (0.01s)",
              "chatgpt.com": "HTTP/1.1 200 OK (0.01s)"}
        pv.update(probes or {})

        def fake_probe(host, path="/generate_204", port=443, timeout=20):
            return pv.get(host, "HTTP/1.1 204 No Content (0.01s)")

        def fake_spawn(args, cwd):
            spawned.append(args)
            if spawn_nodes is not None:
                return spawn_nodes(args, cwd)
            return 4321

        import nodes as nodes_mod
        patches = [
            mock.patch.object(recover, "port_open", return_value=True),
            mock.patch.object(recover, "_panel_pid", return_value=4321),
            mock.patch.object(recover, "_is_our_panel", return_value=(True, "server.py")),
            mock.patch.object(recover, "_proc_start_epoch", return_value=1.0),
            mock.patch.object(recover, "_newest_source_mtime", return_value=0.0),
            mock.patch.object(recover, "panel_health", return_value=(True, "ok")),
            mock.patch.object(recover, "wait_port", return_value=True),
            mock.patch.object(recover, "action", side_effect=fake_action),
            mock.patch.object(recover, "probe", side_effect=fake_probe),
            mock.patch.object(recover, "spawn_detached", side_effect=fake_spawn),
            mock.patch.object(nodes_mod, "AUTO_LOCK_FILE", str(self.tmp / ".auto.lock")),
        ]
        for p in list(extra_patches or []) + patches:
            p.start()
            self.addCleanup(p.stop)
        rc = recover.main()
        log_text = Path(self.tmp / "recover.log").read_text(encoding="utf-8") \
            if (self.tmp / "recover.log").exists() else ""
        return rc, actions, spawned, log_text

    def test_set_active_ok_false_returns_nonzero_even_if_port_listening(self):
        rc, actions, spawned, txt = self._run_main(
            set_active={"ok": False, "error": "TUN启动失败"})
        self.assertNotEqual(rc, 0)
        self.assertEqual(rc, 3)
        self.assertEqual(actions, ["kernel.ensure"])
        self.assertIn("阶段2 代理内核恢复", txt)
        self.assertIn("失败", txt)
        self.assertEqual(spawned, [], "代理内核恢复失败时不应继续启动后台任务")

    def test_tun_enable_ok_false_but_probes_ok_still_nonzero(self):
        rc, actions, spawned, txt = self._run_main(
            enable={"ok": False, "error": "预检未通过"},
            status={"state": "off"})
        self.assertNotEqual(rc, 0)
        self.assertEqual(rc, 9)
        self.assertIn("tun.enable", actions)
        self.assertIn("tun.status", actions)
        self.assertIn("阶段4 出网检测", txt)
        self.assertIn("阶段3 TUN恢复", txt)
        self.assertTrue(any("nodes.py" in " ".join(map(str, a)) for a in spawned))

    def test_tun_enable_ok_but_final_state_not_running_returns_nonzero(self):
        rc, _actions, _spawned, txt = self._run_main(
            enable={"ok": True, "state": "running", "pid": 123},
            status={"state": "degraded", "last_error": "默认路由未恢复"})
        self.assertEqual(rc, 9)
        self.assertIn("degraded", txt)
        self.assertIn("TUN=失败", txt)

    def test_tun_disabled_does_not_require_tun_running(self):
        rc, actions, spawned, txt = self._run_main(tun_enabled=False)
        self.assertEqual(rc, 0)
        self.assertEqual(actions, ["kernel.ensure"],
                         "TUN 未启用时只确保出口内核在跑，不得改选 TUN 或启用 TUN")
        self.assertNotIn("tun.enable", actions)
        self.assertNotIn("tun.status", actions)
        self.assertIn("跳过 TUN", txt)
        self.assertTrue(any("nodes.py" in " ".join(map(str, a)) for a in spawned))
        self.assertIn("阶段5 节点池维护", txt)

    def test_success_logs_all_phases(self):
        rc, _actions, spawned, txt = self._run_main(tun_enabled=True)
        self.assertEqual(rc, 0)
        for phase in ("阶段2 代理内核恢复", "阶段3 TUN恢复", "阶段4 出网检测",
                      "阶段5 节点池维护", "[结果]"):
            self.assertIn(phase, txt)
        self.assertTrue(any("nodes.py" in " ".join(map(str, a)) for a in spawned))

    def test_nodes_maintenance_failure_does_not_override_proxy_success(self):
        def fail_nodes(args, cwd):
            raise RuntimeError("spawn failed")

        rc, _actions, _spawned, txt = self._run_main(tun_enabled=True, spawn_nodes=fail_nodes)
        self.assertEqual(rc, 0, "节点池维护失败不应覆盖已成功的代理/TUN恢复结论")
        self.assertIn("阶段5 节点池维护", txt)
        self.assertIn("启动失败", txt)



    # ---- 配置读取/解析/结构校验失败必须 fail-closed（不得当作 tun.enabled=false 返回 0）

    def _assert_config_fail_closed(self, rc, actions, spawned, txt, stage_word):
        self.assertNotEqual(rc, 0)
        self.assertEqual(rc, 10)
        self.assertEqual(actions, [], "配置未知时不得调用任何 action（含 kernel.ensure/tun.*）")
        self.assertEqual(spawned, [])
        self.assertNotIn("跳过 TUN", txt)
        self.assertIn("配置阶段", txt)
        self.assertIn(stage_word, txt)
        self.assertIn("无法判断 TUN 是否应恢复", txt)
        self.assertIn("返回 10", txt)

    def test_config_missing_returns_nonzero(self):
        rc, actions, spawned, txt = self._run_main(write_config=False)
        self._assert_config_fail_closed(rc, actions, spawned, txt, "读取")

    def test_config_unreadable_returns_nonzero(self):
        self._write_full()
        orig = Path.read_text
        cfg_path = self.tmp / "config.json"

        def deny(self, *a, **k):
            if self == cfg_path:
                raise PermissionError("拒绝访问")
            return orig(self, *a, **k)

        rc, actions, spawned, txt = self._run_main(
            extra_patches=[mock.patch.object(Path, "read_text", deny)])
        self._assert_config_fail_closed(rc, actions, spawned, txt, "读取")

    def test_config_invalid_json_returns_nonzero(self):
        rc, actions, spawned, txt = self._run_main(config_text="{not valid json")
        self._assert_config_fail_closed(rc, actions, spawned, txt, "解析")

    def test_config_root_not_object_returns_nonzero(self):
        rc, actions, spawned, txt = self._run_main(config_text='["not", "dict"]')
        self._assert_config_fail_closed(rc, actions, spawned, txt, "结构校验")

    def test_config_tun_field_wrong_type_returns_nonzero(self):
        svc = {"bind": "127.0.0.1", "port": 8801, "allow_lan": False,
               "auth_enabled": False, "auth_token": ""}
        rc, actions, spawned, txt = self._run_main(
            config_text=json.dumps({"service": svc, "tun": "yes"}))
        self._assert_config_fail_closed(rc, actions, spawned, txt, "结构校验")

    def test_config_tun_enabled_wrong_type_returns_nonzero(self):
        svc = {"bind": "127.0.0.1", "port": 8801, "allow_lan": False,
               "auth_enabled": False, "auth_token": ""}
        rc, actions, spawned, txt = self._run_main(
            config_text=json.dumps({"service": svc, "tun": {"enabled": "false"}}))
        self._assert_config_fail_closed(rc, actions, spawned, txt, "结构校验")

    def _legacy_cfg(self, **extra):
        svc = {"bind": "127.0.0.1", "port": 8801, "allow_lan": False,
               "auth_enabled": False, "auth_token": ""}
        cfg = {"service": svc}
        cfg.update(extra)
        return json.dumps(cfg)

    def test_config_legacy_only_service_without_tun_proceeds(self):
        # 旧配置只有 service、完全没有 tun 段：合法，按 Core 迁移语义补默认（不自动启用 TUN）
        rc, actions, spawned, txt = self._run_main(config_text=self._legacy_cfg())
        self.assertEqual(rc, 0)
        self.assertEqual(actions, ["kernel.ensure"])
        self.assertNotIn("tun.enable", actions)
        self.assertNotIn("tun.status", actions)
        self.assertNotIn("配置阶段", txt)
        self.assertTrue(any("nodes.py" in " ".join(map(str, a)) for a in spawned))

    def test_config_legacy_tun_enabled_false_proceeds_without_tun_enable(self):
        rc, actions, spawned, txt = self._run_main(
            config_text=self._legacy_cfg(tun_enabled=False))
        self.assertEqual(rc, 0)
        self.assertEqual(actions, ["kernel.ensure"])
        self.assertNotIn("tun.enable", actions)
        self.assertNotIn("配置阶段", txt)

    def test_config_legacy_tun_enabled_true_not_auto_enabled(self):
        # 旧 tun_enabled=true 只保留迁移语义，首次恢复不得擅自自动启用 TUN
        rc, actions, spawned, txt = self._run_main(
            config_text=self._legacy_cfg(tun_enabled=True))
        self.assertEqual(rc, 0)
        self.assertEqual(actions, ["kernel.ensure"])
        self.assertNotIn("tun.enable", actions)
        self.assertNotIn("tun.status", actions)
        self.assertNotIn("配置阶段", txt)

    def test_config_tun_exists_without_enabled_proceeds_default_false(self):
        rc, actions, spawned, txt = self._run_main(
            config_text=self._legacy_cfg(tun={"ipv6": False}))
        self.assertEqual(rc, 0)
        self.assertEqual(actions, ["kernel.ensure"])
        self.assertNotIn("tun.enable", actions)
        self.assertNotIn("配置阶段", txt)

    def test_config_migrated_tun_enabled_true_marker_not_auto_enabled(self):
        rc, actions, spawned, txt = self._run_main(
            config_text=self._legacy_cfg(tun={"enabled": True,
                                              "_migrated_from": "tun_enabled"}))
        self.assertEqual(rc, 0)
        self.assertEqual(actions, ["kernel.ensure"])
        self.assertNotIn("tun.enable", actions)

    def test_config_legacy_tun_enabled_wrong_type_fails_closed(self):
        for bad in ("true", 1, 0):
            with self.subTest(value=bad):
                rc, actions, spawned, txt = self._run_main(
                    config_text=self._legacy_cfg(tun_enabled=bad))
                self._assert_config_fail_closed(rc, actions, spawned, txt, "结构校验")

    def test_config_tun_enabled_number_fails_closed(self):
        for bad in (1, 0):
            with self.subTest(value=bad):
                rc, actions, spawned, txt = self._run_main(
                    config_text=self._legacy_cfg(tun={"enabled": bad}))
                self._assert_config_fail_closed(rc, actions, spawned, txt, "结构校验")

    def test_config_new_complete_true_still_enables_tun(self):
        rc, actions, spawned, txt = self._run_main(
            config_text=self._legacy_cfg(tun={"enabled": True}))
        self.assertEqual(rc, 0)
        self.assertEqual(actions, ["kernel.ensure", "tun.enable", "tun.status"])

    def test_legacy_config_can_start_panel_and_continue_recovery_without_tun_enable(self):
        (self.tmp / "config.json").write_text(
            self._legacy_cfg(tun_enabled=True), encoding="utf-8")
        state = {"ready": False}
        actions = []
        spawns = []

        def fake_port_open(port, host="127.0.0.1", timeout=0.6):
            if port == recover.PANEL_PORT:
                return state["ready"]
            if port == recover.UNIFIED_PORT:
                return True
            return False

        def fake_panel_pid(port):
            return 5555 if state["ready"] else None

        def fake_spawn(args, cwd):
            spawns.append([str(a) for a in args])
            if any("server.py" in str(a) for a in args):
                state["ready"] = True
                return 5555
            return 4321

        def fake_action(name, params=None, timeout=180):
            actions.append(name)
            if name == "tun.enable":
                raise AssertionError("旧 tun_enabled=true 首次迁移不得自动启用 TUN")
            if name == "kernel.ensure":
                return {"ok": True, "kernel_running": True}
            return {"ok": True}

        import nodes as nodes_mod
        with mock.patch.object(recover, "port_open", side_effect=fake_port_open), \
                mock.patch.object(recover, "_panel_pid", side_effect=fake_panel_pid), \
                mock.patch.object(recover, "_pid_alive", return_value=True), \
                mock.patch.object(recover, "panel_health", return_value=(True, "ok")), \
                mock.patch.object(recover, "action", side_effect=fake_action), \
                mock.patch.object(recover, "probe",
                                  return_value="HTTP/1.1 204 No Content (0.01s)"), \
                mock.patch.object(recover.time, "sleep", return_value=None), \
                mock.patch.object(recover, "spawn_detached", side_effect=fake_spawn), \
                mock.patch.object(nodes_mod, "AUTO_LOCK_FILE", str(self.tmp / ".auto.lock")):
            rc = recover.main()
        txt = Path(self.tmp / "recover.log").read_text(encoding="utf-8")
        self.assertEqual(rc, 0)
        self.assertEqual(actions, ["kernel.ensure"])
        self.assertEqual(len(spawns), 2)
        self.assertTrue(any("server.py" in a for a in spawns[0]))
        self.assertIn("面板拉起 pid=5555 就绪=True", txt)
        self.assertIn("阶段2 代理内核恢复", txt)
        self.assertNotIn("配置阶段", txt)




class TestOldPanelRestartSafety(RecoverCase):
    """旧面板重启前：配置校验最先执行；必须确认 tun.stop ok=true 且 tun.status off。"""

    def _stale_abort(self, action_fn):
        self.write_full_config(tun_enabled=True)
        actions = []

        def wrapped(name, params=None, timeout=180):
            actions.append(name)
            return action_fn(name, params, timeout)

        run_mock = mock.Mock(return_value=mock.Mock(returncode=0, stdout="", stderr=""))
        spawn_mock = mock.Mock(return_value=5555)
        with mock.patch.object(recover, "port_open", return_value=True), \
                mock.patch.object(recover, "_panel_pid", return_value=4321), \
                mock.patch.object(recover, "_is_our_panel", return_value=(True, "server.py")), \
                mock.patch.object(recover, "_proc_start_epoch", return_value=1.0), \
                mock.patch.object(recover, "_newest_source_mtime", return_value=999999.0), \
                mock.patch.object(recover, "action", side_effect=wrapped), \
                mock.patch.object(recover.time, "sleep", return_value=None), \
                mock.patch.object(recover, "_pid_alive", return_value=True), \
                mock.patch.object(recover.subprocess, "run", run_mock), \
                mock.patch.object(recover, "spawn_detached", spawn_mock):
            rc = recover.main()
        txt = Path(self.tmp / "recover.log").read_text(encoding="utf-8") \
            if (self.tmp / "recover.log").exists() else ""
        return rc, actions, run_mock, spawn_mock, txt

    def test_invalid_tun_config_precedes_old_panel_restart(self):
        svc = {"bind": "127.0.0.1", "port": 8801, "allow_lan": False,
               "auth_enabled": False, "auth_token": ""}
        (self.tmp / "config.json").write_text(
            json.dumps({"service": svc, "tun": {"enabled": "false"}}), encoding="utf-8")
        action_mock = mock.Mock(side_effect=AssertionError("配置校验失败不得调用 action"))
        run_mock = mock.Mock(side_effect=AssertionError("配置校验失败不得 taskkill"))
        spawn_mock = mock.Mock(side_effect=AssertionError("配置校验失败不得启动新面板"))
        with mock.patch.object(recover, "port_open", return_value=True), \
                mock.patch.object(recover, "_panel_pid", return_value=4321), \
                mock.patch.object(recover, "_is_our_panel", return_value=(True, "server.py")), \
                mock.patch.object(recover, "_proc_start_epoch", return_value=1.0), \
                mock.patch.object(recover, "_newest_source_mtime", return_value=999999.0), \
                mock.patch.object(recover, "action", action_mock), \
                mock.patch.object(recover.time, "sleep", return_value=None), \
                mock.patch.object(recover, "_pid_alive", return_value=True), \
                mock.patch.object(recover.subprocess, "run", run_mock), \
                mock.patch.object(recover, "spawn_detached", spawn_mock):
            rc = recover.main()
        txt = Path(self.tmp / "recover.log").read_text(encoding="utf-8")
        self.assertEqual(rc, 10)
        self.assertFalse(action_mock.called, "配置无效时不得调用 tun.stop 或其他 action")
        self.assertFalse(run_mock.called, "配置无效时不得 taskkill 旧面板")
        self.assertFalse(spawn_mock.called, "配置无效时不得启动新面板")
        self.assertIn("配置阶段", txt)
        self.assertIn("结构校验", txt)
        self.assertIn("无法判断 TUN 是否应恢复", txt)
        self.assertNotIn("重启面板", txt)

    def test_missing_corrupt_and_non_dict_config_precede_restart(self):
        cases = (
            ("missing", None, "读取"),
            ("invalid_json", "{not json", "解析"),
            ("root_not_dict", "[]", "结构校验"),
        )
        for label, content, stage_word in cases:
            with self.subTest(case=label):
                cfg_path = self.tmp / "config.json"
                if content is None:
                    cfg_path.unlink(missing_ok=True)
                else:
                    cfg_path.write_text(content, encoding="utf-8")
                action_mock = mock.Mock(side_effect=AssertionError("不得调用 action"))
                run_mock = mock.Mock(side_effect=AssertionError("不得 taskkill"))
                spawn_mock = mock.Mock(side_effect=AssertionError("不得启动新面板"))
                with mock.patch.object(recover, "port_open", return_value=True), \
                        mock.patch.object(recover, "_panel_pid", return_value=4321), \
                        mock.patch.object(recover, "_is_our_panel", return_value=(True, "server.py")), \
                        mock.patch.object(recover, "_proc_start_epoch", return_value=1.0), \
                        mock.patch.object(recover, "_newest_source_mtime", return_value=999999.0), \
                        mock.patch.object(recover, "action", action_mock), \
                        mock.patch.object(recover.time, "sleep", return_value=None), \
                        mock.patch.object(recover, "_pid_alive", return_value=True), \
                        mock.patch.object(recover.subprocess, "run", run_mock), \
                        mock.patch.object(recover, "spawn_detached", spawn_mock):
                    rc = recover.main()
                txt = Path(self.tmp / "recover.log").read_text(encoding="utf-8") \
                    if (self.tmp / "recover.log").exists() else ""
                self.assertEqual(rc, 10, label)
                self.assertFalse(action_mock.called, label)
                self.assertFalse(run_mock.called, label)
                self.assertFalse(spawn_mock.called, label)
                self.assertIn(stage_word, txt, label)

    def test_tun_stop_failure_aborts_before_taskkill(self):
        rc, actions, run_mock, spawn_mock, txt = self._stale_abort(
            lambda name, params, timeout: {"ok": False, "state": "degraded",
                                           "error": "进程无法确认终止"}
            if name == "tun.stop" else {"ok": True})
        self.assertNotEqual(rc, 0)
        self.assertEqual(rc, 11)
        self.assertEqual(actions, ["tun.stop"])
        self.assertFalse(run_mock.called, "TUN 停止失败不得 taskkill 旧面板")
        self.assertFalse(spawn_mock.called, "TUN 停止失败不得启动新面板")
        self.assertIn("TUN 停止失败", txt)
        self.assertIn("进程无法确认终止", txt)
        self.assertIn("保留旧面板 pid=4321", txt)

    def test_tun_stop_non_dict_or_not_true_ok_aborts(self):
        for label, result in (("non_dict", ["ok"]), ("none", None),
                              ("ok_one", {"ok": 1}), ("no_ok", {"state": "off"})):
            with self.subTest(case=label):
                rc, actions, run_mock, spawn_mock, txt = self._stale_abort(
                    lambda name, params, timeout, res=result: res
                    if name == "tun.stop" else {"ok": True})
                self.assertEqual(rc, 11, label)
                self.assertEqual(actions, ["tun.stop"], label)
                self.assertFalse(run_mock.called, label)
                self.assertFalse(spawn_mock.called, label)
                self.assertIn("TUN 停止失败", txt, label)

    def test_tun_stop_exception_aborts_before_taskkill(self):
        def boom(name, params, timeout):
            if name == "tun.stop":
                raise RuntimeError("面板连接失败")
            return {"ok": True}

        rc, actions, run_mock, spawn_mock, txt = self._stale_abort(boom)
        self.assertEqual(rc, 11)
        self.assertEqual(actions, ["tun.stop"])
        self.assertFalse(run_mock.called)
        self.assertFalse(spawn_mock.called)
        self.assertIn("TUN 停止失败", txt)
        self.assertIn("面板连接失败", txt)

    def test_tun_stop_ok_but_status_not_off_aborts_before_taskkill(self):
        for label, status in (
            ("running", {"state": "running"}),
            ("degraded", {"state": "degraded", "last_error": "路由未恢复"}),
            ("unknown", {"state": "unknown"}),
            ("missing", {}),
            ("none", None),
            ("string", "off"),
        ):
            with self.subTest(case=label):
                def act(name, params, timeout, st=status):
                    if name == "tun.stop":
                        return {"ok": True}
                    if name == "tun.status":
                        return st
                    return {"ok": True}

                rc, actions, run_mock, spawn_mock, txt = self._stale_abort(act)
                self.assertNotEqual(rc, 0, label)
                self.assertEqual(rc, 12, label)
                self.assertEqual(actions, ["tun.stop", "tun.status"], label)
                self.assertFalse(run_mock.called, f"{label}: 状态未确认 off 不得 taskkill")
                self.assertFalse(spawn_mock.called, f"{label}: 状态未确认 off 不得启动新面板")
                self.assertIn("状态确认失败", txt, label)

    def test_tun_status_exception_aborts_before_taskkill(self):
        def act(name, params, timeout):
            if name == "tun.stop":
                return {"ok": True}
            if name == "tun.status":
                raise OSError("状态接口超时")
            return {"ok": True}

        rc, actions, run_mock, spawn_mock, txt = self._stale_abort(act)
        self.assertEqual(rc, 12)
        self.assertEqual(actions, ["tun.stop", "tun.status"])
        self.assertFalse(run_mock.called)
        self.assertFalse(spawn_mock.called)
        self.assertIn("状态确认失败", txt)
        self.assertIn("状态接口超时", txt)

    def _normal_restart(self, new_listener_pid=5555, health=(True, "ok"), wait_timeout=40,
                        recheck_fail=False, reuse_after_kill=False, sleep_log=None):
        self.write_full_config(tun_enabled=True)
        orig_wait_new_panel = recover._wait_new_panel
        state = {"old_alive": True, "old_listening": True, "new_ready": False}
        actions = []
        action_calls = []
        spawns = []
        taskkills = []
        run_kwargs = []
        status_n = {"n": 0}

        def fake_port_open(port, host="127.0.0.1", timeout=0.6):
            if port == recover.PANEL_PORT:
                return state["old_listening"] or state["new_ready"]
            if port == recover.UNIFIED_PORT:
                return True
            return False

        def fake_panel_pid(port):
            if state["new_ready"]:
                return new_listener_pid
            return 4321 if state["old_listening"] else None

        def fake_pid_alive(pid):
            if pid == 4321:
                return state["old_alive"]
            if pid == 5555:
                return state["new_ready"]
            return False

        def fake_action(name, params=None, timeout=180):
            actions.append(name)
            action_calls.append((name, dict(params or {})))
            if name == "tun.stop":
                return {"ok": True}
            if name == "tun.status":
                status_n["n"] += 1
                if status_n["n"] == 1:
                    return {"state": "off"}
                return {"state": "running", "pid": 123}
            if name == "kernel.ensure":
                return {"ok": True, "kernel_running": True}
            if name == "tun.enable":
                return {"ok": True, "state": "running", "pid": 123}
            return {"ok": True}

        def fake_run(cmd, **kw):
            run_kwargs.append(dict(kw))
            if cmd and str(cmd[0]).lower().endswith("taskkill"):
                taskkills.append(list(cmd))
                if reuse_after_kill:
                    # 模拟 taskkill 后原进程退出、同一 PID 立刻被无关进程复用
                    state["old_alive"] = True
                    state["old_listening"] = False
                else:
                    state["old_alive"] = False
                    state["old_listening"] = False
            return mock.Mock(returncode=0, stdout="", stderr="")

        def fake_spawn(args, cwd):
            spawns.append([str(a) for a in args])
            if any("server.py" in str(a) for a in args):
                state["new_ready"] = True
                return 5555
            return 4321

        import nodes as nodes_mod
        panel_checks = {"n": 0}
        def fake_is_our_panel(pid, expected=None):
            panel_checks["n"] += 1
            if recheck_fail and panel_checks["n"] >= 2:
                return False, "命令行已变（模拟 PID 被复用）"
            return True, "server.py"

        def fake_sleep(sec):
            if sleep_log is not None:
                sleep_log.append(sec)
            return None

        reuse_query = mock.patch.object(
            recover, "query_process",
            return_value={"status": "running", "alive": True,
                          "exe": r"C:\Windows\System32\notepad.exe",
                          "created": 999, "winerror": 0, "error": ""})
        patches = [
            mock.patch.object(recover, "port_open", side_effect=fake_port_open),
            mock.patch.object(recover, "_wait_new_panel",
                              side_effect=lambda pid, timeout=40: orig_wait_new_panel(pid, wait_timeout)),
            mock.patch.object(recover, "_panel_pid", side_effect=fake_panel_pid),
            mock.patch.object(recover, "_is_our_panel", side_effect=fake_is_our_panel),
            mock.patch.object(recover, "_panel_identity",
                              return_value=({"pid": 4321, "exe": sys.executable,
                                             "created": 111}, "")),
            mock.patch.object(recover, "_proc_start_epoch", return_value=1.0),
            mock.patch.object(recover, "_newest_source_mtime", return_value=999999.0),
            mock.patch.object(recover, "panel_health", return_value=health),
            mock.patch.object(recover, "action", side_effect=fake_action),
            mock.patch.object(recover, "probe",
                              return_value="HTTP/1.1 204 No Content (0.01s)"),
            mock.patch.object(recover.time, "sleep", side_effect=fake_sleep),
            mock.patch.object(recover, "_pid_alive", side_effect=fake_pid_alive),
            mock.patch.object(recover.subprocess, "run", side_effect=fake_run),
            mock.patch.object(recover, "spawn_detached", side_effect=fake_spawn),
            mock.patch.object(nodes_mod, "AUTO_LOCK_FILE", str(self.tmp / ".auto.lock")),
        ]
        if reuse_after_kill:
            patches.append(reuse_query)
        for pat in patches:
            pat.start()
        try:
            rc = recover.main()
        finally:
            for pat in reversed(patches):
                pat.stop()
        txt = Path(self.tmp / "recover.log").read_text(encoding="utf-8") \
            if (self.tmp / "recover.log").exists() else ""
        return rc, actions, action_calls, spawns, taskkills, txt, run_kwargs

    def test_normal_restart_path_checks_stop_status_then_pid_and_health(self):
        rc, actions, action_calls, spawns, taskkills, txt, run_kwargs = self._normal_restart()
        self.assertEqual(rc, 0)
        self.assertEqual(actions, ["tun.stop", "tun.status", "kernel.ensure",
                                   "tun.enable", "tun.status"])
        self.assertEqual(taskkills, [["taskkill", "/F", "/PID", "4321"]])
        self.assertEqual(len(run_kwargs), 1)
        self.assertTrue(run_kwargs[0].get("creationflags", 0) & 0x08000000,
                        "recover taskkill 必须带 CREATE_NO_WINDOW")
        self.assertEqual(len(spawns), 2)
        self.assertTrue(any("server.py" in a for a in spawns[0]))
        self.assertTrue(any("nodes.py" in a for a in spawns[1]))
        self.assertIn("TUN 已确认停止", txt)
        self.assertIn("旧面板已停止", txt)
        self.assertIn("面板拉起 pid=5555 就绪=True", txt)
        self.assertIn("阶段2 代理内核恢复", txt)
        self.assertIn("阶段3 TUN恢复", txt)
        self.assertIn("阶段5 节点池维护", txt)

    def test_no_fixed_two_second_sleep_before_taskkill(self):
        sleeps = []
        rc, _actions, _calls, _spawns, taskkills, _txt, _kw = self._normal_restart(
            sleep_log=sleeps)
        self.assertEqual(rc, 0)
        self.assertEqual(len(taskkills), 1)
        self.assertNotIn(2, sleeps, "身份复核后不得再固定等待 2 秒再 taskkill")
        self.assertNotIn(2.0, sleeps)

    def test_pid_reused_after_taskkill_counts_original_gone_without_miskill(self):
        rc, actions, _calls, spawns, taskkills, txt, _kw = self._normal_restart(
            reuse_after_kill=True)
        self.assertEqual(rc, 0, txt)
        self.assertEqual(len(taskkills), 1, "只允许对已核验原进程执行一次 taskkill")
        self.assertTrue(any("server.py" in a for a in spawns[0]))
        self.assertIn("旧面板已停止", txt)

    def test_taskkill_rechecks_panel_identity_before_kill(self):
        rc, actions, _calls, spawns, taskkills, txt, _kw = self._normal_restart(
            recheck_fail=True)
        self.assertEqual(rc, 13)
        self.assertEqual(taskkills, [], "taskkill 前身份复核失败不得杀进程")
        self.assertEqual(spawns, [], "不得启动第二个面板")
        self.assertIn("身份复核失败", txt)
        self.assertIn("命令行已变", txt)

    def test_restart_new_panel_pid_mismatch_aborts_before_phase2(self):
        rc, actions, _calls, spawns, taskkills, txt, _kw = self._normal_restart(
            new_listener_pid=9999, wait_timeout=0.05)
        self.assertEqual(rc, 2)
        self.assertEqual(actions, ["tun.stop", "tun.status"])
        self.assertEqual(len(taskkills), 1)
        self.assertEqual(len(spawns), 1, "新面板未通过 PID 一致性检查时不得继续启动节点任务")
        self.assertIn("不是新拉起的 pid=5555", txt)
        self.assertNotIn("阶段2 代理内核恢复", txt)

    def test_restart_new_panel_health_failure_aborts_before_phase2(self):
        rc, actions, _calls, spawns, taskkills, txt, _kw = self._normal_restart(
            health=(False, "state 缺失"), wait_timeout=0.05)
        self.assertEqual(rc, 2)
        self.assertEqual(actions, ["tun.stop", "tun.status"])
        self.assertEqual(len(taskkills), 1)
        self.assertEqual(len(spawns), 1)
        self.assertIn("健康检查失败", txt)
        self.assertNotIn("阶段2 代理内核恢复", txt)


if __name__ == "__main__":
    unittest.main()
