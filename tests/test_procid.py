"""lib.procid 的统一进程身份查询语义测试（Windows API 失败不得当成已退出）。"""
from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
import unittest
from ctypes import wintypes
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from lib import procid  # noqa: E402


class FakeK32:
    def __init__(self, handle=123, wait_ok=True, wait_result=procid.WAIT_TIMEOUT,
                 exe_ok=True, exe=r"C:\fake\engine.exe", times_ok=True,
                 created=133000000000000001):
        self.handle = handle
        self.wait_ok = wait_ok
        self.wait_result = wait_result
        self.exe_ok = exe_ok
        self.exe = exe
        self.times_ok = times_ok
        self.created = created
        self.closed = []
        self.open_access = []
        self.terminated = []
        self.terminate_ok = True

    def OpenProcess(self, access, inherit, pid):
        self.open_access.append(access)
        return self.handle

    def WaitForSingleObject(self, h, ms):
        if not self.wait_ok:
            return procid.WAIT_FAILED
        return self.wait_result

    def QueryFullProcessImageNameW(self, h, flags, buf, size_ref):
        if not self.exe_ok:
            return 0
        buf.value = self.exe
        return 1

    def GetProcessTimes(self, h, p_c, p_e, p_k, p_u):
        if not self.times_ok:
            return 0
        p_c._obj.dwLowDateTime = self.created & 0xFFFFFFFF
        p_c._obj.dwHighDateTime = (self.created >> 32) & 0xFFFFFFFF
        p_e._obj.dwLowDateTime = 0
        p_e._obj.dwHighDateTime = 0
        p_k._obj.dwLowDateTime = 0
        p_k._obj.dwHighDateTime = 0
        p_u._obj.dwLowDateTime = 0
        p_u._obj.dwHighDateTime = 0
        return 1

    def TerminateProcess(self, h, code):
        self.terminated.append((h, code))
        return 1 if self.terminate_ok else 0

    def CloseHandle(self, h):
        self.closed.append(h)
        return 1


class TestVerifyIdentity(unittest.TestCase):
    def _info(self, status="running", exe=r"C:\fake\engine.exe", created=123):
        return {"status": status, "alive": status == "running", "exe": exe,
                "created": created, "error": ""}

    def test_running_with_complete_matching_identity(self):
        r = procid.verify_identity(self._info(), r"c:\fake\engine.exe", 123)
        self.assertEqual(r["status"], procid.STATUS_RUNNING)
        self.assertTrue(r["alive"])
        self.assertTrue(r["matches"])

    def test_pid_reuse_by_other_exe_or_created_is_mismatch(self):
        r = procid.verify_identity(self._info(exe=r"C:\Windows\notepad.exe"),
                                   r"C:\fake\engine.exe", 123)
        self.assertEqual(r["status"], procid.STATUS_IDENTITY_MISMATCH)
        self.assertFalse(r["alive"])
        self.assertIn("notepad.exe", r["detail"])
        r2 = procid.verify_identity(self._info(created=456), r"C:\fake\engine.exe", 123)
        self.assertEqual(r2["status"], procid.STATUS_IDENTITY_MISMATCH)
        self.assertFalse(r2["alive"])

    def test_legacy_missing_record_or_unreadable_is_unverified(self):
        r = procid.verify_identity(self._info(created=None), r"C:\fake\engine.exe", 123)
        self.assertEqual(r["status"], procid.STATUS_UNVERIFIED)
        self.assertFalse(r["alive"])
        r2 = procid.verify_identity(self._info(), r"C:\fake\engine.exe", None)
        self.assertEqual(r2["status"], procid.STATUS_UNVERIFIED)
        self.assertIn("创建时间", r2["detail"])
        r3 = procid.verify_identity(self._info(), "", 123)
        self.assertEqual(r3["status"], procid.STATUS_UNVERIFIED)

    def test_exited_and_unknown_preserve_three_state_semantics(self):
        ex = procid.verify_identity(self._info(status="exited"), r"C:\x.exe", 1)
        self.assertEqual(ex["status"], procid.STATUS_EXITED)
        self.assertFalse(ex["alive"])
        self.assertTrue(ex["matches"])
        un = procid.verify_identity(self._info(status="unknown", exe=None, created=None),
                                    r"C:\x.exe", 1)
        self.assertEqual(un["status"], procid.STATUS_UNKNOWN)
        self.assertFalse(un["alive"])


class TestOpenVerifiedProcess(unittest.TestCase):
    """同句柄核验 + 终止：PID 在查询与终止之间被复用时不会按 PID 重新定位新进程。"""

    def _open(self, k32, last_error=0, **kw):
        with mock.patch.object(procid, "_k32", return_value=k32), \
                mock.patch.object(procid, "_get_last_error", return_value=last_error):
            return procid.open_verified_process(**kw)

    def test_matching_running_returns_pinned_handle_and_terminates_same_object(self):
        k32 = FakeK32()
        proc, res = self._open(
            k32, pid=4242, expect_exe=r"C:\fake\engine.exe",
            expect_created=133000000000000001)
        self.assertIsNotNone(proc)
        self.assertEqual(res["status"], procid.STATUS_RUNNING)
        self.assertTrue(res["alive"])
        self.assertTrue(k32.open_access[0] & procid.PROCESS_TERMINATE)
        self.assertTrue(k32.open_access[0] & procid.SYNCHRONIZE)
        ok, err = proc.terminate(7)
        self.assertTrue(ok, err)
        self.assertEqual(k32.terminated, [(123, 7)])
        self.assertEqual(proc.query()["status"], procid.STATUS_RUNNING)
        proc.close()
        self.assertEqual(k32.closed, [123])
        proc.close()
        self.assertEqual(k32.closed, [123], "重复 close 不得重复 CloseHandle")

    def test_identity_mismatch_or_unverified_closes_handle(self):
        for label, kw, expect_status in (
            ("other_exe", {"expect_exe": r"C:\other.exe", "expect_created": 133000000000000001},
             procid.STATUS_IDENTITY_MISMATCH),
            ("same_exe_new_created", {"expect_exe": r"C:\fake\engine.exe", "expect_created": 999},
             procid.STATUS_IDENTITY_MISMATCH),
            ("missing_exe_record", {"expect_exe": "", "expect_created": 133000000000000001},
             procid.STATUS_UNVERIFIED),
            ("missing_created_record", {"expect_exe": r"C:\fake\engine.exe", "expect_created": None},
             procid.STATUS_UNVERIFIED),
        ):
            with self.subTest(case=label):
                k32 = FakeK32()
                proc, res = self._open(k32, pid=4242, **kw)
                self.assertIsNone(proc)
                self.assertEqual(res["status"], expect_status)
                self.assertEqual(k32.closed, [123], label)

    def test_exited_unknown_and_open_failure_never_returns_handle(self):
        k32 = FakeK32(wait_result=procid.WAIT_OBJECT_0)
        proc, res = self._open(k32, pid=4242, expect_exe=r"C:\fake\engine.exe",
                               expect_created=133000000000000001)
        self.assertIsNone(proc)
        self.assertEqual(res["status"], procid.STATUS_EXITED)
        self.assertEqual(k32.closed, [123])

        k32b = FakeK32(wait_ok=False)
        proc2, res2 = self._open(k32b, pid=4242, expect_exe=r"C:\fake\engine.exe",
                                 expect_created=133000000000000001)
        self.assertIsNone(proc2)
        self.assertEqual(res2["status"], procid.STATUS_UNKNOWN)
        self.assertEqual(k32b.closed, [123])

        k32c = FakeK32(handle=0)
        proc3, res3 = self._open(k32c, last_error=procid.ERROR_ACCESS_DENIED,
                                 pid=4242, expect_exe=r"C:\fake\engine.exe",
                                 expect_created=133000000000000001)
        self.assertIsNone(proc3)
        self.assertEqual(res3["status"], procid.STATUS_UNKNOWN)
        self.assertIn("ACCESS_DENIED", res3["error"])


class TestQueryProcess(unittest.TestCase):
    def _query(self, k32, last_error=0):
        with mock.patch.object(procid, "_k32", return_value=k32), \
                mock.patch.object(procid, "_get_last_error", return_value=last_error):
            return procid.query_process(4242)

    def test_running_success_with_identity(self):
        info = self._query(FakeK32())
        self.assertEqual(info["status"], "running")
        self.assertTrue(info["alive"])
        self.assertEqual(info["exe"], r"C:\fake\engine.exe")
        self.assertEqual(info["created"], 133000000000000001)
        self.assertEqual(info["error"], "")

    def test_openprocess_access_denied_is_unknown(self):
        info = self._query(FakeK32(handle=0), last_error=procid.ERROR_ACCESS_DENIED)
        self.assertEqual(info["status"], "unknown")
        self.assertFalse(info["alive"])
        self.assertEqual(info["winerror"], procid.ERROR_ACCESS_DENIED)
        self.assertIn("ACCESS_DENIED", info["error"])

    def test_openprocess_invalid_parameter_is_exited(self):
        info = self._query(FakeK32(handle=0), last_error=procid.ERROR_INVALID_PARAMETER)
        self.assertEqual(info["status"], "exited")
        self.assertFalse(info["alive"])
        self.assertEqual(info["winerror"], procid.ERROR_INVALID_PARAMETER)

    def test_openprocess_other_error_is_unknown(self):
        info = self._query(FakeK32(handle=0), last_error=6)
        self.assertEqual(info["status"], "unknown")
        self.assertEqual(info["winerror"], 6)

    def test_get_exit_code_failure_is_unknown_not_exited(self):
        # 保留旧用例名，含义对应新的 Api 失败路径：等待失败必须 unknown，不能当 exited
        info = self._query(FakeK32(wait_ok=False), last_error=6)
        self.assertEqual(info["status"], "unknown")
        self.assertFalse(info["alive"])
        self.assertIn("WaitForSingleObject 失败", info["error"])
        self.assertEqual(info["winerror"], 6)

    def test_exited_code(self):
        info = self._query(FakeK32(wait_result=procid.WAIT_OBJECT_0))
        self.assertEqual(info["status"], "exited")
        self.assertFalse(info["alive"])

    def test_wait_signaled_with_exit_code_259_is_exited(self):
        # 进程退出码 259 与 STILL_ACTIVE 同值；对象 signaled 时必须是 exited
        info = self._query(FakeK32(wait_result=procid.WAIT_OBJECT_0))
        self.assertEqual(info["status"], "exited")
        self.assertFalse(info["alive"])

    def test_wait_unexpected_result_is_unknown(self):
        info = self._query(FakeK32(wait_result=0x123))
        self.assertEqual(info["status"], "unknown")
        self.assertFalse(info["alive"])
        self.assertIn("未识别状态", info["error"])

    def test_openprocess_requests_synchronize_right(self):
        k32 = FakeK32()
        self._query(k32)
        self.assertTrue(k32.open_access[0] & procid.SYNCHRONIZE)
        self.assertTrue(k32.open_access[0] & procid.PROCESS_QUERY_LIMITED_INFORMATION)

    def test_image_name_failure_kept_unknown_exe(self):
        info = self._query(FakeK32(exe_ok=False))
        self.assertEqual(info["status"], "running")
        self.assertIsNone(info["exe"])
        self.assertIn("exe_error", info)

    def test_process_times_failure_kept_unknown_created(self):
        info = self._query(FakeK32(times_ok=False))
        self.assertEqual(info["status"], "running")
        self.assertIsNone(info["created"])
        self.assertIn("created_error", info)

    def test_zero_pid_is_exited(self):
        info = procid.query_process(0)
        self.assertEqual(info["status"], "exited")

    def test_handle_closed_on_all_paths(self):
        k32 = FakeK32()
        self._query(k32)
        self.assertEqual(k32.closed, [123])
        k32b = FakeK32(wait_ok=False)
        self._query(k32b)
        self.assertEqual(k32b.closed, [123])
        k32c = FakeK32(wait_result=procid.WAIT_OBJECT_0)
        self._query(k32c)
        self.assertEqual(k32c.closed, [123])



@unittest.skipUnless(sys.platform == "win32", "真实 Windows API 集成测试")
class TestRealWindowsApi(unittest.TestCase):
    """真实调用 kernel32（不走 FakeK32/mock），验证 64 位 ABI、身份读取与句柄关闭。"""

    @staticmethod
    def _same_file(a, b):
        try:
            return os.path.samefile(a, b)
        except Exception:
            return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))

    def test_prototypes_declared_with_handle_type(self):
        k32 = procid._k32()
        self.assertEqual(k32.OpenProcess.restype, wintypes.HANDLE)
        self.assertEqual(k32.OpenProcess.argtypes,
                         [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD])
        for name in ("GetExitCodeProcess", "QueryFullProcessImageNameW", "GetProcessTimes",
                     "CloseHandle"):
            self.assertEqual(getattr(k32, name).restype, wintypes.BOOL, name)
        for name in ("GetExitCodeProcess", "QueryFullProcessImageNameW", "GetProcessTimes"):
            self.assertEqual(getattr(k32, name).argtypes[0], wintypes.HANDLE, name)
        self.assertEqual(k32.CloseHandle.argtypes, [wintypes.HANDLE])
        self.assertEqual(k32.GetExitCodeProcess.argtypes[1], ctypes.POINTER(wintypes.DWORD))
        self.assertEqual(k32.QueryFullProcessImageNameW.argtypes,
                         [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                          ctypes.POINTER(wintypes.DWORD)])
        self.assertEqual(k32.GetProcessTimes.argtypes,
                         [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4)
        self.assertEqual(k32.WaitForSingleObject.argtypes,
                         [wintypes.HANDLE, wintypes.DWORD])
        self.assertEqual(k32.WaitForSingleObject.restype, wintypes.DWORD)

    def test_real_current_python_process(self):
        info = procid.query_process(os.getpid())
        self.assertEqual(info["status"], procid.STATUS_RUNNING)
        self.assertTrue(info["alive"])
        self.assertTrue(info["exe"], info)
        self.assertTrue(self._same_file(info["exe"], sys.executable),
                        f"{info['exe']!r} vs {sys.executable!r}")
        self.assertIsInstance(info["created"], int)
        self.assertGreater(info["created"], 0)
        self.assertEqual(info["error"], "")

    def test_real_child_process_identity_then_exit(self):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"],
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            pid = child.pid
            deadline = time.time() + 5.0
            info = procid.query_process(pid)
            while time.time() < deadline:
                info = procid.query_process(pid)
                if info["status"] == procid.STATUS_RUNNING and info.get("exe") and info.get("created"):
                    break
                time.sleep(0.05)
            self.assertEqual(info["status"], procid.STATUS_RUNNING, info)
            self.assertTrue(info["alive"])
            self.assertTrue(info["exe"], info)
            self.assertTrue(self._same_file(info["exe"], sys.executable),
                            f"{info['exe']!r} vs {sys.executable!r}")
            self.assertIsInstance(info["created"], int)
            self.assertGreater(info["created"], 0)
            child.terminate()
            child.wait(timeout=10)
            # 保留 Popen 对象（仍持有进程句柄），确保 PID 不会被立刻复用，再查应为 exited
            after = procid.query_process(pid)
            self.assertEqual(after["status"], procid.STATUS_EXITED, after)
            self.assertFalse(after["alive"])
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)

    def test_real_child_exit_code_259_is_exited(self):
        child = subprocess.Popen(
            [sys.executable, "-c", "import sys; sys.exit(259)"],
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            pid = child.pid
            rc = child.wait(timeout=10)
            self.assertEqual(rc, 259)
            # 保留 Popen 对象（仍持有进程句柄），确保 PID 不会在查询前被复用
            info = procid.query_process(pid)
            self.assertEqual(info["status"], procid.STATUS_EXITED, info)
            self.assertFalse(info["alive"])
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)

    def test_real_open_verified_current_process_and_close(self):
        info = procid.query_process(os.getpid())
        self.assertEqual(info["status"], procid.STATUS_RUNNING)
        proc, res = procid.open_verified_process(os.getpid(), info["exe"], info["created"])
        self.assertIsNotNone(proc, res)
        self.assertEqual(res["status"], procid.STATUS_RUNNING)
        self.assertEqual(proc.query()["status"], procid.STATUS_RUNNING)
        proc.close()
        self.assertTrue(proc.closed)

    def test_real_query_loop_does_not_leak_handles(self):
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        k32.GetProcessHandleCount.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        k32.GetProcessHandleCount.restype = wintypes.BOOL
        hproc = k32.GetCurrentProcess()

        def handle_count():
            n = wintypes.DWORD(0)
            ok = k32.GetProcessHandleCount(hproc, ctypes.byref(n))
            self.assertTrue(ok, f"GetProcessHandleCount WinError {ctypes.get_last_error()}")
            return int(n.value)

        for _ in range(5):
            self.assertEqual(procid.query_process(os.getpid())["status"], procid.STATUS_RUNNING)
        before = handle_count()
        for _ in range(200):
            info = procid.query_process(os.getpid())
            self.assertEqual(info["status"], procid.STATUS_RUNNING)
        after = handle_count()
        self.assertLessEqual(after, before + 2,
                             f"查询 200 次后句柄数增长过多：before={before} after={after}")


if __name__ == "__main__":
    unittest.main()
