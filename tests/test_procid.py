"""lib.procid 的统一进程身份查询语义测试（Windows API 失败不得当成已退出）。"""
from __future__ import annotations

import ctypes
import sys
import unittest
from ctypes import wintypes
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from lib import procid  # noqa: E402


class FakeK32:
    def __init__(self, handle=123, exit_ok=True, exit_code=procid.STILL_ACTIVE,
                 exe_ok=True, exe=r"C:\fake\engine.exe", times_ok=True,
                 created=133000000000000001):
        self.handle = handle
        self.exit_ok = exit_ok
        self.exit_code = exit_code
        self.exe_ok = exe_ok
        self.exe = exe
        self.times_ok = times_ok
        self.created = created
        self.closed = []

    def OpenProcess(self, access, inherit, pid):
        return self.handle

    def GetExitCodeProcess(self, h, ref):
        if not self.exit_ok:
            return 0
        ref._obj.value = self.exit_code
        return 1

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

    def CloseHandle(self, h):
        self.closed.append(h)
        return 1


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
        info = self._query(FakeK32(exit_ok=False), last_error=6)
        self.assertEqual(info["status"], "unknown")
        self.assertFalse(info["alive"])
        self.assertIn("GetExitCodeProcess 失败", info["error"])

    def test_exited_code(self):
        info = self._query(FakeK32(exit_code=0))
        self.assertEqual(info["status"], "exited")
        self.assertFalse(info["alive"])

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
        k32b = FakeK32(exit_ok=False)
        self._query(k32b)
        self.assertEqual(k32b.closed, [123])


if __name__ == "__main__":
    unittest.main()
