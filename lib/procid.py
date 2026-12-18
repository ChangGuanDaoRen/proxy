"""procid.py — 跨模块统一的 Windows 进程身份查询（只读，无副作用）。

core.py 与 tun/manager.py 都通过这里查询进程，保证「存活/已退出/无法确认」
三种语义一致。关键点：OpenProcess / WaitForSingleObject 失败不能一律当成
「进程已退出」——权限不足或 API 错误属于 unknown，调用方不得据此终止进程、
禁用网卡或清掉 PID 记录。存活判断使用进程对象 signaled 状态，不以退出码 259
作为 STILL_ACTIVE 的充分依据。
"""
from __future__ import annotations

import ctypes
import os
from ctypes import wintypes

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_TERMINATE = 0x0001
SYNCHRONIZE = 0x00100000
STILL_ACTIVE = 259  # 仅保留兼容常量；存活判断改用 WaitForSingleObject signaled 状态
WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 0x102
WAIT_FAILED = 0xFFFFFFFF
ERROR_ACCESS_DENIED = 5
ERROR_INVALID_PARAMETER = 87

STATUS_RUNNING = "running"
STATUS_EXITED = "exited"
STATUS_UNKNOWN = "unknown"
STATUS_IDENTITY_MISMATCH = "identity_mismatch"
STATUS_UNVERIFIED = "unverified"


def _get_last_error():
    try:
        return int(ctypes.get_last_error())
    except Exception:
        return 0


def _configure_prototypes(k32):
    """显式声明 kernel32 函数原型，避免 64 位下 HANDLE 被默认 c_int 截断。"""
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k32.GetExitCodeProcess.restype = wintypes.BOOL
    k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k32.WaitForSingleObject.restype = wintypes.DWORD
    k32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    k32.GetProcessTimes.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
    ]
    k32.GetProcessTimes.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    k32.TerminateProcess.restype = wintypes.BOOL


def _k32():
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _configure_prototypes(k32)
    return k32


def _same_path(a, b):
    try:
        return os.path.normcase(os.path.abspath(str(a))) == os.path.normcase(os.path.abspath(str(b)))
    except Exception:
        return False


def verify_identity(info, expect_exe=None, expect_created=None, *, require_exe=True,
                    require_created=True, path_equal=None):
    """把 query_process() 的结果与启动记录里的 EXE / 创建时间核对。

    返回 dict：
      status: running / exited / unknown / identity_mismatch / unverified
      alive: 仅当 status == running 且身份完整匹配时为 True
      matches: 身份是否确认匹配（exited 时为 True，表示原进程已退出）
      identity: exited / ok / unknown / unverified / identity_mismatch
      detail / error: 可读说明
    """
    info = info if isinstance(info, dict) else {}
    st = info.get("status") or STATUS_UNKNOWN
    out = {"status": st, "alive": False, "matches": False,
           "identity": st, "detail": "", "error": info.get("error") or ""}
    if st == STATUS_EXITED:
        out.update(status=STATUS_EXITED, alive=False, matches=True, identity="exited")
        return out
    if st != STATUS_RUNNING:
        out.update(status=STATUS_UNKNOWN, alive=False, identity="unknown",
                   error=info.get("error") or "无法确认进程状态")
        return out
    if require_exe:
        cur_exe = info.get("exe")
        if not expect_exe:
            out.update(status=STATUS_UNVERIFIED, alive=False, identity="unverified",
                       detail="启动记录缺少 EXE 路径，无法确认进程身份")
            return out
        if not cur_exe:
            detail = "读不到进程 EXE 路径"
            if info.get("exe_error"):
                detail += f"：{info.get('exe_error')}"
            out.update(status=STATUS_UNVERIFIED, alive=False, identity="unverified",
                       detail=detail)
            return out
        eq = path_equal(cur_exe, expect_exe) if path_equal else _same_path(cur_exe, expect_exe)
        if not eq:
            out.update(status=STATUS_IDENTITY_MISMATCH, alive=False, matches=False,
                       identity="identity_mismatch",
                       detail=f"PID 已属于其他程序（实际 {cur_exe}，启动记录 {expect_exe}；PID 可能已被复用）")
            return out
    if require_created:
        cur_created = info.get("created")
        if expect_created is None:
            out.update(status=STATUS_UNVERIFIED, alive=False, identity="unverified",
                       detail="启动记录缺少进程创建时间，无法确认身份（旧状态请人工核对）")
            return out
        if cur_created is None:
            detail = "读不到进程创建时间"
            if info.get("created_error"):
                detail += f"：{info.get('created_error')}"
            out.update(status=STATUS_UNVERIFIED, alive=False, identity="unverified",
                       detail=detail)
            return out
        try:
            same_created = int(cur_created) == int(expect_created)
        except (TypeError, ValueError):
            out.update(status=STATUS_UNVERIFIED, alive=False, identity="unverified",
                       detail="进程创建时间格式非法，无法确认身份")
            return out
        if not same_created:
            out.update(status=STATUS_IDENTITY_MISMATCH, alive=False, matches=False,
                       identity="identity_mismatch",
                       detail="进程创建时间与启动记录不符（PID 已被同 EXE 或其他进程复用）")
            return out
    out.update(status=STATUS_RUNNING, alive=True, matches=True, identity="ok")
    return out


def _empty_info():
    return {"status": STATUS_UNKNOWN, "alive": False, "exe": None, "created": None,
            "winerror": 0, "error": ""}


def _open_error_info(err, pid=None):
    out = _empty_info()
    out["winerror"] = err
    if err == ERROR_INVALID_PARAMETER:
        out.update(status=STATUS_EXITED, error="PID 不存在（ERROR_INVALID_PARAMETER）")
    elif err == ERROR_ACCESS_DENIED:
        out["error"] = "OpenProcess 拒绝访问（ERROR_ACCESS_DENIED），无法确认进程状态"
    else:
        out["error"] = f"OpenProcess 失败（WinError {err}），无法确认进程状态"
    return out


def _read_handle_info(k32, h):
    """用已打开的进程句柄读取状态/EXE/创建时间；不关闭句柄。"""
    out = _empty_info()
    try:
        try:
            ctypes.set_last_error(0)
        except Exception:
            pass
        wait_rc = k32.WaitForSingleObject(h, 0)
    except Exception as e:  # noqa: BLE001
        out["error"] = f"WaitForSingleObject 异常：{type(e).__name__}: {e}"
        return out
    try:
        wait_rc = int(wait_rc)
    except Exception:
        out["error"] = f"WaitForSingleObject 返回非法值：{wait_rc!r}"
        return out
    if wait_rc == WAIT_FAILED:
        err = _get_last_error()
        out["winerror"] = err
        out["error"] = f"WaitForSingleObject 失败（WinError {err}），无法确认进程状态"
        return out
    if wait_rc == WAIT_OBJECT_0:
        out.update(status=STATUS_EXITED, alive=False, error="")
        return out
    if wait_rc != WAIT_TIMEOUT:
        out["error"] = f"WaitForSingleObject 返回未识别状态 {wait_rc}，无法确认进程状态"
        return out
    out.update(status=STATUS_RUNNING, alive=True)
    buf = ctypes.create_unicode_buffer(32768)
    size = wintypes.DWORD(32768)
    try:
        ok_exe = k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size))
    except Exception as e:  # noqa: BLE001
        ok_exe = False
        out["exe_error"] = f"QueryFullProcessImageName 异常：{type(e).__name__}: {e}"
    if ok_exe:
        out["exe"] = buf.value
    else:
        out.setdefault("exe_error", "QueryFullProcessImageName 失败")
    c, e_, k, u = (wintypes.FILETIME(), wintypes.FILETIME(),
                   wintypes.FILETIME(), wintypes.FILETIME())
    try:
        ok_time = k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e_),
                                      ctypes.byref(k), ctypes.byref(u))
    except Exception as e:  # noqa: BLE001
        ok_time = False
        out["created_error"] = f"GetProcessTimes 异常：{type(e).__name__}: {e}"
    if ok_time:
        out["created"] = (int(c.dwHighDateTime) << 32) | int(c.dwLowDateTime)
    else:
        out.setdefault("created_error", "GetProcessTimes 失败")
    return out


def query_process(pid):
    """查询 PID 的进程身份。

    返回 dict：
      status: running / exited / unknown
      alive:  bool（仅 status == running 时为 True）
      exe:    映像完整路径，读不到为 None
      created: 进程创建时间 FILETIME 整数，读不到为 None
      winerror: 失败时的 Windows 错误码（0 表示无）
      error:  可读说明（成功为空串）
      exe_error / created_error: 单项读取失败说明（有则写）
    """
    out = _empty_info()
    if not pid:
        out.update(status=STATUS_EXITED, error="无 PID 记录")
        return out
    try:
        pid_i = int(pid)
    except Exception:
        out["error"] = f"PID 非法：{pid!r}"
        return out
    try:
        k32 = _k32()
    except Exception as e:  # noqa: BLE001 - 非 Windows / 加载失败
        out["error"] = f"无法加载 kernel32：{type(e).__name__}: {e}"
        return out
    try:
        try:
            ctypes.set_last_error(0)
        except Exception:
            pass
        h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, False, pid_i)
    except Exception as e:  # noqa: BLE001
        out["error"] = f"OpenProcess 异常：{type(e).__name__}: {e}"
        return out
    if not h:
        return _open_error_info(_get_last_error(), pid_i)
    try:
        return _read_handle_info(k32, h)
    finally:
        try:
            k32.CloseHandle(h)
        except Exception:
            pass


class VerifiedProcess:
    """持有已核验身份的进程句柄，避免查询与终止之间 PID 被复用误杀新进程。

    句柄在对象存活期间保持打开；Windows 在进程对象仍有打开句柄时不会释放 PID，
    因此基于该句柄的验证与 TerminateProcess 操作指向同一个进程对象。
    """

    def __init__(self, k32, handle, pid, info, verification):
        self._k32 = k32
        self.handle = handle
        self.pid = int(pid)
        self.info = dict(info or {})
        self.verification = dict(verification or {})
        self.closed = False

    def query(self):
        if self.closed:
            return {"status": STATUS_UNKNOWN, "alive": False, "exe": None,
                    "created": None, "winerror": 0,
                    "error": "进程句柄已关闭，无法查询"}
        return _read_handle_info(self._k32, self.handle)

    def terminate(self, exit_code=1):
        """只终止句柄指向的原进程对象，不按 PID 重新定位。返回 (ok, error)。"""
        if self.closed:
            return False, "进程句柄已关闭"
        try:
            try:
                ctypes.set_last_error(0)
            except Exception:
                pass
            ok = self._k32.TerminateProcess(self.handle, int(exit_code))
        except Exception as e:  # noqa: BLE001
            return False, f"TerminateProcess 异常：{type(e).__name__}: {e}"
        if not ok:
            return False, f"TerminateProcess 失败（WinError {_get_last_error()}）"
        return True, ""

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            self._k32.CloseHandle(self.handle)
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()
        return False


def open_verified_process(pid, expect_exe=None, expect_created=None, *,
                          require_exe=True, require_created=True, path_equal=None):
    """打开进程句柄并在同一句柄上核对 EXE/创建时间。

    返回 (proc, result)：
      - 身份完整匹配且进程 running：proc 为 VerifiedProcess（调用方必须 close/with），
        result 为 verify_identity 结果（附加 info/pid）；
      - 进程已退出：proc=None, result.status=exited；
      - 状态未知/无法读取/身份不符/身份无法验证：proc=None，返回对应状态，
        调用方不得据此 taskkill 或清空 PID。
    """
    out_info = _empty_info()
    if not pid:
        res = verify_identity({"status": STATUS_EXITED}, expect_exe, expect_created,
                              require_exe=require_exe, require_created=require_created,
                              path_equal=path_equal)
        res.update(info=out_info, pid=None)
        return None, res
    try:
        pid_i = int(pid)
    except Exception:
        out_info["error"] = f"PID 非法：{pid!r}"
        res = {"status": STATUS_UNKNOWN, "alive": False, "matches": False,
               "identity": "unknown", "detail": out_info["error"],
               "error": out_info["error"], "info": out_info, "pid": pid}
        return None, res
    try:
        k32 = _k32()
    except Exception as e:  # noqa: BLE001
        msg = f"无法加载 kernel32：{type(e).__name__}: {e}"
        out_info["error"] = msg
        res = {"status": STATUS_UNKNOWN, "alive": False, "matches": False,
               "identity": "unknown", "detail": msg, "error": msg,
               "info": out_info, "pid": pid_i}
        return None, res
    try:
        try:
            ctypes.set_last_error(0)
        except Exception:
            pass
        h = k32.OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                            False, pid_i)
    except Exception as e:  # noqa: BLE001
        msg = f"OpenProcess 异常：{type(e).__name__}: {e}"
        out_info["error"] = msg
        res = {"status": STATUS_UNKNOWN, "alive": False, "matches": False,
               "identity": "unknown", "detail": msg, "error": msg,
               "info": out_info, "pid": pid_i}
        return None, res
    if not h:
        out_info = _open_error_info(_get_last_error(), pid_i)
        if out_info.get("status") == STATUS_EXITED:
            res = verify_identity(out_info, expect_exe, expect_created,
                                  require_exe=require_exe, require_created=require_created,
                                  path_equal=path_equal)
        else:
            res = {"status": STATUS_UNKNOWN, "alive": False, "matches": False,
                   "identity": "unknown", "detail": out_info.get("error") or "OpenProcess 失败",
                   "error": out_info.get("error") or "OpenProcess 失败"}
        res.update(info=out_info, pid=pid_i)
        return None, res
    try:
        out_info = _read_handle_info(k32, h)
        res = verify_identity(out_info, expect_exe, expect_created,
                              require_exe=require_exe, require_created=require_created,
                              path_equal=path_equal)
        res.update(info=out_info, pid=pid_i)
        if res.get("status") == STATUS_RUNNING and res.get("alive"):
            proc = VerifiedProcess(k32, h, pid_i, out_info, res)
            h = None  # 所有权转交 VerifiedProcess
            return proc, res
        return None, res
    finally:
        if h:
            try:
                k32.CloseHandle(h)
            except Exception:
                pass
