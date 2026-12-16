"""procid.py — 跨模块统一的 Windows 进程身份查询（只读，无副作用）。

core.py 与 tun/manager.py 都通过这里查询进程，保证「存活/已退出/无法确认」
三种语义一致。关键点：OpenProcess / WaitForSingleObject 失败不能一律当成
「进程已退出」——权限不足或 API 错误属于 unknown，调用方不得据此终止进程、
禁用网卡或清掉 PID 记录。存活判断使用进程对象 signaled 状态，不以退出码 259
作为 STILL_ACTIVE 的充分依据。
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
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


def _k32():
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _configure_prototypes(k32)
    return k32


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
    out = {"status": STATUS_UNKNOWN, "alive": False, "exe": None, "created": None,
           "winerror": 0, "error": ""}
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
        err = _get_last_error()
        out["winerror"] = err
        if err == ERROR_INVALID_PARAMETER:
            out.update(status=STATUS_EXITED, error="PID 不存在（ERROR_INVALID_PARAMETER）")
        elif err == ERROR_ACCESS_DENIED:
            out["error"] = "OpenProcess 拒绝访问（ERROR_ACCESS_DENIED），无法确认进程状态"
        else:
            out["error"] = f"OpenProcess 失败（WinError {err}），无法确认进程状态"
        return out
    try:
        # 进程退出码 259 与 STILL_ACTIVE 相同，不能靠 GetExitCodeProcess 判断存活；
        # 用进程对象是否 signaled（零超时等待）作为权威状态判断。
        try:
            try:
                ctypes.set_last_error(0)
            except Exception:
                pass
            wait_rc = k32.WaitForSingleObject(h, 0)
        except Exception as e:  # noqa: BLE001
            out["error"] = f"WaitForSingleObject 异常：{type(e).__name__}: {e}"
            return out
        wait_rc = int(wait_rc)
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
    finally:
        try:
            k32.CloseHandle(h)
        except Exception:
            pass
