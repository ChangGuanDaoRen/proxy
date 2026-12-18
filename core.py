"""go控制面板的控制内核：进程、端口、配置事务、系统代理、快照。

只依赖Python 3.13标准库。所有写入都限制在本文件所在目录内。
用户原始配置文件只读，永不修改；启动时只在runtime\\run\\ 生成改了端口的副本。
"""
from __future__ import annotations

import ctypes
import difflib
import functools
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from ctypes import wintypes
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONFIG_PATH = HERE / "config.json"
RUNTIME = HERE / "runtime"
ACTIVE = RUNTIME / "active"
RUN = RUNTIME / "run"
STAGING = RUNTIME / "staging"
SNAPSHOTS = RUNTIME / "snapshots"
STATE_PATH = RUNTIME / "state.json"
LOG_PATH = RUNTIME / "panel.log"
KERNEL_LOG = RUNTIME / "kernel.log"


def pythonw():
    """无窗口解释器：优先当前解释器旁的pythonw.exe，没有就退回当前解释器。"""
    exe = Path(sys.executable)
    w = exe.with_name("pythonw.exe")
    return str(w if w.is_file() else exe)


# 搬家前的旧项目根（只用于把遗留的绝对路径映射到当前位置）。
# 历史路径：项目改名前曾放在 d:\browser\browser-go。这里必须保留旧名字，
# 它只用来把旧 state.json 里的绝对路径重定位到当前位置，不参与「当前叫什么」。
_LEGACY_ROOTS = (
    ("d:\\browser\\proxy", HERE),
)


def relocate_path(p):
    """把旧项目根下的绝对路径映射到当前目录；其它路径（用户自己的exe）原样返回。"""
    s = str(p or "")
    low = s.lower()
    for old, new in _LEGACY_ROOTS:
        if low == old or low.startswith(old + "\\"):
            return str(new) + s[len(old):]
    return s


def resolve_path(p, base=None):
    """把配置里的路径解析成绝对路径。

    相对路径按base（默认本目录）展开，绝对路径原样返回；旧项目根下的
    绝对路径先归位。config.json里统一写`kernels\\xray\\xray.exe`这类
    相对路径，项目整体搬目录后仍然有效。
    """
    s = str(p or "").strip().strip('"').strip("'")
    if not s:
        return ""
    s = relocate_path(s)
    q = Path(os.path.expandvars(os.path.expanduser(s)))
    if q.is_absolute():
        return str(q)
    return str((base or HERE) / q)


# 节点池（阶段4）：nodes.py与本文件同目录，只用到它的纯标准库函数；
# 导入失败只影响「节点管理」页，内核 / 代理对象等既有功能不受影响。
try:
    import nodes as node_pool
except Exception as _exc:  # noqa: BLE001 - 缺文件 / 语法错都在这里降级
    node_pool = None
    _NODES_IMPORT_ERROR = f"{type(_exc).__name__}: {_exc}"

CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_NO_WINDOW = 0x08000000
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
STILL_ACTIVE = 259
PROXY_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"

# 系统代理统一走本机固定端口（2026-12-14 PAC 下线：不再有 8767 分流脚本）。
# 分流只由 TUN 负责；系统代理是「全量代理」这一档，给不读 TUN 的场景用。
SYSTEM_PROXY_HOST = "127.0.0.1"

# TUN接管层：独立于「出口内核」的分流引擎（tun/ 包 + rules.py + adapters.py）。
# 导入失败只影响TUN，原有内核 / 系统代理功能必须照常工作。
_TUN_IMPORT_ERROR = ""
try:
    import adapters as adapter_mod
    import rules as rule_mod
    from tun import config_builder as tun_builder
    from tun.manager import TunManager
except Exception as _exc:  # noqa: BLE001 - 缺文件 / 语法错都在这里降级
    adapter_mod = None
    rule_mod = None
    tun_builder = None
    TunManager = None
    _TUN_IMPORT_ERROR = f"{type(_exc).__name__}: {_exc}"

# config.json里tun段的默认值。未启用（enabled=false）时行为与旧版完全一致。
TUN_DEFAULTS = {
    "enabled": False,
    "engine": "sing-box",
    "exe": "kernels\\singbox\\sing-box.exe",
    "work_dir": "kernels\\singbox",
    "address": "172.19.0.1/30",
    "interface_name": "proxy-tun",
    "mtu": 1500,
    "stack": "mixed",
    "auto_route": True,
    "strict_route": False,
    "dns_hijack": True,
    "ipv6": True,
    "exclude_private_networks": True,
    "udp": "auto",
    "dns_local": "223.5.5.5",
    "dns_remote": "8.8.8.8",
    "dns_remote_type": "tls",
    "fakeip": True,
    "fakeip_v4": "198.18.0.0/15",
    "fakeip_v6": "2001:2::/48",
    "api_port": 9091,
    "default_policy": "proxy",
    "rules": [],
    "use_builtin_rules": True,
    "recover_on_start": True,
}

# 端口改写的纯函数在lib/ports.py（可单测），这里只做导入别名。
from lib.procid import (  # noqa: E402
    query_process, verify_identity, open_verified_process,
    STATUS_RUNNING, STATUS_EXITED, STATUS_UNKNOWN,
    STATUS_IDENTITY_MISMATCH, STATUS_UNVERIFIED,
)

from lib.ports import (  # noqa: E402
    YAML_PORT_RE,
    JSON_TOP_PORT_KEYS,
    JSON_INBOUND_PORT_KEYS,
    PORT_IN_VALUE_RE,
    replace_port_in_value as _replace_port_in_value,
    set_port_by_path as _set_port_by_path,
    rewrite_yaml_ports as _rewrite_yaml_ports_impl,
    rewrite_json_ports as _rewrite_json_ports_impl,
    rewrite_ports,
)
from lib.spawn import hidden_flags  # noqa: E402


def _now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _stamp():
    return time.strftime("%Y%m%d-%H%M%S")


def _safe(name):
    return re.sub(r"[^A-Za-z0-9_.-]", "_", str(name))[:64]


def _next_manual_tag(nodes):
    """为手动节点分配下一个未被占用的 man-NNN 标签（删除中间节点后也不撞号）。"""
    used = {str(n.get("tag") or "") for n in (nodes or []) if isinstance(n, dict)}
    n = 1
    while f"man-{n:03d}" in used:
        n += 1
    return f"man-{n:03d}"


def _rotate_log(path: Path, max_bytes: int):
    """超过阈值就滚动成 <name>.1（只留一份），避免kernel.log无限增长。"""
    try:
        if path.exists() and path.stat().st_size > max_bytes:
            backup = path.with_name(path.name + ".1")
            if backup.exists():
                backup.unlink()
            path.replace(backup)
    except Exception:
        pass


def _write_json_atomic(path: Path, obj):
    """写JSON配置。Windows上目标文件被编辑器或安全软件短暂持有时会拒绝
    os.replace（WinError 5），故带退避重试；仍失败则降级为就地覆写，避免
    面板保存配置时因瞬时占用整个失败并留下 .tmp残留。
    """
    data = json.dumps(obj, ensure_ascii=False, indent=2)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(data, encoding="utf-8")
    last = None
    for delay in (0, 0.1, 0.2, 0.4, 0.8):
        if delay:
            time.sleep(delay)
        try:
            os.replace(tmp, path)
            return
        except PermissionError as e:
            last = e
    try:
        path.write_text(data, encoding="utf-8")
        tmp.unlink(missing_ok=True)
        return
    except Exception:
        raise PermissionError(
            f"写入 {path} 失败：目标文件可能被其他程序占用；"
            f"待写入内容保留在 {tmp}，可手动核对后覆盖"
        ) from last


def proc_identity(pid):
    """结构化进程身份查询（与 tun/manager.py 共用 lib.procid 的同一语义）。

    返回 {status: running/exited/unknown, alive, exe, created, winerror, error}。
    OpenProcess 拒绝访问、WaitForSingleObject 失败等一律 unknown，不得当作已退出。
    """
    return query_process(pid)


_REAL_PROC_IDENTITY = proc_identity
_REAL_QUERY_PROCESS = query_process


def _identity_seam_is_real():
    """生产路径（未被测试/调用方替换身份查询函数）才使用真实进程句柄钉住 PID。"""
    return proc_identity is _REAL_PROC_IDENTITY and query_process is _REAL_QUERY_PROCESS


def proc_info(pid):
    """兼容旧接口 (exe路径, 是否存活)。

    alive 只在确认 running 时为 True；unknown 返回 False 但调用方不得据此
    做终止/清理决策，关键路径请用 proc_identity() 区分 exited 与 unknown。
    """
    info = proc_identity(pid)
    return info.get("exe"), info.get("status") == STATUS_RUNNING


def should_revive(st, kalive):
    """启动时是否要把上次的内核自愈起回（纯判定，便于单测）。

    三种情况不起回：内核还活着（不抢）、没有留下任何痕迹（本来就没开）、
    上次是主动退出（stop() 或关窗处理器写了clean_exit=True）。
    被强杀 / 断电时clean_exit不会被写，仍然按「异常退出」恢复。
    """
    return (not kalive) and bool(st.get("system_proxy_modified") or st.get("kernel_pid"))         and not st.get("clean_exit")


def same_path(a, b):
    if not a or not b:
        return False
    return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def validate_service_config(svc):
    """严格校验 service 配置类型；返回空串表示合法，否则返回可读错误。

    重点：allow_lan/auth_enabled 必须是真正的 bool，port 必须是真正的 int
    （bool 是 int 子类，必须显式拒绝），auth_token 必须是字符串。字符串
    "false" 的 truthiness 绝不能把面板错误地开放到 LAN。
    """
    if not isinstance(svc, dict):
        return "service 必须是对象"
    for k in ("allow_lan", "auth_enabled"):
        if k in svc and not isinstance(svc.get(k), bool):
            return (f"service.{k} 必须是布尔值（实际 {type(svc.get(k)).__name__}）")
    if "auth_token" in svc and not isinstance(svc.get("auth_token"), str):
        return (f"service.auth_token 必须是字符串（实际 {type(svc.get('auth_token')).__name__}）")
    if "bind" in svc and not isinstance(svc.get("bind"), str):
        return (f"service.bind 必须是字符串（实际 {type(svc.get('bind')).__name__}）")
    port = svc.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        return "service.port 必须是 1-65535 的整数（不能是布尔值或字符串）"
    return ""


def proc_cmdline(pid):
    """只读读取 PID 的命令行（用于证明端口上遗留出口内核的来源；失败返回空串）。"""
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             f"(Get-CimInstance Win32_Process -Filter 'ProcessId={int(pid)}' "
             f"-ErrorAction SilentlyContinue).CommandLine"],
            capture_output=True, text=True, errors="replace", timeout=10,
            creationflags=hidden_flags())
        if r.returncode != 0:
            return ""
        return (r.stdout or "").strip()
    except Exception:
        return ""


def cmdline_run_config_path(cmdline):
    """从命令行中提取位于本项目 runtime/run 内的有效运行配置副本。

    严格规范化并检查目录边界；命令行为空、路径不存在、不在 run 目录内或
    无法解析时返回 None（调用方不得据此认领进程）。
    """
    if not cmdline:
        return None
    try:
        tokens = shlex.split(cmdline, posix=False)
    except Exception:
        tokens = cmdline.split()
    try:
        run_root = RUN.resolve()
    except Exception:
        return None
    for tok in tokens:
        t = str(tok).strip().strip('"').strip("'")
        if not t:
            continue
        candidates = [t]
        if t.startswith("-") and "=" in t:
            val = t.split("=", 1)[1].strip().strip('"').strip("'")
            if val:
                candidates.append(val)
        for cand in candidates:
            if not cand or cand.startswith("-"):
                continue
            try:
                p = Path(cand)
                if not p.is_absolute():
                    continue
                rp = p.resolve(strict=True)
                rp.relative_to(run_root)
                if rp.is_file():
                    return rp
            except Exception:
                continue
    return None


# ------------------------------------------- 关窗即停内核（Job Object + 控制台事件）
# 目标：面板进程一死（点X关窗 / 崩溃 / 被taskkill），内核跟着死。
# 做法：建一个带JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE的Job，把内核子进程
# Assign进去。job句柄在面板进程内全局持有且**故意不关**：进程无论以哪种方式结束，
# 系统都会关闭它手上的句柄，句柄一关，job里的进程就被连带杀掉。
# 拿不到job时只记一行日志并退回旧行为，绝不能让内核因此起不来。
#
# 只在面板进程（argv[0] 为server.py）里生效：proxy_bridge.py、recover.py这类短命
# 脚本同样会调Core.start() 起内核，但它们自己马上就退出，若也持有job会把内核一起
# 带走（会弄坏agent-control的go-proxy服务）。非面板入口一律按旧行为。

_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_CTRL_C_EVENT = 0
_CTRL_CLOSE_EVENT = 2

_JOB_HANDLE = None      # 面板存活期间一直持有，不CloseHandle（关掉＝杀子进程）
_JOB_FAILED = ""        # 非空表示已降级，避免反复刷日志
_CORE_OWNER = None      # 关窗处理器要借面板的Core实例调restore_proxy()
_CTRL_INSTALLED = False
_K32 = None             # kernel32句柄缓存（WinDLL实例方法不是线程安全的薄封装，
                        # 但这里只在启停与关窗时用，互斥由调用点保证）


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),          # ULONG_PTR
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),    # SIZE_T
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def _job_log(msg):
    """模块级一行日志：只追加panel.log，任何失败都吞掉（不能干扰启停）。"""
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(f"{_now()} | {msg}\n")
    except Exception:
        pass


def _k32():
    """取带last_error的kernel32，并按64位Windows补齐四个函数的原型。"""
    global _K32
    if _K32 is None:
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateJobObjectW.restype = wintypes.HANDLE
        k.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        k.SetInformationJobObject.restype = wintypes.BOOL
        k.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                              wintypes.LPVOID, wintypes.DWORD]
        k.AssignProcessToJobObject.restype = wintypes.BOOL
        k.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        k.SetConsoleCtrlHandler.restype = wintypes.BOOL
        k.SetConsoleCtrlHandler.argtypes = [ctypes.c_void_p, wintypes.BOOL]
        k.CloseHandle.restype = wintypes.BOOL
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        _K32 = k
    return _K32


def _job_enabled():
    """只有面板进程（server.py）建job、装关窗处理器。详见本段开头的说明。"""
    try:
        import sys as _sys     # 局部导入：顶层import面不动
        return Path(_sys.argv[0] or "").name.lower() == "server.py"
    except Exception:
        return False


def _ctrl_exit_now():
    """关窗处理器最后一步：立刻退出，交给系统关闭job句柄。单独成层便于测试打桩。"""
    os._exit(0)


def _console_ctrl(event):
    """控制台事件处理器。

    只处理CTRL_CLOSE_EVENT（点X关窗）：先把系统代理还原（纯HKCU写，无网络、
    无sleep），再立刻退出——进程一退job句柄就关，内核跟着死。
    Windows给关窗事件的宽限只有约5秒，所以这里力求3秒内走完。
    CTRL_C_EVENT返回0，交回KeyboardInterrupt原有路径，Ctrl+C行为不变。
    """
    if int(event) != _CTRL_CLOSE_EVENT:
        return 0
    try:
        owner = _CORE_OWNER
        if owner is not None:
            owner.restore_proxy()   # 不取self.lock，可在事件线程里安全调用
            owner.mark_clean_exit()  # 主动关窗 = 真的关，下次启动不再自愈起回
    except Exception:
        pass
    _ctrl_exit_now()
    return 1


_CTRL_ROUTINE = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)(_console_ctrl)


def _install_console_ctrl():
    """注册关窗处理器；幂等。失败只记一行，不影响启停内核。"""
    global _CTRL_INSTALLED
    if _CTRL_INSTALLED:
        return True
    try:
        if _k32().SetConsoleCtrlHandler(ctypes.cast(_CTRL_ROUTINE, ctypes.c_void_p), True):
            _CTRL_INSTALLED = True
            return True
        _job_log(f"关窗处理器注册失败（WinError {ctypes.get_last_error()}），"
                 f"关窗时只靠job兜底停内核，系统代理需手动还原")
    except Exception as e:
        _job_log(f"关窗处理器注册异常：{e}")
    return False


def _job_handle():
    """懒建job（KILL_ON_JOB_CLOSE）并常驻持有；失败一次后不再重试，只记一行原因。"""
    global _JOB_HANDLE, _JOB_FAILED
    if _JOB_HANDLE is not None:
        return _JOB_HANDLE
    if _JOB_FAILED:
        return None
    try:
        k = _k32()
        h = k.CreateJobObjectW(None, None)
        if not h:
            raise OSError(ctypes.get_last_error(), "CreateJobObjectW失败")
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not k.SetInformationJobObject(h, _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                                        ctypes.byref(info), ctypes.sizeof(info)):
            err = ctypes.get_last_error()
            k.CloseHandle(h)
            raise OSError(err, "SetInformationJobObject失败")
        _JOB_HANDLE = h         # 不关：句柄随面板进程结束自动关闭＝连带杀子进程
        return h
    except Exception as e:
        _JOB_FAILED = str(e)
        _job_log(f"job不可用，降级为旧行为（关窗口不会自动停内核）：{e}")
        return None


def _job_assign(proc, label, owner=None):
    """把刚起的子进程放进面板job。任何异常都只记一行日志，绝不抛出。"""
    global _CORE_OWNER
    try:
        if owner is not None and _CORE_OWNER is None:
            _CORE_OWNER = owner
        if not _job_enabled():
            return False
        _install_console_ctrl()
        h = _job_handle()
        if not h:
            return False
        if _k32().AssignProcessToJobObject(h, int(proc._handle)):
            return True
        _job_log(f"{label}未加入job（WinError {ctypes.get_last_error()}），"
                 f"该进程不会随面板退出")
    except Exception as e:
        _job_log(f"{label}加入job异常：{e}")
    return False


def _locked(fn):
    """把整个方法放进 Core.lock（RLock，可重入）：服务端串行化入口。"""
    @functools.wraps(fn)
    def _wrap(self, *args, **kwargs):
        with self.lock:
            return fn(self, *args, **kwargs)
    return _wrap


class Core:
    def __init__(self, defer_startup=False):
        for d in (ACTIVE, RUN, STAGING, SNAPSHOTS):
            d.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.logs = deque(maxlen=300)
        self.pending = {}
        self.probe_result = None  # 最近一次「出口探测」结果，仅内存保存，不落state.json
        self._log_handle = None
        self._startup_done = False
        # 显式暴露启动阶段与清理责任：server.py 据此决定失败时是否调用 shutdown，
        # 不能仅凭「调用过 startup」就清理（配置持久化阶段失败尚未产生任何副作用）。
        self.startup_phase = "idle"
        self.startup_cleanup_required = False
        self._deferred_config = None
        self._deferred_partial_write = False
        self._nodes_recovery = {"ok": True, "status": "not_run", "error": "",
                                "action": "", "detail": "", "at": ""}
        self.config = self._load_config(defer_save=defer_startup)
        self.st = self._load_state()
        self.tun = self._make_tun_manager()
        # 单实例/绑定端口前可由 server.py 用 defer_startup=True 延迟启动副作用，
        # 避免第二个面板在端口探测前就改动 runtime/state.json 或抢起内核/TUN。
        if not defer_startup:
            self.startup()

    def startup(self):
        """执行启动期副作用（配置迁移、孤儿自愈、TUN 状态恢复），幂等。

        server.py 在拿到单实例锁并成功 bind 之后才调用；测试/直接 Core() 默认立即执行。
        配置持久化阶段（尚未产生任何运行期副作用）失败时不承担清理责任；
        一旦进入恢复/迁移等副作用阶段，startup_cleanup_required 置 True，
        即使随后抛异常，调用方也应执行 shutdown 清理。
        """
        if getattr(self, "_startup_done", False):
            return {"ok": True, "already": True,
                    "cleanup_required": bool(getattr(self, "startup_cleanup_required", False))}
        with self.lock:
            if self._startup_done:
                return {"ok": True, "already": True,
                        "cleanup_required": bool(getattr(self, "startup_cleanup_required", False))}
            self.startup_phase = "config"
            self.startup_cleanup_required = False
            try:
                persisted = self._persist_deferred_config()
            except Exception as e:  # noqa: BLE001
                self.startup_phase = "config_failed"
                self.startup_cleanup_required = False
                return {"ok": False, "stage": "config", "cleanup_required": False,
                        "error": f"首次配置持久化失败：{type(e).__name__}: {e}"}
            if not isinstance(persisted, dict) or persisted.get("ok") is not True:
                err = (persisted or {}).get("error") if isinstance(persisted, dict) else "返回值非法"
                self.startup_phase = "config_failed"
                self.startup_cleanup_required = False
                return {"ok": False, "stage": "config", "cleanup_required": False,
                        "error": str(err or "首次配置持久化失败")}
            # 从这一步起可能改动运行现场，失败时需要调用方执行 shutdown 清理。
            self.startup_phase = "side_effects"
            self.startup_cleanup_required = True
            try:
                if node_pool is not None:
                    self._recover_nodes_at_startup()
                self._cleanup_runtime()
                self._migrate_proxy_objects()
                self._clear_stale_fetch_errors()
                self._startup_side_effects()
                self._startup_done = True
                self.startup_phase = "ready"
                return {"ok": True, "cleanup_required": True}
            except Exception:
                self.startup_phase = "failed"
                self.startup_cleanup_required = True
                raise

    def _recover_nodes_at_startup(self):
        """启动期节点库提交恢复：必须先取得跨进程节点库锁，锁占用时不强制恢复。"""
        if node_pool is None:
            return
        nodes_path = str(RUNTIME / "pools" / "nodes.json")
        lock_path = str(Path(nodes_path).parent / ".nodes.lock")
        # 测试/调用方若把 nodes 模块路径单独指到别处且那里有 journal，优先按该路径恢复。
        try:
            np_nodes = getattr(node_pool, "NODES_JSON", None)
            if np_nodes and os.path.abspath(str(np_nodes)) != os.path.abspath(nodes_path):
                j_np = os.path.join(os.path.dirname(os.path.abspath(str(np_nodes))),
                                    ".commit-journal.json")
                j_rt = os.path.join(os.path.dirname(os.path.abspath(nodes_path)),
                                    ".commit-journal.json")
                if os.path.isfile(j_np) and not os.path.isfile(j_rt):
                    nodes_path = str(np_nodes)
                    lock_path = str(getattr(node_pool, "LOCK_FILE",
                                            os.path.join(os.path.dirname(nodes_path),
                                                         ".nodes.lock")))
        except Exception:
            pass
        try:
            with node_pool.nodes_lock(timeout=0.0, lock_path=lock_path):
                rec = node_pool.recover_library_commit(nodes_path, quiet=True)
            if not isinstance(rec, dict) or rec.get("ok") is False:
                raise RuntimeError(str((rec or {}).get("error") if isinstance(rec, dict)
                                       else "recover_library_commit 返回值非法"))
            self._nodes_recovery = {
                "ok": True, "status": "ok", "error": "", "at": _now(),
                "action": str(rec.get("action") or ""),
                "detail": str(rec.get("detail") or ""),
            }
            if rec.get("recovered"):
                self.log("节点库上次提交异常中断：" + str(rec.get("detail") or rec.get("action")))
        except node_pool.LockError as e:
            msg = "节点库正被另一个进程操作，启动恢复暂不执行（保留 journal/备份，稍后重试）：" + str(e)
            self._nodes_recovery = {"ok": False, "status": "locked", "retryable": True,
                                    "error": msg, "at": _now(), "action": "", "detail": ""}
            self.log("节点库提交恢复暂不可用（锁被占用）：" + str(e)[:300])
        except Exception as e:  # noqa: BLE001
            msg = f"节点库提交恢复失败：{type(e).__name__}: {e}"
            self._nodes_recovery = {"ok": False, "status": "error", "error": msg[:1000],
                                    "at": _now(), "action": "", "detail": ""}
            self.log(msg[:300])

    def _nodes_recovery_path(self, mod, nodes_path=None):
        """确定本次恢复检查/恢复使用的 nodes.json 路径（兼容测试单独打桩路径）。"""
        path = str(nodes_path or (RUNTIME / "pools" / "nodes.json"))
        if nodes_path is None:
            try:
                np_nodes = getattr(mod, "NODES_JSON", None)
                if np_nodes and os.path.abspath(str(np_nodes)) != os.path.abspath(path):
                    j_np = os.path.join(os.path.dirname(os.path.abspath(str(np_nodes))),
                                        ".commit-journal.json")
                    j_rt = os.path.join(os.path.dirname(os.path.abspath(path)),
                                        ".commit-journal.json")
                    if os.path.isfile(j_np) and not os.path.isfile(j_rt):
                        path = str(np_nodes)
            except Exception:
                pass
        return path

    def _refresh_nodes_recovery_locked(self, mod, nodes_path=None):
        """在已持有节点库锁时检查并恢复 journal，刷新 _nodes_recovery；返回空串表示正常。"""
        path = self._nodes_recovery_path(mod, nodes_path)
        try:
            rec = mod.recover_library_commit(path, quiet=True)
            if not isinstance(rec, dict) or rec.get("ok") is False:
                raise RuntimeError(str((rec or {}).get("error") if isinstance(rec, dict)
                                       else "recover_library_commit 返回值非法"))
            self._nodes_recovery = {
                "ok": True, "status": "ok", "error": "", "at": _now(),
                "action": str(rec.get("action") or ""),
                "detail": str(rec.get("detail") or ""),
            }
            return ""
        except Exception as e:  # noqa: BLE001
            msg = f"节点库提交恢复失败，拒绝写入：{type(e).__name__}: {e}"
            self._nodes_recovery = {"ok": False, "status": "error", "error": msg[:1000],
                                    "at": _now(), "action": "", "detail": ""}
            self.log(msg[:300])
            return msg

    def _nodes_recovery_error_locked(self, mod, nodes_path=None):
        """在已持有节点库锁的前提下执行/确认恢复；返回空串表示可安全写入。"""
        return self._refresh_nodes_recovery_locked(mod, nodes_path)

    def _startup_side_effects(self):
        # 上次异常退出（强杀 / 直接关窗口，finally没机会跑）且内核已不在时：
        # 先按state.json里记住的预设把内核自己起回来（只试一次，不无限重试）——
        # 面板是「内核的宿主」，重启面板不该等于断网；起回来后active_objects原样保留，
        # 由start() 内部的 _apply_scope 重新挂系统代理（固定端口）。
        # 起不动（预设已删 / exe缺失 / 端口被别人占 / 配置校验不过）才降级：
        # 还原系统代理 + 代理对象切回「关闭」，并把失败原因写进日志。
        # 内核作为孤儿仍存活时不碰，那种情况 _migrate_proxy_objects() 刚按active_objects重建过作用域。
        kpid = self.st.get("kernel_pid")
        kident = self._kernel_identity() if kpid else {
            "status": STATUS_EXITED, "alive": False, "error": "", "identity_mismatch": False}
        kstat = kident.get("status") or STATUS_UNKNOWN
        kalive = bool(kpid and kident.get("alive"))
        if kpid and kstat == STATUS_UNKNOWN:
            # 未知不等于已退出：保留 state 现场，不自动起回也不清理
            self.log(f"上次内核进程 pid={kpid} 状态/身份无法确认"
                     f"（{kident.get('error') or '查询失败'}）：保留现场，不自动起回内核")
        elif kident.get("identity_mismatch"):
            self.log(f"上次内核记录 pid={kpid} 已被其他进程复用（{kident.get('error')}），按已退出处理，不杀新进程")
        if kstat == STATUS_UNKNOWN:
            pass
        elif (should_revive(self.st, kalive)
              or (kident.get("identity_mismatch") and not self.st.get("clean_exit"))):
            why = ""
            preset = str(self.st.get("kernel_preset") or "").strip()
            if not preset:
                why = "state.json里没有记住内核预设"
            elif not self._preset(preset):
                why = f"预设 {preset} 已不在kernels里"
            else:
                try:
                    r = self.start(preset) or {}
                except Exception as e:      # start() 正常只返回dict，这里兜极端异常
                    r = {"ok": False, "error": f"{type(e).__name__}: {e}"}
                if r.get("ok"):
                    self.log(f"上次异常退出，已自动把内核 {preset} 起回（pid={r.get('pid')}，端口 {r.get('port')}）")
                    if self.st.get("system_proxy_modified"):
                        self._repair_system_proxy_after_revive(int(r.get("port") or 17890))
                else:
                    why = str(r.get("error") or "未知原因")
            if why:
                if self.st.get("system_proxy_modified"):
                    self.restore_proxy()
                self._clear_active_objects("上次未正常退出且内核已停止")
                self.log(f"检测到上次异常退出且内核已停止，已还原系统代理并把代理对象切回「关闭」（自动起回失败：{why}）")
            # TUN层的恢复判定：只判定与记录，不擅自删网卡 / 改路由
        if self.tun is not None:
            recover_flag = self.tun_cfg().get("recover_on_start", True)
            if type(recover_flag) is not bool:
                self.log("tun.recover_on_start 非布尔值（实际 %s），已跳过 TUN 状态恢复（不按真值猜测）"
                         % type(recover_flag).__name__)
            elif recover_flag:
                try:
                    rec = self.tun.recover()
                    if rec.get("problems"):
                        self.log("TUN上次未完整退出：" + "；".join(rec["problems"]))
                    elif rec.get("adopted"):
                        self.log(f"发现上次会话留下的TUN引擎pid={rec.get('pid')}，已接管其运行状态")
                except Exception as e:  # noqa: BLE001
                    self.log(f"TUN状态恢复失败：{type(e).__name__}: {e}")
            # 这里刻意不做「enabled=true 但引擎没跑就复位成 false」：
            # tun.enabled 记的是用户意图（含旧字段迁移过来的），本项目又从不自动启用 TUN，
            # 复位只会把意图吃掉。真实状态由 tun_status() 的 desired 与 state 一起如实呈现。

    # ---------------------------------------------------------------- 基础

    def _load_config(self, defer_save=False):
        path = Path(CONFIG_PATH)
        example = path.with_name("config.example.json")
        deferred_action = ""
        # 新安装：没有本地 config.json 时由通用模板初始化；已有配置永不自动覆盖。
        if not path.is_file():
            if not example.is_file():
                raise FileNotFoundError(
                    f"缺少本地配置 {path}，且找不到通用模板 {example}；"
                    f"请从仓库的 config.example.json 复制一份后再启动")
            with open(example, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            deferred_action = "init"
        else:
            with open(path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
        # 旧配置没有tun段：就在这里迁移一次（只在缺字段时补，不覆盖用户已填的值）。
        changed = self._normalize_tun(cfg, save=False)
        if defer_save and (deferred_action or changed):
            self._deferred_config = (deferred_action or "migrate", cfg)
        elif deferred_action:
            try:
                SNAPSHOTS.mkdir(parents=True, exist_ok=True)
                shutil.copy2(example, SNAPSHOTS / f"config-{_stamp()}-from-example.json")
            except Exception:
                pass
            _write_json_atomic(path, cfg)
        elif changed:
            try:
                if path.is_file():
                    shutil.copy2(path, SNAPSHOTS / f"config-{_stamp()}-tun-migrate.json")
                _write_json_atomic(path, cfg)
            except Exception:
                pass
        return cfg

    @staticmethod
    def _config_matches_expected(saved, expected):
        """核对写入后的配置与内存初始化配置关键结构一致（不要求格式字节相同）。"""
        if not isinstance(saved, dict) or not isinstance(expected, dict):
            return False
        try:
            exp = json.loads(json.dumps(expected, ensure_ascii=False))
        except Exception:
            return False
        for key in ("service", "proxy", "tun", "tun_enabled", "version"):
            if key in exp and saved.get(key) != exp.get(key):
                return False
        if isinstance(exp.get("kernels"), list):
            saved_k = saved.get("kernels") if isinstance(saved.get("kernels"), list) else []
            if [k.get("id") for k in saved_k if isinstance(k, dict)] != \
                    [k.get("id") for k in exp["kernels"] if isinstance(k, dict)]:
                return False
        if isinstance(exp.get("templates"), list):
            saved_t = saved.get("templates") if isinstance(saved.get("templates"), list) else []
            if len(saved_t) != len(exp["templates"]):
                return False
        return True

    def _persist_deferred_config(self):
        """把延迟的首次初始化/迁移配置写入磁盘，成功并校验后才清空待写入内容。"""
        pending = getattr(self, "_deferred_config", None)
        if not pending:
            return {"ok": True, "skipped": True}
        action, cfg = pending
        path = Path(CONFIG_PATH)
        example = path.with_name("config.example.json")
        write_attempted = False
        try:
            SNAPSHOTS.mkdir(parents=True, exist_ok=True)
            if action == "init":
                if path.is_file():
                    try:
                        existing = json.loads(path.read_text(encoding="utf-8"))
                    except Exception as e:  # noqa: BLE001
                        if self._deferred_partial_write:
                            # 上一次本进程初始化写入失败可能留下损坏文件；重试时允许修复覆盖。
                            self.log("检测到上次首次初始化失败留下的损坏 config.json，重试覆盖")
                            existing = None
                        else:
                            raise RuntimeError(
                                f"启动前发现已存在的 config.json 但无法解析（{type(e).__name__}: {e}）；"
                                f"拒绝用模板覆盖") from e
                    if existing is not None:
                        if not isinstance(existing, dict):
                            raise RuntimeError("启动前发现已存在的 config.json 但根对象不是对象；拒绝覆盖")
                        if self._deferred_partial_write and not self._config_matches_expected(existing, cfg):
                            # 上一次本进程写入的残留但内容不符：保留用户当前文件，改为采用它
                            self.config = existing
                            self._deferred_config = None
                            self._deferred_partial_write = False
                            self.log("启动前 config.json 已变化，已采用现有配置，未用模板覆盖")
                            return {"ok": True, "skipped": True, "adopted": True}
                        self.config = existing if not self._deferred_partial_write else self.config
                        if not self._deferred_partial_write:
                            self._deferred_config = None
                            self.log("启动前已有 config.json，已采用现有配置，未用模板覆盖")
                            return {"ok": True, "skipped": True, "adopted": True}
                        # 上一次残留但内容与模板一致：视为已完成，校验通过后清 pending
                        if self._config_matches_expected(existing, cfg):
                            self._deferred_config = None
                            self._deferred_partial_write = False
                            return {"ok": True, "action": "init"}
                if example.is_file():
                    try:
                        shutil.copy2(example, SNAPSHOTS / f"config-{_stamp()}-from-example.json")
                    except Exception as e:  # noqa: BLE001
                        self.log(f"首次配置备份快照失败（继续写入）：{e}")
            elif path.is_file():
                try:
                    shutil.copy2(path, SNAPSHOTS / f"config-{_stamp()}-tun-migrate.json")
                except Exception as e:  # noqa: BLE001
                    self.log(f"迁移前备份快照失败（继续写入）：{e}")
            if action == "init":
                write_attempted = True
                self._deferred_partial_write = True
            _write_json_atomic(path, cfg)
            if not path.is_file():
                raise RuntimeError("写入后 config.json 不存在")
            saved = json.loads(path.read_text(encoding="utf-8"))
            if not self._config_matches_expected(saved, cfg):
                raise RuntimeError("写入后 config.json 关键结构与初始化配置不一致")
            self._deferred_config = None
            self._deferred_partial_write = False
            return {"ok": True, "action": action}
        except Exception as e:  # noqa: BLE001
            if action == "init" and write_attempted:
                self._deferred_partial_write = True
            msg = f"延迟写入配置失败（待写入内容已保留，可重试）：{type(e).__name__}: {e}"
            self.log(msg[:300])
            return {"ok": False, "error": msg}

    # ---------------------------------------------------------------- TUN配置

    def _normalize_tun(self, cfg, save=False):
        """把tun段补成完整结构，并处理与旧字段tun_enabled的兼容。

        规则：
        1. 旧配置没有tun段：从tun_enabled迁一次（旧版tun_enabled=true实际会被拒绝，
           能出现的true都是「用户想要」，迁移后仍需要手动点启用，不会自动接管系统流量）；
        2. tun_enabled与tun.enabled同时存在且不一致：以tun.enabled为准，回写tun_enabled；
        3. 不合法项保留原值，只补默认值；校验在save_config里做，启动不会因一个手误卡死面板。
        返回True表示改过。
        """
        if not isinstance(cfg, dict):
            return False
        changed = False
        legacy = cfg.get("tun_enabled")
        tun = cfg.get("tun")
        if not isinstance(tun, dict):
            tun = {}
            if isinstance(legacy, bool) and legacy:
                tun["enabled"] = True
                tun["_migrated_from"] = "tun_enabled"
            changed = True
        for k, v in TUN_DEFAULTS.items():
            if k not in tun:
                # rules等可变默认值要深拷贝，避免多个实例共享同一份列表
                tun[k] = json.loads(json.dumps(v))
                changed = True
        if not isinstance(tun.get("rules"), list):
            tun["rules"] = []
            changed = True
        actual_enabled = tun.get("enabled")
        if isinstance(actual_enabled, bool):
            if (("tun_enabled" not in cfg) or not isinstance(cfg.get("tun_enabled"), bool)
                    or cfg.get("tun_enabled") != actual_enabled):
                cfg["tun_enabled"] = actual_enabled
                changed = True
        cfg["tun"] = tun
        if changed and save:
            try:
                _write_json_atomic(CONFIG_PATH, cfg)
            except Exception:
                pass
        return changed

    def tun_cfg(self):
        """当前tun段（带默认值，不抛异常）。"""
        tun = self.config.get("tun")
        if not isinstance(tun, dict):
            tun = {}
        out = {}
        for k, v in TUN_DEFAULTS.items():
            out[k] = json.loads(json.dumps(v))
        out.update({k: v for k, v in tun.items() if k in TUN_DEFAULTS})
        if not isinstance(out.get("rules"), list):
            out["rules"] = []
        return out

    def _clear_stale_fetch_errors(self):
        """启动自愈：旧版urlopen全局opener被污染时留下的 "no host given"
        是历史脏数据；_fetch改用显式opener后不该再让矩阵继续显示它。
        只清内存、不写盘，避免与仍在运行的旧面板进程互相覆盖。
        """
        for s in self.config.get("sources", []):
            if "no host given" in str(s.get("last_error") or ""):
                s["last_error"] = ""
                s["status"] = "未验证"

    def _migrate_proxy_objects(self):
        """旧版只有单个proxy.browser.path + scope；迁移到「代理对象」模型。

        不擅自覆盖用户已填的值，只在缺省时补默认；browser.path无效则忽略。
        迁移后若内核正在运行，立即按active_objects对齐作用对象，让system/浏览器真正生效。
        """
        px = self.config.setdefault("proxy", {})
        changed = False
        objs = px.get("objects")
        if not isinstance(objs, list):
            objs = []
            for b in px.get("browsers") or []:
                p = str(b.get("path") or "").strip()
                if p and Path(p).is_file():
                    objs.append({"id": str(b.get("id") or _safe(Path(p).stem)),
                                 "name": str(b.get("label") or Path(p).stem),
                                 "kind": "browser", "path": p,
                                 "profile": "", "proxy_server": "", "extra_args": "",
                                 "home_url": "about:blank"})
            px["objects"] = objs
            changed = True
        active = px.get("active_objects")
        if not isinstance(active, list):
            scope = str(px.get("scope", "none"))
            if scope == "system":
                active = ["system"]
            elif scope == "browser":
                bp = str((px.get("browser") or {}).get("path") or "").strip()
                hit = next((o for o in objs if same_path(o.get("path", ""), bp)), None)
                if not hit and bp and Path(bp).is_file():
                    oid = "obj-" + _stamp()
                    objs.append({"id": oid, "name": Path(bp).name, "kind": "browser",
                                 "path": bp, "profile": "", "proxy_server": "",
                                 "extra_args": "", "home_url": "about:blank"})
                    hit = objs[-1]
                    changed = True
                active = [hit["id"]] if hit else []
            else:
                active = []
            px["active_objects"] = active
            changed = True
        obj_ids = {o.get("id") for o in objs}
        # 「系统全局HKCU」卡已删除（2026-12-14）：旧配置里的 system 一律换成 tun，
        # 但只换选择、不自动启动TUN——引擎要不要跑由用户点那张卡决定。
        if "system" in active:
            replaced = ["tun" if a == "system" else a for a in active]
            dedup = []
            for a in replaced:
                if a not in dedup:
                    dedup.append(a)
            active = dedup
            px["active_objects"] = active
            changed = True
            self.log("旧配置里的「系统全局HKCU」已换成TUN卡（TUN未自动启动，点卡片启用）")
        new_active = [a for a in active if a in ("tun", "none") or a in obj_ids]
        if new_active != active:
            px["active_objects"] = new_active
            changed = True
        if changed:
            self.save_config(self.config)
        kpid = self.st.get("kernel_pid")
        if kpid and self._kernel_alive():
            try:
                self._apply_scope(int(px.get("unified_port", 17890)),
                                  str(self.st.get("protocol") or "mixed"))
            except Exception as e:
                self.log("迁移后对齐作用对象失败：" + str(e))

    def _load_state(self):
        base = {
            "kernel_pid": None, "kernel_exe": "", "kernel_created": None,
            "kernel_cmd": [], "kernel_preset": "",
            "browser_pid": None, "browser_exe": "",
            "run_copy": "", "started_at": "", "config_source": "", "config_sha256": "",
            "port_changes": [], "port_warning": "",
            "system_proxy_modified": False,
            "proxy_original": {"enable": 0, "server": "", "autoconfig": ""},
            "proxy_repair": None,
        }
        try:
            with open(STATE_PATH, "r", encoding="utf-8") as f:
                base.update(json.load(f))
        except Exception:
            pass
        # 项目搬过目录时，运行态里记的旧绝对路径会失效（导致内核杀不掉、
        # 临时副本清不掉）。这里只映射两个项目根，其它路径不动。
        for key in ("kernel_exe", "run_copy", "browser_exe", "browser_profile"):
            if base.get(key):
                base[key] = relocate_path(base[key])
        if isinstance(base.get("kernel_cmd"), list):
            base["kernel_cmd"] = [relocate_path(x) for x in base["kernel_cmd"]]
        if isinstance(base.get("browser_pids"), list):
            for b in base["browser_pids"]:
                if isinstance(b, dict):
                    for key in ("exe", "profile"):
                        if b.get(key):
                            b[key] = relocate_path(b[key])
        return self._validate_state(base)

    def _validate_state(self, st):
        """把state.json里类型不对/缺失的字段修回默认值，避免一处坏数据拖垮整个面板。"""
        if not isinstance(st, dict):
            st = {}
        if not isinstance(st.get("kernel_pid"), (int, type(None))):
            st["kernel_pid"] = None
        kc = st.get("kernel_created")
        if kc is not None:
            try:
                st["kernel_created"] = int(kc)
            except (TypeError, ValueError):
                st["kernel_created"] = None
        else:
            st["kernel_created"] = None
        if isinstance(st.get("browser_pids"), list):
            for b in st["browser_pids"]:
                if isinstance(b, dict):
                    bc = b.get("created")
                    if bc is not None:
                        try:
                            b["created"] = int(bc)
                        except (TypeError, ValueError):
                            b["created"] = None
                    else:
                        b["created"] = None
        for key in ("run_copy", "started_at", "config_source", "config_sha256", "port_warning"):
            if not isinstance(st.get(key), str):
                st[key] = ""
        for key in ("port_changes", "browser_pids"):
            if not isinstance(st.get(key), list):
                st[key] = []
        orig = st.get("proxy_original")
        if not isinstance(orig, dict):
            orig = {}
        orig.setdefault("enable", 0)
        orig.setdefault("server", "")
        orig.setdefault("autoconfig", "")
        st["proxy_original"] = orig
        st["system_proxy_modified"] = bool(st.get("system_proxy_modified"))
        if not isinstance(st.get("proxy_repair"), dict):
            st["proxy_repair"] = None
        return st

    def _cleanup_runtime(self):
        """清掉过期的临时产物：staging超过1天、run副本超过3天（当前在用的除外）。"""
        now = time.time()
        keep = {str(self.st.get("run_copy") or "")}
        try:
            for p in STAGING.glob("*"):
                if p.is_file() and now - p.stat().st_mtime > 86400:
                    p.unlink()
        except Exception:
            pass
        try:
            for p in RUN.glob("*"):
                if str(p) in keep:
                    continue
                if p.is_file() and now - p.stat().st_mtime > 3 * 86400:
                    p.unlink()
        except Exception:
            pass

    def _save_state(self):
        _write_json_atomic(STATE_PATH, self.st)

    def mark_clean_exit(self):
        """关窗处理器专用：把「主动退出」写进state。

        自愈逻辑（__init__ 里）只看kernel_pid与system_proxy_modified，无法区分
        「被强杀」和「用户点X关窗」。这个标记补上这一位：主动关 = 真的关，
        下次启动不自动起回内核；被强杀时标记不会被写，仍然自动恢复。
        """
        try:
            self.st["clean_exit"] = True
            self._save_state()
        except Exception:
            pass

    def log(self, msg):
        """只记动作与来源标识，不写URL原文、节点内容或凭据。"""
        line = f"{_now()} | {msg}"
        self.logs.append(line)
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except Exception:
            pass

    def log_tail(self, n=80):
        return list(self.logs)[-int(n):]

    def _lan_auth_persisted(self, token):
        """核对内存有效配置与磁盘已保存配置的 LAN 认证完全一致。返回 (ok, why)。"""
        if not isinstance(self.config, dict):
            return False, "内存配置不是对象"
        svc = self.config.get("service")
        err = validate_service_config(svc)
        if err:
            return False, "内存配置不合法：" + err
        if svc.get("allow_lan") is not True:
            return False, "内存配置 allow_lan 不是 true"
        if svc.get("auth_enabled") is not True:
            return False, "内存配置 auth_enabled 不是 true"
        if not isinstance(svc.get("auth_token"), str) or not svc["auth_token"].strip():
            return False, "内存配置 auth_token 为空"
        if svc.get("auth_token") != token:
            return False, "内存配置令牌与本次令牌不一致"
        try:
            saved = json.loads(Path(CONFIG_PATH).read_text(encoding="utf-8"))
        except Exception as e:  # noqa: BLE001
            return False, f"读取已保存 config.json 失败：{type(e).__name__}: {e}"
        if not isinstance(saved, dict):
            return False, "已保存 config.json 根对象不是对象"
        ssvc = saved.get("service")
        serr = validate_service_config(ssvc)
        if serr:
            return False, "已保存配置不合法：" + serr
        if ssvc.get("allow_lan") is not True:
            return False, "已保存配置 allow_lan 不是 true"
        if ssvc.get("auth_enabled") is not True:
            return False, "已保存配置 auth_enabled 不是 true"
        if not isinstance(ssvc.get("auth_token"), str) or not ssvc["auth_token"].strip():
            return False, "已保存配置 auth_token 为空"
        if ssvc.get("auth_token") != token:
            return False, "已保存配置令牌与内存配置不一致"
        return True, ""

    def ensure_lan_auth(self):
        """开放LAN（绑0.0.0.0）时必须带令牌，并且令牌已成功持久化且内存/磁盘一致。

        成功返回 (token, created)；任何校验/保存/回读失败都抛出 RuntimeError，
        绝不返回一个尚未持久化的令牌让 server.main 继续监听 LAN。
        """
        svc = self.config.get("service") if isinstance(self.config, dict) else None
        err = validate_service_config(svc)
        if err:
            raise RuntimeError("LAN 认证初始化失败：service 配置不合法：" + err)
        token = svc.get("auth_token")
        created = False
        if not (svc.get("auth_enabled") is True
                and isinstance(token, str) and token.strip()):
            token = secrets.token_urlsafe(24)
            created = True
            cfg = json.loads(json.dumps(self.config))
            cfg.setdefault("service", {})
            cfg["service"]["auth_enabled"] = True
            cfg["service"]["auth_token"] = token
            try:
                res = self.save_config(cfg)
            except Exception as e:  # noqa: BLE001
                raise RuntimeError(f"LAN 认证保存失败：{type(e).__name__}: {e}") from e
            if not isinstance(res, dict) or res.get("ok") is not True:
                why = res.get("error") if isinstance(res, dict) else "save_config 返回值非法"
                raise RuntimeError("LAN 认证保存失败：" + str(why or "未知原因"))
        else:
            ok, why = self._lan_auth_persisted(token)
            if not ok:
                try:
                    res = self.save_config(json.loads(json.dumps(self.config)))
                except Exception as e:  # noqa: BLE001
                    raise RuntimeError(f"LAN 认证保存失败：{type(e).__name__}: {e}") from e
                if not isinstance(res, dict) or res.get("ok") is not True:
                    why2 = res.get("error") if isinstance(res, dict) else "save_config 返回值非法"
                    raise RuntimeError("LAN 认证保存失败：" + str(why2 or why or "未知原因"))
        ok, why = self._lan_auth_persisted(token)
        if not ok:
            raise RuntimeError("LAN 认证持久化校验失败：" + why)
        if created:
            self.log("allow_lan=true：已自动开启面板令牌认证并保存")
        return token, created

    def save_config(self, new_cfg):
        with self.lock:
            return self._save_config_locked(new_cfg)

    def _save_config_locked(self, new_cfg):
        if not isinstance(new_cfg, dict):
            return {"ok": False, "error": "配置必须是对象"}
        svc = new_cfg.get("service")
        serr = validate_service_config(svc)
        if serr:
            return {"ok": False, "error": serr}
        # LAN 安全边界：allow_lan=false 只能绑回环；allow_lan=true 必须带令牌认证。
        # 普通配置更新不允许把 LAN 服务改成无认证状态。
        allow_lan = svc.get("allow_lan") is True
        bind = str(svc.get("bind") or "127.0.0.1").strip()
        if not allow_lan:
            if bind not in ("127.0.0.1", "localhost", "::1"):
                return {"ok": False,
                        "error": "allow_lan=false 时 service.bind 只能绑定回环地址（127.0.0.1/localhost/::1）"}
        else:
            if svc.get("auth_enabled") is not True or not str(svc.get("auth_token") or "").strip():
                return {"ok": False,
                        "error": "allow_lan=true 必须同时开启令牌认证（auth_enabled=true 且 auth_token 非空）"}
        # 本机模式也禁止 auth_enabled=true + 空令牌：否则保存后所有请求都会被 401 拒绝，
        # 面板失去访问能力且只能在配置里手改。保存阶段直接 fail-closed。
        if svc.get("auth_enabled") is True and not str(svc.get("auth_token") or "").strip():
            return {"ok": False,
                    "error": "auth_enabled=true 时必须提供非空 auth_token（否则面板会拒绝所有请求）"}
        old_svc = (self.config.get("service") or {}) if isinstance(getattr(self, "config", None), dict) else {}
        px = new_cfg.get("proxy") or {}
        up = px.get("unified_port")
        if isinstance(up, bool) or not isinstance(up, int) or not (1 <= up <= 65535):
            return {"ok": False,
                    "error": "统一代理端口必须是1-65535的整数（不能是布尔值或字符串）"}
        if svc["port"] == up:
            return {"ok": False, "error": "面板端口与统一代理端口不能相同"}
        if new_cfg.get("tun_enabled") and not isinstance(new_cfg.get("tun"), dict):
            return {"ok": False, "error": "TUN已迁移到独立tun段：请写tun.enabled，tun_enabled只作兼容镜像"}
        raw_tun = new_cfg.get("tun")
        if raw_tun is not None and not isinstance(raw_tun, dict):
            return {"ok": False, "error": "tun必须是对象"}
        if isinstance(raw_tun, dict) and tun_builder is not None:
            # 先校验用户提交的原样值，再补默认值：否则rules写错会被「温柔地」改成 [],
            # 用户会以为自己保存成功了，实际分流规则全丢了。
            try:
                new_cfg["tun"] = dict(raw_tun, **tun_builder.validate(raw_tun))
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": f"tun配置不合法：{e}"}
        self._normalize_tun(new_cfg, save=False)
        # 备份优先：改配置前留一份带时间戳的快照（首次初始化尚无旧文件时跳过）。
        SNAPSHOTS.mkdir(parents=True, exist_ok=True)
        if Path(CONFIG_PATH).is_file():
            shutil.copy2(CONFIG_PATH, SNAPSHOTS / f"config-{_stamp()}.json")
        _write_json_atomic(CONFIG_PATH, new_cfg)
        try:
            self._trim_snapshots()
        except Exception:
            pass
        self.config = new_cfg
        # 新配置已经成功落盘：此前延迟的首次初始化/迁移内容已包含在内，不应再次覆盖。
        self._deferred_config = None
        self.log("config.json已更新（已备份旧版）")
        out = {"ok": True}
        old_bind = "0.0.0.0" if old_svc.get("allow_lan") else str(old_svc.get("bind") or "127.0.0.1")
        new_bind = "0.0.0.0" if allow_lan else bind
        if (bool(old_svc.get("allow_lan")) != allow_lan or old_bind != new_bind
                or int(old_svc.get("port") or 0) != svc["port"]):
            out["restart_required"] = True
            out["restart_hint"] = ("服务绑定/监听设置已改变：需要重启面板后生效；"
                                   "当前进程仍在旧地址监听，配置与实际监听可能暂时不一致")
            self.log("服务绑定设置变化，已要求重启面板后生效")
        return out

    # ---------------------------------------------------------------- 端口

    @staticmethod
    def port_open(port, timeout=0.5):
        """回环探测用小超时：本机已关闭端口要等超时才失败，超时大会拖慢每次自检。"""
        s = socket.socket()
        s.settimeout(timeout)
        try:
            s.connect(("127.0.0.1", int(port)))
            return True
        except Exception:
            return False
        finally:
            s.close()

    @staticmethod
    def port_owner(port):
        """查谁占着端口，只用于提示，绝不kill。"""
        try:
            r = subprocess.run(["netstat", "-ano", "-p", "TCP"],
                               capture_output=True, timeout=6,
                               creationflags=hidden_flags())
            text = r.stdout.decode("gbk", errors="replace")
            for line in text.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[3].upper() == "LISTENING":
                    if parts[1].endswith(":" + str(port)):
                        pid = int(parts[4])
                        info = proc_identity(pid)
                        return {"pid": pid, "exe": info.get("exe") or "未知"}
        except Exception:
            pass
        return {"pid": None, "exe": "未知"}

    # ---------------------------------------------------------------- 配置副本

    def _preset(self, preset_id):
        for k in self.config.get("kernels", []):
            if k.get("id") == preset_id:
                return k
        return None

    def _active_path(self, preset):
        ext = Path(preset.get("config_path") or preset.get("target_file") or "config.txt").suffix or ".txt"
        return ACTIVE / f"{_safe(preset['id'])}{ext}"

    def _ensure_active(self, preset):
        ap = self._active_path(preset)
        if ap.exists():
            return ap
        src = resolve_path(preset.get("config_path"))
        if src and Path(src).is_file():
            shutil.copy2(src, ap)  # 只读源文件；原始配置永不修改
            self.log(f"从本地配置初始化生效副本preset={preset['id']}")
            return ap
        return None

    @staticmethod
    def _rewrite_yaml_ports(text, port):
        return _rewrite_yaml_ports_impl(text, port)

    @staticmethod
    def _rewrite_json_ports(text, port):
        return _rewrite_json_ports_impl(text, port)

    def _make_port_copy(self, preset, port):
        ap = self._ensure_active(preset)
        if ap is None:
            return None, [], "没有生效配置：请在面板粘贴/编辑配置，或填写本地配置路径"
        text = ap.read_text(encoding="utf-8", errors="replace")
        custom = (preset.get("port_path") or "").strip()
        if custom:
            try:
                text, changes = _set_port_by_path(text, custom, port)
            except Exception as e:
                return None, [], f"自定义端口路径 {custom} 无法应用：{e}"
            if not changes:
                return None, [], f"自定义端口路径 {custom} 未找到可改写的本地端口"
        else:
            text, changes = rewrite_ports(text, port)
        out = RUN / f"{_stamp()}-{_safe(preset['id'])}{ap.suffix}"
        out.write_text(text, encoding="utf-8")
        warning = "" if changes else "未找到可改写的本地监听端口键；若端口未生效，请在预设里填port_path或用 {port} 参数"
        return out, changes, warning

    # ---------------------------------------------------------------- 系统代理

    # 失效本地代理的「确认无监听」防抖：同一端口连续检测到无监听且持续这么久才建议用户关闭。
    # 读取状态永远只读：任何情况下都不会自动改写 HKCU。
    PROXY_DEAD_CONFIRM_SECONDS = 1.5

    @staticmethod
    def _read_proxy_fields():
        """读 HKCU 代理三键，连「值是否存在」一起返回（纯只读，不写任何东西）。"""
        import winreg
        out = {"enable": 0, "server": "", "autoconfig": "",
               "has_enable": False, "has_server": False, "has_autoconfig": False}
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, PROXY_KEY) as k:
                for name, key, conv, default in (
                    ("ProxyEnable", "enable", int, 0),
                    ("ProxyServer", "server", str, ""),
                    ("AutoConfigURL", "autoconfig", str, ""),
                ):
                    try:
                        v, _typ = winreg.QueryValueEx(k, name)
                        out[key] = conv(v)
                        out["has_" + key] = True
                    except FileNotFoundError:
                        out[key] = default
                        out["has_" + key] = False
        except Exception:
            pass
        return out

    @staticmethod
    def _read_proxy():
        f = Core._read_proxy_fields()
        return int(f.get("enable") or 0), str(f.get("server") or ""), str(f.get("autoconfig") or "")

    @staticmethod
    def _write_proxy_fields_exact(fields):
        """按「值 + 是否存在」逐字段写回 HKCU 代理三键（专供恢复原值使用）。"""
        import winreg
        f = fields or {}
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, PROXY_KEY, 0, winreg.KEY_ALL_ACCESS) as k:
            def put(name, value, present, typ):
                if present:
                    winreg.SetValueEx(k, name, 0, typ, value)
                else:
                    try:
                        winreg.DeleteValue(k, name)
                    except FileNotFoundError:
                        pass
            put("ProxyEnable", int(f.get("enable", 0) or 0),
                bool(f.get("has_enable", True)), winreg.REG_DWORD)
            put("ProxyServer", str(f.get("server", "") or ""),
                bool(f.get("has_server", True)), winreg.REG_SZ)
            put("AutoConfigURL", str(f.get("autoconfig", "") or ""),
                bool(f.get("has_autoconfig", bool(f.get("autoconfig")))), winreg.REG_SZ)

    @staticmethod
    def _write_proxy(enable, server, autoconfig=None):
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, PROXY_KEY, 0, winreg.KEY_ALL_ACCESS) as k:
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, int(enable))
            winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, str(server))
            if autoconfig is not None:
                if autoconfig:
                    winreg.SetValueEx(k, "AutoConfigURL", 0, winreg.REG_SZ, str(autoconfig))
                else:
                    try:
                        winreg.DeleteValue(k, "AutoConfigURL")
                    except FileNotFoundError:
                        pass

    @staticmethod
    def _proxy_fields_equal(a, b):
        """比较两份代理快照：三个值 + 是否存在都要一致。"""
        a, b = a or {}, b or {}
        def _has(f, key):
            if ("has_" + key) in f:
                return bool(f.get("has_" + key))
            return bool(f.get(key)) if key == "autoconfig" else True
        return (int(a.get("enable", 0) or 0) == int(b.get("enable", 0) or 0)
                and str(a.get("server", "") or "") == str(b.get("server", "") or "")
                and str(a.get("autoconfig", "") or "") == str(b.get("autoconfig", "") or "")
                and _has(a, "enable") == _has(b, "enable")
                and _has(a, "server") == _has(b, "server")
                and _has(a, "autoconfig") == _has(b, "autoconfig"))

    def _restore_orig_proxy(self, orig):
        """把一份原始代理快照写回 HKCU；新记录带 has_* 标记时逐字段精确还原。"""
        orig = orig or {"enable": 0, "server": "", "autoconfig": ""}
        if any(k in orig for k in ("has_enable", "has_server", "has_autoconfig")):
            self._write_proxy_fields_exact(orig)
        else:
            self._write_proxy(orig.get("enable", 0), orig.get("server", ""),
                              orig.get("autoconfig", ""))

    @staticmethod
    def _parse_local_proxy(server):
        """从 ProxyServer 里解析本机 host:port；远程地址或格式不对返回 None。"""
        hostport = str(server or "").strip()
        m = re.match(r"^(?:[a-z0-9]+://)?(\[[^\]]+\]|[^:/]+):(\d+)(?:/.*)?$", hostport, re.I)
        if not m:
            return None
        host = m.group(1).lower().strip("[]")
        try:
            port = int(m.group(2))
        except ValueError:
            return None
        if host not in ("127.0.0.1", "localhost", "::1"):
            return None
        if not (1 <= port <= 65535):
            return None
        return host, port

    @_locked
    def system_proxy_set(self, port):
        fields = self._read_proxy_fields()
        self.st["proxy_original"] = {
            "enable": fields.get("enable", 0), "server": fields.get("server", ""),
            "autoconfig": fields.get("autoconfig", ""),
            "has_enable": bool(fields.get("has_enable")),
            "has_server": bool(fields.get("has_server")),
            "has_autoconfig": bool(fields.get("has_autoconfig")),
        }
        # PAC 下线后系统代理只剩「全量代理」这一档：ProxyServer 指向统一端口，
        # AutoConfigURL 一并清掉（否则浏览器仍会按旧 PAC 走，两道分流叠在一起）。
        self._write_proxy(1, self._system_proxy_addr(port), "")
        self.st["system_proxy_modified"] = True
        self._save_state()
        self.log(f"系统代理已指向本机统一端口 {SYSTEM_PROXY_HOST}:{port}（全量代理，分流交给TUN）；原值已记录")

    @_locked
    def restore_proxy(self):
        if not self.st.get("system_proxy_modified"):
            return {"ok": True, "restored": False}
        orig = self.st.get("proxy_original") or {"enable": 0, "server": "", "autoconfig": ""}
        try:
            self._restore_orig_proxy(orig)
            cur = self._read_proxy_fields()
            if not self._proxy_fields_equal(orig, cur):
                err = "写入后回读与原始值不一致"
                self.log(f"系统代理还原失败：{err}（期望 enable={orig.get('enable')} server={orig.get('server')!r}，"
                         f"回读 enable={cur.get('enable')} server={cur.get('server')!r}）")
                return {"ok": False, "error": err}
            self.st["system_proxy_modified"] = False
            self._save_state()
            self.log("系统代理已还原为原始值")
            return {"ok": True, "restored": True}
        except Exception as e:
            self.log(f"系统代理还原失败：{e}")
            return {"ok": False, "error": str(e)}

    def proxy_diagnostic(self):
        """只读诊断：检查系统代理是否指向一个没有监听的本地端口。

        规则：
        - 本项目自己改过的代理（固定端口）、别人的 PAC 自动配置、远程代理、ProxyEnable=0 都不处理；
        - 只做端口探测与防抖判定，绝不写注册表、绝不写 state.json；
        - 连续复检确认端口无人监听后，才给出 can_disable=True 与建议操作，由用户确认后执行。
        """
        fields = self._read_proxy_fields()
        # 完整快照（三个值 + 是否存在）随诊断一起回给前端：
        # 用户点确认时把这份快照带回来，后端据此判断「确认期间注册表有没有被别的程序改写」。
        snapshot = {k: fields.get(k) for k in (
            "enable", "server", "autoconfig", "has_enable", "has_server", "has_autoconfig")}
        en = int(fields.get("enable") or 0)
        sv = str(fields.get("server") or "")
        ac = str(fields.get("autoconfig") or "")
        now = time.time()
        modified = bool(self.st.get("system_proxy_modified"))
        repair = self.st.get("proxy_repair") if isinstance(self.st.get("proxy_repair"), dict) else None
        diag = {
            "checked_at": _now(),
            "current": {"enable": en, "server": sv, "autoconfig": ac,
                        "has_enable": snapshot["has_enable"],
                        "has_server": snapshot["has_server"],
                        "has_autoconfig": snapshot["has_autoconfig"]},
            "snapshot": snapshot,
            "modified_by_panel": modified,
            "repair": repair,
            "can_restore_repair": bool(repair and isinstance(repair.get("original"), dict)),
            "local": False, "host": "", "port": None,
            "listening": None, "conclusion": "not_applicable",
            "confirmations": 0, "retry_after_s": 0,
            "reason": "", "suggested_action": "", "can_disable": False,
        }
        if modified:
            self._proxy_dead_track = None
            diag.update(conclusion="managed_by_panel",
                        reason="系统代理当前由本项目设置（固定端口代理），不属于外部失效本地代理")
            return diag
        if en != 1:
            self._proxy_dead_track = None
            diag.update(conclusion="disabled", reason="系统代理未启用（ProxyEnable=0）")
            return diag
        if ac:
            self._proxy_dead_track = None
            diag.update(conclusion="pac", reason="系统代理使用 AutoConfigURL(PAC)，不按本地固定端口处理（本项目已不提供PAC）")
            return diag
        lp = self._parse_local_proxy(sv)
        if not lp:
            self._proxy_dead_track = None
            diag.update(conclusion="remote_or_other", reason="系统代理不指向本机端口（远程代理或格式不属于本地代理）")
            return diag
        host, port = lp
        diag.update(local=True, host=host, port=port)
        try:
            listening = bool(self.port_open(port, timeout=0.3))
        except Exception as e:  # noqa: BLE001
            diag.update(conclusion="unknown", listening=None, reason=f"端口探测异常：{e}")
            return diag
        key = f"{host}:{port}"
        if listening:
            self._proxy_dead_track = None
            diag.update(listening=True, conclusion="ok",
                        reason=f"本机代理 {key} 端口有监听")
            return diag
        tr = getattr(self, "_proxy_dead_track", None)
        if (not isinstance(tr, dict) or tr.get("key") != key
                or now - float(tr.get("last_at") or 0) > 30.0):
            tr = {"key": key, "first_at": now, "count": 0}
        tr["count"] = int(tr.get("count") or 0) + 1
        tr["last_at"] = now
        self._proxy_dead_track = tr
        elapsed = max(0.0, now - float(tr.get("first_at") or now))
        confirmed = tr["count"] >= 2 and elapsed >= float(self.PROXY_DEAD_CONFIRM_SECONDS)
        diag.update(
            listening=False,
            confirmations=tr["count"],
            retry_after_s=max(0.0, round(float(self.PROXY_DEAD_CONFIRM_SECONDS) - elapsed, 1)),
            reason=(f"本机代理 {key} 端口当前没有监听" +
                    ("" if confirmed else
                     f"（复检中：连续两次且持续 {self.PROXY_DEAD_CONFIRM_SECONDS:.1f} 秒后才建议关闭）")),
            conclusion="unreachable" if confirmed else "unverified",
            suggested_action=(
                "可点「关闭失效本地代理」关闭 ProxyEnable（保留 ProxyServer 原值并记录完整原始状态，随时可恢复）"
                if confirmed else
                "端口暂未监听，不会自动修改系统代理；等待复检，或确认该本地代理程序确实已退出后手动关闭"),
        )
        diag["can_disable"] = bool(confirmed)
        return diag

    def _try_restore_proxy_fields(self, fields):
        """尝试把代理写回给定快照，返回 (是否成功, 说明)。"""
        try:
            self._restore_orig_proxy(fields)
        except Exception as e:  # noqa: BLE001
            return False, f"写回失败：{e}"
        cur = self._read_proxy_fields()
        if not self._proxy_fields_equal(cur, fields):
            return False, "写回后回读与原始值不一致"
        return True, "ok"

    def _disable_refuse_reason(self, diag):
        """把「不允许关闭」的诊断结果翻成一句可读的拒绝理由（不写任何东西）。"""
        concl = str((diag or {}).get("conclusion") or "")
        reason = str((diag or {}).get("reason") or "")
        if concl == "ok":
            return f"本机代理端口 {(diag or {}).get('port')} 现在有监听，未修改系统代理"
        if concl == "unverified":
            count = (diag or {}).get("confirmations")
            wait = (diag or {}).get("retry_after_s")
            return ("端口一次无监听还不足以关闭：需连续两次且持续 "
                    f"{self.PROXY_DEAD_CONFIRM_SECONDS:.1f} 秒。当前已检测 {count} 次"
                    + (f"，还需等待 {wait} 秒；请刷新后再确认" if wait and float(wait) > 0 else "")
                    + "。未修改系统代理")
        if concl == "unknown":
            return f"端口探测失败，无法确认本地代理已失效，未修改系统代理：{reason}"
        if concl in ("managed_by_panel", "disabled", "pac", "remote_or_other", "not_applicable"):
            return f"当前系统代理不属于「失效本地代理」，未修改：{reason}"
        return f"诊断结论无法用于关闭（{concl or '空'}），未修改系统代理"

    @_locked
    def disable_dead_local_proxy(self, confirm=False, snapshot=None):
        """用户确认后关闭失效本地代理：只把 ProxyEnable 置 0，保存完整原始状态供恢复。

        门槛（缺一不可，任一不满足就取消，注册表零写入）：
        - confirm=True：只代表「用户点了确认」，不代替任何后端诊断条件；
        - snapshot=确认弹窗展示的代理快照（三值 + 是否存在），缺了直接拒绝（旧面板也能调但会被拦）；
        - 重新诊断后 conclusion 必须就是 unreachable、can_disable is True：unverified（复检未到
          1.5 秒门槛）、unknown（探测失败）、ok（又有监听）、PAC / 远程 / 本项目自设都拒绝；
        - 诊断后重新读原始字段，三者必须都与快照一致：现在的注册表、诊断时的快照、用户看到的那份；
        - 诊断目标（host:port）必须与当前 ProxyServer 解析出来的一致；
        - 写前再探一次端口：确认期间本地代理又活过来就取消。

        只处理「ProxyEnable=1 + 无 AutoConfigURL + 未被本项目修改 + 指向本机无监听端口」；
        ProxyServer / AutoConfigURL 原样保留，并把三键的原始值与存在性存进 state.proxy_repair。
        """
        if not confirm:
            return {"ok": False, "error": "需要用户确认（confirm=true）后才能修改系统代理"}
        if not isinstance(snapshot, dict) or not snapshot:
            return {"ok": False,
                    "error": "缺少确认弹窗展示的代理状态快照（snapshot），无法核对确认期间注册表是否被改动，"
                             "已取消，未修改系统代理；请刷新面板后重新确认"}
        with self.lock:
            diag = self.proxy_diagnostic()
            concl = diag.get("conclusion")
            if concl != "unreachable" or diag.get("can_disable") is not True:
                return {"ok": False, "error": self._disable_refuse_reason(diag)}
            cur = self._read_proxy_fields()
            # 1) 诊断之后、读原始字段之前，可能又被别的程序改了
            if not self._proxy_fields_equal(cur, diag.get("snapshot") or diag.get("current")):
                return {"ok": False,
                        "error": "诊断之后系统代理又被改动（当前注册表与诊断结果不一致），已取消，未修改系统代理；"
                                 "请刷新后重新确认"}
            # 2) 用户看到并确认的那份快照必须仍然成立
            if not self._proxy_fields_equal(cur, snapshot):
                return {"ok": False,
                        "error": "系统代理在确认期间被改动（当前注册表与确认弹窗展示的不一致："
                                 f"ProxyEnable={int(cur.get('enable') or 0)} "
                                 f"ProxyServer={str(cur.get('server') or '') or '(空)'} "
                                 f"AutoConfigURL={str(cur.get('autoconfig') or '') or '(空)'})"
                                 "，已取消，未修改系统代理；请刷新后重新确认"}
            # 3) 诊断目标必须就是即将修改的那个目标
            host, port = diag.get("host"), diag.get("port")
            lp = self._parse_local_proxy(cur.get("server"))
            if not lp or (lp[0], lp[1]) != (host, port):
                return {"ok": False,
                        "error": f"诊断目标 {host}:{port} 与当前 ProxyServer 不一致，已取消，未修改系统代理"}
            # 4) 写前再探一次：确认期间端口可能已经恢复监听
            try:
                relistened = bool(self.port_open(port, timeout=0.3))
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": f"写入前端口复检失败（{e}），未修改系统代理"}
            if relistened:
                self._proxy_dead_track = None
                return {"ok": False,
                        "error": f"本机代理 {host}:{port} 在确认期间已恢复监听，已取消，未修改系统代理"}
            orig = {k: cur.get(k) for k in (
                "enable", "server", "autoconfig", "has_enable", "has_server", "has_autoconfig")}
            target = dict(orig)
            target["enable"] = 0
            target["has_enable"] = True
            prev_repair = self.st.get("proxy_repair")
            repair = {"at": _now(), "original": orig, "target": target,
                      "server": orig.get("server") or "", "host": host, "port": port,
                      "state": "pending"}
            self.st["proxy_repair"] = repair
            try:
                self._save_state()
            except Exception as e:  # noqa: BLE001
                self.st["proxy_repair"] = prev_repair
                self.log(f"保存修复前系统代理失败，未修改注册表：{e}")
                return {"ok": False, "error": f"保存原始系统代理失败，未修改系统代理：{e}"}
            try:
                self._restore_orig_proxy(target)
            except Exception as e:  # noqa: BLE001
                cur = self._read_proxy_fields()
                if self._proxy_fields_equal(cur, orig):
                    self.st["proxy_repair"] = prev_repair
                    try:
                        self._save_state()
                    except Exception:
                        pass
                    self.log(f"关闭失效本地代理写入失败（注册表未变）：{e}")
                    return {"ok": False, "error": f"写入系统代理失败：{e}"}
                rb_ok, rb_msg = self._try_restore_proxy_fields(orig)
                if rb_ok:
                    self.st["proxy_repair"] = prev_repair
                    try:
                        self._save_state()
                    except Exception:
                        pass
                    self.log(f"关闭失效本地代理写入失败，已回滚原值：{e}")
                    return {"ok": False, "error": f"写入系统代理失败：{e}；已回滚为原值"}
                repair["state"] = "write_failed_rollback_failed"
                repair["error"] = str(e)
                try:
                    self._save_state()
                except Exception:
                    pass
                self.log(f"关闭失效本地代理写入失败且回滚失败：{e}；{rb_msg}")
                return {"ok": False,
                        "error": f"写入系统代理失败：{e}；回滚也失败：{rb_msg}。修复前原值已保存，可点「恢复修改前的系统代理」重试",
                        "repair": repair}
            cur = self._read_proxy_fields()
            if not self._proxy_fields_equal(cur, target):
                rb_ok, rb_msg = self._try_restore_proxy_fields(orig)
                if rb_ok:
                    self.st["proxy_repair"] = prev_repair
                    try:
                        self._save_state()
                    except Exception:
                        pass
                    self.log("关闭失效本地代理后回读不一致，已回滚为原值")
                    return {"ok": False, "error": "写入后回读不一致（可能被外部程序改动），已回滚为原值"}
                repair["state"] = "readback_mismatch_rollback_failed"
                repair["current"] = {k: cur.get(k) for k in ("enable", "server", "autoconfig")}
                try:
                    self._save_state()
                except Exception:
                    pass
                self.log(f"关闭失效本地代理后回读不一致且回滚失败：{rb_msg}")
                return {"ok": False,
                        "error": f"写入后回读不一致且回滚失败：{rb_msg}。修复前原值已保存，可点「恢复修改前的系统代理」重试",
                        "repair": repair}
            repair["state"] = "applied"
            repair["applied"] = {k: cur.get(k) for k in (
                "enable", "server", "autoconfig", "has_enable", "has_server", "has_autoconfig")}
            self.st["proxy_repair"] = repair
            warning = ""
            try:
                self._save_state()
            except Exception as e:  # noqa: BLE001
                warning = f"系统代理已关闭，但修复记录写盘失败：{e}"
                self.log(warning)
            self._proxy_dead_track = None
            self.log(f"已按用户确认关闭失效本地代理 {host}:{port}（ProxyServer 原值保留并已记录，可恢复）")
            out = {"ok": True, "disabled": True, "server": orig.get("server") or "",
                   "host": host, "port": port, "original": orig, "repair": repair,
                   "message": f"已将 ProxyEnable 置 0，保留 ProxyServer={orig.get('server') or '(空)'}；可随时恢复原值"}
            if warning:
                out["warning"] = warning
            return out

    @_locked
    def restore_repaired_proxy(self):
        """恢复「关闭失效本地代理」前的原始系统代理（逐字段精确还原）。"""
        with self.lock:
            rec = self.st.get("proxy_repair")
            if not isinstance(rec, dict) or not isinstance(rec.get("original"), dict):
                return {"ok": True, "restored": False, "detail": "没有保存的修复前系统代理记录"}
            orig = dict(rec.get("original") or {})
            try:
                self._restore_orig_proxy(orig)
            except Exception as e:  # noqa: BLE001
                self.log(f"恢复修改前的系统代理失败：{e}")
                return {"ok": False, "error": f"恢复系统代理失败：{e}", "repair": rec}
            cur = self._read_proxy_fields()
            if not self._proxy_fields_equal(cur, orig):
                self.log("恢复修改前的系统代理后回读不一致")
                return {"ok": False, "error": "恢复后回读与原始值不一致，请核对系统代理设置",
                        "expected": orig, "current": cur, "repair": rec}
            self.st["proxy_repair"] = None
            warning = ""
            try:
                self._save_state()
            except Exception as e:  # noqa: BLE001
                warning = f"注册表已恢复，但状态文件保存失败：{e}"
                self.log(warning)
            self._proxy_dead_track = None
            self.log("已恢复修改前的系统代理：" +
                     f"ProxyEnable={orig.get('enable', 0)} " +
                     f"ProxyServer={orig.get('server') or '(空)'} " +
                     f"AutoConfigURL={orig.get('autoconfig') or '(空)'}")
            out = {"ok": True, "restored": True,
                   "restored_values": {"enable": orig.get("enable", 0),
                                       "server": orig.get("server", "") or "",
                                       "autoconfig": orig.get("autoconfig", "") or ""}}
            if warning:
                out["warning"] = warning
            return out

    def _repair_system_proxy_after_revive(self, port):
        """自愈起回内核后，若HKCU已不再指向本项目统一端口（例如中途被别的工具改过），重新挂上。

        重挂之前先记住proxy_original：system_proxy_set() 会把「当前值」写成origin，
        若此时HKCU已经被改乱，origin就会被污染，之后restore会还原成错的值。
        """
        try:
            en, sv, ac = self._read_proxy()
        except Exception:
            return
        if int(en or 0) == 1 and str(sv or "") == f"{SYSTEM_PROXY_HOST}:{port}" and not ac:
            return
        keep = self.st.get("proxy_original")
        try:
            self.system_proxy_set(port)
        finally:
            if keep:
                self.st["proxy_original"] = keep
                self._save_state()
        self.log("系统代理没有指向本项目统一端口，已重新挂上（proxy_original保持原记录）")

    def _system_proxy_addr(self, port=None):
        """本项目写进 HKCU 的 ProxyServer 值（固定端口，不是 PAC）。"""
        p = int(port or (self.config.get("proxy") or {}).get("unified_port") or 17890)
        return f"{SYSTEM_PROXY_HOST}:{p}"

    # ---------------------------------------------------------------- 启停

    def _close_kernel_log(self):
        """关闭当前内核日志句柄；只在确认没有内核仍写它（退出/停止成功）时调用。"""
        h = getattr(self, "_log_handle", None)
        if h is not None:
            try:
                h.close()
            except Exception:
                pass
            self._log_handle = None

    def _kernel_identity(self, st=None):
        """读取内核记录并按 EXE + 创建时间核对真实进程身份。

        - 完整匹配 -> running/alive=True
        - 原进程已退出 -> exited
        - PID 被其他进程/同 EXE 新实例复用 -> exited + identity_mismatch=True（不杀新进程）
        - 状态未知或历史记录缺 EXE/创建时间 -> unknown（fail-closed，保留现场请人工核对）
        """
        rec = self.st if not isinstance(st, dict) else st
        pid = rec.get("kernel_pid")
        if not pid:
            return {"pid": None, "status": STATUS_EXITED, "alive": False,
                    "matches": True, "identity": "exited", "detail": "", "error": "",
                    "info": None, "identity_mismatch": False}
        info = proc_identity(pid)
        res = verify_identity(info, rec.get("kernel_exe"), rec.get("kernel_created"))
        out = dict(res)
        out["pid"] = pid
        out["info"] = info
        out["identity_mismatch"] = res.get("status") == STATUS_IDENTITY_MISMATCH
        if res.get("status") == STATUS_IDENTITY_MISMATCH:
            out.update(status=STATUS_EXITED, alive=False, matches=False,
                       error=res.get("detail") or res.get("error") or "进程身份不匹配")
        elif res.get("status") == STATUS_UNVERIFIED:
            out.update(status=STATUS_UNKNOWN, alive=False,
                       error=res.get("detail") or res.get("error") or "无法确认进程身份")
        return out

    def _kernel_alive(self, st=None):
        return bool(self._kernel_identity(st).get("alive"))

    def _browser_identity(self, b):
        b = b if isinstance(b, dict) else {}
        pid = b.get("pid")
        if not pid:
            return {"pid": None, "status": STATUS_EXITED, "alive": False,
                    "matches": True, "identity": "exited", "detail": "", "error": "",
                    "info": None, "identity_mismatch": False}
        info = proc_identity(pid)
        res = verify_identity(info, b.get("exe"), b.get("created"))
        out = dict(res)
        out["pid"] = pid
        out["info"] = info
        out["identity_mismatch"] = res.get("status") == STATUS_IDENTITY_MISMATCH
        if res.get("status") == STATUS_IDENTITY_MISMATCH:
            out.update(status=STATUS_EXITED, alive=False, matches=False,
                       error=res.get("detail") or res.get("error") or "进程身份不匹配")
        elif res.get("status") == STATUS_UNVERIFIED:
            out.update(status=STATUS_UNKNOWN, alive=False,
                       error=res.get("detail") or res.get("error") or "无法确认进程身份")
        return out

    def _browser_alive(self, b):
        return bool(self._browser_identity(b).get("alive"))

    def _tun_engine_alive(self):
        if self.tun is None:
            return False
        st = getattr(self.tun, "st", None) or {}
        pid = st.get("pid")
        if not pid:
            return False
        info = proc_identity(pid)
        res = verify_identity(info, st.get("engine_exe"), st.get("pid_created"))
        return bool(res.get("alive"))

    def _terminate_owned_process(self, pid, expect_exe, label, expect_created=None):
        """只终止确实是本面板拉起的进程，返回结构化结果。

        status ∈ terminated / already_exited / identity_mismatch / unverified /
                 unknown / still_running / failed。
        规则：先查 PID 状态；unknown 不当作已退出也不终止；running 时必须同时核对
        映像路径与创建时间（旧状态缺创建时间视为无法确认，不凭 EXE 路径就杀）；
        真正终止前紧贴着再做一次身份复核；生产路径使用同一个已核验进程句柄钉住
        PID（避免查询与 taskkill 之间 PID 被复用），并在句柄上保留 TerminateProcess
        兜底；taskkill 后重新查询，只有确认原进程退出才算成功。
        """
        if not pid:
            return {"ok": True, "status": "already_exited", "pid": None, "exe": "",
                    "rc": None, "detail": "无进程记录"}

        def check(info, phase):
            stat = (info or {}).get("status") or STATUS_UNKNOWN
            exe = (info or {}).get("exe")
            if stat == STATUS_EXITED:
                return {"ok": True, "status": "already_exited", "pid": pid,
                        "exe": exe or "", "rc": None, "detail": "进程已退出"}
            if stat == STATUS_UNKNOWN:
                detail = "无法确认进程状态：" + ((info or {}).get("error") or "查询失败")
                self.log(f"无法确认 {label} pid={pid} 状态（{phase}），不终止："
                         f"{(info or {}).get('error') or '查询失败'}")
                return {"ok": False, "status": "unknown", "pid": pid, "exe": exe or "",
                        "rc": None, "detail": detail}
            if not expect_exe:
                self.log(f"拒绝回收 {label}：pid={pid} 没有记录启动映像，无法确认身份，不杀")
                return {"ok": False, "status": "unverified", "pid": pid, "exe": exe or "",
                        "rc": None, "detail": "没有记录进程映像，无法确认身份"}
            if not exe:
                detail = "读不到进程映像" + (f"：{(info or {}).get('exe_error')}"
                                         if (info or {}).get("exe_error") else "")
                self.log(f"拒绝回收 {label}：pid={pid} {detail}，不能仅凭记录路径杀进程")
                return {"ok": False, "status": "unverified", "pid": pid, "exe": "",
                        "rc": None, "detail": detail}
            if not same_path(exe, expect_exe):
                self.log(f"拒绝回收 {label}：PID {pid} 的exe与启动记录不一致（实际 {exe}），不杀")
                return {"ok": False, "status": "identity_mismatch", "pid": pid, "exe": exe,
                        "rc": None,
                        "detail": f"PID {pid} 已属于其他程序（实际 {exe}）"}
            cur_created = (info or {}).get("created")
            if expect_created is None:
                detail = "启动记录缺少进程创建时间（旧状态或字段缺失），无法验证身份，保留记录请人工处理"
                self.log(f"拒绝回收 {label}：pid={pid} {detail}")
                return {"ok": False, "status": "unverified", "pid": pid, "exe": exe,
                        "rc": None, "detail": detail}
            if cur_created is None:
                detail = "读不到进程创建时间" + (f"：{(info or {}).get('created_error')}"
                                         if (info or {}).get("created_error") else "")
                self.log(f"拒绝回收 {label}：pid={pid} {detail}，无法确认身份")
                return {"ok": False, "status": "unverified", "pid": pid, "exe": exe,
                        "rc": None, "detail": detail}
            if int(cur_created) != int(expect_created):
                self.log(f"拒绝回收 {label}：PID {pid} 创建时间与启动记录不符（可能被同 EXE 另一进程复用），不杀")
                return {"ok": False, "status": "identity_mismatch", "pid": pid, "exe": exe,
                        "rc": None,
                        "detail": f"PID {pid} 的创建时间与启动记录不符（PID 已被复用）"}
            return None

        info = proc_identity(pid)
        bad = check(info, "初次查询")
        if bad:
            return bad
        # 关键终止前紧贴着再次核验身份：第一次查询通过后 PID 仍可能在窗口内被复用。
        info2 = proc_identity(pid)
        bad2 = check(info2, "终止前复核")
        if bad2:
            if bad2.get("status") != "already_exited":
                self.log(f"终止前身份复核未通过，放弃终止 {label} pid={pid}："
                         f"{bad2.get('status')} {bad2.get('detail')}")
            return bad2

        pinned = None
        if _identity_seam_is_real():
            try:
                pinned, pres = open_verified_process(pid, expect_exe, expect_created)
            except Exception as e:  # noqa: BLE001
                msg = f"打开已核验进程句柄失败：{type(e).__name__}: {e}"
                self.log(f"拒绝终止 {label} pid={pid}：{msg}")
                return {"ok": False, "status": "unknown", "pid": pid, "exe": expect_exe,
                        "rc": None, "detail": msg}
            if pinned is None:
                pst = (pres or {}).get("status") or STATUS_UNKNOWN
                detail = ((pres or {}).get("detail") or (pres or {}).get("error")
                          or "进程句柄身份核验失败")
                if pst == STATUS_EXITED:
                    return {"ok": True, "status": "already_exited", "pid": pid,
                            "exe": expect_exe, "rc": None, "detail": "进程已退出"}
                if pst == STATUS_IDENTITY_MISMATCH:
                    return {"ok": False, "status": "identity_mismatch", "pid": pid,
                            "exe": expect_exe, "rc": None, "detail": detail}
                if pst == STATUS_UNVERIFIED:
                    return {"ok": False, "status": "unverified", "pid": pid,
                            "exe": expect_exe, "rc": None, "detail": detail}
                return {"ok": False, "status": "unknown", "pid": pid, "exe": expect_exe,
                        "rc": None, "detail": detail}
            self.log(f"终止前身份核验通过并已钉住进程句柄：{label} pid={pid}（EXE+创建时间匹配）")
        else:
            self.log(f"终止前身份核验通过：{label} pid={pid}（EXE+创建时间匹配）")

        rc, err = None, ""
        try:
            try:
                r = subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                                   capture_output=True, timeout=15,
                                   creationflags=hidden_flags())
                rc = r.returncode
                err = ((r.stderr or b"") + (r.stdout or b"")).decode(
                    "gbk", errors="replace").strip()[:200]
            except Exception as e:  # noqa: BLE001
                err = f"{type(e).__name__}: {e}"
            for _ in range(12):
                info2 = proc_identity(pid)
                st2 = info2.get("status") or STATUS_UNKNOWN
                if st2 == STATUS_EXITED:
                    self.log(f"已停止 {label} pid={pid}")
                    return {"ok": True, "status": "terminated", "pid": pid,
                            "exe": expect_exe, "rc": rc, "detail": ""}
                if st2 == STATUS_UNKNOWN:
                    detail = "taskkill 后无法确认进程状态：" + (info2.get("error") or "查询失败")
                    self.log(f"停止 {label} 后无法确认结果：pid={pid} "
                             f"{info2.get('error') or '查询失败'}")
                    return {"ok": False, "status": "unknown", "pid": pid,
                            "exe": expect_exe, "rc": rc, "detail": detail}
                exe2, created2 = info2.get("exe"), info2.get("created")
                if exe2 and not same_path(exe2, expect_exe):
                    self.log(f"已停止 {label} pid={pid}（PID 已被其他映像复用）")
                    return {"ok": True, "status": "terminated", "pid": pid,
                            "exe": expect_exe, "rc": rc, "detail": "PID 已被复用"}
                if created2 is not None and int(created2) != int(expect_created):
                    self.log(f"已停止 {label} pid={pid}（PID 已被新的进程复用）")
                    return {"ok": True, "status": "terminated", "pid": pid,
                            "exe": expect_exe, "rc": rc, "detail": "PID 已被复用"}
                time.sleep(0.2)
            # taskkill 未确认退出但已核验句柄仍在：只终止该句柄指向的原进程对象（不按 PID 重新定位）。
            if pinned is not None:
                ok_t, err_t = pinned.terminate()
                self.log(f"taskkill 未确认终止 {label} pid={pid}（rc={rc}），"
                         f"尝试用已核验句柄 TerminateProcess：ok={ok_t}"
                         + (f" err={err_t}" if err_t else ""))
                if ok_t:
                    for _ in range(25):
                        info3 = proc_identity(pid)
                        st3 = info3.get("status") or STATUS_UNKNOWN
                        if st3 == STATUS_EXITED:
                            self.log(f"已通过已核验句柄停止 {label} pid={pid}")
                            return {"ok": True, "status": "terminated", "pid": pid,
                                    "exe": expect_exe, "rc": rc,
                                    "detail": "taskkill 未生效，已用句柄终止"}
                        if st3 == STATUS_UNKNOWN:
                            break
                        e3, c3 = info3.get("exe"), info3.get("created")
                        if (e3 and not same_path(e3, expect_exe)) or \
                                (c3 is not None and int(c3) != int(expect_created)):
                            return {"ok": True, "status": "terminated", "pid": pid,
                                    "exe": expect_exe, "rc": rc,
                                    "detail": "taskkill 未生效，已用句柄终止（PID 已被复用）"}
                        time.sleep(0.2)
                    err = err_t or "TerminateProcess 后仍未确认退出"
            if rc is None:
                detail = f"taskkill 执行失败：{err}"
            elif rc != 0:
                detail = f"taskkill 返回码 {rc}" + (f"：{err}" if err else "")
            else:
                detail = f"taskkill 返回 {rc} 但进程仍在运行"
            self.log(f"停止 {label} 失败：{detail}")
            return {"ok": False,
                    "status": "failed" if rc != 0 else "still_running",
                    "pid": pid, "exe": expect_exe, "rc": rc, "detail": detail}
        finally:
            if pinned is not None:
                pinned.close()

    def _kill_owned(self, pid_key, exe_key, label, created_key=None):
        """终止 state 中记录的自有进程；成功才清掉 PID/EXE/创建时间，失败保留记录并如实返回。"""
        pid = self.st.get(pid_key)
        if created_key is None:
            created_key = "kernel_created" if pid_key == "kernel_pid" else pid_key.replace("_pid", "_created")
        res = self._terminate_owned_process(pid, self.st.get(exe_key), label,
                                            self.st.get(created_key))
        if res.get("status") in ("terminated", "already_exited"):
            if pid_key == "kernel_pid":
                self._close_kernel_log()
            self.st[pid_key] = None
            self.st[exe_key] = ""
            if created_key in self.st or pid_key == "kernel_pid":
                self.st[created_key] = None
            self._save_state()
            return res
        return res

    def _kill_owned_pid(self, pid, label, expect_exe=None, expect_created=None):
        """只杀确实是本面板拉起的进程：核对映像+创建时间，杀完回读，返回结构化结果。"""
        return self._terminate_owned_process(pid, expect_exe, label, expect_created)

    def _tun_running(self):
        return (self.tun is not None
                and self.tun.st.get("state") in ("running", "starting", "stopping"))

    def _reconcile_browsers(self, active, objs, warnings):
        """TUN模式下的代理对象对齐：保留已在跑的，回收不活跃的，但不新增拉起。

        为什么TUN下不自动拉起浏览器：TUN接管的是系统全部流量，再额外用
        --proxy-server + --proxy-bypass-list 拉起浏览器反而是第二道壳；用户手动开的
        浏览器、以及已由面板拉起并匹配着的实例保持原样即可。
        """
        keep = []
        for b in (self.st.get("browser_pids") or []):
            bres = self._browser_identity(b)
            bstat = bres.get("status") or STATUS_UNKNOWN
            if b.get("obj_id") in active and bstat == STATUS_RUNNING:
                keep.append(b)
            elif bstat == STATUS_UNKNOWN:
                keep.append(b)
                warnings.append(f"浏览器对象「{b.get('name') or b.get('obj_id')}」进程状态/身份无法确认"
                                f"（{bres.get('error') or '查询失败'}），保留记录不终止")
            elif bres.get("identity_mismatch"):
                self.log(f"浏览器对象「{b.get('name') or b.get('obj_id')}」记录 PID={b.get('pid')} "
                         f"已被其他进程复用（{bres.get('error')}），移除旧记录，不杀新进程")
            else:
                res = self._kill_owned_pid(b.get("pid"), b.get("name") or "浏览器", b.get("exe"),
                                           expect_created=b.get("created"))
                if not res.get("ok") and res.get("status") in ("still_running", "failed", "unverified", "unknown"):
                    keep.append(b)
                    warnings.append(f"浏览器对象「{b.get('name') or b.get('obj_id')}」未能终止："
                                    f"{res.get('detail') or res.get('status')}")
        return keep

    def _apply_scope(self, port, protocol):
        """按proxy.active_objects把统一端口挂到「被代理对象」上（多对象）。

        start() 与set_active_objects() 共用：幂等reconcile —— 已经运行的浏览器进程保留，
        缺少的按对象配置拉起，多出来的回收；系统全局HKCU单独按是否包含 "system" 处理。
        返回 (proxy_server, warning)。
        """
        px = self.config["proxy"]
        active = list(px.get("active_objects") or [])
        objs = {o.get("id"): o for o in (px.get("objects") or [])}
        proxy_server = self._default_proxy_server(port, protocol)
        warnings = []
        # TUN接管模式：HKCU必须保持用户原值。若被本项目的固定端口代理占着，
        # 浏览器会先按系统代理走一遍、再被TUN抓走，等于两道分流叠在一起。
        if self._tun_running():
            if self.st.get("system_proxy_modified"):
                rp = self.restore_proxy()
                if rp.get("ok"):
                    self.log("TUN正在接管：已把系统代理还原为用户原值")
                else:
                    warnings.append("TUN正在接管，但还原系统代理失败：" + str(rp.get("error")))
            warnings.append("TUN模式生效中：系统代理保持原值，未写入HKCU")
            proxy_server = self._default_proxy_server(port, protocol)
            self.st["browser_pids"] = self._reconcile_browsers(active, objs, warnings)
            self._save_state()
            return proxy_server, "；".join(warnings)
        if "tun" in active:
            # TUN卡被选中但引擎没在跑（多半是缺管理员或wintun.dll）：
            # 不动HKCU——已有设置保持原样，不替用户做决定，也不假装生效。
            warnings.append("TUN卡已选中但引擎未运行：点卡片启用（需管理员与wintun.dll）；当前未改动系统代理")
            self.st["browser_pids"] = self._reconcile_browsers(active, objs, warnings)
            self._save_state()
            return proxy_server, "；".join(warnings)
        # 1) 系统全局HKCU：面板已不再提供该目标（全局接管改用TUN），这里只剩「不在active就还原」的兜底
        if "system" in active:
            if str(protocol).lower() in ("socks5", "socks"):
                warnings.append("当前内核只提供SOCKS5，系统全局HKCU走HTTP；未修改系统代理")
            elif not self.st.get("system_proxy_modified"):
                try:
                    self.system_proxy_set(port)
                except Exception as e:
                    warnings.append(f"系统代理设置失败：{e}")
        elif self.st.get("system_proxy_modified"):
            rp = self.restore_proxy()
            if not rp.get("ok"):
                warnings.append("还原系统代理失败：" + str(rp.get("error")))
        # 2) 浏览器对象：回收不再激活的，拉起新增的，保留已在跑的
        existing = self.st.get("browser_pids") or []
        keep = []
        for b in existing:
            bres = self._browser_identity(b)
            bstat = bres.get("status") or STATUS_UNKNOWN
            if b.get("obj_id") in active and bstat == STATUS_RUNNING:
                keep.append(b)
            elif bstat == STATUS_UNKNOWN:
                keep.append(b)
                warnings.append(f"浏览器对象「{b.get('name') or b.get('obj_id')}」进程状态/身份无法确认"
                                f"（{bres.get('error') or '查询失败'}），保留记录不终止")
            elif bres.get("identity_mismatch"):
                self.log(f"浏览器对象「{b.get('name') or b.get('obj_id')}」记录 PID={b.get('pid')} "
                         f"已被其他进程复用（{bres.get('error')}），移除旧记录，不杀新进程")
            else:
                res = self._kill_owned_pid(b.get("pid"), b.get("name") or "浏览器", b.get("exe"),
                                           expect_created=b.get("created"))
                if not res.get("ok") and res.get("status") in ("still_running", "failed", "unverified", "unknown"):
                    keep.append(b)
                    warnings.append(f"浏览器对象「{b.get('name') or b.get('obj_id')}」未能终止："
                                    f"{res.get('detail') or res.get('status')}")
        for oid in active:
            if oid in ("system", "none"):
                continue
            o = objs.get(oid)
            if not o:
                continue
            if any(b.get("obj_id") == oid for b in keep):
                continue  # 已在跑
            bp = str(o.get("path") or "").strip().strip('"')
            if not bp or not Path(bp).is_file():
                warnings.append(f"对象「{o.get('name', oid)}」的浏览器exe不存在，跳过")
                continue
            # profile-first：每个对象有自己固定的profile目录，启动即带 --user-data-dir，
            # 代理经 --proxy-server写入该profile会话，与其他对象互不干扰。
            profile = str(o.get("profile") or "").strip()
            if not profile:
                profile = str(RUNTIME / "browser-profiles" / _safe(oid))
            try:
                Path(profile).mkdir(parents=True, exist_ok=True)
            except Exception as e:
                warnings.append(f"对象「{o.get('name', oid)}」profile创建失败：{e}")
                continue
            obj_ps = str(o.get("proxy_server") or "").strip()
            # 真身profile守卫：profile指向runtime之外的目录（如日常浏览器User Data）
            # 且同名exe已有非本面板进程在跑时，新实例的参数会被旧实例接管而忽略，
            # 表现为「代理已开但浏览器没走代理」。此时不硬拉，提示先退出日常浏览器。
            if not str(Path(profile).resolve()).startswith(str(RUNTIME.resolve())) \
                    and self._exe_running_unowned(bp, keep):
                warnings.append(f"对象「{o.get('name', oid)}」的profile正被在跑的日常浏览器占用；"
                                f"请先完全退出该浏览器再点卡片，否则代理参数会被忽略")
                continue
            # 默认对象走统一端口（国内直连靠 --proxy-bypass-list，等价于原 PAC 的 domestic 表）；
            # 对象显式设了 proxy_server 就直连那个代理。
            if obj_ps:
                bargs = [bp, f"--user-data-dir={profile}", f"--proxy-server={obj_ps}",
                         "--no-first-run", "--no-default-browser-check"]
            else:
                bargs = [bp, f"--user-data-dir={profile}",
                         f"--proxy-server={self._default_proxy_server(port, protocol)}",
                         f"--proxy-bypass-list={self._browser_bypass_list()}",
                         "--no-first-run", "--no-default-browser-check"]
            extra = str(o.get("extra_args") or "").strip()
            if extra:
                bargs += shlex.split(extra, posix=False)
            bargs.append(str(o.get("home_url") or "about:blank").strip() or "about:blank")
            try:
                proc = subprocess.Popen(bargs,
                                        creationflags=hidden_flags(CREATE_NEW_PROCESS_GROUP))
                binfo = proc_identity(proc.pid)
                bcreated = (binfo.get("created")
                            if (binfo.get("status") or "") == STATUS_RUNNING else None)
                keep.append({"pid": proc.pid, "obj_id": oid, "name": o.get("name", oid),
                             "exe": bp, "profile": profile, "created": bcreated,
                             "proxy": obj_ps or self._default_proxy_server(port, protocol)})
                self.log(f"已为对象「{o.get('name', oid)}」拉起浏览器pid={proc.pid} profile={profile}")
            except Exception as e:
                warnings.append(f"对象「{o.get('name', oid)}」启动失败：{e}")
        self.st["browser_pids"] = keep
        self._save_state()
        return proxy_server, "；".join(warnings)

    def _exe_running_unowned(self, exe, keep):
        """同名exe是否有「非本面板拉起」的存活进程（tasklist + proc_info交叉确认）。"""
        name = Path(exe).name
        try:
            out = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH", "/FI", f"IMAGENAME eq {name}"],
                capture_output=True, text=True, timeout=8,
                creationflags=hidden_flags()).stdout
        except Exception:
            return False
        owned = {b.get("pid") for b in keep}
        for line in out.splitlines():
            m = re.match(r'"([^"]*)","(\d+)"', line.strip())
            if not m:
                continue
            pid = int(m.group(2))
            if pid in owned:
                continue
            info = proc_identity(pid)
            st = info.get("status") or STATUS_UNKNOWN
            if st == STATUS_RUNNING and same_path(info.get("exe"), exe):
                return True
            if st == STATUS_UNKNOWN and m.group(1).lower() == name.lower():
                return True
        return False

    def start(self, preset_id, apply_scope=True, allow_internal=False):
        """启动内核。apply_scope=False为agent-control桥接模式：只起内核，不动系统代理，
        不改系统代理、不拉起/回收浏览器对象、不改active_objects。

        allow_internal=True 只给TUN出口用：允许启动「端口由程序内部决定」的内核
        （psiphon这类），此时不生成端口副本、不检查统一端口，出口靠启动后的本地入站识别。
        """
        with self.lock:
            preset = self._preset(preset_id)
            if not preset:
                return {"ok": False, "error": f"找不到内核预设 {preset_id}"}
            exe = resolve_path(preset.get("exe"))
            if not exe or not Path(exe).is_file():
                return {"ok": False, "error": "内核exe路径未填或文件不存在；默认预设应位于kernels\\ 内，请在面板核对路径"}
            port = int(preset.get("port") or self.config["proxy"]["unified_port"])
            protocol = (preset.get("protocol") or "mixed").lower()
            internal = protocol == "internal"
            if internal and not allow_internal:
                return {"ok": False, "error": "该内核没有外部配置文件，监听端口由程序内部决定，无法纳入统一端口；"
                                              "若要拿它当TUN出口，请在TUN卡片上启用（会尝试自动识别其本地入站）"}
            kpid_old = self.st.get("kernel_pid")
            if kpid_old:
                old_id = self._kernel_identity()
                ostat = old_id.get("status") or STATUS_UNKNOWN
                if ostat == STATUS_RUNNING:
                    return {"ok": False, "error": "已有内核在运行，请先停止或切换"}
                if ostat == STATUS_UNKNOWN:
                    return {"ok": False,
                            "error": f"已有内核记录 pid={kpid_old} 状态无法确认"
                                     f"（{old_id.get('error') or '查询失败'}），不能确认已退出，"
                                     f"拒绝启动新内核；请人工确认该进程"}
                if old_id.get("identity_mismatch"):
                    self.log(f"旧内核记录 pid={kpid_old} 已被其他进程复用（{old_id.get('error')}），按已退出处理，不杀新进程")
            if not internal and self.port_open(port):
                owner = self.port_owner(port)
                return {"ok": False, "error": f"端口 {port} 已被占用（pid={owner['pid']}, exe={owner['exe']}）；按约定拒绝启动、不自动杀进程"}
            if internal:
                # 没有配置文件可改，端口由它自己决定；不生成端口副本
                run_copy, changes, warning = "", [], ""
            else:
                run_copy, changes, warning = self._make_port_copy(preset, port)
                if run_copy is None:
                    return {"ok": False, "error": warning}
            template = preset.get("args_template") or "-c {config}"
            work_dir = resolve_path(preset.get("work_dir")) or str(Path(exe).parent)
            cmd_text = template.format(port=port, config=str(run_copy or ""), dir=work_dir)
            args = [p.strip('"').strip("'") for p in shlex.split(cmd_text, posix=False)]
            # mieru这类内核要先apply config再start，两步拆分由预设声明。
            for pre in preset.get("prepare_commands") or []:
                pre_text = str(pre).format(port=port, config=str(run_copy), dir=work_dir, exe=exe)
                pre_args = [p.strip('"').strip("'") for p in shlex.split(pre_text, posix=False)]
                try:
                    done = subprocess.run(pre_args, cwd=work_dir, capture_output=True,
                                          timeout=20, creationflags=hidden_flags())
                except Exception as e:
                    return {"ok": False, "error": f"预置命令执行失败：{e}"}
                if done.returncode != 0:
                    return {"ok": False, "error": f"预置命令返回码 {done.returncode}，内核未启动"}
                self.log(f"预置命令已执行preset={preset_id}")
            kcreated = None
            kactual = None
            kident_err = ""
            log_handle = None
            try:
                if getattr(self, "_log_handle", None):
                    try:
                        self._log_handle.close()
                    except Exception:
                        pass
                    self._log_handle = None
                _rotate_log(KERNEL_LOG, 20 * 1024 * 1024)
                log_handle = open(KERNEL_LOG, "ab")
                self._log_handle = log_handle
                proc = subprocess.Popen(
                    [exe] + args, cwd=work_dir,
                    stdout=log_handle, stderr=subprocess.STDOUT,
                    creationflags=hidden_flags(CREATE_NEW_PROCESS_GROUP),
                )
            except Exception as e:
                if log_handle is not None:
                    try:
                        log_handle.close()
                    except Exception:
                        pass
                    if getattr(self, "_log_handle", None) is log_handle:
                        self._log_handle = None
                return {"ok": False, "error": f"启动内核失败：{e}"}
            try:
                _job_assign(proc, "内核", self)
                try:
                    kinfo = proc_identity(proc.pid)
                except Exception as e:  # noqa: BLE001
                    kinfo = {"status": STATUS_UNKNOWN,
                             "error": f"proc_identity 异常：{type(e).__name__}: {e}"}
                kstatus = kinfo.get("status") or STATUS_UNKNOWN
                kactual = kinfo.get("exe")
                kc_raw = kinfo.get("created")
                if kc_raw is not None:
                    try:
                        kcreated = int(kc_raw)
                    except (TypeError, ValueError):
                        kcreated = None
                if kstatus == STATUS_EXITED:
                    self._close_kernel_log()
                    if run_copy:
                        try:
                            p = Path(str(run_copy))
                            if p.parent.resolve() == RUN.resolve() and p.is_file():
                                p.unlink()
                        except Exception:
                            pass
                    self.log(f"内核启动后立即退出：preset={preset_id} pid={proc.pid}")
                    return {"ok": False, "error": "内核启动后立即退出，未记录为运行状态"}
                if kstatus == STATUS_UNKNOWN:
                    kident_err = "无法确认内核进程状态：" + (kinfo.get("error") or "查询失败")
                elif not kactual:
                    kident_err = ("读不到内核进程映像路径"
                                  + (f"：{kinfo.get('exe_error')}" if kinfo.get("exe_error") else ""))
                elif not same_path(kactual, exe):
                    kident_err = f"内核进程映像 {kactual} 与目标 {exe} 不一致"
                elif kcreated is None:
                    kident_err = ("读不到内核进程创建时间"
                                  + (f"：{kinfo.get('created_error')}" if kinfo.get("created_error") else ""))
            except Exception as e:
                return {"ok": False, "error": f"启动内核失败：{e}"}
            # 启停不应抹掉「这份配置是从哪个源站/槽位拉来的」。按预设记录优先，
            # 功能上线前的历史commit用反查补齐，都没有才如实标成本地副本。
            apath = self._active_path(preset)
            try:
                sha = hashlib.sha256(apath.read_bytes()).hexdigest()
            except Exception:
                sha = ""      # internal型没有生效配置文件，如实留空
            by_preset = self.st.get("config_sources") or {}
            src = by_preset.get(preset_id) or self._legacy_source_map().get(preset_id)
            if not src:
                src = "local://active/" + apath.name
            self.st.update({
                "kernel_port": port if not internal else None,
                "kernel_pid": proc.pid,
                "kernel_exe": exe if kident_err else (kactual or exe),
                "kernel_created": kcreated,
                "kernel_cmd": [exe] + args,
                "kernel_preset": preset_id, "run_copy": str(run_copy), "started_at": _now(),
                "protocol": protocol,
                "config_source": src,
                "config_sha256": sha,
                "port_changes": changes, "port_warning": warning,
                "clean_exit": False,
            })
            self._save_state()
            if kident_err:
                msg = (f"内核启动身份校验失败（pid={proc.pid}）：{kident_err}；"
                       f"保留 kernel_pid/目标映像/创建时间/配置副本，不终止身份不完整的进程")
                self.log(msg)
                return {"ok": False, "error": msg, "pid": proc.pid, "state": "degraded",
                        "identity_error": kident_err, "run_copy": str(run_copy)}
            self.log(f"启动内核preset={preset_id} pid={proc.pid} port={port} 端口改写={len(changes)} 处")
            if apply_scope:
                proxy_server, scope_warning = self._apply_scope(port, protocol)
                warnings = "；".join(w for w in (warning, scope_warning) if w)
            else:
                # 桥接模式：分流交给 TUN；这里不碰 HKCU 系统代理，也不碰代理对象选择。
                # 2026-12-14 PAC 下线后不再保活 8767 服务。
                proxy_server = self._default_proxy_server(port, protocol)
                warnings = warning
            if warnings:
                self.log(f"启动提示preset={preset_id}: {warnings}")
            return {"ok": True, "pid": proc.pid, "port": port, "protocol": protocol,
                    "proxy_server": proxy_server,
                    "port_changes": changes, "port_warning": warnings,
                    "config_sha256": self.st["config_sha256"]}

    def stop(self):
        with self.lock:
            self._tun_retry_cancel()
            # 顺序固定：关TUN（先释放接管）-> 还原系统代理 -> 停浏览器对象 -> 停内核 -> 收副本
            # 任何关键步骤失败都不能继续破坏后续依赖，也不能谎报「已停止」。
            tun_note = None
            if self.tun is not None and self.tun.st.get("state") in ("running", "starting", "degraded"):
                try:
                    tun_note = self.tun.stop("随代理停止")
                except Exception as e:  # noqa: BLE001
                    tun_note = {"ok": False, "problems": [f"{type(e).__name__}: {e}"]}
                    self.log(f"停止TUN失败：{e}")
            if tun_note is not None and not tun_note.get("ok"):
                # TUN 没确认关闭：绝不能再关出口内核（那会把流量送进一个没有出口的 TUN）。
                problems = "；".join(tun_note.get("problems") or []) or "未知原因"
                self.log(f"TUN 未确认关闭，已中止后续停止动作（出口内核保持运行）：{problems}")
                self._save_state()
                return {"ok": False, "error": "TUN 未确认关闭：" + problems,
                        "tun": tun_note, "proxy_restored": False, "browsers_stopped": False,
                        "kernel_stopped": False, "objects_cleared": False, "stage": "tun"}
            # 2) 还原系统代理：restore_proxy 自己捕获异常并返回 ok=False，必须检查返回值
            rp = self.restore_proxy()
            if not rp.get("ok"):
                err = rp.get("error") or "未知原因"
                self.log(f"系统代理还原失败，已中止后续停止动作（内核保持运行）：{err}")
                self._save_state()
                return {"ok": False, "error": "系统代理还原失败：" + err, "tun": tun_note,
                        "proxy_restored": False, "browsers_stopped": False,
                        "kernel_stopped": False, "objects_cleared": False, "stage": "proxy"}
            # 3) 浏览器对象：逐个终止，失败的保留记录并中止后续内核关闭
            keep_browsers, browser_fail = [], []
            for b in list(self.st.get("browser_pids") or []):
                res = self._kill_owned_pid(b.get("pid"), b.get("name") or "浏览器", b.get("exe"),
                                           expect_created=b.get("created"))
                if res.get("ok"):
                    continue
                if res.get("status") == "identity_mismatch":
                    # PID 已被其他程序占用：不杀，也不再把它当成本面板的浏览器
                    self.log(f"浏览器对象记录已失效（PID 被其他程序占用）：{res.get('detail')}")
                    continue
                keep_browsers.append(b)
                browser_fail.append(f"{b.get('name') or '浏览器'}(pid={b.get('pid')}): {res.get('detail') or res.get('status')}")
            self.st["browser_pids"] = keep_browsers
            if browser_fail:
                self._save_state()
                msg = "；".join(browser_fail)
                self.log(f"浏览器进程未能终止，已中止后续停止动作（内核保持运行）：{msg}")
                return {"ok": False, "error": "浏览器进程未能终止：" + msg, "tun": tun_note,
                        "proxy_restored": True, "browsers_stopped": False,
                        "kernel_stopped": False, "objects_cleared": False, "stage": "browser"}
            self.st["browser_profile"] = ""
            self.st["browser_proxy"] = ""
            self.st["browser_started_at"] = ""
            # 4) 内核：失败时保留 kernel_pid/kernel_exe 与运行副本，不能谎报已停止
            kres = self._kill_owned("kernel_pid", "kernel_exe", "内核")
            if not kres.get("ok"):
                self._save_state()
                msg = str(kres.get("detail") or kres.get("status") or "未知原因")
                self.log(f"内核进程未能终止，保留运行记录与配置副本：{msg}")
                return {"ok": False, "error": "内核进程未能终止：" + msg, "tun": tun_note,
                        "proxy_restored": True, "browsers_stopped": True,
                        "kernel_stopped": False, "objects_cleared": False, "stage": "kernel",
                        "kill": kres}
            # 5) 只有内核确认退出后才删它用的运行副本
            p = Path(self.st.get("run_copy") or "")
            if p.parent.resolve() == RUN.resolve() and p.is_file():
                try:
                    p.unlink()  # 只删本面板本次生成的副本
                    self.log(f"已清理临时配置副本 {p.name}")
                except Exception as e:  # noqa: BLE001
                    self.log(f"清理临时配置副本失败：{e}")
            self.st["run_copy"] = ""
            self.st["started_at"] = ""
            self.st["port_changes"] = []
            self.st["port_warning"] = ""
            self.st["clean_exit"] = True
            self._save_state()
            self.log("停止完成")
            out = {"ok": True, "tun": tun_note, "proxy_restored": True,
                   "browsers_stopped": True, "kernel_stopped": True}
            return out

    def all_off(self):
        r = self.stop()
        r["all_off"] = True
        return r

    # ---------------------------------------------------------------- agent-control桥接
    # 背景：2026-12-14 PAC 下线后，「17890上有没有内核」就是 Agent 的
    # 「是否代理」开关：有内核=流量可走统一端口，没内核=直连（分流由 TUN 负责）。
    # 桥接只负责这一起一停，刻意不碰HKCU系统代理、不碰面板拉起的浏览器、
    # 不碰proxy.active_objects，避免与go面板互相抢状态。

    def agent_start(self, preset_id=None):
        """按面板里记住的内核偏好起17890，并写下本次桥接的归属标记。"""
        preset = preset_id or self._selected_kernel_id()
        r = self.start(preset, apply_scope=False)
        if r.get("ok"):
            try:
                (RUNTIME / "agent-bridge.json").write_text(json.dumps({
                    "pid": r["pid"], "preset": preset, "port": r["port"],
                    "started_at": _now(), "by": "agent-control",
                }, ensure_ascii=False, indent=2), encoding="utf-8")
            except Exception as e:
                self.log(f"写桥接归属标记失败：{e}")
        return r

    def agent_stop(self, expect_pid=None):
        """只停「本次桥接启动」的那个内核；不是自己起的一律不动。"""
        with self.lock:
            marker = RUNTIME / "agent-bridge.json"
            rec = {}
            try:
                rec = json.loads(marker.read_text(encoding="utf-8"))
            except Exception:
                pass
            want = expect_pid if expect_pid is not None else rec.get("pid")
            cur = self.st.get("kernel_pid")
            kinfo = self._kernel_identity() if cur else {
                "status": STATUS_EXITED, "alive": False, "error": ""}
            curst = kinfo.get("status") or STATUS_UNKNOWN
            if cur and curst == STATUS_UNKNOWN:
                return {"ok": False, "state": "unknown",
                        "error": f"内核进程 pid={cur} 状态/身份无法确认"
                                 f"（{kinfo.get('error') or '查询失败'}），保留记录请人工处理"}
            if not cur or curst == STATUS_EXITED:
                self.st.update({"kernel_pid": None, "kernel_exe": "", "kernel_created": None,
                                "run_copy": "", "started_at": "", "port_changes": [],
                                "port_warning": ""})
                self._save_state()
                try:
                    marker.unlink(missing_ok=True)
                except Exception:
                    pass
                return {"ok": True, "state": "already-gone"}
            if not want:
                return {"ok": True, "state": "not-owned",
                        "detail": "没有本次桥接启动的归属标记，未做任何处理"}
            try:
                want_pid = int(want)
            except (TypeError, ValueError):
                return {"ok": True, "state": "not-owned",
                        "detail": "桥接归属标记的 PID 无效，未做任何处理"}
            if int(cur) != want_pid:
                return {"ok": True, "state": "not-owned",
                        "detail": "当前内核不是本次桥接启动的（可能已被面板接管），未做任何处理"}
            kres = self._kill_owned("kernel_pid", "kernel_exe", "内核（桥接）")
            if not kres.get("ok"):
                self._save_state()
                return {"ok": False, "state": "failed",
                        "error": "内核进程未能终止：" + str(kres.get("detail") or kres.get("status")),
                        "kill": kres}
            p = Path(self.st.get("run_copy") or "")
            if p.parent.resolve() == RUN.resolve() and p.is_file():
                p.unlink()
            self.st.update({"run_copy": "", "started_at": "",
                            "port_changes": [], "port_warning": ""})
            self._save_state()
            try:
                marker.unlink(missing_ok=True)
            except Exception:
                pass
            self.log("桥接停止完成（仅内核；系统代理 / 浏览器对象 / 代理选择均未改动）")
            return {"ok": True, "state": "stopped"}

    def _clear_active_objects(self, reason):
        """把「代理对象」的选择清空成「关闭」。只改选择，保留objects定义。

        面板进程退出（Ctrl+C / 异常恢复）时调用：stop() 已经停内核、还原系统代理、
        关掉面板拉起的浏览器；若不清选择，下次打开面板会把上次选中的对象仍高亮为
        「生效中」，与「其实什么都没在代理」的事实不符。幂等，可重复调用。
        """
        px = self.config.get("proxy") or {}
        if not px.get("active_objects"):
            return
        cfg = json.loads(json.dumps(self.config))
        cfg["proxy"]["active_objects"] = []
        cfg["proxy"]["scope"] = "none"
        try:
            self.save_config(cfg)
            self.log(f"{reason}：代理对象已清空为「关闭」（对象定义保留）")
        except Exception as e:
            self.log(f"清空代理对象失败：{e}")

    def shutdown(self):
        """服务退出时按记录回收、还原系统代理，并把代理对象切回「关闭」。

        幂等：server.py同时注册了atexit和finally，没有这道闸会跑两遍。
        只在这里清选择，不动stop()：stop() 还被切内核、配置提交等内部流程复用，
        那些地方停内核是为了按原范围重建，清掉用户选择会破坏重建。
        """
        if getattr(self, "_shutdown_done", False):
            return
        self._shutdown_done = True
        r = self.stop()
        if not r.get("ok"):
            # 停止没确认成功（例如 TUN 引擎杀不掉）：保留对象选择与内核，别把状态抹成「已关闭」
            self.log("面板退出时停止未完全成功，保留代理对象选择供下次启动接手：" + str(r.get("error"))[:160])
        else:
            self._clear_active_objects("面板服务退出（Ctrl+C）")
        self._close_kernel_log()


    # ---------------------------------------------------------------- 点选切换：被代理对象 / 内核

    def _scan_cached(self):
        """本机浏览器只读扫描结果缓存30秒：state() 每3秒被调用，不该每次遍历磁盘。"""
        now = time.time()
        if now - getattr(self, "_scan_at", 0) < 30 and getattr(self, "_scan_items", None) is not None:
            return self._scan_items
        try:
            self._scan_items = self.browser_scan().get("items", [])
        except Exception:
            self._scan_items = []
        self._scan_at = now
        return self._scan_items

    def _browser_candidates(self):
        """把所有可代理的浏览器列全：go内置候选 + 本机扫描结果，按路径去重。"""
        px = self.config.get("proxy") or {}
        items, seen = [], set()
        for b in px.get("browsers") or []:
            path = str(b.get("path") or "").strip()
            if not path or path.lower() in seen:
                continue
            seen.add(path.lower())
            items.append({
                "id": "browser:" + str(b.get("id") or _safe(Path(path).stem)),
                "label": str(b.get("label") or Path(path).stem),
                "kind": "browser", "path": path,
                "exists": Path(path).is_file(),
                "builtin": bool(b.get("builtin")),
            })
        for x in self._scan_cached():
            path = str(x.get("path") or "").strip()
            if not path or path.lower() in seen:
                continue
            seen.add(path.lower())
            items.append({
                "id": "browser:scan-" + _safe(Path(path).parent.name + "-" + Path(path).stem),
                "label": str(x.get("label") or Path(path).stem),
                "kind": "browser", "path": path, "exists": True, "builtin": False,
            })
        return items
    def targets(self):
        """当前所有可代理对象（含选中态与进程状态），供面板平铺展示、多选切换。

        对象来源：proxy.objects（具名浏览器对象）+ 两个特殊项：仅内核 / TUN全局接管。
        2026-12-14 起「系统全局HKCU」卡已删除：全局接管改由TUN完成（读写HKCU那套只留作还原用途）。
        active_objects是一组id，可同时激活多个浏览器对象，也可把tun放进去表示接管全局。
        """
        px = self.config.get("proxy") or {}
        port = int(px.get("unified_port") or 17890)
        active = set(px.get("active_objects") or [])
        objs = px.get("objects") or []
        kpid = self.st.get("kernel_pid")
        kalive = self._kernel_alive()
        bpids = {b.get("obj_id"): b for b in (self.st.get("browser_pids") or [])}
        tun = self.tun_status()
        kern = tun.get("kernel") or {}
        compat = kern.get("compat") or {}

        items = [
            {"id": "none", "kind": "none", "label": "仅内核（谁都不代理）", "path": "",
             "exists": True, "desc": f"只在127.0.0.1:{port} 提供代理，不改浏览器也不改系统"},
            {"id": "tun", "kind": "tun", "label": "TUN全局接管", "path": "",
             "exists": bool(tun.get("available")),
             "engine": tun.get("engine_version") or "",
             "interface": tun.get("interface") or "",
             "address": tun.get("address") or "",
             "tun_state": tun.get("state") or "off",
             "last_error": tun.get("last_error") or "",
             "adapter_present": bool(tun.get("adapter_present")),
             "elevated": tun.get("elevated"),
             "udp": kern.get("udp"),
             "compat": compat.get("label") or "",
             "desc": (f"系统全部流量经TUN虚拟网卡，按统一规则分流；出口是当前内核"
                      f"（{(kern.get('label') or '未选内核')} · {compat.get('label') or '能力未知'}）")},
        ]
        for o in objs:
            oid = str(o.get("id") or "")
            path = str(o.get("path") or "").strip().strip('"')
            items.append({
                "id": oid, "kind": "browser", "label": str(o.get("name") or oid),
                "path": path, "exists": bool(path) and Path(path).is_file(),
                "profile": str(o.get("profile") or ""), "builtin": False,
                # 编辑弹窗要回填这些字段；缺了它们，改个名字就会把代理串/额外参数清空。
                "proxy_server": str(o.get("proxy_server") or ""),
                "extra_args": str(o.get("extra_args") or ""),
                "home_url": str(o.get("home_url") or "about:blank"),
                "desc": (path and str(Path(path).parent)) or "未配置路径",
            })

        for x in items:
            x["active"] = (x["id"] == "none" and len(active) == 0) or (x["id"] in active)
            if x["kind"] == "browser":
                b = bpids.get(x["id"])
                x["running"] = bool(b and self._browser_alive(b))
                x["pid"] = b.get("pid") if x["running"] else None
                x["profile"] = (b or {}).get("profile") or x.get("profile") or ""
                x["proxy"] = ((b or {}).get("proxy") or "") if x["running"] else ""
                x["fallback"] = False
            elif x["kind"] == "tun":
                # 运行态只看引擎进程事实，不看「选中」；引擎没跑却选中了就由 state 提示
                x["running"] = bool(tun.get("running"))
                x["pid"] = tun.get("pid")
                x["proxy"] = ""
            else:  # none
                x["running"] = kalive
                x["pid"] = None
                x["proxy"] = ""
            x["state"] = "生效中" if x["active"] else ("运行中" if x["running"] else "未启用")

        cur_labels = [x["label"] for x in items if x["active"]]
        current_label = " · ".join(cur_labels) if cur_labels else "仅内核"
        return {"ok": True, "items": items, "active_objects": sorted(active),
                "kernel_running": kalive, "port": port,
                "current_label": current_label}

    def _selected_kernel_id(self):
        """内核页选中的内核（持久偏好，与「正在运行哪个」解耦）。

        优先state.selected_kernel（kernel.select写入）→ 上次启动的预设 → 首个可用内核。
        选择只是偏好：即使该内核当前不可用也如实返回，由起核环节报错。
        """
        sel = self.st.get("selected_kernel") or self.st.get("kernel_preset")
        if sel and self._preset(sel):
            return sel
        for k in self.config.get("kernels", []):
            exe = resolve_path(k.get("exe"))
            if (exe and Path(exe).is_file()
                    and str(k.get("protocol") or "").lower() != "internal"
                    and self._active_info(k).get("exists")):
                return k.get("id", "")
        ks = self.config.get("kernels", [])
        return ks[0].get("id", "") if ks else ""

    def picks(self):
        """一屏所需的全部可点选项：被代理对象 + 内核，均由go自带配置推导。"""
        t = self.targets()
        kpid = self.st.get("kernel_pid")
        kalive = self._kernel_alive()
        cur = self.st.get("kernel_preset") if kalive else ""
        rows = []
        for k in self.config.get("kernels", []):
            exe = resolve_path(k.get("exe"))
            ok = bool(exe) and Path(exe).is_file()
            internal = str(k.get("protocol") or "").lower() == "internal"
            info = self._active_info(k)
            rows.append({
                "id": k.get("id", ""), "label": k.get("label", "") or k.get("id", ""),
                "protocol": k.get("protocol", ""),
                "running": bool(kalive and cur == k.get("id")),
                "exe_ok": ok, "has_config": info.get("exists", False),
                "config_file": info.get("file", "—"), "config_size": info.get("size", 0),
                "usable": ok and not internal and info.get("exists", False),
                "note": ("无外部配置，端口由内核自定" if internal else
                         "exe缺失" if not ok else
                         "缺少生效配置（可一键补齐）" if not info.get("exists") else
                         "go自带配置已就绪"),
            })
        selected = self._selected_kernel_id()
        return {"ok": True, "targets": t["items"], "kernels": rows,
                "active_objects": t["active_objects"],
                "current_target_label": t["current_label"],
                "current_kernel": cur, "selected_kernel": selected,
                "kernel_running": kalive, "port": t["port"]}

    def switch_target(self, target_id):
        """兼容旧调用：单对象切换 = 把active_objects设为 [target_id]（none清空）。"""
        tid = str(target_id or "")
        if tid == "none":
            ids = []
        elif tid in ("system", "tun"):
            ids = ["tun"]      # 旧接口 system 与新的 tun 指向同一档：全局接管
        else:
            objs = {o.get("id") for o in (self.config.get("proxy", {}).get("objects") or [])}
            if tid not in objs:
                return {"ok": False, "error": f"未知的代理目标 {tid}"}
            ids = [tid]
        return self.set_active_objects(ids)

    def set_active_objects(self, ids):
        """多选切换：把active_objects设为给定id集合，内核不重启（差异对齐）。

        整个事务在 self.lock 内完成（服务端串行保证）：保存选择 → 启/停 TUN →
        按需起/切内核 → 应用作用域。返回值同时给出「选择是否保存(saved)」与
        「代理是否真的生效(applied)」：内核启动失败会回滚选择并返回 ok=false；
        选择已保存但部分对象没跑起来时返回 ok=true、applied=false、status=partial，
        绝不把「选择保存成功」谎报成「代理已生效」。
        """
        with self.lock:
            ids = [str(x) for x in (ids or [])]
            px = self.config.get("proxy") or {}
            objs = {o.get("id"): o for o in (px.get("objects") or [])}
            norm = []
            for i in ids:
                if i == "none":
                    norm = []  # 仅内核：清掉其它
                    break
                if i == "system":
                    i = "tun"      # 旧调用兼容：系统全局卡已由TUN取代
                if i == "tun" or i in objs:
                    if i not in norm:
                        norm.append(i)
            prev_active = list(px.get("active_objects") or [])
            prev_scope = px.get("scope", "none")

            def _result(ok, error="", warning="", soft_fail=False, rolled_back=False):
                kpid = self.st.get("kernel_pid")
                kalive = self._kernel_alive()
                actual = list((self.config.get("proxy") or {}).get("active_objects") or [])
                bpids = self.st.get("browser_pids") or []
                alive_objs = {}
                for b in bpids:
                    oid = b.get("obj_id")
                    if oid and self._browser_alive(b):
                        alive_objs[oid] = b.get("pid")
                tun_up = bool(self.tun is not None and self.tun.st.get("state") == "running")
                req_b = [x for x in actual if x not in ("tun", "none", "system")]
                missing_b = [x for x in req_b if x not in alive_objs]
                missing_tun = ("tun" in actual) and not tun_up
                if not actual:
                    applied = True
                else:
                    applied = bool(kalive and not missing_b and not missing_tun)
                if not ok:
                    status = "failed"
                elif not actual:
                    status = "off"
                elif not applied or soft_fail:
                    status = "partial"
                else:
                    status = "applied"
                bits = []
                if not kalive and actual:
                    bits.append("出口内核未运行")
                if missing_tun:
                    bits.append("TUN 未运行")
                if missing_b:
                    all_objs = (self.config.get("proxy") or {}).get("objects") or []
                    labels = {o.get("id"): o.get("name") or o.get("id") for o in all_objs}
                    bits.append("未启动的浏览器对象：" + "、".join(labels.get(x, x) for x in missing_b))
                if warning:
                    bits.append(warning)
                detail = "；".join([x for x in bits if x])
                if status == "applied":
                    names = []
                    all_objs = (self.config.get("proxy") or {}).get("objects") or []
                    for x in actual:
                        if x == "tun":
                            names.append("TUN全局接管")
                        else:
                            hit = next((o for o in all_objs if o.get("id") == x), None)
                            names.append((hit or {}).get("name") or x)
                    status_text = "已生效：" + (" · ".join(names) if names else "无")
                elif status == "partial":
                    status_text = "已记住选择，但代理尚未完全生效" + (("：" + detail) if detail else "")
                elif status == "off":
                    status_text = "代理已关闭（无代理对象）"
                else:
                    status_text = error or detail or "操作失败"
                return {
                    "ok": bool(ok), "saved": bool((not rolled_back) and actual == norm),
                    "applied": bool(applied and status in ("applied", "off")),
                    "status": status, "status_text": status_text,
                    "active_objects": actual, "requested": norm,
                    "kernel_running": bool(kalive), "kernel_pid": kpid if kalive else None,
                    "browser_running": bool(alive_objs),
                    "browser_pids": [{"obj_id": k, "pid": v} for k, v in alive_objs.items()],
                    "tun_running": tun_up, "missing": missing_b + (["tun"] if missing_tun else []),
                    "error": error or "", "warning": detail,
                    "rolled_back": bool(rolled_back),
                }

            # TUN 是「全局接管」这一档：选它就得把引擎真正拉起来，拉不起来就不改选择
            want_tun = "tun" in norm
            tun_running = bool(self.tun is not None and self.tun.st.get("state") == "running")
            tun_started_here = False
            if want_tun and not tun_running:
                tr = self.tun_set_enabled(True)
                if not tr.get("ok"):
                    detail = tr.get("error") or "；".join(
                        [str(x.get("detail")) for x in (tr.get("checks") or []) if not x.get("ok")]) or "未知原因"
                    self.log(f"TUN 未启动，选择未生效：{detail}")
                    kpid = self.st.get("kernel_pid")
                    return {"ok": False, "saved": False, "applied": False, "status": "failed",
                            "error": "TUN启动失败：" + str(detail), "status_text": "TUN启动失败：" + str(detail),
                            "tun": tr, "active_objects": prev_active, "requested": norm,
                            "kernel_running": self._kernel_alive(),
                            "warning": ""}
                tun_started_here = True
            elif not want_tun and tun_running:
                ts = self.tun_stop("取消TUN卡片")
                if not ts.get("ok"):
                    detail = "；".join(ts.get("problems") or []) or str(ts.get("error") or "未知原因")
                    self.log(f"TUN 未确认关闭，本次对象切换已取消：{detail}")
                    kpid = self.st.get("kernel_pid")
                    return {"ok": False, "saved": False, "applied": False, "status": "failed",
                            "error": "TUN未确认关闭，已取消本次切换：" + detail,
                            "status_text": "TUN未确认关闭，已取消本次切换：" + detail,
                            "tun": ts, "active_objects": prev_active, "requested": norm,
                            "kernel_running": self._kernel_alive(),
                            "warning": ""}

            cfg = json.loads(json.dumps(self.config))
            cfg["proxy"]["active_objects"] = norm
            # 兼容旧字段：根据active反推scope
            cfg["proxy"]["scope"] = ("tun" if "tun" in norm
                                     else (norm and "browser") or "none")
            r = self.save_config(cfg)
            if not r.get("ok"):
                rb_note = ""
                if tun_started_here and "tun" not in prev_active:
                    try:
                        sr = self.tun_stop("选择保存失败回滚")
                        rb_note = "；已尝试关闭本次启动的TUN" + ("" if sr.get("ok") else "（未确认关闭）")
                    except Exception as e:  # noqa: BLE001
                        rb_note = f"；关闭本次启动的TUN异常：{e}"
                self.log(f"保存代理对象选择失败：{r.get('error')}")
                kpid = self.st.get("kernel_pid")
                return {"ok": False, "saved": False, "applied": False, "status": "failed",
                        "error": "保存代理对象选择失败：" + str(r.get("error")) + rb_note,
                        "status_text": "保存代理对象选择失败：" + str(r.get("error")) + rb_note,
                        "active_objects": prev_active, "requested": norm,
                        "kernel_running": self._kernel_alive(),
                        "warning": ""}

            kpid = self.st.get("kernel_pid")
            kalive = self._kernel_alive()
            warn = ""
            soft_fail = False
            sel = self._selected_kernel_id()
            hard_fail = ""
            if norm and not kalive:
                if not sel:
                    hard_fail = "没有可用内核预设，无法启动代理"
                else:
                    sr = self.start(sel)
                    if not sr.get("ok"):
                        hard_fail = "内核启动失败：" + (sr.get("error") or "未知原因")
                    else:
                        kalive = True
            elif norm and kalive and sel and self.st.get("kernel_preset") != sel:
                sr = self.switch_kernel(sel)
                if not sr.get("ok"):
                    warn = "切换到选中内核失败：" + (sr.get("error") or "未知原因")
                    soft_fail = True
                else:
                    kalive = True
            if hard_fail:
                rb = {"ok": False, "error": ""}
                try:
                    cfg2 = json.loads(json.dumps(self.config))
                    cfg2["proxy"]["active_objects"] = prev_active
                    cfg2["proxy"]["scope"] = prev_scope
                    rb = self.save_config(cfg2)
                except Exception as e:  # noqa: BLE001
                    rb = {"ok": False, "error": str(e)}
                rb_tun = ""
                if tun_started_here and "tun" not in prev_active:
                    try:
                        ts = self.tun_stop("选择回滚")
                        rb_tun = "；已尝试关闭本次启动的TUN" + (
                            "" if ts.get("ok") else "（但未确认关闭：" + "；".join(ts.get("problems") or []) + "）")
                    except Exception as e:  # noqa: BLE001
                        rb_tun = f"；关闭本次启动的TUN异常：{e}"
                self.log(f"切换代理对象失败并回滚 -> {prev_active}：{hard_fail}")
                err = hard_fail + "；选择已回滚为 " + ("、".join(prev_active) or "无") + rb_tun
                if not rb.get("ok"):
                    err += "（但回滚写盘失败：" + str(rb.get("error")) + "）"
                return _result(False, error=err, warning="", rolled_back=True)
            if kalive:
                protocol = str(self.st.get("protocol") or "mixed")
                _, scope_warn = self._apply_scope(int(self.config["proxy"]["unified_port"]), protocol)
                if scope_warn:
                    warn = (warn + "；" if warn else "") + scope_warn
            self.log(f"切换代理对象 -> {norm}（内核运行={kalive}）")
            return _result(True, warning=warn, soft_fail=soft_fail)

    def object_add(self, obj):
        """新建一个具名代理对象（浏览器 + 独立profile + 自定义名字）。"""
        if not isinstance(obj, dict):
            return {"ok": False, "error": "对象必须是对象"}
        name = str(obj.get("name") or "").strip()
        path = str(obj.get("path") or "").strip().strip('"')
        if not name:
            return {"ok": False, "error": "请填写对象名称（自定义命名）"}
        if not path or not Path(path).is_file():
            return {"ok": False, "error": "浏览器exe路径不存在，请选择一个有效的exe"}
        raw_oid = str(obj.get("id") or "").strip()
        if raw_oid and not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", raw_oid):
            return {"ok": False, "error": "对象ID格式不合法（只允许字母、数字、下划线、点、冒号、短横线，最长64位）"}
        if any(ord(ch) < 32 for ch in name):
            return {"ok": False, "error": "对象名称不能包含控制字符"}
        oid = raw_oid or ("obj-" + _stamp())
        with self.lock:
            cfg = json.loads(json.dumps(self.config))
            objs = cfg.setdefault("proxy", {}).setdefault("objects", [])
            # _stamp() 只到秒：同秒连加会撞id，自动加序号重试
            base, n = oid, 2
            while any(o.get("id") == oid for o in objs):
                oid = f"{base}-{n}"
                n += 1
            if any(o.get("name") == name for o in objs):
                return {"ok": False, "error": f"名称「{name}」已被占用"}
            objs.append({
                "id": oid, "name": name, "kind": "browser", "path": path,
                "profile": str(obj.get("profile") or "").strip(),
                "proxy_server": str(obj.get("proxy_server") or "").strip(),
                "extra_args": str(obj.get("extra_args") or "").strip(),
                "home_url": str(obj.get("home_url") or "about:blank").strip() or "about:blank",
            })
            self.save_config(cfg)
            self.log(f"新建代理对象 {name}（{oid}）path={path}")
            return {"ok": True, "id": oid, "name": name}

    def object_update(self, oid, patch):
        if not isinstance(patch, dict):
            return {"ok": False, "error": "patch必须是对象"}
        with self.lock:
            cfg = json.loads(json.dumps(self.config))
            objs = cfg.setdefault("proxy", {}).setdefault("objects", [])
            o = next((x for x in objs if x.get("id") == oid), None)
            if not o:
                return {"ok": False, "error": f"找不到对象 {oid}"}
            for k in ("name", "path", "profile", "proxy_server", "extra_args", "home_url"):
                if k in patch:
                    v = str(patch[k] or "").strip()
                    if k == "name" and (not v or any(ord(ch) < 32 for ch in v)):
                        return {"ok": False, "error": "对象名称不能为空或包含控制字符"}
                    if k == "path" and v and not Path(v).is_file():
                        return {"ok": False, "error": "浏览器exe路径不存在"}
                    o[k] = v
            if not o.get("home_url"):
                o["home_url"] = "about:blank"
            self.save_config(cfg)
            self.log(f"更新代理对象 {oid}")
            return {"ok": True}

    def object_delete(self, oid):
        with self.lock:
            cfg = json.loads(json.dumps(self.config))
            objs = cfg.setdefault("proxy", {}).setdefault("objects", [])
            objs = [o for o in objs if o.get("id") != oid]
            cfg["proxy"]["objects"] = objs
            cfg["proxy"]["active_objects"] = [a for a in cfg["proxy"].get("active_objects", []) if a != oid]
            self.save_config(cfg)
            # 若正在运行，立即摘掉该对象的浏览器进程
            if any(b.get("obj_id") == oid for b in (self.st.get("browser_pids") or [])):
                self._apply_scope(int(cfg["proxy"]["unified_port"]),
                                  str(self.st.get("protocol") or "mixed"))
            self.log(f"删除代理对象 {oid}")
            return {"ok": True}

    def switch_kernel(self, preset_id):
        """点哪个内核就切到哪个：停旧内核、起新内核，代理对象保持不变。"""
        preset = self._preset(preset_id)
        if not preset:
            return {"ok": False, "error": f"找不到内核预设 {preset_id}"}
        exe = resolve_path(preset.get("exe"))
        if not exe or not Path(exe).is_file():
            return {"ok": False, "error": "该内核exe不存在，无法切换"}
        if str(preset.get("protocol") or "").lower() == "internal":
            return {"ok": False, "error": "该内核无外部配置、端口由程序内部决定，不纳入统一切换"}
        with self.lock:
            old = self.st.get("kernel_preset") or ""
            kpid = self.st.get("kernel_pid")
            was_alive = self._kernel_alive()
            tun_was = self._tun_running()
            if was_alive:
                if tun_was:
                    # TUN运行中：只换内核（stop() 会先把TUN关掉，那就不是热切换了）
                    sk = self.stop_kernel_only()
                    if not sk.get("ok"):
                        return {"ok": False, "error": "旧内核未能终止，已取消切换：" + str(sk.get("error")),
                                "kill": sk.get("kill")}
                    self._wait_port_free(int(preset.get("port") or 17890))
                else:
                    sr = self.stop()  # 还原系统代理 / 关浏览器 / 停内核，随后由start按原范围重建
                    if not sr.get("ok"):
                        return {"ok": False, "error": "停止旧代理失败，已取消切换：" + str(sr.get("error")),
                                "stop": sr}
            r = self.start(preset_id)
            if not r.get("ok"):
                self.log(f"切换内核 {preset_id} 失败，尝试恢复 {old or '(无)'}")
                if was_alive and old:
                    self.start(old)
                return r
            self.log(f"切换内核 {old or '(无)'} -> {preset_id}（代理目标保持不变）")
            r["switched_from"] = old or ""
            if tun_was:
                r["tun"] = self.tun_outlet_sync(preset_id)
                if not (r.get("tun") or {}).get("ok", True):
                    r["warnings"] = (r.get("warning") or "") + "TUN出口未更新：" + str((r.get("tun") or {}).get("error"))
            return r

    def select_kernel(self, preset_id):
        """内核页点卡片＝只选中（持久化偏好），不启动 / 停止内核。

        启停由「代理对象」页负责：选对象时set_active_objects按这个选择起核或切核。
        """
        preset = self._preset(preset_id)
        if not preset:
            return {"ok": False, "error": f"找不到内核预设 {preset_id}"}
        with self.lock:
            self.st["selected_kernel"] = preset_id
            self._save_state()
        self.log(f"选中内核 {preset_id}（仅选择，未启停）")
        return {"ok": True, "selected_kernel": preset_id}

    def local_ensure(self):
        """「没有就自己造」：按go自带kernels\\ 补齐生效配置与浏览器候选。

        不联网、不改用户填写的proxy.browser.path、不写节点内容到日志。
        """
        cfg = json.loads(json.dumps(self.config))
        added_cfg, added_browser, missing = [], [], []
        for k in cfg.get("kernels", []):
            kid = str(k.get("id") or "")
            exe = resolve_path(k.get("exe"))
            if not exe or not Path(exe).is_file():
                missing.append(kid + "（exe缺失）")
            if str(k.get("protocol") or "").lower() == "internal":
                continue
            ap = self._active_path(k)
            if ap.exists():
                continue
            src = resolve_path(k.get("config_path"))
            if src and Path(src).is_file():
                shutil.copy2(src, ap)
                added_cfg.append(ap.name)
                self.log(f"已用go自带配置补齐生效副本preset={kid}")
            else:
                missing.append(kid + "（缺本地配置原件）")
        # 浏览器候选不写回config.json：targets() 每次动态把本机扫描结果合并进来，
        # 既保证「都列出来」，也不擅改用户配置文件。
        cur = [str(b.get("path") or "").strip().lower()
               for b in (cfg["proxy"].get("browsers") or [])]
        for x in self._scan_cached():
            p = str(x.get("path") or "").strip()
            if not p or p.lower() in cur:
                continue
            cur.append(p.lower())
            added_browser.append(p)
        return {"ok": True, "added_config": added_cfg, "added_browser": added_browser,
                "missing": missing,
                "active_files": sorted(p.name for p in ACTIVE.iterdir() if p.is_file()),
                "browsers": len(cur)}

    def _pipeline(self):
        """把「哪个内核 → 哪个端口 → 哪份配置 → 代理给谁 → 出口通不通」串成一条链路。

        之前state() 只是把字段摊平返回，面板上呈现为一堆零散状态项，用户看不出
        先启动了谁、代理到底作用在哪个浏览器还是系统全局。这里给出结构化步骤、
        一句人话总结和下一步建议，前端不需要自己拼字段。
        """
        px = self.config.get("proxy") or {}
        port = int(px.get("unified_port") or 17890)
        active = list(px.get("active_objects") or [])
        objs = {o.get("id"): o for o in (px.get("objects") or [])}
        kpid = self.st.get("kernel_pid")
        kalive = self._kernel_alive()
        bpids = {b.get("obj_id"): b for b in (self.st.get("browser_pids") or [])}
        preset = self._preset(self.st.get("kernel_preset")) or {}
        protocol = str(self.st.get("protocol") or preset.get("protocol") or "")
        proxy_server = self._default_proxy_server(port, protocol)
        listening = self.port_open(port)
        try:
            owner = self.port_owner(port) if listening else {}
        except Exception:
            owner = {}
        cur_en, cur_sv, cur_ac = self._read_proxy()
        run_copy = str(self.st.get("run_copy") or "")
        active_info = self._active_info(preset) if preset else {"exists": False, "file": "—"}
        probe = self.probe_result or {}

        # 逐个作用对象：none / tun / 浏览器对象（可同时多个）
        target_subs = []
        rows4 = []
        tun_info = self.tun_status()
        for oid in active:
            if oid == "none":
                continue
            if oid == "tun":
                tstate = str(tun_info.get("state") or "off")
                tk = tun_info.get("kernel") or {}
                target_subs.append("TUN全局接管" + ("（接管中）" if tstate == "running" else f"（{tstate}）"))
                rows4.append(["TUN全局接管",
                              f"状态={tstate} · 网卡={tun_info.get('interface') or '—'}"
                              f" · {tun_info.get('address') or '—'}"
                              f" · 引擎={tun_info.get('engine_version') or '未知版本'}"
                              f" · 出口={(tk.get('label') or '—')}"
                              f"（{(tk.get('compat') or {}).get('label') or '—'}）"
                              + ("；" + "；".join(tun_info.get("warnings") or [])
                                 if tun_info.get("warnings") else "")])
                continue
            if oid == "system":
                modified = bool(self.st.get("system_proxy_modified"))
                target_subs.append("系统全局HKCU" + ("（已生效）" if modified else "（未生效）"))
                rows4.append(["系统全局HKCU",
                              f"ProxyEnable={cur_en} · ProxyServer={cur_sv or '(空)'} · "
                              f"AutoConfigURL={cur_ac or '(空)'} · "
                              + ("本项目已设置(固定端口代理)，停止时还原" if modified else "未被本项目设置")])
                continue
            o = objs.get(oid)
            b = bpids.get(oid)
            alive = bool(b and self._browser_alive(b))
            name = (o or {}).get("name") or oid
            if alive:
                target_subs.append(f"{name} · PID {b.get('pid')}")
                rows4.append([name, f"PID {b.get('pid')} · profile={b.get('profile')} · "
                                   f"代理={b.get('proxy')}"])
            else:
                target_subs.append(f"{name}（未运行）")
                rows4.append([name, (o or {}).get("path") or "—（配置的目标，尚未启动）"])
        if not target_subs:
            target_subs = ["无代理目标（仅内核）"]
            rows4 = [["代理对象", "无 · 内核在跑也不等于能上网；点「代理对象」页选择要代理的对象"]]

        scope_cn = " · ".join(target_subs)

        kernel = {
            "running": kalive, "preset": preset.get("id", ""),
            "label": preset.get("label", "") or preset.get("id", ""),
            "pid": kpid if kalive else None,
            "exe": str(self.st.get("kernel_exe") or ""),
            "cmd": " ".join(self.st.get("kernel_cmd") or []),
            "started_at": self.st.get("started_at") or "",
            "protocol": protocol,
        }
        port_obj = {"number": port, "listening": listening,
                    "owner_pid": (owner or {}).get("pid"),
                    "owner_exe": (owner or {}).get("exe", ""),
                    "proxy_server": proxy_server}
        config_obj = {
            "active_file": active_info.get("file", "—"),
            "active_exists": active_info.get("exists", False),
            "sha256": (self.st.get("config_sha256") or "")[:16],
            "source": self.st.get("config_source") or "",
            "run_copy": Path(run_copy).name if run_copy else "",
            "port_changes": self.st.get("port_changes") or [],
            "warning": self.st.get("port_warning") or "",
        }
        outlet_short = ("出口HTTP " + str(probe.get("http", "?"))) if probe else "出口未探测"
        any_browser_up = any(self._browser_alive(b) for b in bpids.values())
        system_up = ("system" in active and self.st.get("system_proxy_modified"))
        link_ok = kalive and bool(active) and (system_up or any_browser_up)

        steps = [
            {"n": 1, "key": "kernel", "title": "内核", "tone": "ok" if kalive else "off",
             "main": kernel["label"] or "未启动",
             "sub": f"PID {kpid}" if kalive else "尚未启动",
             "rows": [["预设id", kernel["preset"] or "—"],
                      ["exe", kernel["exe"] or "—"],
                      ["入站协议", protocol or "—"],
                      ["启动时间", kernel["started_at"] or "—"],
                      ["完整命令行", kernel["cmd"] or "—"]]},
            {"n": 2, "key": "port", "title": "统一端口", "tone": "ok" if listening else "off",
             "main": f"127.0.0.1:{port}", "sub": "监听中" if listening else "未监听",
             "rows": [["占用进程", f"PID {(owner or {}).get('pid', '—')}" if listening else "—"],
                      ["代理地址", proxy_server],
                      ["所有内核共用", "是（切换内核不用重配浏览器）"]]},
            {"n": 3, "key": "config", "title": "生效配置", "tone": "ok" if active_info.get("exists") else "off",
             "main": config_obj["active_file"], "sub": "sha " + (config_obj["sha256"] or "—")[:12],
             "rows": [["来源", config_obj["source"] or "—"],
                      ["端口副本", config_obj["run_copy"] or "未生成"],
                      ["端口改写", "；".join(config_obj["port_changes"]) or "无"],
                      ["启动提示", config_obj["warning"] or "无"]]},
            {"n": 4, "key": "target", "title": "代理对象",
             "tone": "ok" if link_ok else "warn",
             "main": ("无代理对象" if not [a for a in active if a != "none"]
                      else f"{len([a for a in active if a != 'none'])} 个对象"),
             "sub": ("仅内核，谁都不代理" if not active else "点击「代理对象」页增删或切换"),
             "rows": [["统一代理地址", proxy_server]] + rows4},
            {"n": 5, "key": "outlet", "title": "出口",
             "tone": "ok" if probe.get("ok") else ("warn" if probe else "off"),
             "main": outlet_short, "sub": (probe.get("body") or probe.get("at") or "尚未探测"),
             "rows": [["HTTP状态", probe.get("http", "—")],
                      ["出口IP / 正文", (probe.get("body") or "—")[:60]],
                      ["耗时", f"{probe.get('sec', '—')} s"],
                      ["判定客户端", probe.get("client", "—")],
                      ["探测时间", probe.get("at", "—")]]},
        ]

        if not kalive:
            next_action = ("到「代理对象」页点选要代理的对象，即可启动当前选中的内核。"
                           "所有内核共用127.0.0.1:%d，换内核不用重配浏览器。" % port)
        elif not active:
            next_action = "当前「仅内核」，没有任何程序走代理。点「代理对象」页选择浏览器或系统全局立即切换。"
        elif not link_ok:
            next_action = "已选代理对象但链路未真正生效：浏览器未启动请点卡片重新拉起；系统全局请确认HKCU是否已被本项目设置。"
        elif not probe:
            next_action = "链路已建立，但还没验过出口。点「测出口」联网一次看真实结果（不后台轮询）。"
        elif probe.get("ok"):
            next_action = "链路已通：内核 → 统一端口 → " + scope_cn + " → " + outlet_short + "。"
        else:
            next_action = "出口探测未成功，先看第5步的错误信息，再检查内核日志与节点配置。"

        # 第6步：TUN接管层。它是一个可选的「总入口」——启用后系统全部流量先经它分流，
        # 再由它决定走哪个代理对象/直连，所以放在链路最后单列，避免和「代理对象」混在一起。
        tun = self.tun_status()
        tun_state = str(tun.get("state") or "off")
        tun_step = {
            "n": 6, "key": "tun", "title": "TUN接管",
            "tone": ("ok" if tun_state == "running" else
                     ("warn" if tun_state in ("degraded", "error") else "off")),
            "main": ("接管全部流量" if tun_state == "running" else
                     "未启用" if tun_state in ("off", "unavailable") else tun_state),
            "sub": (f"{tun.get('interface') or '—'} · {tun.get('address') or '—'}"
                    if tun_state == "running" else
                    ("需要管理员 + wintun.dll" if tun.get("available") else "模块未加载")),
            "rows": [
                ["状态", tun_state],
                ["引擎", f"{tun.get('engine_version') or '未知版本'} · {tun.get('interface') or '—'}"],
                ["网卡", ("在" if tun.get("adapter_present") else "不在") +
                 (f" · {tun.get('address')}" if tun.get("address") else "")],
                ["出口端点", ((tun.get("outlet") or {}).get("type") or "—") + " · 127.0.0.1:" +
                 str((tun.get("outlet") or {}).get("port") or "—")],
                ["出口能力", ((tun.get("kernel") or {}).get("compat") or {}).get("label", "—") +
                 " · UDP " + ("已实测" if (tun.get("kernel") or {}).get("udp") is True
                              else "不支持" if (tun.get("kernel") or {}).get("udp") is False
                              else "未验证")],
                ["规则", ("共 %s条" % (tun.get("rules") or {}).get("total"))
                 if tun.get("rules") else "—"],
                ["警告", "；".join((tun.get("warnings") or []) + (tun.get("rule_warnings") or [])) or "无"],
            ],
        }
        steps = steps + [tun_step]
        if tun_state == "running":
            next_action = ("TUN正在接管全部流量：出口仍是 " +
                           str(tun.get("outlet_label") or "当前内核") +
                           "。换内核只需在「原有内核」页点另一张卡，TUN网卡不会重建。")
        chain_text = " → ".join([
            (kernel["label"] or "未启动内核") + (f" (PID {kpid})" if kalive else ""),
            f"127.0.0.1:{port}",
            scope_cn,
            outlet_short,
        ]) + (" · TUN " + tun_state if tun_state != "off" else "")
        return {
            "running": kalive, "scope": scope_cn, "scope_cn": scope_cn,
            "kernel": kernel, "port": port_obj, "config": config_obj, "outlet": probe,
            "steps": steps, "chain_text": chain_text, "next_action": next_action,
        }

    def reconcile_dead_kernel(self):
        """后台看门狗调用：内核进程已死后做清理（停 TUN / 还原本项目改过的系统代理 / 清空选择）。

        刻意不放在 state() 里：/api/state 每 3 秒被轮询，读取状态必须保持只读，
        不能因为一次读取就去写注册表或改配置。这里由 server.py 的看门狗线程按需触发，
        与角色为「明确动作」的 stop() 分开。
        """
        with self.lock:
            pid = self.st.get("kernel_pid")
            if not pid:
                return {"changed": False}
            kinfo = self._kernel_identity()
            kstat = kinfo.get("status") or STATUS_UNKNOWN
            if kstat == STATUS_RUNNING:
                return {"changed": False}
            if kstat == STATUS_UNKNOWN:
                msg = (f"内核进程 pid={pid} 状态/身份无法确认"
                       f"（{kinfo.get('error') or '查询失败'}）：保留现场，不做清理")
                if getattr(self, "_last_unknown_kernel_log", None) != pid:
                    self._last_unknown_kernel_log = pid
                    self.log(msg)
                return {"changed": False, "unknown": True, "error": msg}
            if kinfo.get("identity_mismatch"):
                self.log(f"内核记录 pid={pid} 已被其他进程复用（{kinfo.get('error')}）：按已退出处理，不杀新进程")
            tun_was = self._tun_running()
            tun_res = None
            if tun_was and self.tun is not None:
                tun_res = self.tun_stop("出口内核进程已退出")
            if tun_was and tun_res is not None and not tun_res.get("ok"):
                # TUN 还挂着、出口却没了：这时清掉选择等于抹掉现场，必须保留并报出来
                self.st["kernel_pid"] = None
                self.st["kernel_exe"] = ""
                self.st["kernel_created"] = None
                self._save_state()
                self.log("出口内核已退出且 TUN 未确认关闭：保留代理对象选择，请手动关闭 TUN")
                return {"changed": True, "tun_stop_failed": True}
            if self.st.get("system_proxy_modified"):
                self.restore_proxy()
            self._clear_active_objects("内核进程已退出")
            self.st["kernel_pid"] = None
            self.st["kernel_exe"] = ""
            self.st["kernel_created"] = None
            self._save_state()
            self.log(f"内核进程pid={pid} 已不存在，系统代理已还原、代理对象切回「关闭」")
            return {"changed": True}

    def state(self):
        # 读取状态严格只读：不启停进程、不改 HKCU、不写 state.json。
        # （内核意外退出的清理已移到 reconcile_dead_kernel()，由 server 看门狗触发。）
        pid = self.st.get("kernel_pid")
        kinfo = self._kernel_identity()
        pstat = kinfo.get("status") or STATUS_UNKNOWN
        alive = bool(pid and kinfo.get("alive"))
        bpid = self.st.get("browser_pid")
        balive = bool(bpid and self._browser_alive({"pid": bpid}))
        px = self.config.get("proxy") or {}
        cur_browser = px.get("browser") or {}
        bpath = str(cur_browser.get("path") or "")
        cur_en, cur_sv, cur_ac = self._read_proxy()
        proxy_diag = self.proxy_diagnostic()
        return {
            "service": "online",
            "kernels_running": 1 if alive else 0,
            "pid": pid if alive else None,
            "kernel_dead": bool(pid and pstat == STATUS_EXITED),
            "kernel_process_status": pstat,
            "kernel_process_error": kinfo.get("error") or "",
            "port": (self._preset(self.st.get("kernel_preset")) or {}).get("port")
                    or self.config["proxy"]["unified_port"],
            "unified_port": self.config["proxy"]["unified_port"],
            "preset": self.st.get("kernel_preset") or "",
            "protocol": self.st.get("protocol") or "",
            "config_source": self.st.get("config_source") or "",
            "config_sha256": self.st.get("config_sha256") or "",
            "started_at": self.st.get("started_at") or "",
            "port_changes": self.st.get("port_changes") or [],
            "port_warning": self.st.get("port_warning") or "",
            "scope": px.get("scope", "none"),
            "system_proxy_modified": bool(self.st.get("system_proxy_modified")),
            "bad_proxy_fixed": self.st.get("bad_proxy_fixed") or None,
            "proxy_original": self.st.get("proxy_original") or {},
            "proxy_current": {"enable": cur_en, "server": cur_sv, "autoconfig": cur_ac},
            "proxy_repair": self.st.get("proxy_repair") or None,
            "proxy_diag": proxy_diag,
            "service_bind": self.config["service"].get("bind"),
            "service_port": self.config["service"].get("port"),
            # 逐内核状态、浏览器状态、源站状态、最近一次出口探测（均为第二/三轮补全）
            "kernels": self._kernel_rows(),
            "sources": self.source_summary(),
            "nodes_recovery": dict(getattr(self, "_nodes_recovery", {}) or {}),
            "template_count": len(self.config.get("templates", [])),
            "browser_pids": self.st.get("browser_pids") or [],
            "browser_running": any(self._browser_alive(b)
                                  for b in (self.st.get("browser_pids") or [])),
            "probe": self.probe_result,
            # 一条能直接读懂的完整运行链路（哪个内核 / 哪个端口 / 代理给谁 / 出口通不通）
            "pipeline": self._pipeline(),
            # TUN接管层（独立于出口内核；未启用时enabled=false，不影响原有行为）
            "tun": self.tun_status(),
            # 一屏可点选的全部被代理对象与内核，均由go自带配置推导
            "picks": self.picks(),
        }

    # ---------------------------------------------------------------- 配置内容

    def config_text(self, preset_id):
        preset = self._preset(preset_id)
        if not preset:
            return {"ok": False, "error": "预设不存在"}
        ap = self._ensure_active(preset)
        return {"ok": True, "text": ap.read_text(encoding="utf-8", errors="replace") if ap else ""}

    def config_save_text(self, preset_id, text):
        preset = self._preset(preset_id)
        if not preset:
            return {"ok": False, "error": "预设不存在"}
        with self.lock:
            ap = self._active_path(preset)
            if ap.exists():
                shutil.copy2(ap, SNAPSHOTS / f"{_stamp()}-{_safe(preset_id)}-manual{ap.suffix}")
            ap.write_text(str(text), encoding="utf-8")
            sha = hashlib.sha256(ap.read_bytes()).hexdigest()
            self.st["config_source"] = "manual://panel-edit"
            self.st.setdefault("config_sources", {})[preset_id] = "manual://panel-edit"
            self.st["config_sha256"] = sha
            self._save_state()
            self.log(f"面板内编辑已保存preset={preset_id} sha256={sha[:16]}")
            return {"ok": True, "sha256": sha}

    # ---------------------------------------------------------------- 更新事务

    def _build_url(self, template, slot):
        src = next((s for s in self.config.get("sources", [])
                    if s.get("id") == template.get("source_id")), None)
        if not src:
            raise ValueError("配置源不存在")
        if not src.get("enabled", True):
            raise ValueError("配置源已停用")
        path = template["path_pattern"].format(
            channel=template["channel"], n=slot, file=template["target_file"])
        return src, src["base_url"].rstrip("/") + "/" + path.lstrip("/")

    def _validate(self, text, target_file):
        u = self.config.get("update") or {}
        size = len(text.encode("utf-8", errors="replace"))
        if size < int(u.get("min_size", 64)) or size > int(u.get("max_size", 2097152)):
            return False, f"大小 {size} B不在允许范围"
        low = text.lstrip().lower()
        if low.startswith("<") or "<html" in low[:400] or "<!doctype" in low[:400]:
            return False, "返回的是HTML错误页，不是配置"
        if target_file.endswith(".json"):
            try:
                obj = json.loads(text)
            except Exception as e:
                return False, f"JSON无法解析：{e}"
            if not isinstance(obj, (dict, list)):
                return False, "JSON顶层不是对象或数组"
        else:
            # YAML宽松校验：shadowquic是inbound/outbound开头的合法YAML，
            # 不能只认proxies: 这类clash专用键。
            if not re.search(r"(?m)^\s*[A-Za-z_][\w-]*\s*:", text) and not re.search(r"(?m)^\s*-\s", text):
                return False, "配置格式无法识别"
            # 公共源偶发把两份配置拼进同一个文件（顶层键整组重复）。YAML不允许
            # 同级重复键，clash/meta会Parse config error且启动失败；零依赖环境
            # 下用顶层键去重做轻量拦截，避免坏配置被prepare/commit写入active/。
            top = re.findall(r"(?m)^([A-Za-z_][\w-]*)\s*:", text)
            if len(top) != len(set(top)):
                dups = sorted({k for k in top if top.count(k) > 1})
                return False, f"YAML顶层键重复（{len(dups)} 个）：疑似多份配置拼接"
        return True, ""

    @staticmethod
    def _port_alive(host, port, timeout=0.5):
        s = socket.socket()
        s.settimeout(timeout)
        try:
            s.connect((host, int(port)))
            return True
        except Exception:
            return False
        finally:
            s.close()

    def _fetch(self, template_id, slot):
        tpl = next((t for t in self.config.get("templates", [])
                    if t.get("id") == template_id), None)
        if not tpl:
            raise ValueError("路径模板不存在")
        if not tpl.get("enabled", True):
            raise ValueError("路径模板已停用")
        src, url = self._build_url(tpl, int(slot))
        ctx = None
        if not src.get("verify_tls", True):
            ctx = ssl._create_unverified_context()
        # 不用urlopen的全局opener：HKCU 里的系统代理值可能被外部工具写坏（空串或
        # 没有 host），Windows 的 getproxies_registry() 于是给出 https:// 这种坏代理，
        # urllib 报 "no host given"；全局opener一旦这样建起来就不会重建，
        # 面板重启前所有测试/拉取会一直失败。这里每次显式自建opener，屏蔽环境
        # 变量与注册表代理发现，只在本项目内核在跑时才按需挂统一端口。
        port = int((self.config.get("proxy") or {}).get("unified_port", 17890))
        attempts = [("直连", {})]
        if self._port_alive("127.0.0.1", port):
            addr = f"http://127.0.0.1:{port}"
            attempts.append(("统一端口", {"http": addr, "https": addr}))
        errors = []
        status, data = 0, b""
        for name, proxies in attempts:
            handlers = [urllib.request.ProxyHandler(proxies)]
            if ctx is not None:
                handlers.append(urllib.request.HTTPSHandler(context=ctx))
            opener = urllib.request.build_opener(*handlers)
            # 每次新建Request：ProxyHandler会改写req的host / _tunnel_host。
            req = urllib.request.Request(url, headers={"User-Agent": "go-panel/1"})
            try:
                with opener.open(req, timeout=15) as r:
                    status, data = r.status, r.read()
                break
            except urllib.error.HTTPError as e:
                raise ValueError(f"HTTP {e.code}" + ("（限流，非永久失效）" if e.code == 429 else ""))
            except Exception as e:
                errors.append(f"{name}：{e}")
        else:
            raise ValueError("请求失败（" + "；".join(errors) + "）")
        if status != 200:
            raise ValueError(f"HTTP {status}")
        text = data.decode("utf-8", errors="replace")
        ok, why = self._validate(text, tpl["target_file"])
        if not ok:
            raise ValueError(why)
        label = f"{src['id']}/{tpl['id']}/slot{slot}"
        return tpl, src, label, text

    @_locked
    def _mark_source(self, source_id, ok, err=""):
        changed = False
        for s in self.config.get("sources", []):
            if s.get("id") == source_id:
                s["status"] = "可用" if ok else ("限流" if "429" in err else "失败")
                s["last_ok"] = _now() if ok else s.get("last_ok", "")
                s["last_error"] = "" if ok else err
                changed = True
        if changed:
            try:
                shutil.copy2(CONFIG_PATH, CONFIG_PATH.with_name("config.json.bak"))
                _write_json_atomic(CONFIG_PATH, self.config)
            except Exception:
                pass

    @_locked
    def source_test(self, template_id, slot):
        try:
            _tpl, src, label, text = self._fetch(template_id, slot)
            self._mark_source(src["id"], True)
            self.log(f"源站测试成功source={label} size={len(text.encode('utf-8'))}")
            return {"ok": True, "label": label, "size": len(text.encode("utf-8")),
                    "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}
        except Exception as e:
            self.log(f"源站测试失败template={template_id} slot={slot} 原因={e}")
            return {"ok": False, "error": str(e)}

    @_locked
    def prepare_fetch(self, template_id, slot, preset_id):
        """两阶段事务第一段：只下载到staging，不覆盖任何生效配置。"""
        preset = self._preset(preset_id)
        if not preset:
            return {"ok": False, "error": "预设不存在"}
        try:
            tpl, src, label, text = self._fetch(template_id, slot)
        except Exception as e:
            tpl = next((t for t in self.config.get("templates", [])
                        if t.get("id") == template_id), None)
            self._mark_source(tpl.get("source_id", "") if tpl else "", False, str(e))
            self.log(f"拉取失败template={template_id} slot={slot} 原因={e}（未覆盖本地配置）")
            return {"ok": False, "error": str(e), "committed": False}
        self._mark_source(src["id"], True)
        staging = STAGING / f"{_stamp()}-{_safe(preset_id)}{Path(tpl['target_file']).suffix or '.txt'}"
        staging.write_text(text, encoding="utf-8")
        ap = self._active_path(preset)
        old = ap.read_text(encoding="utf-8", errors="replace") if ap.exists() else ""
        diff = "".join(difflib.unified_diff(
            old.splitlines(True), text.splitlines(True),
            fromfile="当前生效配置", tofile="待落盘配置"))
        token = secrets.token_hex(16)
        self.pending[token] = {
            "preset_id": preset_id, "staging": str(staging),
            "label": label, "created": time.time(),
        }
        self.log(f"prepare完成source={label} 生成diff，等待用户确认")
        return {"ok": True, "token": token, "diff": diff, "source": label,
                "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "size": len(text.encode("utf-8"))}

    @_locked
    def commit(self, token):
        """两阶段事务第二段：必须持prepare返回的一次性令牌才落盘。"""
        with self.lock:
            info = self.pending.pop(token, None)
            if not info:
                return {"ok": False, "error": "确认令牌无效或已使用"}
            staging = Path(info["staging"])
            if not staging.is_file():
                return {"ok": False, "error": "暂存文件已失效，请重新拉取"}
            preset = self._preset(info["preset_id"])
            if not preset:
                return {"ok": False, "error": "预设已不存在"}
            ap = self._active_path(preset)
            # 顺序：停内核 -> 备份 -> 落盘 -> 记hash与来源
            if self._kernel_alive():
                sr = self.stop()
                if not isinstance(sr, dict) or sr.get("ok") is not True:
                    err = (sr.get("error") if isinstance(sr, dict) else None) or "停止旧代理失败"
                    self.pending[token] = info
                    return {"ok": False, "error": "停止旧代理失败，未落盘：" + str(err)}
            if ap.exists():
                shutil.copy2(ap, SNAPSHOTS / f"{_stamp()}-{_safe(preset['id'])}{ap.suffix}")
            os.replace(staging, ap)
            sha = hashlib.sha256(ap.read_bytes()).hexdigest()
            self.st["config_source"] = "fetch://" + info["label"]
            self.st["config_sha256"] = sha
            self.st.setdefault("config_sources", {})[preset["id"]] = "fetch://" + info["label"]
            self._save_state()
            self._trim_snapshots()
            self.log(f"commit完成source={info['label']} sha256={sha[:16]}")
            return {"ok": True, "sha256": sha, "source": info["label"],
                    "need_restart": True}

    def _trim_snapshots(self):
        keep = int((self.config.get("snapshots") or {}).get("keep", 10))
        files = sorted(SNAPSHOTS.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)
        for p in files[keep:]:
            if p.is_file() and p.parent.resolve() == SNAPSHOTS.resolve():
                p.unlink()

    def set_scope(self, scope, browser=None):
        if scope not in ("none", "browser", "system"):
            return {"ok": False, "error": "代理范围只能是none / browser / system（TUN本版置灰）"}
        cfg = json.loads(json.dumps(self.config))
        cfg["proxy"]["scope"] = scope
        if browser:
            cfg["proxy"]["browser"].update(browser)
        return self.save_config(cfg)

    # ---------------------------------------------------------------- 全景矩阵

    def _active_info(self, preset):
        ap = self._active_path(preset)
        try:
            if not ap.is_file():
                return {"exists": False, "file": ap.name, "size": 0, "sha256": "", "mtime": ""}
            st = ap.stat()
            return {
                "exists": True, "file": ap.name, "size": st.st_size,
                "sha256": hashlib.sha256(ap.read_bytes()).hexdigest()[:16],
                "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
            }
        except Exception:
            return {"exists": False, "file": ap.name, "size": 0, "sha256": "", "mtime": ""}

    def source_summary(self):
        return [{
            "id": s.get("id", ""), "label": s.get("label", ""),
            "status": s.get("status", "未验证"),
            "last_ok": s.get("last_ok", ""), "last_error": s.get("last_error", ""),
            "enabled": bool(s.get("enabled", True)),
        } for s in self.config.get("sources", [])]

    def _legacy_source_map(self):
        """兼容本功能上线前的commit：那时只记了全局config_source，没按预设分记。
        从fetch://<source>/<template_id>/slot<n> 反查模板绑定，给对应内核补一个来源。"""
        gcs = self.st.get("config_source") or ""
        if not gcs.startswith("fetch://"):
            return {}
        parts = gcs[len("fetch://"):].split("/")
        tid = parts[1] if len(parts) > 1 else ""
        t = next((x for x in self.config.get("templates", []) if x.get("id") == tid), None)
        return {t["preset_id"]: gcs} if t and t.get("preset_id") else {}

    def _kernel_rows(self):
        kpid = self.st.get("kernel_pid")
        alive = self._kernel_alive()
        cur = self.st.get("kernel_preset")
        tpls = self.config.get("templates", [])
        by_preset = self.st.get("config_sources") or {}
        legacy = self._legacy_source_map()
        rows = []
        for k in self.config.get("kernels", []):
            ways = [t for t in tpls if t.get("preset_id") == k.get("id")]
            exe = resolve_path(k.get("exe"))
            rows.append({
                "id": k.get("id", ""), "label": k.get("label", ""),
                "protocol": k.get("protocol", ""), "port": k.get("port"),
                "running": bool(alive and cur == k.get("id")),
                "exe_ok": bool(exe) and Path(exe).is_file(),
                "has_config": bool(k.get("config_path")),
                "active": self._active_info(k),
                "source": by_preset.get(k.get("id")) or legacy.get(k.get("id")) or
                          "local://active/" + self._active_path(k).name,
                "ways": len(ways),
                "slots": sum(len(t.get("slots") or []) for t in ways),
            })
        return rows

    def update_matrix(self):
        """所有内核 × 所有更新方式的只读全景：不联网、不落盘、不打印URL到日志。"""
        sources = {s.get("id"): s for s in self.config.get("sources", [])}
        by_preset = self.st.get("config_sources") or {}
        legacy = self._legacy_source_map()
        kernels = []
        for k in self.config.get("kernels", []):
            ways = []
            for t in self.config.get("templates", []):
                if t.get("preset_id") != k.get("id"):
                    continue
                src = sources.get(t.get("source_id"), {})
                for slot in (t.get("slots") or []):
                    try:
                        _s, url = self._build_url(t, int(slot))
                    except Exception:
                        url = ""
                    ways.append({
                        "template_id": t.get("id", ""), "slot": int(slot),
                        "source_id": t.get("source_id", ""),
                        "source_label": src.get("label", ""),
                        "channel": t.get("channel", ""), "variant": t.get("variant", ""),
                        "target_file": t.get("target_file", ""),
                        "url": url,
                        "enabled": bool(t.get("enabled", True)) and bool(src.get("enabled", True)),
                        "source_status": src.get("status", "未验证"),
                        "last_ok": src.get("last_ok", ""),
                        "last_error": src.get("last_error", ""),
                    })
            kernels.append({
                "id": k.get("id", ""), "label": k.get("label", ""),
                "protocol": k.get("protocol", ""),
                "has_config": bool(k.get("config_path")),
                "active": self._active_info(k),
                "source": by_preset.get(k.get("id")) or legacy.get(k.get("id")) or
                          "local://active/" + self._active_path(k).name,
                "ways": ways,
            })
        return {
            "ok": True, "kernels": kernels, "sources": self.source_summary(),
            "template_count": len(self.config.get("templates", [])),
            "way_count": sum(len(k["ways"]) for k in kernels),
            "config_source": self.st.get("config_source") or "",
            "config_sha256": (self.st.get("config_sha256") or "")[:16],
        }

    # ---------------------------------------------------------------- 独立代理浏览器

    def _browser_bypass_list(self):
        """给浏览器 --proxy-bypass-list 用的国内直连表（等价于原 PAC 的 domestic 表）。

        Chrome/Edge 的绕过表是分号分隔的主机模式；后缀表里每个域名给两条
        （`d` 精确 + `*.d` 子域），语义与原 PAC 的父域回退一致。
        """
        try:
            import rules as _rules
            suffixes = list(_rules.DOMESTIC_SUFFIXES)
        except Exception:  # noqa: BLE001
            suffixes = []
        parts = ["localhost", "127.0.0.1", "<local>"]
        for d in suffixes:
            parts.append(d)
            parts.append("*." + d)
        return ";".join(parts)

    @staticmethod
    def _default_proxy_server(port, protocol):
        return (f"socks5://127.0.0.1:{port}" if str(protocol).lower() in ("socks5", "socks")
                else f"http://127.0.0.1:{port}")

    def browser_list(self):
        px = self.config.get("proxy") or {}
        items = []
        for o in (px.get("objects") or []):
            p = str(o.get("path") or "")
            items.append({
                "id": o.get("id", ""), "label": o.get("name", o.get("id", "")), "path": p,
                "exists": bool(p) and Path(p).is_file(), "builtin": False,
            })
        for b in (px.get("browsers") or []):
            path = str(b.get("path") or "")
            items.append({
                "id": b.get("id", ""), "label": b.get("label", ""), "path": path,
                "exists": bool(path) and Path(path).is_file(), "builtin": True,
            })
        bp = str((px.get("browser") or {}).get("path") or "")
        return {
            "ok": True, "items": items,
            "current_path": bp, "current_valid": bool(bp) and Path(bp).is_file(),
            "user_data_dir": str((px.get("browser") or {}).get("user_data_dir") or ""),
            "proxy_server": str((px.get("browser") or {}).get("proxy_server") or ""),
            "extra_args": str((px.get("browser") or {}).get("extra_args") or ""),
            "scope": px.get("scope", "none"),
            "managed_count": len(self.st.get("browser_pids") or []),
            "kernel_running": self._kernel_alive(),
        }

    def browser_scan(self):
        """只读浅层扫描本机常见浏览器exe，显式点「扫描浏览器」才执行，不改任何文件。"""
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        local = os.environ.get("LOCALAPPDATA", "")
        roots = [
            Path(pf) / "Google" / "Chrome" / "Application",
            Path(pf86) / "Google" / "Chrome" / "Application",
            Path(pf) / "Microsoft" / "Edge" / "Application",
            Path(pf86) / "Microsoft" / "Edge" / "Application",
        ]
        if local:
            roots.append(Path(local) / "Google" / "Chrome" / "Application")
            roots.append(Path(local) / "Microsoft" / "Edge" / "Application")
        found = {}
        for root in roots:
            try:
                if not root.is_dir():
                    continue
                for pat in ("chrome.exe", "msedge.exe", "*/chrome.exe", "*/msedge.exe",
                            "*/*/chrome.exe", "*/*/msedge.exe"):
                    for p in root.glob(pat):
                        if p.is_file() and p.name.lower() in ("chrome.exe", "msedge.exe"):
                            found[str(p)] = p.name.lower()
            except Exception:
                continue
        # 按「浏览器家族 + 安装根」归组，每组只留真正的启动入口。
        # 为什么去重：Edge的Application\<版本>\msedge.exe只是版本目录里的副本（157目录889 MB、
        # 158目录1162 MB，两份msedge.dll共700+ MB），不是第二个浏览器 —— 目录不能删，
        # 但把它们都列进下拉框只会让人以为有四个浏览器。真正能双击启动的是Application\msedge.exe。
        def _ver_key(name):
            return tuple(int(x) for x in re.findall(r"\d+", name)) or (-1,)

        groups = {}
        for path in found:
            p = Path(path)
            family = "Google Chrome" if p.name.lower() == "chrome.exe" else "Microsoft Edge"
            if p.parent.name.lower() == "application":
                anchor = p.parent
            elif p.parent.parent.name.lower() == "application":
                anchor = p.parent.parent
            else:
                anchor = p.parent          # 便携版等：各自独立，不并入安装根
            groups.setdefault((family, str(anchor)), []).append(p)
        out = []
        for (family, _anchor), paths in sorted(groups.items()):
            entry = next((p for p in paths if p.parent.name.lower() == "application"), None)
            if entry is None:              # 没有入口级exe时取版本号目录最大的那条
                entry = max(paths, key=lambda p: _ver_key(p.parent.name))
            out.append({"path": str(entry), "label": family + " · " + entry.parent.name})
        out.sort(key=lambda it: it["label"])
        return {"ok": True, "items": out, "count": len(out)}

    # ---------------------------------------------------------------- 出口探测（仅显式触发）

    def _probe_once(self, target, proxy_scheme, proxy_port, timeout):
        """用Python标准库TLS栈经代理发一次GET，返回真实HTTP状态。

        为什么不再用curl：这条链路上curl的ClientHello只offer http/1.1，
        会在CONNECT 200之后TLS握手失败（rc 35 / rc 28）；而Edge、.NET、
        Python OpenSSL都能正常拿到200/204。拿curl当「能否出网」的判据会
        得到稳定的假阴性 —— 之前「节点不可达」的错误结论就是这么来的。
        """
        u = urllib.parse.urlsplit(target)
        host = u.hostname or ""
        remote_port = u.port or (443 if u.scheme == "https" else 80)
        path = (u.path or "/") + (("?" + u.query) if u.query else "")
        sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
        sock.settimeout(timeout)
        try:
            if proxy_scheme == "http":
                req = (f"CONNECT {host}:{remote_port} HTTP/1.1\r\n"
                       f"Host: {host}:{remote_port}\r\n"
                       "Proxy-Connection: keep-alive\r\n\r\n")
                sock.sendall(req.encode("ascii"))
                head = b""
                while b"\r\n\r\n" not in head:
                    chunk = sock.recv(4096)
                    if not chunk:
                        raise OSError("代理在CONNECT阶段断开")
                    head += chunk
                    if len(head) > 65536:
                        raise OSError("CONNECT响应过大")
                line = head.split(b"\r\n", 1)[0].decode("latin1", "replace")
                if " 200 " not in line:
                    parts = line.split(" ")
                    return {"http": parts[1] if len(parts) > 1 else "000",
                            "error": "CONNECT未建立", "body": ""}
            else:
                # SOCKS5无认证，域名交给代理侧解析（等价socks5h）
                sock.sendall(b"\x05\x01\x00")
                nego = sock.recv(2)
                if len(nego) < 2 or nego[0] != 5 or nego[1] != 0:
                    return {"http": "000", "error": "SOCKS5协商失败", "body": ""}
                hb = host.encode("idna")
                sock.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb +
                             remote_port.to_bytes(2, "big"))
                reply = sock.recv(4)
                if len(reply) < 4 or reply[1] != 0:
                    return {"http": "000", "error": "SOCKS5连接被拒", "body": ""}
                if reply[3] == 1:
                    sock.recv(6)
                elif reply[3] == 3:
                    n = sock.recv(1)[0]
                    sock.recv(n + 2)
                elif reply[3] == 4:
                    sock.recv(18)
            if u.scheme == "https":
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
            get = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                   "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                   "AppleWebKit/537.36 Chrome/156.0.0.0 Safari/537.36\r\n"
                   "Accept: */*\r\nConnection: close\r\n\r\n")
            sock.sendall(get.encode("ascii"))
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > 65536:
                    break
            head, _, rest = buf.partition(b"\r\n\r\n")
            parts = head.split(b"\r\n", 1)[0].decode("latin1", "replace").split(" ")
            return {"http": parts[1] if len(parts) > 1 else "000", "error": "",
                    "body": rest[:160].decode("utf-8", "replace").strip()}
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def outlet_probe(self, url=None, timeout=6):
        """点「测出口」才联网一次：经统一代理端口请求，返回真实可达性。

        curl在这条链路上会因TLS指纹/ALPN被拒（rc35/rc28），只能当诊断对照，
        不能当判据。返回结构兼容旧版，另加client / body / error / note。
        """
        port = int(self.config["proxy"].get("unified_port") or 17890)
        protocol = str(self.st.get("protocol") or "mixed").lower()
        pscheme = "socks5" if protocol in ("socks5", "socks") else "http"
        scheme = (f"socks5h://127.0.0.1:{port}" if pscheme == "socks5"
                  else f"http://127.0.0.1:{port}")
        target = str(url or "https://www.gstatic.com/generate_204").strip()
        if not re.match(r"(?i)^https?://", target):
            return {"ok": False, "error": "探测地址必须是http:// 或https:// 开头"}
        t = time.time()
        try:
            r = self._probe_once(target, pscheme, port, max(2, int(timeout)))
            code, rc, err, body = r["http"], 0, r["error"], r["body"]
        except Exception as e:
            code, rc, err, body = "000", -1, f"{type(e).__name__}: {e}"[:120], ""
        dt = round(time.time() - t, 2)
        ok = code in ("200", "204", "301", "302")
        self.probe_result = {"ok": ok, "http": code, "rc": rc, "sec": dt,
                             "scheme": scheme.split(":")[0], "at": _now(),
                             "client": "python-ssl", "body": body, "error": err,
                             "note": "curl会因TLS握手失败产生假阴性，已改用Python TLS栈判定"}
        self.log(f"出口探测完成HTTP={code} rc={rc} 耗时={dt}s客户端=python-ssl")
        return dict(self.probe_result)

    # ---------------------------------------------------------------- 节点池（阶段4）
    # 节点池 = runtime\pools\nodes.json编译出的sing-box配置，作为kernels里的pool预设运行。
    # 「原有内核」与「节点管理」共用统一端口17890，所以这里只做互斥切换，
    # 不动start() / stop() 的判据（端口被占时start() 照旧拒绝启动、不杀进程）。

    def _pool(self):
        """取nodes模块；缺失时给可读报错。"""
        if node_pool is None:
            raise RuntimeError("节点池模块nodes.py不可用：" + _NODES_IMPORT_ERROR)
        return node_pool

    @staticmethod
    def _node_public(n):
        r"""节点 -> 面板可见副本：丢掉原始链接与传输段，凭据字段打码。

        凭据只允许存在于runtime\pools\nodes.json，接口 / 页面 / 日志都拿不到原文。
        """
        secrets_ = ("password", "uuid", "auth", "psk", "credential", "token")
        out = {}
        for k, v in (n or {}).items():
            if k in ("raw_uri", "extra", "transport", "proto_extra"):
                continue
            out[k] = "****" if (k in secrets_ and v not in (None, "")) else v
        return out

    def nodes_state(self):
        """节点页数据：在节点库锁内读取同一代 nodes/meta/pool 状态并脱敏返回。"""
        mod = self._pool()
        pid = self.st.get("kernel_pid")
        klive = self._kernel_alive()
        kern = {"running": bool(klive),
                "preset": (self.st.get("kernel_preset") or "") if klive else "",
                "pid": int(pid) if klive else None,
                "pool": bool(klive) and (self.st.get("kernel_preset") or "") == "pool"}
        base = {"ok": False, "status": "error", "error": "",
                "meta": {}, "gen": {"path": str(Path(mod.POOL_JSON)), "size": 0, "mtime": ""},
                "clash_api": mod.CLASH_API, "current": None, "mode": None,
                "manual_tag": None, "kernel": kern, "nodes": [],
                "recovery": dict(getattr(self, "_nodes_recovery", {}) or {}),
                "recovery_ok": False, "recovery_error": ""}
        try:
            with mod.nodes_lock(timeout=0.2):
                # 已成功取得节点库锁：可以安全检查 journal 并刷新恢复状态。
                # 启动期若只是锁被占用（temp locked），锁释放后这里会转为 ok；
                # 若 journal 仍损坏/恢复仍失败，则保持 recovery_error，绝不绕过。
                nodes_path = getattr(mod, "NODES_JSON", None)
                rerr = self._refresh_nodes_recovery_locked(
                    mod, str(nodes_path) if nodes_path else None)
                rec = dict(getattr(self, "_nodes_recovery", {}) or {})
                if rerr:
                    rerr = str(rec.get("error") or rerr or "节点库提交恢复未完成")
                    base.update({
                        "status": "recovery_error",
                        "error": "节点库提交恢复未完成，节点库暂不可写：" + rerr,
                        "recovery": rec, "recovery_ok": False, "recovery_error": rerr,
                    })
                    return base
                all_nodes, meta = mod.load_library()
                pool_path = Path(mod.POOL_JSON)
                try:
                    st = pool_path.stat()
                    gen = {"path": str(pool_path), "size": st.st_size,
                           "mtime": time.strftime("%Y-%m-%d %H:%M:%S",
                                                  time.localtime(st.st_mtime))}
                except OSError:
                    gen = {"path": str(pool_path), "size": 0, "mtime": ""}
        except mod.LockError as exc:
            rec = dict(getattr(self, "_nodes_recovery", {}) or {})
            rec_ok = bool(rec.get("ok"))
            base.update({
                "status": "locked", "locked": True, "busy": True,
                "error": "节点库被占用，暂时无法读取：" + str(exc),
                "recovery": rec, "recovery_ok": rec_ok,
                "recovery_error": "" if rec_ok else str(rec.get("error") or ""),
            })
            return base
        except mod.NodesReadError as exc:
            rec = dict(getattr(self, "_nodes_recovery", {}) or {})
            rec_ok = bool(rec.get("ok"))
            base.update({
                "status": "read_error",
                "error": "读取节点库失败：" + str(exc),
                "recovery": rec, "recovery_ok": rec_ok,
                "recovery_error": "" if rec_ok else str(rec.get("error") or ""),
            })
            return base
        cur, mode_s = None, None
        manual_stored = meta.get("manual_tag")
        manual_rec = (next((n for n in all_nodes if n.get("tag") == manual_stored), None)
                      if manual_stored else None)
        manual_valid = bool(isinstance(manual_stored, str) and manual_stored
                            and manual_rec is not None and manual_rec.get("enabled") is True)
        manual_stale_reason = ""
        if manual_stored and not manual_valid:
            manual_stale_reason = "节点已不存在" if manual_rec is None else "被用户禁用"
        manual = manual_stored if manual_valid else None
        if (self.st.get("kernel_preset") or "") == "pool" and pid and klive:
            try:
                cur = (self._clash_api("GET", "/proxies/proxy") or {}).get("now")
            except Exception:
                cur = None
            mode_s = "manual" if manual_valid else "auto"
        rec = dict(getattr(self, "_nodes_recovery", {}) or {})
        rec_ok = bool(rec.get("ok"))
        out = {"ok": True, "status": "ok", "meta": meta, "gen": gen,
               "clash_api": mod.CLASH_API, "current": cur, "mode": mode_s,
               "manual_tag": manual, "manual_tag_stored": manual_stored,
               "manual_tag_valid": manual_valid,
               "manual_tag_stale_reason": manual_stale_reason,
               "kernel": kern,
               "nodes": [self._node_public(n) for n in all_nodes],
               "empty": len(all_nodes) == 0,
               "recovery": rec, "recovery_ok": rec_ok,
               "recovery_error": "" if rec_ok else str(rec.get("error") or "")}
        if not rec_ok:
            out["ok"] = False
            out["status"] = "recovery_error"
            out["error"] = "节点库提交恢复未完成，节点库暂不可写：" + out["recovery_error"]
        return out

    def _clash_api(self, method="GET", path="/proxies/proxy", body=None, timeout=3.0):
        """打内核自带的clash_api（默认127.0.0.1:9090）；回环请求一律不走系统代理。"""
        base = node_pool.CLASH_API if node_pool is not None else "127.0.0.1:9090"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request("http://" + base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                req, timeout=float(timeout)) as resp:
            raw = resp.read().decode("utf-8", "replace")
        return json.loads(raw) if raw.strip() else {}

    def _pool_runtime_read(self, retries=0):
        """读取 selector 当前节点；异常/响应缺 now 时重试 retries 次，返回 (now, error)。"""
        last = ""
        for _ in range(max(0, int(retries)) + 1):
            try:
                data = self._clash_api("GET", "/proxies/proxy") or {}
                now = data.get("now") if isinstance(data, dict) else None
                if isinstance(now, str) and now.strip():
                    return now, ""
                last = "clash_api响应缺少有效的 now 字段"
            except Exception as exc:
                last = "%s: %s" % (type(exc).__name__, exc)
        return None, last

    def _pool_runtime_restore(self, prev_now):
        """PUT 恢复 prev_now 并 GET 验证；返回 (restored, current_or_None, error)。"""
        if not prev_now:
            return False, None, "切换前未读到原运行时节点，无法恢复"
        put_err = ""
        try:
            self._clash_api("PUT", "/proxies/proxy", {"name": prev_now})
        except Exception as exc:
            put_err = "%s: %s" % (type(exc).__name__, exc)
        # PUT 可能已生效但响应异常，必须以 GET 读回为准
        after, get_err = self._pool_runtime_read(retries=1)
        if after == prev_now:
            return True, after, ""
        if after is None:
            err = "恢复后无法读取运行时节点：" + get_err
        else:
            err = "恢复后读回仍不一致：期望 %r，实际 %r" % (prev_now, after)
        if put_err:
            err = "恢复PUT调用异常 %s；%s" % (put_err, err)
        return False, after, err

    def _pool_failure(self, status, error, *, prev_now, want, old_manual,
                      current=None, current_known=False, switched=None,
                      restored=False, persisted_written=False,
                      persisted_error="", partial_failure=False, **extra):
        runtime = {
            "before": prev_now,
            "target": want,
            "current": current if current_known else None,
            "current_known": bool(current_known),
            "state": "known" if current_known else "unknown",
            "switched": switched,
            "switched_state": ("unknown" if switched is None else
                               ("true" if switched else "false")),
            "restored": bool(restored),
        }
        persisted = {"written": bool(persisted_written),
                     "manual_tag": old_manual}
        if persisted_error:
            persisted["error"] = persisted_error
        out = {
            "ok": False, "status": status, "error": error,
            "partial_failure": bool(partial_failure),
            "runtime": runtime,
            "persisted": persisted,
            "runtime_switched": switched,
            "runtime_restored": bool(restored),
            "runtime_now": current if current_known else None,
            "manual_tag": old_manual,
        }
        if current_known and current is not None:
            out["now"] = current
        out.update(extra)
        return out

    @_locked
    def pool_select(self, tag=None):
        """手动指定出口：锁内校验/切换/读回/持久化，失败时按实际状态补偿并如实报告。"""
        if node_pool is None:
            return {"ok": False, "error": "节点池模块nodes.py不可用：" + _NODES_IMPORT_ERROR}
        mod = node_pool
        if tag is None:
            tag = None
        elif not isinstance(tag, str):
            return {"ok": False, "status": "invalid_input",
                    "error": "节点tag必须是字符串或null"}
        else:
            stripped = tag.strip()
            if not stripped:
                tag = None
            elif not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", stripped):
                return {"ok": False, "status": "invalid_input",
                        "error": "节点tag格式不合法"}
            else:
                tag = stripped
        try:
            with mod.nodes_lock(timeout=5.0):
                rerr = self._nodes_recovery_error_locked(mod)
                if rerr:
                    return {"ok": False, "status": "recovery_error", "error": rerr}
                pid = self.st.get("kernel_pid")
                if ((self.st.get("kernel_preset") or "") != "pool" or not pid
                        or not self._kernel_alive()):
                    return {"ok": False,
                            "error": "节点池内核没在跑，先点『一键生成并应用』"}
                try:
                    all_nodes, meta = mod.load_library()
                except mod.NodesReadError as exc:
                    return {"ok": False, "status": "read_error",
                            "error": "读取节点库失败，未执行切换：" + str(exc)}
                old_manual = meta.get("manual_tag")
                want = "auto"
                if tag:
                    rec = next((n for n in all_nodes if n.get("tag") == tag), None)
                    if not rec:
                        return {"ok": False, "status": "not_found",
                                "error": "找不到节点 " + tag}
                    if not rec.get("enabled"):
                        return {"ok": False, "status": "disabled",
                                "error": "节点 " + tag + " 未启用，先勾选启用再选它"}
                    want = tag

                # 1) 初始读取失败绝不发 PUT，避免在未知原状态上切换
                prev_now, read_err = self._pool_runtime_read(retries=0)
                if prev_now is None:
                    return self._pool_failure(
                        "clash_api_failed",
                        "clash_api读回当前节点失败，未发出切换请求：" + read_err,
                        prev_now=None, want=want, old_manual=old_manual,
                        current=None, current_known=False, switched=None,
                        restored=False, partial_failure=False, stage="initial_read")

                # 2) PUT 发出后即视为运行时不确定，直至 GET 读回确认
                put_exc = None
                try:
                    self._clash_api("PUT", "/proxies/proxy", {"name": want})
                except Exception as exc:
                    put_exc = "%s: %s" % (type(exc).__name__, exc)
                if put_exc is not None:
                    cur, cur_err = self._pool_runtime_read(retries=1)
                    if cur is None:
                        return self._pool_failure(
                            "partial_failure",
                            "clash_api PUT调用异常且无法读取运行时当前节点，状态未知：%s；%s" % (
                                put_exc, cur_err),
                            prev_now=prev_now, want=want, old_manual=old_manual,
                            current=None, current_known=False, switched=None,
                            restored=False, partial_failure=True,
                            stage="put", put_error=put_exc)
                    if cur == prev_now:
                        return self._pool_failure(
                            "clash_api_failed",
                            "clash_api PUT调用异常，但读回确认仍在原节点：%s" % put_exc,
                            prev_now=prev_now, want=want, old_manual=old_manual,
                            current=cur, current_known=True, switched=False,
                            restored=True, partial_failure=False,
                            stage="put", put_error=put_exc)
                    # 实测运行时已变化：尝试恢复 prev_now 并 GET 二次验证
                    restored, after, restore_err = self._pool_runtime_restore(prev_now)
                    target_seen = (cur == want)
                    if restored:
                        return self._pool_failure(
                            "clash_api_failed",
                            "clash_api PUT调用异常：%s；已恢复原运行时节点 %r" % (
                                put_exc, prev_now),
                            prev_now=prev_now, want=want, old_manual=old_manual,
                            current=after, current_known=True,
                            switched=target_seen, restored=True,
                            partial_failure=False, stage="put",
                            put_error=put_exc, observed=cur)
                    known = after is not None
                    switched = ((target_seen or after == want) if known
                                else (True if target_seen else None))
                    return self._pool_failure(
                        "partial_failure",
                        "clash_api PUT调用异常：%s；恢复原运行时节点失败：%s" % (
                            put_exc, restore_err),
                        prev_now=prev_now, want=want, old_manual=old_manual,
                        current=after, current_known=known, switched=switched,
                        restored=False, partial_failure=True, stage="put",
                        put_error=put_exc, observed=cur, restore_error=restore_err)

                # 3) PUT 正常返回后仍需 GET 严格验证；异常时重试读取，仍无法确认则补偿恢复
                read_now, read_err = self._pool_runtime_read(retries=1)
                if read_now == want:
                    pass  # 已通过 GET 严格验证目标生效，允许写 manual_tag
                elif read_now is None:
                    restored, after, restore_err = self._pool_runtime_restore(prev_now)
                    if restored:
                        return self._pool_failure(
                            "clash_api_failed",
                            "clash_api PUT后读回失败：%s；已恢复并验证原运行时节点 %r" % (
                                read_err, prev_now),
                            prev_now=prev_now, want=want, old_manual=old_manual,
                            current=after, current_known=True, switched=None,
                            restored=True, partial_failure=False, stage="readback")
                    known = after is not None
                    switched = ((after == want) if known else None)
                    return self._pool_failure(
                        "partial_failure",
                        "clash_api PUT后读回失败且恢复原运行时节点失败：%s；%s" % (
                            read_err, restore_err),
                        prev_now=prev_now, want=want, old_manual=old_manual,
                        current=after, current_known=known, switched=switched,
                        restored=False, partial_failure=True, stage="readback",
                        restore_error=restore_err)
                elif read_now == prev_now:
                    return self._pool_failure(
                        "clash_api_failed",
                        "clash_api PUT后读回仍为原节点 %r，未发生切换" % prev_now,
                        prev_now=prev_now, want=want, old_manual=old_manual,
                        current=read_now, current_known=True, switched=False,
                        restored=True, partial_failure=False, stage="readback")
                else:
                    restored, after, restore_err = self._pool_runtime_restore(prev_now)
                    if restored:
                        return self._pool_failure(
                            "readback_mismatch",
                            "clash_api 切换后读回节点不一致：期望 %r，实际 %r；已恢复原运行时节点 %r" % (
                                want, read_now, prev_now),
                            prev_now=prev_now, want=want, old_manual=old_manual,
                            current=after, current_known=True, switched=False,
                            restored=True, partial_failure=False, stage="readback",
                            readback_now=read_now)
                    known = after is not None
                    switched = ((after == want) if known else None)
                    return self._pool_failure(
                        "partial_failure",
                        "clash_api 切换后读回节点不一致且恢复原运行时节点失败：期望 %r，实际 %r；%s" % (
                            want, read_now, restore_err),
                        prev_now=prev_now, want=want, old_manual=old_manual,
                        current=after, current_known=known, switched=switched,
                        restored=False, partial_failure=True, stage="readback",
                        readback_now=read_now, restore_error=restore_err)

                # 4) 目标已 GET 验证生效，才允许在锁内持久化 manual_tag
                try:
                    mod.set_manual(tag)
                except Exception as exc:
                    persist_err = "%s: %s" % (type(exc).__name__, exc)
                    restored, after, restore_err = self._pool_runtime_restore(prev_now)
                    if restored:
                        return self._pool_failure(
                            "persist_failed_runtime_restored",
                            "写meta.manual_tag失败，已恢复原运行时选择：" + persist_err,
                            prev_now=prev_now, want=want, old_manual=old_manual,
                            current=after, current_known=True, switched=True,
                            restored=True, persisted_error=persist_err,
                            partial_failure=False, rolled_back=True,
                            persist_failed=True)
                    known = after is not None
                    return self._pool_failure(
                        "partial_failure",
                        "写meta.manual_tag失败且恢复原运行时选择失败：" + persist_err
                        + ("；" + restore_err if restore_err else ""),
                        prev_now=prev_now, want=want, old_manual=old_manual,
                        current=after, current_known=known, switched=True,
                        restored=False, persisted_error=persist_err,
                        partial_failure=True, rolled_back=False,
                        persist_failed=True, restore_error=restore_err)

                runtime = {
                    "before": prev_now, "target": want, "current": read_now,
                    "current_known": True, "state": "known",
                    "switched": True, "switched_state": "true",
                    "restored": False,
                }
                return {"ok": True, "status": "ok",
                        "mode": "manual" if tag else "auto",
                        "tag": tag, "now": read_now,
                        "partial_failure": False,
                        "runtime": runtime,
                        "persisted": {"written": True, "manual_tag": tag},
                        "runtime_switched": True, "runtime_restored": False,
                        "runtime_now": read_now, "manual_tag": tag}
        except mod.LockError as exc:
            return {"ok": False, "status": "locked", "locked": True, "busy": True,
                    "error": "节点库被占用，未执行切换：" + str(exc)}
        except mod.NodesReadError as exc:
            return {"ok": False, "status": "read_error",
                    "error": "读取节点库失败，未执行切换：" + str(exc)}

    @_locked
    def nodes_test(self, workers=8, timeout=5000, url=None):
        """经clash_api全量测速（默认8并发、单点5 s），写回nodes.json的delay/last_*。"""
        mod = self._pool()
        _, _, api_port = mod.CLASH_API.partition(":")
        if not self.port_open(int(api_port or 9090)):
            return {"ok": False, "error": f"clash_api {mod.CLASH_API} 未监听：先把节点池内核跑起来再测速"}
        try:
            with mod.nodes_lock(timeout=5.0):
                rerr = self._nodes_recovery_error_locked(mod)
                if rerr:
                    return {"ok": False, "status": "recovery_error", "error": rerr}
                return self._nodes_test_locked(mod, workers, timeout, url)
        except mod.LockError as exc:
            return {"ok": False, "status": "locked",
                    "error": "节点库被占用，未执行测速：" + str(exc)}
        except mod.NodesReadError as exc:
            return {"ok": False, "status": "read_error",
                    "error": "读取节点库失败，未执行测速：" + str(exc)}

    def _nodes_test_locked(self, mod, workers, timeout, url):
        all_nodes, meta = mod.load_library()
        targets = [n for n in all_nodes if n.get("enabled") and n.get("tag")]
        if not targets:
            return {"ok": False, "error": "nodes.json里没有启用的节点"}
        from concurrent.futures import ThreadPoolExecutor
        t0, url = time.time(), url or mod.DELAY_URL
        with ThreadPoolExecutor(max_workers=max(1, min(int(workers), 16))) as ex:
            delays = list(ex.map(lambda n: mod.clash_delay(n["tag"], url, int(timeout)), targets))
        now, ok_n = _now(), 0
        got = {n["tag"]: d for n, d in zip(targets, delays)}
        for n in all_nodes:
            if n.get("tag") in got:
                n["delay_ms"], n["last_test"] = got[n["tag"]], now
                if got[n["tag"]]:
                    n["last_ok"], ok_n = now, ok_n + 1
        meta = dict(meta or {})
        old_manual = meta.get("manual_tag")
        meta.update({"ok": ok_n, "fail": len(targets) - ok_n, "enabled": len(targets),
                     "total_nodes": len(all_nodes),
                     "tested_at": now, "timeout_ms": int(timeout), "workers": int(workers),
                     "url": url, "elapsed_s": round(time.time() - t0, 1)})
        # 阶段7-C：测速后自动纠偏。heal_exit 只做 selector 切换+GET 读回验证，
        # 不再独立写盘；meta.manual_tag 与 auto_exit 在本锁内一次性统一保存。
        try:
            heal = mod.heal_exit(nodes=all_nodes)
        except Exception as exc:
            heal = {"ok": False, "status": "error", "changed": False, "verified": False,
                    "restored": False, "from": None, "to": None, "current": None,
                    "current_known": False, "state": "unknown",
                    "partial_failure": True,
                    "error": "%s: %s" % (type(exc).__name__, exc)}
        # 只能使用 heal_exit 明确返回且经 GET 确认的状态，不从 from 推断 current。
        current_value = heal.get("current")
        current_known = bool(heal.get("current_known") is True
                             and isinstance(current_value, str) and current_value)
        current = current_value if current_known else None
        switched = bool(heal.get("changed") is True and heal.get("verified") is True
                        and heal.get("current_known") is True
                        and heal.get("to") and current_known
                        and current == heal.get("to"))
        restored = bool(heal.get("restored") is True and current_known
                        and current == heal.get("from"))
        if switched:
            meta["manual_tag"] = heal.get("to")
        heal["manual_tag_updated"] = switched
        meta["auto_exit"] = heal
        runtime = {
            "before": heal.get("from"),
            "target": heal.get("to"),
            "current": current,
            "current_known": current_known,
            "state": "known" if current_known else "unknown",
            "switched": switched,
            "restored": restored,
        }
        try:
            mod.save_nodes(all_nodes, None, meta)
        except Exception as exc:
            persist_err = "%s: %s" % (type(exc).__name__, exc)
            msg = "节点库保存失败，测速/纠偏结果未持久化：" + persist_err
            self.log(msg[:300])
            if switched:
                # 保存失败时不得让返回值看起来像 manual_tag 已可靠更新。
                meta["manual_tag"] = old_manual
                heal["manual_tag_updated"] = False
                heal["manual_tag_update_failed"] = True
            out = {
                "ok": False,
                "status": "partial_failure" if switched else "persist_failed",
                "partial_failure": switched,
                "error": msg,
                "tested": len(targets), "ok_count": ok_n,
                "fail": len(targets) - ok_n, "elapsed_s": meta["elapsed_s"],
                "meta": meta, "auto_exit": heal,
                "runtime": runtime,
                "persisted": {"written": False, "manual_tag": old_manual,
                              "error": persist_err},
            }
            if switched:
                out["runtime_switched"] = True
                out["runtime_now"] = current
                out["manual_tag"] = old_manual
            return out
        self.log(f"节点池测速完成ok={ok_n} fail={len(targets) - ok_n} 耗时={meta['elapsed_s']}s")
        if heal.get("log"):
            self.log(heal["log"])
        return {"ok": True, "tested": len(targets), "ok_count": ok_n,
                "fail": len(targets) - ok_n, "elapsed_s": meta["elapsed_s"],
                "meta": meta, "auto_exit": heal,
                "runtime": runtime,
                "persisted": {"written": True, "manual_tag": meta.get("manual_tag")}}

    @_locked
    def nodes_add(self, rec):
        """加一条节点：只收分享链接原文，解析后落nodes.json（凭据只进那个文件）。"""
        mod = self._pool()
        uri = str((rec or {}).get("uri") or "").strip()
        if not uri:
            return {"ok": False, "error": "缺少节点链接（vmess:// / vless:// / trojan:// / ss://）"}
        p = mod.parse_uri(uri, "manual")
        if not p:
            return {"ok": False, "error": "无法解析该链接（协议不支持或关键字段缺失）"}
        if str(p["net"]).lower() in ("xhttp", "splithttp"):
            return {"ok": False, "error": "sing-box 1.13.13对xhttp支持不全，暂不接收xhttp节点"}
        item = {"id": "man-" + hashlib.sha1(uri.encode("utf-8")).hexdigest()[:10], "tag": "",
                "remark": p["remark"] or ("%s:%d" % (p["server"], p["port"])), "type": p["type"],
                "server": p["server"], "port": p["port"], "enabled": True, "source": "manual",
                "delay_ms": None, "last_test": None, "last_ok": None, "raw_uri": uri, "note": ""}
        try:
            with mod.nodes_lock(timeout=5.0):
                rerr = self._nodes_recovery_error_locked(mod)
                if rerr:
                    return {"ok": False, "status": "recovery_error", "error": rerr}
                all_nodes, meta = mod.load_library()   # 锁内读取最新库，避免覆盖其他进程的修改
                if any((n.get("raw_uri") or "") == uri for n in all_nodes):
                    return {"ok": False, "error": "该节点已存在"}
                tag = _next_manual_tag(all_nodes)
                item["tag"] = tag
                all_nodes.append(item)
                mod.save_nodes(all_nodes, meta=meta)
        except mod.LockError as exc:
            return {"ok": False, "status": "locked",
                    "error": "节点库被占用，未新增：" + str(exc)}
        except mod.NodesReadError as exc:
            return {"ok": False, "status": "read_error",
                    "error": "读取节点库失败，未新增：" + str(exc)}
        self.log(f"节点池新增节点tag={tag} type={p['type']}")
        return {"ok": True, "tag": tag, "node": self._node_public(item)}

    @_locked
    def nodes_delete(self, tag):
        """删一条节点：只按tag，节点内容与凭据不出现在日志里。"""
        mod = self._pool()
        tag = str(tag or "").strip()
        if not tag:
            return {"ok": False, "error": "缺少tag"}
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", tag):
            return {"ok": False, "error": "节点tag格式不合法"}
        try:
            with mod.nodes_lock(timeout=5.0):
                rerr = self._nodes_recovery_error_locked(mod)
                if rerr:
                    return {"ok": False, "status": "recovery_error", "error": rerr}
                all_nodes, meta = mod.load_library()
                keep = [n for n in all_nodes if n.get("tag") != tag]
                if len(keep) == len(all_nodes):
                    return {"ok": False, "status": "not_found",
                            "error": f"没有tag={tag} 的节点"}
                if meta.get("manual_tag") == tag:
                    mod._clear_manual_tag(meta, "节点已不存在")
                try:
                    mod.save_nodes(keep, meta=meta)
                except Exception as exc:
                    msg = "写入节点库失败，未删除：" + "%s: %s" % (
                        type(exc).__name__, exc)
                    self.log(msg[:300])
                    return {"ok": False, "status": "persist_failed", "error": msg}
        except mod.LockError as exc:
            return {"ok": False, "status": "locked",
                    "error": "节点库被占用，未删除：" + str(exc)}
        except mod.NodesReadError as exc:
            return {"ok": False, "status": "read_error",
                    "error": "读取节点库失败，未删除：" + str(exc)}
        self.log(f"节点池删除节点tag={tag} 剩余={len(keep)}")
        return {"ok": True, "tag": tag, "left": len(keep)}

    @_locked
    def nodes_patch(self, tag, patch):
        """改单节点的启用 / 备注；链接与凭据不允许通过接口修改。"""
        mod = self._pool()
        if not isinstance(tag, str):
            return {"ok": False, "status": "invalid_input",
                    "error": "节点tag必须是字符串"}
        tag = tag.strip()
        if not tag:
            return {"ok": False, "status": "invalid_input", "error": "缺少tag"}
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", tag):
            return {"ok": False, "status": "invalid_input", "error": "节点tag格式不合法"}
        if not isinstance(patch, dict):
            return {"ok": False, "status": "invalid_input",
                    "error": "patch必须是JSON对象"}
        allowed = ("enabled", "remark", "note")
        unknown = [k for k in patch if k not in allowed]
        if unknown:
            return {"ok": False, "status": "invalid_input",
                    "error": "不支持修改字段：" + "、".join(str(k) for k in unknown)}
        keys = [k for k in allowed if k in patch]
        if not keys:
            return {"ok": False, "status": "invalid_input",
                    "error": "缺少可改字段（只支持enabled / remark / note）"}
        if "enabled" in patch and type(patch["enabled"]) is not bool:
            return {"ok": False, "status": "invalid_input",
                    "error": "enabled必须是布尔值 true/false"}
        limits = {"remark": 500, "note": 2000}
        for k in ("remark", "note"):
            if k not in patch:
                continue
            v = patch[k]
            if not isinstance(v, str):
                return {"ok": False, "status": "invalid_input",
                        "error": f"{k}必须是字符串"}
            if len(v) > limits[k]:
                return {"ok": False, "status": "invalid_input",
                        "error": f"{k}长度不能超过{limits[k]}"}
        try:
            with mod.nodes_lock(timeout=5.0):
                rerr = self._nodes_recovery_error_locked(mod)
                if rerr:
                    return {"ok": False, "status": "recovery_error", "error": rerr}
                all_nodes, meta = mod.load_library()
                hit = next((n for n in all_nodes if n.get("tag") == tag), None)
                if not hit:
                    return {"ok": False, "status": "not_found",
                            "error": f"没有tag={tag} 的节点"}
                for k in keys:
                    hit[k] = patch[k]
                if hit.get("enabled") is False and meta.get("manual_tag") == tag:
                    mod._clear_manual_tag(meta, "被用户禁用")
                try:
                    mod.save_nodes(all_nodes, meta=meta)
                except Exception as exc:
                    msg = "写入节点库失败，未修改：" + "%s: %s" % (
                        type(exc).__name__, exc)
                    self.log(msg[:300])
                    return {"ok": False, "status": "persist_failed", "error": msg}
        except mod.LockError as exc:
            return {"ok": False, "status": "locked",
                    "error": "节点库被占用，未修改：" + str(exc)}
        except mod.NodesReadError as exc:
            return {"ok": False, "status": "read_error",
                    "error": "读取节点库失败，未修改：" + str(exc)}
        self.log(f"节点池修改节点tag={tag} 字段={'/'.join(keys)}")
        return {"ok": True, "tag": tag, "node": self._node_public(hit)}

    def _sync_active_pool(self):
        """把pools\\pool.json原子同步到生效副本active\\pool.json（唯一临时名）。"""
        mod = self._pool()
        src = Path(mod.POOL_JSON)
        active = self._active_path(self._preset("pool") or {"id": "pool", "config_path": "pool.json"})
        active.parent.mkdir(parents=True, exist_ok=True)
        tmp = active.with_name(f"{active.name}.{os.getpid()}.{threading.get_ident()}.sync-new")
        try:
            tmp.write_bytes(src.read_bytes())
            os.replace(tmp, active)
        finally:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass
        self.log(f"已同步active/{active.name}（{src.stat().st_size} bytes）")
        return active

    @_locked
    def nodes_update(self):
        """更新订阅：重抓6个免费源 + 旧库，重建nodes.json与pool.json（会联网，约1分钟）。"""
        mod = self._pool()
        t0 = time.time()
        # 联网抓源之前先确认节点库恢复成功（失败时不能先把网络任务跑完再报错）
        try:
            with mod.nodes_lock(timeout=5.0):
                rerr = self._nodes_recovery_error_locked(mod)
                if rerr:
                    return {"ok": False, "error": rerr}
        except mod.LockError as exc:
            return {"ok": False, "error": "节点库被占用，未更新：" + str(exc)}
        try:
            all_nodes, pool, stats = mod.build()
        except mod.LockError as exc:
            self._nodes_recovery = {"ok": False, "status": "locked",
                                    "error": "节点库正被另一个进程操作：" + str(exc),
                                    "at": _now(), "action": "", "detail": ""}
            return {"ok": False, "error": "节点库被占用，未更新：" + str(exc)}
        except getattr(mod, "NodesReadError", RuntimeError) as exc:
            msg = "读取节点库失败，未更新：" + str(exc)
            self.log(msg[:300])
            return {"ok": False, "status": "read_error", "error": msg}
        except getattr(mod, "CommitRecoveryError", RuntimeError) as exc:
            msg = "节点库提交恢复失败，未更新：" + str(exc)
            self._nodes_recovery = {"ok": False, "status": "error", "error": msg[:1000],
                                    "at": _now(), "action": "", "detail": ""}
            self.log(msg[:300])
            return {"ok": False, "status": "recovery_error", "error": msg}
        by_src = {}
        for n in all_nodes:
            by_src[n.get("source", "")] = by_src.get(n.get("source", ""), 0) + 1
        enabled = sum(1 for n in all_nodes if n.get("enabled"))
        self.log(f"节点池更新订阅nodes={len(all_nodes)} enabled={enabled}")
        return {"ok": True, "total": len(all_nodes), "enabled": enabled, "by_source": by_src,
                "stats": dict(stats), "outbounds": len(pool["outbounds"]),
                "elapsed_s": round(time.time() - t0, 1)}

    @_locked
    def pool_build(self):
        """仅生成配置：按现有nodes.json重建pool.json，不联网、不启停内核。"""
        mod = self._pool()
        try:
            with mod.nodes_lock(timeout=5.0):
                rerr = self._nodes_recovery_error_locked(mod)
                if rerr:
                    return {"ok": False, "status": "recovery_error", "error": rerr}
                all_nodes, meta = mod.load_library()
                path = Path(mod.POOL_JSON)
                before = path.stat().st_size if path.is_file() else 0
                pool, _meta = mod.commit_library(all_nodes, meta)
                st = path.stat()
        except mod.LockError as exc:
            return {"ok": False, "status": "locked",
                    "error": "节点库被占用，未重建：" + str(exc)}
        except mod.NodesReadError as exc:
            return {"ok": False, "status": "read_error",
                    "error": "读取节点库失败，未重建：" + str(exc)}
        except getattr(mod, "CommitRecoveryError", RuntimeError) as exc:
            msg = "节点库提交恢复失败，未重建：" + str(exc)
            self._nodes_recovery = {"ok": False, "status": "error", "error": msg[:1000],
                                    "at": _now(), "action": "", "detail": ""}
            self.log(msg[:300])
            return {"ok": False, "status": "recovery_error", "error": msg}
        gen = {"path": str(path), "before": before, "after": st.st_size,
               "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime))}
        enabled = sum(1 for n in all_nodes if n.get("enabled"))
        self.log(f"节点池重建pool.json outbounds={len(pool['outbounds'])} bytes={st.st_size}")
        return {"ok": True, "outbounds": len(pool["outbounds"]), "enabled": enabled, "gen": gen}

    def _wait_port_open(self, port, timeout=12.0):
        """等出口端口真的开始监听。

        core.start() 只负责 Popen，内核进程起来到 bind 成功之间还有一小段时间；
        TUN 在端口没通时启动就是「接管了却无处转发」，所以这里必须等，不能一看没通就判失败。
        """
        end = time.time() + float(timeout)
        while time.time() < end:
            if self.port_open(int(port)):
                return True
            time.sleep(0.2)
        return self.port_open(int(port))

    def _wait_port_free(self, port, timeout=8.0):
        """stop() 之后监听套接字不一定立刻释放：起新内核前先等端口真空出来，否则start() 会拒绝。"""
        end = time.time() + float(timeout)
        while time.time() < end:
            if not self.port_open(int(port)):
                return True
            time.sleep(0.2)
        return not self.port_open(int(port))

    @_locked
    def pool_apply(self, full=False):
        """一键生成并应用：先出配置，再停掉在跑的内核，最后起pool预设。

        full=False（卡片点击 / pool.apply不带参）：只按现有nodes.json重算pool.json，秒回；
        full=True（节点页「一键生成并应用」）：先重抓订阅再重算，慢但会更新节点。
        两条路径都先出配置再停内核：build失败就原地返回，绝不把网络断掉却留个空配置。
        """
        try:
            build = self.nodes_update() if full else self.pool_build()
        except Exception as exc:      # 抓取/落盘异常也不能把内核停掉
            build = {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}
        cur = self.st.get("kernel_preset") or ""
        if not build.get("ok"):
            return {"ok": False, "error": build.get("error") or "重建配置失败", "from": cur or None,
                    "to": "pool", "stopped": None, "started": None, "build": build}
        stopped, pid = None, self.st.get("kernel_pid")
        port = int(self._preset("pool").get("port") or self.config["proxy"]["unified_port"])
        tun_was = self._tun_running()
        if pid and self._kernel_alive():
            if cur == "pool" and not full:
                return {"ok": True, "already_running": True, "from": "pool", "to": "pool",
                        "stopped": None, "started": pid, "build": build}
            if tun_was:      # TUN运行中：只换内核，TUN不重建
                sk = self.stop_kernel_only()
                if not sk.get("ok"):
                    return {"ok": False, "error": "旧内核未能终止，已取消应用：" + str(sk.get("error")),
                            "from": cur or None, "to": "pool", "stopped": None,
                            "started": None, "build": build, "kill": sk.get("kill")}
            else:
                stp = self.stop()          # 互斥：原有内核与节点池不能同时跑
                if not stp.get("ok"):
                    return {"ok": False, "error": "停止旧代理失败，已取消应用：" + str(stp.get("error")),
                            "from": cur or None, "to": "pool", "stopped": None,
                            "started": None, "build": build, "stop": stp}
            stopped = pid
            self._wait_port_free(port)   # 等17890真空出来，否则start会因「端口被占」拒绝
        started = self.start("pool")
        if started.get("ok"):
            if self.st.get("selected_kernel") != "pool":   # 卡片即切换：选中态跟着一起走，别留着旧预设
                self.st["selected_kernel"] = "pool"
                self._save_state()
            out = {"ok": True, "from": cur or None, "to": "pool", "stopped": stopped,
                   "started": started.get("pid"), "port": started.get("port"), "build": build}
            if tun_was:
                out["tun"] = self.tun_outlet_sync("pool")
            return out
        back = None
        if stopped and cur and cur != "pool" and self._preset(cur):
            self._wait_port_free(port)
            back = self.start(cur)       # 回滚：把刚才停掉的那条线起回来，绝不留在断网态
        return {"ok": False, "error": started.get("error") or "节点池内核启动失败",
                "from": cur or None, "to": "pool", "stopped": stopped, "started": None,
                "rolled_back_to": cur if (back or {}).get("ok") else None,
                "rollback": back, "build": build}

    @_locked
    def kernel_apply(self, preset_id):
        """切到某个原有内核：停掉另一条线的内核后再起这一条（两条线共用17890，不能同时跑）。"""
        preset_id = str(preset_id or "").strip()
        if not preset_id:
            return {"ok": False, "error": "缺少预设id"}
        if not self._preset(preset_id):
            return {"ok": False, "error": f"找不到内核预设 {preset_id}"}
        cur, pid = self.st.get("kernel_preset") or "", self.st.get("kernel_pid")
        running = self._kernel_alive()
        if running and cur == preset_id:
            return {"ok": True, "already_running": True, "from": cur, "to": preset_id,
                    "stopped": None, "started": pid, "build": None}
        stopped = None
        port = int(self._preset(preset_id).get("port") or self.config["proxy"]["unified_port"])
        tun_was = self._tun_running()
        if running:              # 换预设：先停（start会因为端口被占而拒绝）
            if tun_was:
                sk = self.stop_kernel_only()
                if not sk.get("ok"):
                    return {"ok": False, "error": "旧内核未能终止，已取消切换：" + str(sk.get("error")),
                            "from": cur or None, "to": preset_id, "stopped": None,
                            "started": None, "build": None, "kill": sk.get("kill")}
            else:
                stp = self.stop()
                if not stp.get("ok"):
                    return {"ok": False, "error": "停止旧代理失败，已取消切换：" + str(stp.get("error")),
                            "from": cur or None, "to": preset_id, "stopped": None,
                            "started": None, "build": None, "stop": stp}
            stopped = pid
            self._wait_port_free(port)
        r = self.start(preset_id)
        if r.get("ok"):
            if self.st.get("selected_kernel") != preset_id:   # 选中态跟随切换
                self.st["selected_kernel"] = preset_id
                self._save_state()
            out = {"ok": True, "from": cur or None, "to": preset_id, "stopped": stopped,
                   "started": r.get("pid"), "port": r.get("port"), "build": None}
            if tun_was:
                out["tun"] = self.tun_outlet_sync(preset_id)
            return out
        back = None
        if stopped and cur and cur != preset_id and self._preset(cur):
            self._wait_port_free(port)
            back = self.start(cur)   # 回滚：新的起不来就把原来那条起回去
        return {"ok": False, "error": r.get("error") or "内核启动失败", "from": cur or None,
                "to": preset_id, "stopped": stopped, "started": None,
                "rolled_back_to": cur if (back or {}).get("ok") else None,
                "rollback": back, "build": None}

    # ---------------------------------------------------------------- TUN接管层
    # 设计：出口内核（core管） ↔ 本机端点127.0.0.1:PORT ↔ 接管引擎（tun/ 管）
    # 两侧只靠「端点 + 规则集」对接，所以换出口内核不用重建网卡。

    def _make_tun_manager(self):
        if TunManager is None:
            self.log(f"TUN模块未加载（{_TUN_IMPORT_ERROR}），TUN功能不可用，其它功能不受影响")
            return None
        try:
            return TunManager(RUNTIME, log=self.log)
        except Exception as e:  # noqa: BLE001
            self.log(f"TUN管理器初始化失败：{type(e).__name__}: {e}")
            return None

    def _adapter(self, preset_id=None):
        """取某个内核的适配器（不启停，纯查询）。"""
        if adapter_mod is None:
            return None
        pid = str(preset_id or self._selected_kernel_id() or "")
        preset = self._preset(pid)
        if not preset:
            return None
        return adapter_mod.KernelAdapter(preset, core=self)

    def _outlet_process_names(self, adapter=None):
        """该被排除在 TUN 之外的进程名：所有内核预设 + 当前内核 + TUN 引擎。

        为什么要把「所有预设」都列上：只写当前内核的话，热切换内核后这条规则就过期了，
        新内核自己连节点的流量会回进 TUN，形成路由循环（2026-12-14 实测踩到：
        从 clash.meta 切到 sing-box 后，旧规则还留着 clash.meta 的进程名）。
        """
        names = []
        for k in self.config.get("kernels") or []:
            exe = str(k.get("exe") or "").replace("\\", "/").rstrip("/").split("/")[-1]
            if exe:
                names.append(exe)
        if adapter is not None:
            names += adapter.outbound_process_names()
        engine = str(resolve_path(self.tun_cfg().get("exe")) or "")
        engine_name = engine.replace("\\", "/").rstrip("/").split("/")[-1]
        if engine_name:
            names.append(engine_name)
        out = []
        for n in names:
            if n and n.lower() not in [x.lower() for x in out]:
                out.append(n)
        return out

    def tun_rule_set(self, adapter=None):
        procs = self._outlet_process_names(adapter)
        return rule_mod.build_rule_set(self.tun_cfg(), outlet_procs=procs)

    def tun_ctx(self, preset_id=None, ensure_kernel=True):
        """拼出一次 TUN 启动所需的全部上下文。

        分四个阶段，前一阶段失败就**什么都不改**地返回；后一阶段失败按记录回滚：
          1 静态预检（管理员、wintun、引擎版本、clash_api 端口、残留网卡）——不启内核、不动系统代理；
          2 准备出口（接管孤儿或启动内核、等端口、按真实入站握手定端点）；
          3 还原系统代理（记录进入前的 HKCU 原值，供回滚）；
          4 生成规则集与上下文。
        回滚只撤自己做的：临时起的出口内核、刚还原的系统代理，绝不碰别人的进程。
        """
        if self.tun is None or tun_builder is None or rule_mod is None or adapter_mod is None:
            return {"ok": False, "error": f"TUN模块未加载：{_TUN_IMPORT_ERROR or '未知原因'}"}
        tun = self.tun_cfg()
        adapter = self._adapter(preset_id)
        if adapter is None:
            return {"ok": False, "error": "没有选中任何内核，无法确定TUN出口"}
        compat = adapter.compat()
        internal = adapter.local_inbound_hint()
        port = int(adapter.preset.get("port") or (self.config.get("proxy") or {}).get("unified_port") or 17890)
        warns = []

        # ---- 阶段 1：静态预检（不启内核、不动系统代理）
        engine_exe = resolve_path(tun.get("exe"))
        engine_dir = resolve_path(tun.get("work_dir")) or str(Path(engine_exe).parent)
        pre = self.tun.preflight_static({
            "tun": tun,
            "engine": {"exe": engine_exe, "work_dir": engine_dir},
            "outlet": {"type": "socks", "host": "127.0.0.1", "port": port},
        })
        if not pre["ok"]:
            self.log("TUN 预检未通过（未启内核、未动系统代理）：" + "、".join(pre["failed"]))
            return {"ok": False, "phase": "preflight",
                    "error": "预检未通过：" + "、".join(pre["failed"]),
                    "preflight": pre, "compat": compat, "preset": adapter.id}

        endpoint = None if internal else adapter.preferred_endpoint(port)
        if endpoint is None and not internal:
            return {"ok": False, "phase": "preflight", "compat": compat, "preset": adapter.id,
                    "error": f"内核「{adapter.preset.get('label') or adapter.id}」"
                             f"不提供可用的本地代理入站（{compat['reason']}），无法作为TUN出口；"
                             f"已保留其原有使用方式"}
        if internal:
            if not ensure_kernel:
                return {"ok": False, "preset": adapter.id, "phase": "preflight",
                        "error": f"内核「{adapter.preset.get('label') or adapter.id}」的端口由程序内部决定，"
                                 f"必须先启动它才能识别本地代理端口；请直接在TUN卡片上启用"}
            warns.append(f"内核「{adapter.preset.get('label') or adapter.id}」的端口由程序内部决定："
                         f"启动后自动识别它的本地代理端口")

        rb = {"started_kernel": False, "proxy_prev": None}

        def fail(phase, msg, **extra):
            undone = self._tun_rollback(rb, msg)
            out = {"ok": False, "phase": phase, "error": msg, "preset": adapter.id,
                   "rolled_back": undone}
            out.update(extra)
            return out

        # ---- 阶段 2：准备出口
        if ensure_kernel:
            kpid = self.st.get("kernel_pid")
            kinfo = proc_identity(kpid) if kpid else {"status": STATUS_EXITED}
            kstat = kinfo.get("status") or STATUS_UNKNOWN
            if kpid and kstat == STATUS_UNKNOWN:
                return fail("outlet", f"出口内核进程 pid={kpid} 状态无法确认"
                                      f"（{kinfo.get('error') or '查询失败'}）：不能确认已退出，"
                                      f"拒绝启动/接管 TUN")
            kalive = bool(kpid) and kstat == STATUS_RUNNING
            cur = self.st.get("kernel_preset") or ""
            preset_exe = resolve_path(adapter.preset.get("exe"))
            existing_verified = False
            if kalive:
                # 已有 kernel_pid 的快速通道不能只看 PID 存活：必须核对完整身份，
                # 否则 PID 被复用（其他 EXE 或同 EXE 新实例）会被误当成本项目内核。
                actual_exe = kinfo.get("exe")
                actual_created = kinfo.get("created")
                state_exe = str(self.st.get("kernel_exe") or "")
                state_created = self.st.get("kernel_created")
                id_err = ""
                if not actual_exe:
                    id_err = ("读不到实际 EXE 路径"
                              + (f"（{kinfo.get('exe_error')}）" if kinfo.get("exe_error") else ""))
                elif not state_exe:
                    id_err = "state.json 缺少 kernel_exe 记录"
                elif not same_path(actual_exe, state_exe):
                    id_err = (f"实际 EXE（{actual_exe}）与 state.json kernel_exe（{state_exe}）不一致")
                elif actual_created is None:
                    id_err = ("读不到实际进程创建时间"
                              + (f"（{kinfo.get('created_error')}）"
                                 if kinfo.get("created_error") else ""))
                elif state_created is None:
                    id_err = "state.json 缺少 kernel_created 记录"
                else:
                    try:
                        created_matches = int(actual_created) == int(state_created)
                    except (TypeError, ValueError):
                        created_matches = False
                    if not created_matches:
                        id_err = (f"实际创建时间（{actual_created}）与 state.json "
                                  f"kernel_created（{state_created}）不一致（PID 可能被复用）")
                if not id_err:
                    if cur == adapter.id:
                        if not preset_exe or not same_path(actual_exe, preset_exe):
                            id_err = (f"实际 EXE（{actual_exe}）与当前 preset {adapter.id} "
                                      f"目标 EXE（{preset_exe or '未知'}）不一致")
                    else:
                        # 旧 preset 与当前不同：只有能证明该进程确实是旧 preset 的
                        # 目标 EXE 且 state 身份完整时，才沿用受控停止旧内核->启动新内核；
                        # 否则按身份不一致 fail-closed，绝不进入 orphan adoption。
                        old_preset = self._preset(cur) if cur else None
                        old_exe = resolve_path(old_preset.get("exe")) if old_preset else ""
                        if not cur or not old_preset or not old_exe \
                                or not same_path(actual_exe, old_exe):
                            id_err = (f"旧 kernel_preset={cur!r} 与当前 preset {adapter.id} 不一致，"
                                      f"且实际 EXE（{actual_exe}）不能证明属于旧 preset 目标 EXE"
                                      f"（{old_exe or '未知'}）")
                        elif preset_exe and same_path(actual_exe, preset_exe):
                            id_err = (f"旧 kernel_preset={cur!r} 与当前 preset {adapter.id} 不一致，"
                                      f"且实际 EXE 同时匹配当前 preset 目标 EXE，"
                                      f"无法确认是旧 preset 内核")
                if id_err:
                    msg = (f"已有出口内核 pid={kpid} 身份校验失败：{id_err}；"
                           f"保留原状态与现场，不 taskkill、不启动新内核、不认领外部进程")
                    self.log(msg)
                    return fail("outlet", msg)
                existing_verified = True
            if not existing_verified and not internal and self.port_open(port):
                # 端口上已经有东西在听：如果它正是本预设的内核（上一次面板退出后留下的孤儿），
                # 直接接管它当出口；别拒绝启动，也别另起一个（另起必然因端口被占失败）。
                owner = self.port_owner(port)
                owner_pid = owner.get("pid")
                owner_exe = str(owner.get("exe") or "")
                if not owner_pid:
                    return fail("outlet", f"端口{port}被占用但无法识别占用进程 PID；"
                                          f"无法证明归属，拒绝认领、不杀它，请先处理掉它再启用TUN")
                if owner_exe not in ("", "未知") and preset_exe \
                        and not same_path(owner_exe, preset_exe):
                    return fail("outlet", f"端口{port}被别的程序占着（pid={owner_pid}, "
                                          f"exe={owner_exe}），它不是本预设的内核；"
                                          f"按约定不杀它，请先处理掉它再启用TUN")

                def reject_adopt(reason):
                    msg = (f"端口{port}被进程占用（pid={owner_pid}, exe={owner_exe or '未知'}），"
                           f"但无法证明它是本项目上次遗留的出口内核：{reason}；"
                           f"拒绝认领、不杀它，请先处理掉它再启用TUN")
                    self.log(msg)
                    return fail("outlet", msg)

                oinfo = proc_identity(owner_pid)
                ostat = oinfo.get("status") or STATUS_UNKNOWN
                if ostat == STATUS_UNKNOWN:
                    return reject_adopt("进程状态无法确认（"
                                        + (oinfo.get("error") or "查询失败") + "）")
                if ostat != STATUS_RUNNING:
                    return reject_adopt("占用进程已不在运行（状态=" + ostat + "）")
                actual_exe = oinfo.get("exe")
                if not actual_exe:
                    return reject_adopt("读不到当前进程 EXE 路径"
                                        + (f"（{oinfo.get('exe_error')}）"
                                           if oinfo.get("exe_error") else ""))
                if not preset_exe or not same_path(actual_exe, preset_exe):
                    return fail("outlet", f"端口{port}被别的程序占着（pid={owner_pid}, "
                                          f"exe={actual_exe}），它不是本预设的内核；"
                                          f"按约定不认领、不杀它，请先处理掉它再启用TUN")
                if owner_exe not in ("", "未知") and not same_path(owner_exe, actual_exe):
                    return reject_adopt("端口占用查询的 EXE 与进程身份查询的 EXE 不一致")
                created = oinfo.get("created")
                if created is None:
                    return reject_adopt("读不到进程创建时间"
                                        + (f"（{oinfo.get('created_error')}）"
                                           if oinfo.get("created_error") else ""))
                old_pid = self.st.get("kernel_pid")
                if old_pid is not None:
                    try:
                        pid_matches = int(old_pid) == int(owner_pid)
                    except (TypeError, ValueError):
                        pid_matches = False
                    if not pid_matches:
                        return reject_adopt(f"旧状态记录的 PID={old_pid} 与占用进程 PID 不一致")
                old_exe = str(self.st.get("kernel_exe") or "")
                if old_exe and not same_path(old_exe, actual_exe):
                    return reject_adopt(f"旧状态记录的 EXE={old_exe} 与占用进程 EXE 不一致")
                old_created = self.st.get("kernel_created")
                if old_created is not None:
                    try:
                        same_created = int(old_created) == int(created)
                    except (TypeError, ValueError):
                        same_created = False
                    if not same_created:
                        return reject_adopt("旧状态记录的创建时间与占用进程不一致")
                cmdline = proc_cmdline(owner_pid)
                run_path = cmdline_run_config_path(cmdline)
                if not run_path:
                    return reject_adopt("命令行未指向本项目 runtime/run 内的有效运行配置副本")
                self.st.update({"kernel_pid": int(owner_pid), "kernel_exe": actual_exe,
                                "kernel_created": int(created),
                                "kernel_preset": adapter.id,
                                "protocol": adapter.preset.get("protocol") or "mixed"})
                self._save_state()
                kalive, cur = True, adapter.id
                warns.append(f"端口{port}上已有本项目的内核在跑（pid={owner_pid}），"
                             f"已接管它当出口，没有另起进程")
                self.log(f"接管了端口{port}上的既有内核 pid={owner_pid}（preset={adapter.id}）")
            if not (kalive and cur == adapter.id):
                if kalive:
                    # 换一条线：两条线共用统一端口，必须先把旧的停下
                    sk = self.stop_kernel_only()
                    if not sk.get("ok"):
                        return fail("outlet", "旧出口内核未能终止，无法切换：" + str(sk.get("error")))
                    self._wait_port_free(port)
                r = self.start(adapter.id, apply_scope=False, allow_internal=internal)
                if not r.get("ok"):
                    return fail("outlet", f"出口内核启动失败：{r.get('error')}")
                rb["started_kernel"] = True
                self.log(f"为TUN启动了出口内核 {adapter.id}（不改系统代理）")

            # 端点按「生效配置里真实存在的入站 + 握手」定，不靠 preset.port 猜
            resolved, why = self._resolve_outlet_endpoint(adapter, port, internal=internal)
            if resolved is None:
                return fail("outlet", why)
            if resolved["port"] != port or (endpoint and resolved["type"] != endpoint["type"]):
                warns.append(f"出口按实际监听确定：127.0.0.1:{resolved['port']}（{resolved['type']}）")
                self.log(f"出口端点按实测确定：127.0.0.1:{resolved['port']}（{resolved['type']}）")
            endpoint = resolved
        elif endpoint is None:
            return fail("outlet", "无法确定出口端点")

        # ---- 阶段 3：还原系统代理（记录原值以便回滚）
        if self.st.get("system_proxy_modified"):
            rb["proxy_prev"] = dict(self.st.get("proxy_original") or {})
            rp = self.restore_proxy()
            if not rp.get("ok"):
                rb["proxy_prev"] = None
                return fail("proxy", f"还原系统代理失败：{rp.get('error')}")
            self.log("进入TUN模式前已还原系统代理（TUN接管一切，避免两道分流叠加）")

        # ---- 阶段 4：规则与上下文
        rule_set = self.tun_rule_set(adapter)
        warns += rule_set.get("warnings") or []
        # DNS 与连接规则的映射边界要如实告知（ip_cidr/port/进程类条件 DNS 阶段用不上）
        warns += tun_builder.dns_mapping_notes(rule_set)
        udp = adapter.udp_state()
        policy, udp_reason = adapter.udp_policy((tun or {}).get("udp"))
        if udp_reason:
            warns.append(udp_reason)
        if policy != (tun or {}).get("udp"):
            tun = dict(tun or {}, udp=policy)
        return {
            "ok": True,
            "tun": tun,
            "rule_set": rule_set,
            "outlet": endpoint,
            "udp_capable": udp,
            "warnings": warns,
            "outlet_preset": adapter.id,
            "outlet_label": adapter.preset.get("label") or adapter.id,
            "engine": {"exe": engine_exe, "work_dir": engine_dir},
            "_rollback": rb,
        }

    def _effective_config_path(self, adapter):
        """当前实际拿去启动的配置文件（优先 run 副本，其次 active 副本）。"""
        run = Path(self.st.get("run_copy") or "")
        if run.is_file() and self.st.get("kernel_preset") == adapter.id:
            return str(run)
        preset = self._preset(adapter.id)
        if not preset:
            return ""
        ap = self._active_path(preset)
        return str(ap) if ap.is_file() else ""

    def _resolve_outlet_endpoint(self, adapter, port, internal=False):
        """确定出口端点：先按配置里的真实入站逐个握手，实在不行再退回声明值。

        返回 (endpoint, 说明)；endpoint 为 None 时说明里是失败原因。
        """
        if internal:
            det = self._detect_outlet(adapter.id)
            if not det:
                return None, ("内核已启动，但没识别出可用的本地代理：它的监听端口里没有能完成"
                              "SOCKS5或HTTP握手的（也可能它根本没开本地代理）。TUN不启动。")
            return ({"type": "socks" if det["kind"] == "socks" else "http",
                     "host": "127.0.0.1", "port": det["port"]},
                    f"已识别本地入站 127.0.0.1:{det['port']}（{det['kind']}）")

        cands = adapter.inbound_candidates(self._effective_config_path(adapter))
        for c in cands:
            if not self.port_open(c["port"]):
                continue
            real = self._probe_endpoint(c["port"])
            if real:
                return ({"type": real, "host": "127.0.0.1", "port": c["port"]},
                        f"127.0.0.1:{c['port']} 握手为 {real}")
        # 候选都没回应：等一会儿再试一次（内核可能刚起）
        if self._wait_port_open(port):
            real = self._probe_endpoint(port)
            if real:
                return ({"type": real, "host": "127.0.0.1", "port": port},
                        f"127.0.0.1:{port} 握手为 {real}")
        det = self._detect_outlet(adapter.id, exclude_ports=())
        if det:
            return ({"type": "socks" if det["kind"] == "socks" else "http",
                     "host": "127.0.0.1", "port": det["port"]},
                    f"按实际监听识别为 127.0.0.1:{det['port']}（{det['kind']}）")
        owner = self.port_owner(port) if self.port_open(port) else {}
        return None, (f"出口端口{port}等了25秒仍未监听，配置里声明的入站也没一个能完成握手，TUN不启动。"
                      f"先看内核日志：{Path(self.st.get('run_copy') or '').name or '未生成副本'}"
                      + (f"；端口现被{owner.get('exe')}(pid={owner.get('pid')})占着" if owner else ""))

    def _tun_rollback(self, rb, reason):
        """撤回 tun_ctx 期间自己造成的副作用（只撤自己的）。"""
        undone = []
        prev = (rb or {}).get("proxy_prev")
        if prev is not None:
            try:
                self._restore_orig_proxy(prev)
                cur = self._read_proxy_fields()
                if not self._proxy_fields_equal(prev, cur):
                    raise RuntimeError("回读与进入TUN前的值不一致")
                self.st["system_proxy_modified"] = True
                self.st["proxy_original"] = prev
                self._save_state()
                undone.append("系统代理已恢复成进入TUN前的状态")
            except Exception as e:  # noqa: BLE001
                undone.append(f"系统代理回滚失败：{e}")
        if (rb or {}).get("started_kernel"):
            try:
                sk = self.stop_kernel_only()
                if sk.get("ok"):
                    undone.append("已停掉本次为TUN临时启动的出口内核")
                else:
                    undone.append("出口内核回滚失败：" + str(sk.get("error")))
            except Exception as e:  # noqa: BLE001
                undone.append(f"出口内核回滚失败：{e}")
        self.log(f"TUN 启动未完成（{reason}），回滚：{'；'.join(undone) or '无副作用'}")
        return undone

    def _probe_endpoint(self, port):
        """握手确认这个端口说的是 socks 还是 http（""=没回应）。

        为什么不能只信能力表：xray 的 17890 是 http 入站（socks 留在 1080），
        按表选 socks 会让 TUN 的 socks-out 全部握手失败（2026-12-14 实测：
        probe(17890)='http'，而能力表说 socks5 可用）。
        """
        try:
            from tun import detect as tun_detect
            return tun_detect.probe(int(port))
        except Exception as e:  # noqa: BLE001
            self.log(f"端口协议探测失败：{type(e).__name__}: {e}")
            return ""

    def _detect_outlet(self, preset_id, exclude_ports=()):
        """识别内核实际在听的本地代理端口（netstat + SOCKS5/HTTP 最小握手）。

        用于两类情况：预设自己写不出端口（protocol=internal，如 psiphon），
        以及预设端口没通（内核退了到别的端口）。识别不到就返回 None，绝不瞎猜。
        """
        pid = self.st.get("kernel_pid")
        if not pid or not self._kernel_alive():
            return None
        try:
            from tun import detect as tun_detect
        except Exception as e:  # noqa: BLE001
            self.log(f"本地入站识别不可用：{type(e).__name__}: {e}")
            return None
        try:
            hit = tun_detect.find_outlet(int(pid), exclude=exclude_ports)
        except Exception as e:  # noqa: BLE001
            self.log(f"本地入站识别失败：{type(e).__name__}: {e}")
            return None
        if hit:
            self.log(f"已识别内核 {preset_id} 的本地入站 127.0.0.1:{hit['port']}（{hit['kind']}）")
        return hit

    def stop_kernel_only(self):
        """只停内核与代理方式的临时副本，不回滚TUN。"""
        with self.lock:
            kres = self._kill_owned("kernel_pid", "kernel_exe", "内核")
            if not kres.get("ok"):
                self._save_state()
                return {"ok": False,
                        "error": "内核进程未能终止：" + str(kres.get("detail") or kres.get("status")),
                        "kill": kres}
            self.st.update({"run_copy": "", "started_at": "",
                            "port_changes": [], "port_warning": ""})
            self._save_state()
        return {"ok": True, "kill": kres}

    @_locked
    def tun_preflight(self, preset_id=None):
        """只读预检：不启内核、不动系统代理、不建网卡。

        静态项（权限/驱动/引擎/clash_api端口/残留网卡）来自 TunManager.preflight_static；
        出口项只看「当前有没有任何一个声明的入站在听」——预检阶段不去启动内核，
        真正的出口准备发生在 tun_start 的阶段 2。
        """
        if self.tun is None:
            return {"ok": False, "error": f"TUN 模块未加载：{_TUN_IMPORT_ERROR or '未知原因'}"}
        tun = self.tun_cfg()
        adapter = self._adapter(preset_id)
        if adapter is None:
            return {"ok": False, "error": "没有选中任何内核，无法确定TUN出口"}
        engine_exe = resolve_path(tun.get("exe"))
        engine_dir = resolve_path(tun.get("work_dir")) or str(Path(engine_exe).parent)
        port = int(adapter.preset.get("port")
                   or (self.config.get("proxy") or {}).get("unified_port") or 17890)
        static = self.tun.preflight_static({
            "tun": tun, "engine": {"exe": engine_exe, "work_dir": engine_dir},
            "outlet": {"type": "socks", "host": "127.0.0.1", "port": port}})
        checks = list(static.get("checks") or [])
        cands = adapter.inbound_candidates(self._effective_config_path(adapter))
        listening = [c["port"] for c in cands if self.port_open(c["port"])]
        # 出口不要求现在就绪：启用TUN的阶段2会先把它拉起来。这里只如实报当前状态，
        # 否则「内核没跑」会被误当成「不能启用」，把本来能自动完成的事挡在门外。
        checks.append({"key": "outlet", "ok": bool(listening), "required": False,
                       "detail": (f"出口在听：{listening}" if listening else
                                  f"候选端口{ [c['port'] for c in cands] }都没在听；"
                                  f"启用TUN时会先启动出口内核，再建卡")})
        failed = [c["key"] for c in checks if c["required"] and not c["ok"]]
        warns = []
        if not listening:
            warns.append("出口内核现在没在跑：启用时会先启动它，再建 TUN 网卡")
        udp = adapter.udp_state()
        if udp is None:
            warns.append("出口内核 UDP 未验证：TUN 下 UDP 可能不通")
        elif udp is False:
            warns.append("出口内核不支持 UDP：启用时会自动把 tun.udp 设为 block（显式拒绝）")
        return {"ok": not failed, "checks": checks, "failed": failed,
                "tun_enabled": (tun.get("enabled")
                                if isinstance(tun.get("enabled"), bool) else None),
                "outlet": {"type": (listening and "auto") or "socks", "host": "127.0.0.1",
                           "port": (listening or [port])[0]},
                "outlet_label": adapter.preset.get("label") or adapter.id,
                "warnings": warns}

    def kernel_ensure(self):
        """恢复/自启动用：确保出口内核在跑；不碰 TUN、系统代理和代理对象选择。"""
        with self.lock:
            pid = self.st.get("kernel_pid")
            if pid:
                info = proc_identity(pid)
                stat = info.get("status") or STATUS_UNKNOWN
                if stat == STATUS_UNKNOWN:
                    return {"ok": False, "state": "unknown",
                            "error": f"内核进程 pid={pid} 状态无法确认"
                                     f"（{info.get('error') or '查询失败'}），保留现场"}
                if stat == STATUS_RUNNING:
                    actual_exe = info.get("exe")
                    state_exe = str(self.st.get("kernel_exe") or "")
                    actual_created = info.get("created")
                    state_created = self.st.get("kernel_created")
                    id_err = ""
                    if not actual_exe or not state_exe or not same_path(actual_exe, state_exe):
                        id_err = "实际 EXE 与 state.json 记录不一致或不可读"
                    elif actual_created is None or state_created is None:
                        id_err = "进程创建时间不可读或未记录"
                    else:
                        try:
                            if int(actual_created) != int(state_created):
                                id_err = "进程创建时间与 state.json 记录不一致"
                        except (TypeError, ValueError):
                            id_err = "进程创建时间记录格式非法"
                    if id_err:
                        return {"ok": False,
                                "error": f"已有内核 pid={pid} 身份校验失败：{id_err}；保留现场，不启动第二个内核"}
                    return {"ok": True, "already_running": True, "pid": pid,
                            "preset": self.st.get("kernel_preset") or "",
                            "port": (self._preset(self.st.get("kernel_preset")) or {}).get("port")
                                    or self.config["proxy"]["unified_port"]}
            sel = self._selected_kernel_id()
            if not sel:
                return {"ok": False, "error": "没有可用的内核预设"}
            r = self.start(sel)
            if isinstance(r, dict):
                r.setdefault("preset", sel)
                r["kernel_running"] = bool(r.get("ok"))
            return r

    def tun_start(self, preset_id=None):
        """启用TUN：确保出口内核在跑 -> 生成配置 -> 引擎校验 -> 拉起 -> 校验网卡。"""
        if self.tun is None:
            return {"ok": False, "error": f"TUN模块未加载：{_TUN_IMPORT_ERROR or '未知原因'}"}
        self._tun_retry_cancel()
        with self.lock:
            ctx = self.tun_ctx(preset_id)
            if not ctx.get("ok"):
                return ctx
            r = self.tun.start(ctx)
        if r.get("ok"):
            r["outlet"] = ctx["outlet"]
            r["outlet_label"] = ctx["outlet_label"]
            r["udp"] = ctx["udp_capable"]
            r["notes"] = tun_builder.describe(ctx["rule_set"], ctx["tun"], ctx["outlet"],
                                             ctx["udp_capable"])
            self.log("TUN模式已接管系统流量")
        return r

    def _tun_retry_cancel(self):
        """取消尚未触发的 TUN 自动重试（用户改主意/已成功启动时调用）。"""
        with self.lock:
            self._tun_retry_token = None

    def _tun_retry_later(self, delay, preset_id=None):
        """冷启动建卡失败后安排一次后台自动重试（只重试一次，可被取消/覆盖）。"""
        with self.lock:
            token = object()
            self._tun_retry_token = token

        def worker():
            try:
                time.sleep(max(0.0, float(delay)))
            except Exception:
                return
            with self.lock:
                if getattr(self, "_tun_retry_token", None) is not token:
                    return
                self._tun_retry_token = None
                if self.tun is None:
                    return
                if self.tun.st.get("state") in ("running", "starting", "stopping"):
                    return
                try:
                    r = self.tun_start(preset_id)
                except Exception as e:  # noqa: BLE001
                    self.log(f"TUN 自动重试异常：{type(e).__name__}: {e}")
                    return
                if not isinstance(r, dict) or r.get("ok") is not True:
                    err = (r.get("error") if isinstance(r, dict) else None) or "未知原因"
                    self.log("TUN 自动重试失败：" + str(err)[:200])
                    return
                saved = self._tun_flag(True, clear_migrated=True)
                self.log("TUN 自动重试成功：已接管系统流量" +
                         ("" if saved.get("ok") else "（写回 tun.enabled 失败：" +
                          str(saved.get("error") or "未知原因") + "）"))

        th = threading.Thread(target=worker, name="tun-retry", daemon=True)
        th.start()
        return {"scheduled": True, "after_s": float(delay), "preset": preset_id or ""}

    def _tun_flag(self, on, clear_migrated=None):
        """把 tun.enabled 与 tun_enabled 镜像写成 on（运行态与用户意图保持一致）。

        TUN 确实关掉时，active_objects 里的 "tun" 也要摘掉：否则界面会一直显示
        「生效中：TUN全局接管」，而实际早已回到 off。
        clear_migrated=True 只在用户明确启用 TUN 且保存成功时清除旧配置迁移标记。
        返回保存结果 dict（ok/error/had_marker/marker_cleared），不吞写入失败。
        """
        if clear_migrated is None:
            clear_migrated = bool(on)
        with self.lock:
            cfg = json.loads(json.dumps(self.config))
            tun_cfg = cfg.setdefault("tun", {})
            had_marker = isinstance(tun_cfg, dict) and "_migrated_from" in tun_cfg
            if not isinstance(tun_cfg, dict):
                tun_cfg = {}
                cfg["tun"] = tun_cfg
            tun_cfg["enabled"] = bool(on)
            cfg["tun_enabled"] = bool(on)
            if clear_migrated:
                tun_cfg.pop("_migrated_from", None)
            px = cfg.setdefault("proxy", {})
            if not on:
                act = [x for x in (px.get("active_objects") or []) if x != "tun"]
                px["active_objects"] = act
                px["scope"] = "tun" if "tun" in act else (("browser" if act else "none"))
            try:
                saved = self.save_config(cfg)
            except Exception as e:  # noqa: BLE001
                saved = {"ok": False, "error": f"{type(e).__name__}: {e}"}
            saved_ok = isinstance(saved, dict) and saved.get("ok") is True
            err = ""
            if not saved_ok:
                err = str(saved.get("error") if isinstance(saved, dict) else "保存返回值不是对象")
                self.log(f"写回 tun.enabled 失败：{err}")
            return {"ok": saved_ok, "error": err, "had_marker": had_marker,
                    "marker_cleared": bool(clear_migrated and had_marker and saved_ok)}

    @_locked
    def tun_stop(self, reason="用户关闭TUN"):
        """关闭TUN：停引擎 -> 校验网卡/路由回收 -> 系统代理保持用户原值（不自动重挂）。

        只有确认关闭才把 tun.enabled 复位成 false；关闭失败时保留 true，
        这样「用户意图」与「实际仍在接管」不会互相矛盾。
        """
        if self.tun is None:
            return {"ok": False, "error": f"TUN模块未加载：{_TUN_IMPORT_ERROR or '未知原因'}"}
        self._tun_retry_cancel()
        with self.lock:
            r = self.tun.stop(reason)
        if r.get("ok"):
            self._tun_flag(False)
            self.log("TUN已关闭，系统代理仍是你原本的设置（未自动改写）")
        else:
            self.log("TUN未确认关闭，tun.enabled保持true：" + "；".join(r.get("problems") or []))
        return r

    @_locked
    def tun_recover(self):
        """把「上次没退干净」的现场收拾掉：停残留引擎、禁残留网卡、核对路由、回到 off。"""
        if self.tun is None:
            return {"ok": False, "error": f"TUN 模块未加载：{_TUN_IMPORT_ERROR or '未知原因'}"}
        with self.lock:
            r = self.tun.recover()
        self.log(f"TUN 复位：{r.get('detail') or r.get('state')}")
        return r

    @_locked
    def tun_set_enabled(self, on, preset_id=None):
        """面板开关：启停TUN并记住意图（只改tun.enabled，不碰代理对象选择）。"""
        if self.tun is None:
            return {"ok": False, "error": f"TUN模块未加载：{_TUN_IMPORT_ERROR or '未知原因'}"}
        on = bool(on)
        self._tun_retry_cancel()
        if on and self.tun is not None and self.tun.st.get("state") == "running":
            # 已经在跑：幂等返回成功。否则连点两次会弹「TUN已在运行」的失败，白吓一跳。
            pid = self.tun.st.get("pid")
            if pid and self._tun_engine_alive():
                with self.lock:
                    saved = self._tun_flag(True, clear_migrated=True)
                out = {"ok": True, "state": "running", "pid": pid, "already": True,
                       "saved": bool(saved.get("ok"))}
                if saved.get("had_marker"):
                    out["migration_marker_cleared"] = bool(saved.get("marker_cleared"))
                if not saved.get("ok"):
                    warn = "TUN已在运行，但写config.json失败：" + str(saved.get("error") or "未知原因")
                    if saved.get("had_marker"):
                        warn += "；旧迁移标记未确认清除"
                    out["warnings"] = [warn]
                return out
        r = self.tun_start(preset_id) if on else self.tun_stop("关闭TUN模式")
        if not r.get("ok"):
            if on and r.get("retryable"):
                # 驱动冷启动：替用户自动再试一次，免得点一次失败就得再点一次
                r["retry"] = self._tun_retry_later(10.0, preset_id)
                self.log("首次建卡失败（可重试），已安排10秒后自动重试一次")
            return r
        with self.lock:
            saved = self._tun_flag(on, clear_migrated=bool(on))
        r["saved"] = bool(saved.get("ok"))
        if on and saved.get("had_marker"):
            r["migration_marker_cleared"] = bool(saved.get("marker_cleared"))
        if not saved.get("ok"):
            warn = "运行态已切换，但写config.json失败：" + str(saved.get("error") or "未知原因")
            if on and saved.get("had_marker"):
                warn += "；旧迁移标记未确认清除"
            r["warnings"] = (r.get("warnings") or []) + [warn]
        return r

    @_locked
    def tun_outlet_sync(self, preset_id=None):
        """出口内核变了：端点未变就不碰TUN；类型变了只切selector（不重建网卡）。"""
        if self.tun is None:
            return {"ok": True, "skipped": True}
        st = self.tun.st.get("state")
        if st != "running":
            return {"ok": True, "skipped": True, "detail": "TUN未运行"}
        adapter = self._adapter(preset_id)
        if adapter is None:
            return {"ok": False, "error": "找不到目标内核，TUN出口未更新"}
        cur = self.tun.st.get("outlet") or {}
        port = int(adapter.preset.get("port") or 17890)
        ep = adapter.preferred_endpoint(port)
        if ep is None:
            return {"ok": False,
                    "error": f"新内核「{adapter.preset.get('label') or adapter.id}」没有可用的本地代理入站，"
                             f"TUN不能转给它（保持原出口，不会静默换成别的内核）"}
        label = adapter.preset.get("label") or adapter.id
        if int(cur.get("port") or 0) != ep["port"]:
            # 端口真变了才重写配置 + 受控重启（同一端口换内核不会走到这里）
            ctx = self.tun_ctx(adapter.id, ensure_kernel=False)
            if not ctx.get("ok"):
                return ctx
            try:
                stop_res = self.tun.stop("出口端口变化，受控重启")
            except Exception as e:  # noqa: BLE001
                msg = (f"TUN受控重启失败：停止旧TUN异常（{type(e).__name__}: {e}）；"
                       f"拒绝启动新配置")
                self.log(msg)
                return {"ok": False, "error": msg, "stage": "stop", "label": adapter.id}
            if not isinstance(stop_res, dict) or stop_res.get("ok") is not True:
                if isinstance(stop_res, dict):
                    detail = (stop_res.get("error")
                              or "；".join(str(x) for x in (stop_res.get("problems") or []))
                              or f"ok={stop_res.get('ok')!r}")
                else:
                    detail = f"stop 返回值不是对象（{type(stop_res).__name__}）"
                msg = f"TUN受控重启失败：旧TUN未能确认停止（{detail}）；拒绝启动新配置"
                self.log(msg)
                return {"ok": False, "error": msg, "stage": "stop",
                        "stop": stop_res, "label": adapter.id}
            r_start = self.tun.start(ctx)
            if isinstance(r_start, dict) and r_start.get("ok") is True:
                self.tun.update_outlet_label(label, adapter.id)
            return r_start
        self.tun.update_outlet_label(label, adapter.id)
        real = self._probe_endpoint(ep["port"])
        if real and real != ep["type"]:
            ep = dict(ep, type=real)
            self.log(f"切换后按实测校正出口类型：{ep['port']} -> {real}")
        if cur.get("type") != ep["type"]:
            r = self.tun.switch_outlet(ep["type"], restart=True,
                                       ctx=self.tun_ctx(adapter.id, ensure_kernel=False))
            r["label"] = adapter.preset.get("label") or adapter.id
            return r
        return {"ok": True, "changed": False,
                "detail": "端点未变，TUN保持运行（未重建网卡）",
                "label": adapter.preset.get("label") or adapter.id}

    def tun_status(self, force=False):
        """面板用TUN状态。带2.5秒缓存：state() 每3秒被拉一次，探针不该每次都跑。"""
        if self.tun is None:
            return {"available": False, "state": "unavailable",
                    "error": f"TUN模块未加载：{_TUN_IMPORT_ERROR or '未知原因'}",
                    "desired": False}
        now = time.time()
        cache = getattr(self, "_tun_cache", None)
        if not force and cache and now - cache[0] < 2.5:
            return cache[1]
        tun = self.tun_cfg()
        st = dict(self.tun.status())
        st["available"] = True
        desired_flag = tun.get("enabled")
        st["desired"] = desired_flag if isinstance(desired_flag, bool) else None
        # 出口健康：TUN 在跑但出口内核死了/端口不通 = 流量会进黑洞，必须立刻处理
        outlet = st.get("outlet") or {}
        kpid = self.st.get("kernel_pid")
        kernel_alive = self._kernel_alive()
        port_ok = bool(outlet.get("port")) and self.port_open(int(outlet["port"]))
        st["outlet_health"] = {"kernel_alive": kernel_alive, "port_listening": port_ok,
                               "kernel_preset": self.st.get("kernel_preset") or "",
                               "port": outlet.get("port")}
        if st.get("state") == "running" and not (kernel_alive and port_ok):
            st["state"] = "degraded"
            st["warnings"] = (st.get("warnings") or []) + [
                "出口内核已不可用：将自动关闭 TUN（否则流量会进黑洞）"]
        # 面板进程是否已提权：TUN 的前置条件里最容易忘的一条，直接摆在状态里
        try:
            st["elevated"] = bool(self.tun.probe.is_admin())
        except Exception:
            st["elevated"] = None
        if st.get("state") in ("off", "error") and st.get("last_error"):
            st["warnings"] = (st.get("warnings") or []) + ["上次启用失败：" + str(st["last_error"])[:180]]
        if st["desired"] and st.get("state") in ("off", "error"):
            st["warnings"] = (st.get("warnings") or []) + [
                "已勾选启用但引擎没在跑（上次未完成或被关掉）：点TUN卡片重新启用，本项目不会自动接管"]
        st["settings"] = {k: tun.get(k) for k in (
            "engine", "address", "interface_name", "mtu", "stack", "auto_route",
            "strict_route", "dns_hijack", "ipv6", "udp", "dns_local", "dns_remote",
            "dns_remote_type", "fakeip", "fakeip_v4", "fakeip_v6",
            "api_port", "default_policy", "use_builtin_rules")}
        adapter = self._adapter()
        if adapter is not None:
            rule_set = self.tun_rule_set(adapter)
            st["kernel"] = {
                "preset": adapter.id,
                "label": adapter.preset.get("label") or adapter.id,
                "protocol": adapter.protocol,
                "port": int(adapter.preset.get("port") or 17890),
                "running": bool(self._kernel_alive() and self.st.get("kernel_preset") == adapter.id),
                "endpoint": adapter.preferred_endpoint(int(adapter.preset.get("port") or 17890)),
                "udp": adapter.udp_state(),
                "compat": adapter.compat(),
                "capabilities": adapter.capabilities(),
            }
            st["rules"] = rule_mod.summarize(rule_set["rules"])
            st["rule_warnings"] = rule_set["warnings"]
            if st["kernel"]["endpoint"] is None:
                st["warnings"] = (st.get("warnings") or []) + [
                    "当前内核不提供可用的本地代理入站，TUN不可用（原使用方式不受影响）"]
        st["engine"] = {"exe": resolve_path(tun.get("exe")),
                        "work_dir": resolve_path(tun.get("work_dir"))}
        st["rules_user"] = tun.get("rules") or []
        self._tun_cache = (now, st)
        return st

    def tun_outlet_guard(self):
        """看门狗调用：TUN 在跑但出口不可用时自动关闭 TUN（读取状态接口本身不做这个动作）。"""
        if self.tun is None:
            return {"ok": True, "changed": False}
        st = self.tun_status(force=True)
        if st.get("state") != "degraded":
            return {"ok": True, "changed": False}
        health = st.get("outlet_health") or {}
        if health.get("kernel_alive") and health.get("port_listening"):
            return {"ok": True, "changed": False}
        if getattr(self, "_tun_outlet_guard", False):
            return {"ok": True, "changed": False, "already": True}
        self._tun_outlet_guard = True
        self.log("TUN 出口不可用（内核存活=%s，端口可连=%s）：立即关闭 TUN，避免流量进黑洞"
                 % (health.get("kernel_alive"), health.get("port_listening")))
        threading.Thread(target=self._tun_outlet_guard_stop,
                         name="tun-outlet-guard", daemon=True).start()
        return {"ok": True, "changed": True}

    def _tun_outlet_guard_stop(self):
        try:
            r = self.tun_stop("出口内核不可用")
            self.log("出口不可用时的 TUN 关闭结果：" + ("成功" if r.get("ok") else
                      "；".join(r.get("problems") or []) or str(r.get("error"))))
        except Exception as e:  # noqa: BLE001
            self.log(f"出口不可用时关闭 TUN 异常：{type(e).__name__}: {e}")
        finally:
            self._tun_outlet_guard = False

    def adapters_matrix(self):
        """内核 × 能力矩阵（含每条能力的依据，供面板与文档对照）。"""
        if adapter_mod is None:
            return {"ok": False, "error": f"适配器模块未加载：{_TUN_IMPORT_ERROR or '未知原因'}"}
        rows = adapter_mod.capability_matrix(self.config.get("kernels") or [], core=self)
        return {"ok": True, "rows": rows, "cap_keys": list(adapter_mod.CAP_KEYS),
                "statuses": list(adapter_mod.STATUS_ORDER)}

    def tun_explain(self, conn):
        """解释一条连接会被分到哪：给排障用（不真的代理，只跑匹配）。"""
        if rule_mod is None:
            return {"ok": False, "error": "规则模块未加载"}
        adapter = self._adapter()
        rs = self.tun_rule_set(adapter)
        conn = conn or {}
        return {"ok": True, "conn": conn,
                "result": rule_mod.match(rs["rules"], conn, rs["default_policy"]),
                "default_policy": rs["default_policy"],
                "rule_count": len(rs["rules"])}

    def mode(self):
        """当前在跑的是节点池还是原有内核（页面据此显示互斥状态）。"""
        pid = self.st.get("kernel_pid")
        alive = self._kernel_alive()
        preset = self.st.get("kernel_preset") or ""
        port = (self._preset(preset) or {}).get("port") or self.config["proxy"]["unified_port"]
        if not alive:
            return {"mode": "off", "preset": preset, "pid": None, "port": port}
        return {"mode": "pool" if preset == "pool" else "preset",
                "preset": preset, "pid": pid, "port": port}
