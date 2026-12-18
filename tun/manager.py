"""TUN接管层管理器：独立跑sing-box当分流引擎，管它的配置、进程、状态与回落。

与core.py的分工：
- core负责「出口内核」（谁去连远端节点）与系统代理 / PAC；
- 本文件负责「接管层」（谁把系统流量抓进TUN、按规则分流到127.0.0.1:PORT）；
两者只通过一个出口端点（默认127.0.0.1:17890）+ 一份规则集对接。
所以换出口内核时，只要端点不变，TUN进程与网卡都不用动。

状态机（写进runtime/tun/state.json，可跨会话恢复判断）：
    off -> starting -> running -> stopping -> off
    starting/running失败 -> error（启动失败，已回滚）
    running -> degraded（引擎异常退出 / 网卡残留 / 路由不符）
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import config_builder as cb
from . import windows
from lib.procid import (query_process, verify_identity, open_verified_process,
                         STATUS_RUNNING, STATUS_EXITED,
                         STATUS_UNKNOWN, STATUS_IDENTITY_MISMATCH, STATUS_UNVERIFIED)

CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_NO_WINDOW = 0x08000000
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
STILL_ACTIVE = 259

MIN_VERSION = (1, 12, 0)      # action=sniff与default_domain_resolver在1.12才稳定
STATES = ("off", "starting", "running", "stopping", "degraded", "error")

DEFAULT_STATE = {
    "state": "off", "pid": None, "started_at": "", "ended_at": "",
    "interface": "", "address": "", "engine_exe": "", "engine_version": "",
    "config": "", "config_sha256": "", "api": "",
    "outlet": {}, "outlet_preset": "", "outlet_label": "",
    "routes_before": [], "routes_before_v6": None, "routes_after": [], "dns_before": [], "active_adapter": "",
    "steps": [], "warnings": [], "last_error": "", "clean_exit": True,
    "pid_created": None, "ipv6_managed": True, "adapter_identity": None,
    "attempts": [], "switches": 0, "history": [],
}


def _now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _json_atomic(path, obj):
    path = Path(path)
    tmp = path.with_name(path.name + ".new")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _proc_alive(pid):
    """精确 PID 存活判断（兼容旧调用）；仅 running 算存活，unknown 不算。"""
    if not pid:
        return False
    try:
        info = query_process(int(pid))
    except Exception:
        return False
    return info.get("status") == STATUS_RUNNING


def _proc_identity(pid):
    """只读查询 PID 的进程身份（统一走 lib.procid，区分 running/exited/unknown）。

    返回 {status, alive, exe, created, winerror, error}；created 是 FILETIME 整数。
    """
    return query_process(pid)


_REAL_PROC_IDENTITY = _proc_identity


def _identity_seam_is_real():
    return _proc_identity is _REAL_PROC_IDENTITY


def _identity_status(info):
    """兼容旧测试/旧补丁返回的 {alive, exe, created}（无 status 字段）。"""
    info = info or {}
    st = info.get("status")
    if st in (STATUS_RUNNING, STATUS_EXITED, STATUS_UNKNOWN):
        return st
    return STATUS_RUNNING if info.get("alive") else STATUS_EXITED


def _route_key(r):
    # metric 不参与「是否恢复」判定：Windows 会按链路速率/连接状态自动调整
    # 接口跃点数（如 45 -> 55），同一网关/接口只是 metric 变化并不代表 TUN
    # 路由残留；只比较网关与接口，metric 仅用于展示。
    return (str(r.get("gateway") or ""), str(r.get("interface") or ""))


def _fmt_routes(routes):
    return [f"{r.get('gateway')}@{r.get('interface')}(metric={r.get('metric')})"
            for r in (routes or [])]


def engine_version(exe):
    """读引擎版本：返回 (字符串, 三元组)。读不到返回 ("", ())。"""
    try:
        r = subprocess.run([str(exe), "version"], capture_output=True, timeout=15,
                           creationflags=CREATE_NO_WINDOW)
    except Exception:
        return "", ()
    out = (r.stdout or b"").decode("utf-8", errors="replace")
    m = re.search(r"version\s+(\d+)\.(\d+)\.(\d+)", out)
    if not m:
        return "", ()
    return m.group(0).replace("version ", "").strip(), tuple(int(x) for x in m.groups())


class TunManager:
    def __init__(self, runtime_dir, log=None, probe=windows, spawn=None):
        self.runtime = Path(runtime_dir)
        self.dir = self.runtime / "tun"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.conf_path = self.dir / "engine.json"
        self.engine_log = self.dir / "engine.log"
        self.manager_log = self.dir / "manager.log"
        self.state_path = self.dir / "state.json"
        self.probe = probe
        self.spawn = spawn or self._spawn_default
        self.external_log = log      # core的日志回调（可选）
        self._proc = None
        self._reset_lock = threading.Lock()
        self._resetting = False
        self._reset_attempted = None
        self._lifecycle_lock = threading.RLock()
        self.st = self._load()

    # ---------------------------------------------------------------- 状态文件

    def _load(self):
        st = json.loads(json.dumps(DEFAULT_STATE))
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                st.update(raw)
        except Exception:
            pass
        if st.get("state") not in STATES:
            st["state"] = "off"
        return st

    def _save(self):
        try:
            _json_atomic(self.state_path, self.st)
        except Exception as e:  # noqa: BLE001
            self.log(f"写tun状态失败：{e}")

    def log(self, msg):
        line = f"{_now()} | {msg}"
        try:
            if self.manager_log.stat().st_size > 2 * 1024 * 1024:
                self.manager_log.replace(self.dir / "manager.log.1")
        except OSError:
            pass
        try:
            with open(self.manager_log, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except Exception:
            pass
        if self.external_log:
            try:
                self.external_log("TUN: " + msg)
            except Exception:
                pass

    def _step(self, key, ok, detail=""):
        self.st.setdefault("steps", []).append(
            {"key": key, "ok": bool(ok), "detail": str(detail), "at": _now()})

    def tail_engine_log(self, n=40):
        try:
            lines = self.engine_log.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            return []
        return lines[-int(n):]

    # ---------------------------------------------------------------- 预检

    def preflight_static(self, ctx):
        """与出口无关的预检：权限、驱动、引擎、clash_api 端口、残留网卡。

        单独拆出来是为了「先查静态项、再准备出口」：静态项不过就什么都不改，
        不会出现「内核已起、系统代理已还原、TUN 却没起来」的半启用状态。
        """
        return self._preflight(ctx, with_outlet=False)

    def preflight(self, ctx):
        """启动前逐项检查：权限、驱动、引擎、端口、出口。全部只读。"""
        return self._preflight(ctx, with_outlet=True)

    def _preflight(self, ctx, with_outlet=True):
        """预检实现；with_outlet=False 时跳过出口端口检查。"""
        tun = (ctx.get("tun") or {})
        engine = ctx.get("engine") or {}
        exe = str(engine.get("exe") or "")
        work_dir = str(engine.get("work_dir") or "")
        api_port = int(tun.get("api_port") or 9091)
        iface = str(tun.get("interface_name") or cb.DEFAULT_IFACE)
        addr = str(tun.get("address") or cb.DEFAULT_ADDRESS)
        outlet = ctx.get("outlet") or {}
        checks = []

        def add(key, ok, detail, required=True):
            checks.append({"key": key, "ok": ok, "detail": detail, "required": required})

        iface_ok = bool(re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", iface))
        add("interface_name", iface_ok,
            iface if iface_ok else f"tun.interface_name 含非法字符：{iface!r}")
        admin = self.probe.is_admin()
        add("admin", admin, "已提权" if admin else
            "当前进程未提权：创建TUN网卡必须管理员身份，请在「以管理员身份运行」的终端里启动面板")
        dll = self.probe.wintun_dll(work_dir, str(Path(exe).parent) if exe else "")
        add("wintun", bool(dll), dll or
            "缺少wintun.dll：Windows上建TUN网卡必须有它（放在引擎exe同目录），"
            "从wintun.net取对应架构的dll放到kernels\\singbox\\ 下")
        add("engine", bool(exe) and Path(exe).is_file(), exe or "未配置引擎exe")
        ver, tuple_ver = engine_version(exe) if exe and Path(exe).is_file() else ("", ())
        ok_ver = bool(tuple_ver) and tuple_ver >= MIN_VERSION
        add("engine_version", ok_ver,
            f"{ver or '读不到版本'}（需要 ≥ {'.'.join(map(str, MIN_VERSION))}）")
        # TUN 正在跑时，9091 与 proxy-tun 本来就是它自己在用：那不是「残留/冲突」，
        # 预检不能把自家运行中的占用报成失败（否则面板一开着TUN就满屏红）。
        pid_now = self.st.get("pid")
        ident_now = self._state_identity(pid_now) if pid_now else {"status": STATUS_EXITED}
        pstat = ident_now.get("status") or STATUS_UNKNOWN
        running = (str(self.st.get("state") or "") == "running"
                   and pstat == STATUS_RUNNING)
        if str(self.st.get("state") or "") == "running" and pstat in (STATUS_UNKNOWN, STATUS_UNVERIFIED):
            running = True   # 无法确认时不能当作残留去清理；后续启动会被拒绝
        port_busy = self.probe.port_listening(api_port)
        add("api_port", (not port_busy) or running,
            f"{api_port} 可用" if not port_busy else
            (f"{api_port} 是本项目TUN引擎在用（运行中占用，正常）" if running
             else f"{api_port} 已被占用（可能是另一个TUN实例或面板）"))
        if with_outlet:
            outlet_ok = bool(outlet.get("port")) and self.probe.port_listening(int(outlet["port"]))
            add("outlet", outlet_ok,
                f"出口127.0.0.1:{outlet.get('port', '?')} 在听" if outlet_ok
                else f"出口127.0.0.1:{outlet.get('port', '?')} 没有监听：先启动一个出口内核")
        # 预检必须只读：发现残留网卡只报告，绝不在这里禁用/清理。
        ainfo = self._adapter_snapshot(iface)
        astate = ainfo["status"]
        if astate == "absent":
            add("adapter_clean", True, "无残留网卡")
        elif astate == "disabled":
            add("adapter_clean", True,
                f"网卡 {iface} 仍存在但已禁用（残留设备不会接管流量，可继续启用）")
        elif astate == "unknown":
            add("adapter_clean", False,
                f"无法确认网卡 {iface} 状态：{ainfo.get('detail') or '查询失败'}")
        elif running:
            add("adapter_clean", True, f"网卡 {iface} 是当前TUN引擎正在用的（运行中，正常）")
        else:
            add("adapter_clean", False,
                f"网卡 {iface} 残留且处于启用状态（上次未退干净）：预检只报告不清理，"
                f"请先执行「清理残留」(tun.recover) 或重启一次")
        svc = {}
        try:
            svc = self.probe.wintun_service_state()
        except Exception:
            pass
        add("wintun_service", True,
            (svc.get("detail") or "读不到驱动状态")
            + ("；驱动已停止：首次建卡要 20~30 秒" if str(svc.get("status")).lower() == "stopped" else ""),
            required=False)
        add("address", bool(addr), addr)
        failed = [c for c in checks if c["required"] and not c["ok"]]
        return {"ok": not failed, "checks": checks,
                "failed": [c["key"] for c in failed]}

    def check_config(self, path, exe):
        """用引擎自带的check子命令离线校验配置（无副作用）。"""
        try:
            r = subprocess.run([str(exe), "check", "-c", str(path)],
                               capture_output=True, timeout=30, cwd=str(Path(exe).parent),
                               creationflags=CREATE_NO_WINDOW)
        except Exception as e:  # noqa: BLE001
            return False, f"{type(e).__name__}: {e}"
        out = ((r.stdout or b"") + (r.stderr or b"")).decode("utf-8", errors="replace").strip()
        return r.returncode == 0, out

    # ---------------------------------------------------------------- 启停

    def _spawn_default(self, cmd, cwd):
        log_fp = open(self.engine_log, "ab")
        try:
            proc = subprocess.Popen(cmd, cwd=cwd, stdout=log_fp, stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL,
                                    creationflags=CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW)
        except Exception:
            try:
                log_fp.close()
            except Exception:
                pass
            raise
        proc._log_fp = log_fp  # 关进程时一起关，避免句柄泄漏
        return proc

    def start(self, ctx):
        """启动TUN接管引擎（生命周期操作串行化）。"""
        with self._lifecycle_lock:
            return self._start_locked(ctx)

    def _start_locked(self, ctx):
        """启动TUN接管引擎。失败时先确认进程终止与现场清理，不能把未知包装成 off。"""
        pid0 = self.st.get("pid")
        state0 = self.st.get("state")
        ident0 = self._state_identity(pid0) if pid0 else {
            "status": STATUS_EXITED, "alive": False, "detail": "", "error": "", "info": None}
        st0 = ident0.get("status") or STATUS_UNKNOWN
        old_err = str(self.st.get("last_error") or "")
        # 只要状态记录里存在 PID，就必须先按真实进程状态+身份判断，与 state 字段无关。
        if st0 == STATUS_IDENTITY_MISMATCH:
            msg = (f"记录中的TUN引擎 pid={pid0} 已被其他进程复用（{ident0.get('detail') or '身份不符'}）："
                   f"不把它当作本项目引擎，也不终止新进程；原进程已确认退出，"
                   f"仅在核对网卡归属/状态/残留路由安全后清理再启动")
            if old_err and old_err not in msg:
                msg += f"；此前错误：{old_err}"
            self.log(msg)
            # 原进程已确认不再是记录中的引擎（PID 被复用）：不 taskkill 新进程，
            # 但必须走 reset_state 的安全清理，不能直接虚假报 off/清 PID。
            st0 = STATUS_EXITED
        if st0 in (STATUS_UNKNOWN, STATUS_UNVERIFIED):
            detail = ident0.get("detail") or (ident0.get("info") or {}).get("error") or "查询失败"
            msg = (f"记录中的TUN引擎进程 pid={pid0} 状态无法确认（身份核对：{detail}）："
                   f"拒绝启动第二个TUN引擎；请先确认并处理该进程")
            if old_err and old_err not in msg:
                msg += f"；此前错误：{old_err}"
            self.st.update({"state": "degraded", "clean_exit": False, "last_error": msg})
            self._save()
            self.log(msg)
            return {"ok": False, "error": msg, "state": "degraded",
                    "process_status": STATUS_UNKNOWN, "pid": pid0, "retryable": False}
        if st0 == STATUS_RUNNING:
            if state0 in ("starting", "running"):
                return {"ok": False, "error": "TUN已在运行；请先停止再启动", "state": self.st}
            msg = (f"记录中的TUN引擎进程 pid={pid0} 仍然在运行（记录状态 {state0!r}）："
                   f"请先停止或处理旧进程，拒绝启动第二个TUN引擎")
            if old_err and old_err not in msg:
                msg += f"；此前错误：{old_err}"
            self.st.update({"state": "degraded", "clean_exit": False, "last_error": msg})
            self._save()
            self.log(msg)
            return {"ok": False, "error": msg, "state": "degraded",
                    "process_status": STATUS_RUNNING, "pid": pid0, "retryable": False}
        # 以下只有确认 exited（或本来无 PID）才走到这里。只要记录中有 PID，或 state
        # 处于未完成/异常状态（即使无 PID），都必须先做完整清理与验证；reset_state
        # 明确成功才允许继续启动。
        need_reset = bool(pid0) or state0 in ("starting", "running", "stopping",
                                              "degraded", "error")
        if need_reset:
            try:
                r = self.reset_state("启用前清理")
            except Exception as e:  # noqa: BLE001
                msg = f"上次残留清理异常：{type(e).__name__}: {e}"
                self.st.update({"state": "degraded", "clean_exit": False,
                                "last_error": msg})
                self._save()
                self.log(msg)
                return {"ok": False, "error": msg, "state": "degraded"}
            if not isinstance(r, dict) or r.get("ok") is not True:
                probs = r.get("problems") if isinstance(r, dict) else None
                if probs:
                    detail = "；".join(str(x) for x in probs)
                elif isinstance(r, dict):
                    detail = str(r.get("error") or "清理未通过")
                else:
                    detail = f"reset_state 返回值不是对象（{type(r).__name__}）"
                msg = "上次残留没清干净：" + detail
                if old_err and old_err not in msg:
                    msg += f"；此前错误：{old_err}"
                self.st.update({"state": "degraded", "clean_exit": False,
                                "last_error": msg})
                self._save()
                self.log(msg)
                return {"ok": False, "error": msg, "reset": r,
                        "state": self.st.get("state")}
        tun = ctx.get("tun") or {}
        engine = ctx.get("engine") or {}
        exe = str(engine.get("exe") or "")
        work_dir = str(engine.get("work_dir") or str(Path(exe).parent))

        pre = self.preflight(ctx)
        if not pre["ok"]:
            failed = list(pre.get("failed") or [])
            residual = (("adapter_clean" in failed) or ("api_port" in failed)
                        or bool(self.st.get("pid")))
            msg = "预检未通过：" + "、".join(failed)
            self.st.update({"state": "degraded" if residual else "off",
                            "clean_exit": False, "last_error": msg,
                            "steps": pre["checks"], "warnings": []})
            self._save()
            self.log(f"预检未通过：{','.join(failed)}")
            return {"ok": False, "error": msg, "preflight": pre,
                    "state": self.st["state"]}

        # 启动前必须有完整路由快照：IPv4 必须有值；tun.ipv6=true 时 IPv6 也必须可读。
        need_v6 = bool(tun.get("ipv6", True))
        routes_before = self.probe.default_v4_routes()
        if routes_before is None or not routes_before:
            msg = "启动前路由快照失败：读不到有效的 IPv4 默认路由（route print 失败或为空），拒绝启动 TUN"
            self.st.update({"state": "off", "clean_exit": False,
                            "last_error": msg, "warnings": []})
            self._save()
            self.log(msg)
            return {"ok": False, "error": msg, "phase": "snapshot", "route_snapshot": "v4"}
        v6_err = ""
        try:
            routes_before_v6 = self.probe.default_routes(6)
        except Exception as e:  # noqa: BLE001
            routes_before_v6 = None
            v6_err = f"{type(e).__name__}: {e}"
        if need_v6 and routes_before_v6 is None:
            msg = ("启动前路由快照失败：tun.ipv6=true 但读不到 IPv6 默认路由快照"
                   + (f"（{v6_err}）" if v6_err else "") + "，拒绝启动 TUN")
            self.st.update({"state": "off", "clean_exit": False,
                            "last_error": msg, "warnings": []})
            self._save()
            self.log(msg)
            return {"ok": False, "error": msg, "phase": "snapshot", "route_snapshot": "v6"}
        ad = self.probe.active_adapter()
        dns_before = self.probe.dns_servers(ad) if ad else []

        try:
            cfg = cb.build(ctx["rule_set"], tun, ctx["outlet"],
                           log_path=str(self.engine_log),
                           udp_capable=ctx.get("udp_capable"))
        except cb.ConfigError as e:
            self.st.update({"state": "error", "clean_exit": False,
                            "last_error": f"配置生成失败：{e}"})
            self._save()
            self.log(f"配置生成失败：{e}")
            return {"ok": False, "error": self.st["last_error"], "state": "error"}

        iface = str(tun.get("interface_name") or cb.DEFAULT_IFACE)
        addr = str(cfg["inbounds"][0]["address"][0])
        api = str(cfg["experimental"]["clash_api"]["external_controller"])
        text = cb.dumps(cfg)
        self.conf_path.write_text(text, encoding="utf-8")
        sha = hashlib.sha256(text.encode("utf-8")).hexdigest()

        # 进入 starting：把本次配置/快照/身份字段先记下来，失败尝试可完整关联
        self.st.update({
            "state": "starting", "steps": list(pre["checks"]),
            "warnings": list(ctx.get("warnings") or []), "last_error": "",
            "pid": None, "pid_created": None, "engine_exe": exe, "engine_exe_actual": "",
            "engine_identity_status": "", "engine_identity_error": "",
            "interface": iface, "address": addr, "api": api,
            "config": str(self.conf_path), "config_sha256": sha,
            "outlet": dict(ctx["outlet"]), "outlet_preset": ctx.get("outlet_preset", ""),
            "outlet_label": ctx.get("outlet_label", ""),
            "routes_before": routes_before, "routes_before_v6": routes_before_v6,
            "ipv6_managed": need_v6, "dns_before": dns_before, "active_adapter": ad,
            "adapter_identity": None, "attempts": [], "routes_after": [],
            "clean_exit": False,
        })
        self._save()
        ok, msg = self.check_config(self.conf_path, exe)
        self._step("config_check", ok, msg or "sing-box check通过")
        if not ok:
            self.st.update({"state": "error", "clean_exit": False,
                            "last_error": "引擎拒绝该配置：" + (msg or "未知")})
            self._save()
            self.log(f"引擎校验脚本失败：{msg}")
            return {"ok": False, "error": self.st["last_error"], "steps": self.st["steps"]}

        # 引擎日志只在一次启用内截断；第二次尝试前另存第一份，不能覆盖排障数据
        try:
            self.engine_log.write_text("", encoding="utf-8")
        except Exception:
            pass

        attempts = []
        proc = None
        for attempt in (1, 2):
            rec = {"attempt": attempt, "at": _now(), "pid": None, "engine_exe": exe,
                   "pid_created": None, "config": str(self.conf_path), "config_sha256": sha}
            try:
                proc = self.spawn([exe, "run", "-c", str(self.conf_path)], work_dir)
            except Exception as e:  # noqa: BLE001
                msg = f"拉起引擎失败：{e}"
                self.st.update({"state": "error", "clean_exit": False,
                                "last_error": msg})
                self._save()
                self.log(msg)
                return {"ok": False, "error": msg, "state": "error"}
            self._proc = proc
            self.st.update({"pid": proc.pid, "engine_exe": exe, "engine_exe_actual": "",
                            "pid_created": None,
                            "engine_identity_status": "", "engine_identity_error": "",
                            "clean_exit": False})
            info = self._record_engine_identity(proc.pid, exe)
            rec.update({"pid": proc.pid, "engine_exe": self.st.get("engine_exe"),
                        "engine_exe_actual": self.st.get("engine_exe_actual") or "",
                        "pid_created": self.st.get("pid_created"),
                        "identity_status": self.st.get("engine_identity_status") or "",
                        "identity_error": self.st.get("engine_identity_error") or ""})
            self._save()
            ok, secs, last = self.probe.wait_adapter(iface, True, addr, timeout=25)
            self._step("adapter", ok, f"第{attempt}次 {secs}s status={last or '无'}")
            # 身份必须在启动成功前完整：状态 running、映像可读且等于目标 EXE、创建时间可读且已落盘
            info = _proc_identity(proc.pid)
            self._record_engine_identity(proc.pid, exe, info=info)
            pstatus = _identity_status(info)
            ident_problem = self._engine_identity_problem(info, exe)
            rec["adapter_ok"] = bool(ok)
            rec["proc_status"] = pstatus
            rec["identity_problem"] = ident_problem
            rec["engine_exe"] = self.st.get("engine_exe")
            rec["engine_exe_actual"] = self.st.get("engine_exe_actual") or ""
            rec["pid_created"] = self.st.get("pid_created")
            rec["identity_status"] = self.st.get("engine_identity_status") or ""
            rec["identity_error"] = self.st.get("engine_identity_error") or ""
            if ok and pstatus == STATUS_RUNNING and not ident_problem:
                self._record_adapter_identity(iface)
                break
            tail = "\n".join(self.tail_engine_log(15))
            rec["tail"] = tail[-600:]
            killed = self._stop_proc(proc)
            rec["killed"] = killed
            attempts.append(rec)
            self.st["attempts"] = attempts
            self._step(f"attempt{attempt}_kill", bool(killed.get("ok")),
                       json.dumps(killed, ensure_ascii=False))
            if not killed.get("ok"):
                why = (f"（进程身份校验失败：{ident_problem}）" if ident_problem else "")
                msg = (f"第{attempt}次启动失败{why}，且引擎进程未能确认终止"
                       f"（pid={killed.get('pid') or proc.pid}）：{killed.get('detail') or '原因未知'}；"
                       f"保留 pid/engine_exe/pid_created/配置路径，禁止启动第二个引擎，也不要手动禁用网卡")
                self.st.update({"state": "degraded", "clean_exit": False, "last_error": msg})
                self._save()
                self.log(msg)
                return {"ok": False, "error": msg, "state": "degraded",
                        "kill": killed, "attempts": attempts, "retryable": False}
            # 进程已确认退出：才允许清理/验证网卡与路由
            self.st["pid"] = None
            self._save()
            problems, adapter_state, routes_after = self._cleanup_adapter_and_verify(
                iface, routes_before, routes_before_v6, need_v6, wait_secs=8)
            rec["cleanup_problems"] = problems
            rec["adapter_state_after"] = adapter_state
            self.st.update({"routes_after": routes_after or [], "attempts": attempts})
            self._save()
            if problems:
                why = (f"（{ident_problem}）" if ident_problem else "")
                msg = f"第{attempt}次启动失败{why}后的现场未能清理：{'；'.join(problems)}"
                self.st.update({"state": "degraded", "clean_exit": False, "pid": None,
                                "adapter_identity": None, "last_error": msg})
                self._save()
                self.log(msg)
                return {"ok": False, "error": msg, "state": "degraded",
                        "problems": problems, "attempts": attempts, "retryable": False}
            slow = "take too much time" in tail
            if attempt == 1 and (slow or not ok):
                # 只有进程已终止且现场清理验证通过，才允许按冷启动策略重试一次
                try:
                    log_copy = self.dir / f"engine.log.attempt{attempt}"
                    log_copy.write_bytes(self.engine_log.read_bytes() if self.engine_log.is_file() else b"")
                    rec["log_copy"] = str(log_copy)
                except Exception as e:  # noqa: BLE001
                    rec["log_copy_error"] = str(e)
                self.st.update({"attempts": attempts, "pid": None, "pid_created": None,
                                "adapter_identity": None})
                self._save()
                self.log(f"第1次建网卡失败（{'驱动慢' if slow else '网卡没出现'}），"
                         f"已确认进程退出且现场清理完成，3秒后重试一次")
                time.sleep(3)
                try:
                    self.engine_log.write_text("", encoding="utf-8")
                except Exception:
                    pass
                continue
            # 最终失败：进程已退出且清理验证通过，才允许回到 off
            if ident_problem:
                msg = ("引擎启动身份校验失败：" + ident_problem
                       + "；已确认进程退出且现场清理完成。日志："
                       + (tail[-600:] or "无日志"))
            else:
                msg = ("引擎启动后没建出网卡（或立刻退出）："
                       + (tail[-600:] or "无日志")
                       + "。Wintun 驱动刚卸载时首次建卡可能要 20~30 秒，"
                         "等 10 秒再点一次通常就成功")
            self.st.update({"state": "off", "clean_exit": True, "pid": None,
                            "pid_created": None, "adapter_identity": None,
                            "last_error": msg, "routes_after": routes_after or [],
                            "attempts": attempts})
            self._save()
            self.log(f"TUN 启动失败（已回到 off，可直接重试）：{msg[:200]}")
            return {"ok": False, "error": msg, "state": "off",
                    "retryable": True, "steps": self.st["steps"],
                    "engine_log": self.tail_engine_log(20), "attempts": attempts}

        self.st["started_at"] = _now()
        self.st["ended_at"] = ""
        self._save()

        # 默认路由必须仍然存在（auto_route不该把默认路由删掉，而是加更细的 /1路由）
        routes_after = self.probe.default_v4_routes()
        self.st["routes_after"] = routes_after if routes_after is not None else []
        try:
            self.st["tun_routes"] = self.probe.routes_on_interface(iface) or []
        except Exception:
            self.st["tun_routes"] = []
        if not routes_after:
            self.st["warnings"].append("启动后读不到IPv4默认路由，请立刻检查网络")
        self.st.update({"state": "running", "clean_exit": False})
        self._save()
        self._remember("start")
        self.log(f"TUN已接管：pid={proc.pid} 网卡={iface} {addr} 出口={ctx['outlet'].get('type')}"
                 f"·127.0.0.1:{ctx['outlet'].get('port')} 出口内核={ctx.get('outlet_label') or '—'}")
        return {"ok": True, "pid": proc.pid, "state": "running",
                "interface": iface, "address": addr, "api": api,
                "config_sha256": sha, "steps": self.st["steps"],
                "warnings": self.st["warnings"],
                "routes_before": routes_before, "routes_after": routes_after}

    def _state_identity(self, pid=None):
        """按 state 记录的 engine_exe + pid_created 核对当前 PID 的真实身份。"""
        pid = pid if pid is not None else self.st.get("pid")
        if not pid:
            return {"status": STATUS_EXITED, "alive": False, "matches": True,
                    "identity": "exited", "detail": "", "error": "", "info": None}
        info = _proc_identity(pid)
        if not isinstance(info, dict):
            info = {"status": STATUS_UNKNOWN, "alive": False, "error": "进程查询返回非法值"}
        if "status" not in info:
            info = dict(info, status=_identity_status(info))
        res = verify_identity(info, self.st.get("engine_exe"), self.st.get("pid_created"))
        out = dict(res)
        out["info"] = info
        return out

    def _record_engine_identity(self, pid, target_exe=None, info=None):
        """记录本次引擎进程的映像与创建时间，供之后终止前核对身份（防 PID 复用误杀）。

        映像与目标 EXE 不一致时不把 engine_exe 覆盖成实际映像（避免停止时误把
        不是目标的进程当自己的）；实际观测到的映像另存 engine_exe_actual。
        """
        if info is None:
            info = _proc_identity(pid)
        st = _identity_status(info)
        self.st["engine_identity_status"] = st
        errs = []
        if info.get("error"):
            errs.append(str(info["error"]))
        if info.get("exe_error"):
            errs.append(str(info["exe_error"]))
        if info.get("created_error"):
            errs.append(str(info["created_error"]))
        self.st["engine_identity_error"] = "；".join(errs)
        actual_exe = str(info.get("exe") or "")
        self.st["engine_exe_actual"] = actual_exe
        if actual_exe and (target_exe is None or self._same_exe(target_exe, actual_exe)):
            self.st["engine_exe"] = actual_exe
        if info.get("created") is not None:
            self.st["pid_created"] = int(info["created"])
        return info

    def _engine_identity_problem(self, info, target_exe):
        """检查本次启动的 TUN 引擎身份是否完整；返回空串表示完整可用。"""
        status = _identity_status(info)
        if status == STATUS_EXITED:
            return "引擎进程已退出"
        if status == STATUS_UNKNOWN:
            return "无法确认引擎进程状态：" + (info.get("error") or "查询失败")
        cur_exe = info.get("exe")
        cur_created = info.get("created")
        if not cur_exe:
            return ("读不到引擎进程映像路径"
                    + (f"（{info.get('exe_error')}）" if info.get("exe_error") else ""))
        if not self._same_exe(target_exe, cur_exe):
            return f"引擎进程映像 {cur_exe} 与本次启动目标 {target_exe} 不一致"
        if cur_created is None:
            return ("读不到引擎进程创建时间"
                    + (f"（{info.get('created_error')}）" if info.get("created_error") else ""))
        if self.st.get("pid_created") is None:
            return "引擎进程创建时间未写入状态记录"
        if int(self.st["pid_created"]) != int(cur_created):
            return "状态记录的进程创建时间与当前进程不一致"
        return ""

    @staticmethod
    def _same_exe(a, b):
        if not a or not b:
            return False
        return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))

    def _close_proc(self, proc=None):
        try:
            target = proc if proc is not None else self._proc
            fp = getattr(target, "_log_fp", None)
            if fp:
                fp.close()
        except Exception:
            pass
        self._proc = None

    def _stop_proc(self, proc=None):
        """终止本项目拉起的 TUN 引擎（fail-closed：未知状态绝不当作已退出/可杀）。

        返回结构化结果：{ok, status, pid, killed, rc, detail}，status 取值：
        terminated / already_exited / identity_mismatch / unverified /
        unknown / still_running / failed。
        真正 taskkill 前紧贴着再核验一次身份；生产路径用已核验的进程句柄钉住 PID，
        避免查询与终止之间 PID 被复用误杀新进程。
        """
        pid = None
        if proc is not None:
            pid = proc.pid
        elif self.st.get("pid"):
            pid = self.st.get("pid")
        if not pid:
            return {"ok": True, "status": "already_exited", "pid": None,
                    "killed": False, "detail": "无进程记录"}
        expected_exe = str(self.st.get("engine_exe") or "")
        expected_created = self.st.get("pid_created")

        def check(info):
            status = _identity_status(info or {})
            if status == STATUS_EXITED:
                self._close_proc(proc)
                return {"ok": True, "status": "already_exited", "pid": pid,
                        "killed": False, "detail": "进程已退出"}
            if status == STATUS_UNKNOWN:
                return {"ok": False, "status": "unknown", "pid": pid, "killed": False,
                        "detail": "无法确认进程状态：" + ((info or {}).get("error") or "查询失败")}
            cur_exe = (info or {}).get("exe")
            cur_created = (info or {}).get("created")
            if not expected_exe:
                return {"ok": False, "status": "unverified", "pid": pid, "killed": False,
                        "detail": f"没有记录 PID {pid} 的引擎映像，无法确认身份，拒绝终止"}
            if not cur_exe:
                return {"ok": False, "status": "unverified", "pid": pid, "killed": False,
                        "detail": f"读不到 PID {pid} 的进程映像"
                                  + (f"（{(info or {}).get('exe_error')}）"
                                     if (info or {}).get("exe_error") else "")
                                  + "，不能仅凭配置里的 EXE 路径终止进程"}
            if not self._same_exe(expected_exe, cur_exe):
                return {"ok": False, "status": "identity_mismatch", "pid": pid, "killed": False,
                        "detail": f"PID {pid} 的映像是 {cur_exe}，与记录的引擎 {expected_exe} 不符，拒绝终止"}
            if expected_created is None:
                return {"ok": False, "status": "unverified", "pid": pid, "killed": False,
                        "detail": f"启动记录里没有 PID {pid} 的进程创建时间（旧状态或记录缺失），"
                                  f"无法验证身份，拒绝终止"}
            if cur_created is None:
                return {"ok": False, "status": "unverified", "pid": pid, "killed": False,
                        "detail": f"读不到 PID {pid} 的进程创建时间"
                                  + (f"（{(info or {}).get('created_error')}）"
                                     if (info or {}).get("created_error") else "")
                                  + "，无法确认身份，拒绝终止"}
            if int(cur_created) != int(expected_created):
                return {"ok": False, "status": "identity_mismatch", "pid": pid, "killed": False,
                        "detail": f"PID {pid} 的创建时间与启动记录不符（PID 已被同 EXE 或其他进程复用），拒绝终止"}
            return None

        info = _proc_identity(pid)
        bad = check(info)
        if bad:
            return bad
        # 关键终止前紧贴着再次核验：第一次查询通过后 PID 仍可能在窗口内被复用。
        info2 = _proc_identity(pid)
        bad2 = check(info2)
        if bad2:
            if bad2.get("status") != "already_exited":
                self.log(f"终止前身份复核未通过，放弃终止 TUN 引擎 pid={pid}："
                         f"{bad2.get('status')} {bad2.get('detail')}")
            return bad2

        pinned = None
        if _identity_seam_is_real():
            try:
                pinned, pres = open_verified_process(pid, expected_exe, expected_created)
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "status": "unknown", "pid": pid, "killed": False,
                        "detail": f"打开已核验进程句柄失败：{type(e).__name__}: {e}"}
            if pinned is None:
                pst = (pres or {}).get("status") or STATUS_UNKNOWN
                detail = ((pres or {}).get("detail") or (pres or {}).get("error")
                          or "进程句柄身份核验失败")
                if pst == STATUS_EXITED:
                    self._close_proc(proc)
                    return {"ok": True, "status": "already_exited", "pid": pid,
                            "killed": False, "detail": "进程已退出"}
                return {"ok": False,
                        "status": pst if pst in (STATUS_IDENTITY_MISMATCH, STATUS_UNVERIFIED)
                        else "unknown",
                        "pid": pid, "killed": False, "detail": detail}
            self.log(f"终止前身份核验通过并已钉住进程句柄：TUN引擎 pid={pid}（EXE+创建时间匹配）")

        rc, err = None, ""
        try:
            try:
                r = subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                                   capture_output=True, timeout=15,
                                   creationflags=CREATE_NO_WINDOW)
                rc = r.returncode
                err = ((r.stderr or b"") + (r.stdout or b"")).decode(
                    "gbk", errors="replace").strip()[:200]
            except Exception as e:  # noqa: BLE001
                rc, err = None, f"{type(e).__name__}: {e}"
            deadline = time.time() + 5.0
            for _ in range(26):
                last = _proc_identity(pid)
                lst = _identity_status(last)
                if lst == STATUS_EXITED:
                    self._close_proc(proc)
                    return {"ok": True, "status": "terminated", "pid": pid, "killed": True,
                            "rc": rc, "detail": ""}
                if lst == STATUS_UNKNOWN:
                    return {"ok": False, "status": "unknown", "pid": pid, "killed": False,
                            "rc": rc,
                            "detail": "taskkill 后无法确认进程状态：" + (last.get("error") or "查询失败")}
                lexe, lcreated = last.get("exe"), last.get("created")
                if lexe and not self._same_exe(expected_exe, lexe):
                    self._close_proc(proc)
                    return {"ok": True, "status": "terminated", "pid": pid, "killed": True,
                            "rc": rc, "detail": "原进程已退出（PID 被其他映像复用）"}
                if lcreated is not None and int(lcreated) != int(expected_created):
                    self._close_proc(proc)
                    return {"ok": True, "status": "terminated", "pid": pid, "killed": True,
                            "rc": rc, "detail": "原进程已退出（PID 被新的进程复用）"}
                if time.time() >= deadline:
                    break
                time.sleep(0.2)
            # taskkill 未确认终止但已核验句柄仍在：只终止句柄指向的原进程对象。
            if pinned is not None:
                ok_t, err_t = pinned.terminate()
                self.log(f"taskkill 未确认终止 TUN 引擎 pid={pid}（rc={rc}），"
                         f"尝试用已核验句柄 TerminateProcess：ok={ok_t}"
                         + (f" err={err_t}" if err_t else ""))
                if ok_t:
                    for _ in range(25):
                        last2 = _proc_identity(pid)
                        lst2 = _identity_status(last2)
                        if lst2 == STATUS_EXITED:
                            self._close_proc(proc)
                            return {"ok": True, "status": "terminated", "pid": pid,
                                    "killed": True, "rc": rc,
                                    "detail": "taskkill 未生效，已用句柄终止"}
                        if lst2 == STATUS_UNKNOWN:
                            break
                        lexe2, lcreated2 = last2.get("exe"), last2.get("created")
                        if (lexe2 and not self._same_exe(expected_exe, lexe2)) or \
                                (lcreated2 is not None
                                 and int(lcreated2) != int(expected_created)):
                            self._close_proc(proc)
                            return {"ok": True, "status": "terminated", "pid": pid,
                                    "killed": True, "rc": rc,
                                    "detail": "taskkill 未生效，已用句柄终止（PID 已被复用）"}
                        time.sleep(0.2)
                    err = err_t or "TerminateProcess 后仍未确认退出"
            if rc is None:
                return {"ok": False, "status": "failed", "pid": pid, "killed": False,
                        "detail": f"执行 taskkill 失败：{err}"}
            if rc != 0:
                return {"ok": False, "status": "failed", "pid": pid, "killed": False, "rc": rc,
                        "detail": f"taskkill 返回码 {rc}" + (f"：{err}" if err else "")}
            return {"ok": False, "status": "still_running", "pid": pid, "killed": False,
                    "rc": rc, "detail": f"taskkill 返回 {rc} 但进程仍在运行"}
        finally:
            if pinned is not None:
                pinned.close()

    # ------------------------------------------------ 网卡状态/归属/回收

    def _adapter_snapshot(self, iface):
        """查询网卡真实状态：absent / enabled / disabled / unknown。

        不依赖「存在即启用」；探针不支持或查询失败一律 unknown（未知不当成功）。
        """
        fn = getattr(self.probe, "adapter_details", None)
        if fn is None:
            return {"status": "unknown", "name": iface, "desc": "", "pnp": "",
                    "detail": "探针不支持 adapter_details，无法区分网卡启用/禁用状态"}
        try:
            info = fn(iface) or {}
        except Exception as e:  # noqa: BLE001
            return {"status": "unknown", "name": iface, "desc": "", "pnp": "",
                    "detail": f"网卡状态查询异常：{type(e).__name__}: {e}"}
        status = str(info.get("status") or "unknown")
        if status not in ("absent", "enabled", "disabled", "unknown"):
            status = "unknown"
        out = dict(info)
        out["status"] = status
        out.setdefault("name", iface)
        out.setdefault("desc", "")
        out.setdefault("pnp", "")
        out.setdefault("detail", "")
        return out

    def _record_adapter_identity(self, iface):
        info = self._adapter_snapshot(iface)
        if info.get("status") in ("enabled", "disabled") and (info.get("desc") or info.get("pnp")):
            self.st["adapter_identity"] = {
                "name": info.get("name") or iface,
                "desc": info.get("desc") or "",
                "pnp": info.get("pnp") or "",
            }

    def _adapter_is_ours(self, iface, info):
        """确认残留接口确实是本项目创建的 TUN 网卡（不能只按名字判断）。"""
        name = str(info.get("name") or iface)
        if name.lower() != str(iface).lower():
            return False, f"接口名称不符（{name!r} != {iface!r}）"
        desc = str(info.get("desc") or "")
        pnp = str(info.get("pnp") or "")
        recorded = self.st.get("adapter_identity")
        if isinstance(recorded, dict):
            rec_pnp = str(recorded.get("pnp") or "")
            rec_desc = str(recorded.get("desc") or "")
            if rec_pnp and pnp:
                if rec_pnp.lower() != pnp.lower():
                    return False, "设备身份与启动记录不一致"
                return True, "设备身份与启动记录一致"
            if rec_desc and desc:
                if rec_desc.lower() != desc.lower():
                    return False, "网卡描述与启动记录不一致"
                return True, "网卡描述与启动记录一致"
        pnp_up = pnp.upper()
        desc_l = desc.lower()
        if pnp_up.startswith("SWD\\WINTUN\\"):
            return True, "Wintun 虚拟设备（SWD\\Wintun）"
        if any(k in desc_l for k in ("sing-tun", "sing-box", "wintun")) and "tun" in desc_l.replace(" ", ""):
            return True, f"描述匹配 TUN 引擎：{desc}"
        return False, f"无法确认网卡归属（desc={desc or '未知'}, pnp={pnp or '未知'}）"

    def _disable_stale_adapter(self, iface):
        """尝试禁用残留网卡并验证真实状态；返回 (是否安全(absent/disabled), 说明, 状态)。"""
        info = self._adapter_snapshot(iface)
        if info["status"] == "absent":
            return True, "网卡不存在", "absent"
        if info["status"] == "disabled":
            return True, "网卡已处于禁用状态（设备仍在）", "disabled"
        if info["status"] == "unknown":
            return False, "无法确认网卡状态，拒绝禁用：" + (info.get("detail") or "查询失败"), "unknown"
        ours, why = self._adapter_is_ours(iface, info)
        if not ours:
            return False, f"网卡 {iface} 仍启用但身份不匹配/无法确认：{why}；拒绝禁用", "enabled"
        fn = getattr(self.probe, "disable_adapter", None)
        if not fn:
            return False, "当前环境不支持禁用网卡", "enabled"
        try:
            ok_cmd, detail = fn(iface)
        except Exception as e:  # noqa: BLE001
            return False, f"禁用网卡命令异常：{type(e).__name__}: {e}", "enabled"
        for _ in range(20):
            info2 = self._adapter_snapshot(iface)
            st2 = info2["status"]
            if st2 == "absent":
                return True, f"已禁用残留网卡 {iface} 且设备已消失（{detail}）", "absent"
            if st2 == "disabled":
                return True, f"已禁用残留网卡 {iface}（设备仍在但已禁用，按安全回落处理；{detail}）", "disabled"
            if st2 == "unknown":
                return False, f"禁用命令执行后无法确认网卡状态：{info2.get('detail') or '查询失败'}", "unknown"
            if not ok_cmd:
                return False, (f"禁用残留网卡失败（{detail}）；请手动执行 "
                               f"netsh interface set interface name={iface} admin=disable"), "enabled"
            time.sleep(0.3)
        return False, (f"禁用命令返回成功，但网卡 {iface} 仍处于启用状态（未确认禁用生效）；请手动执行 "
                       f"netsh interface set interface name={iface} admin=disable"), "enabled"

    def _cleanup_adapter_and_verify(self, iface, before4, before6, require_v6=True, wait_secs=12):
        """引擎确认终止后的统一收尾：等自然销毁 → 必要时核对归属后禁用 → 校验状态/路由/默认路由。

        返回 (problems, adapter_state, routes_now)。
        """
        problems = []
        try:
            self.probe.wait_adapter(iface, False, timeout=wait_secs)
        except Exception:  # noqa: BLE001
            pass
        info = self._adapter_snapshot(iface)
        adapter_state = info["status"]
        if adapter_state == "absent":
            pass
        elif adapter_state == "disabled":
            pass
        elif adapter_state == "unknown":
            problems.append(f"无法确认网卡 {iface} 状态：{info.get('detail') or '查询失败'}")
        else:  # enabled 残留
            ok_dis, ddetail, dstate = self._disable_stale_adapter(iface)
            adapter_state = dstate
            if not ok_dis:
                problems.append(ddetail)
        probs2, routes_now, _now6 = self._verify_routes_restored(
            iface, adapter_state, before4, before6, require_v6=require_v6)
        problems += probs2
        return problems, adapter_state, routes_now

    def _route_is_tun_residue(self, route, iface):
        """当前默认路由是否仍指向本项目 TUN（网卡名或 TUN 网段地址）。"""
        itf = str((route or {}).get("interface") or "").strip().lower()
        gw = str((route or {}).get("gateway") or "").strip()
        if itf and itf == str(iface or "").strip().lower():
            return True
        addr = str(self.st.get("address") or "").strip()
        if not addr:
            return False
        try:
            net = ipaddress.ip_interface(addr).network
        except ValueError:
            return False
        for val in (itf, gw):
            if not val:
                continue
            try:
                if ipaddress.ip_address(val) in net:
                    return True
            except ValueError:
                pass
        return False

    def _verify_routes_restored(self, iface, adapter_state, before4, before6, require_v6=True):
        """核对网卡残留路由与 IPv4/IPv6 默认路由（网关+接口；metric 仅展示）。

        adapter_state: absent / enabled / disabled / unknown。
        网卡已禁用但设备仍在时仍要检查残留路由；探针读不到一律当作未知。
        网卡已确认不存在/禁用且无 TUN 残留路由时，默认路由变化按外部网络切换处理，
        不把换了 Wi-Fi/网关误判为 TUN 残留；只要仍有 TUN 路由或网卡状态不明，仍 fail-closed。
        """
        problems = []
        left = []
        if adapter_state != "absent":
            try:
                left = self.probe.routes_on_interface(iface)
            except Exception:
                left = None
            if left is None:
                problems.append(f"读不到网卡 {iface} 的路由表，无法确认 TUN 加的路由已撤销")
            elif left:
                prefixes = ", ".join(sorted(str(x.get("prefix")) for x in left)[:6])
                problems.append(f"TUN 路由仍残留 {len(left)} 条（{prefixes}），"
                                f"请执行 route print 核对后再断网")

        def _external_route_change_ok(routes_now):
            if adapter_state not in ("absent", "disabled"):
                return False
            if left is not None and len(left):
                return False
            if adapter_state != "absent" and left is None:
                return False
            return not any(self._route_is_tun_residue(r, iface) for r in (routes_now or []))

        now4 = self.probe.default_v4_routes()
        if now4 is None:
            problems.append("读不到 IPv4 默认路由（未知），无法确认网络已恢复直连")
        elif not now4:
            problems.append("当前读不到 IPv4 默认路由，网络可能仍处于接管状态")
        elif before4 is None:
            problems.append("缺少启用前 IPv4 默认路由快照，无法确认默认路由已恢复")
        elif sorted(_route_key(r) for r in before4) != sorted(_route_key(r) for r in now4):
            if _external_route_change_ok(now4):
                self.log("默认路由与启用前不同，但 TUN 网卡无残留，按外部网络变化处理（IPv4 启用前 "
                         f"{_fmt_routes(before4)}，现在 {_fmt_routes(now4)}）")
            else:
                problems.append("IPv4 默认路由与启用前不一致（启用前 "
                                f"{_fmt_routes(before4)}，现在 {_fmt_routes(now4)}）")
        try:
            now6 = self.probe.default_routes(6)
        except Exception:
            now6 = None
        if require_v6:
            if now6 is None:
                problems.append("读不到 IPv6 默认路由（未知），无法确认 IPv6 已恢复")
            elif before6 is None:
                problems.append("缺少启用前 IPv6 默认路由快照，无法确认 IPv6 默认路由已恢复")
            elif sorted(_route_key(r) for r in before6) != sorted(_route_key(r) for r in now6):
                if _external_route_change_ok(now6):
                    self.log("默认路由与启用前不同，但 TUN 网卡无残留，按外部网络变化处理（IPv6 启用前 "
                             f"{_fmt_routes(before6)}，现在 {_fmt_routes(now6)}）")
                else:
                    problems.append("IPv6 默认路由与启用前不一致（启用前 "
                                    f"{_fmt_routes(before6)}，现在 {_fmt_routes(now6)}）")
        return problems, now4, now6

    def stop(self, reason="用户关闭"):
        """停引擎 + 校验网卡/路由回收。回收不完整就如实报degraded，不宣称「已关闭」。"""
        pid0 = self.st.get("pid")
        st0 = _identity_status(_proc_identity(pid0)) if pid0 else STATUS_EXITED
        if self.st.get("state") == "off" and st0 == STATUS_EXITED:
            return {"ok": True, "state": "off", "already": True}
        with self._lifecycle_lock:
            iface = self.st.get("interface") or cb.DEFAULT_IFACE
            self.st["state"] = "stopping"
            self._save()
            self.log(f"停止TUN（{reason}）pid={self.st.get('pid')}")
            killed = self._stop_proc()
            kstatus = killed.get("status")
            # identity_mismatch 证明原引擎进程已退出（PID 已被其他程序/同 EXE 新实例复用）：
            # 绝不 taskkill 新进程，但允许在核对网卡归属/状态/路由后做安全清理。
            kill_ok = bool(killed.get("ok")) or kstatus == STATUS_IDENTITY_MISMATCH
            self._step("kill_engine", kill_ok, json.dumps(killed, ensure_ascii=False))
            problems = []
            adapter_state = "unknown"
            routes_now = None
            if kill_ok:
                problems, adapter_state, routes_now = self._cleanup_adapter_and_verify(
                    iface, self.st.get("routes_before"), self.st.get("routes_before_v6"),
                    bool(self.st.get("ipv6_managed", True)), wait_secs=12)
                self._step("adapter_cleanup", adapter_state in ("absent", "disabled"),
                           f"state={adapter_state}")
            else:
                info = self._adapter_snapshot(iface)
                adapter_state = info["status"]
                problems.append(
                    f"引擎进程未能终止（pid={killed.get('pid') or self.st.get('pid')}）："
                    f"{killed.get('detail') or '原因未知'}；"
                    f"它可能仍在接管流量，请先处理该进程后重试关闭；"
                    f"在此之前不要假定网络已恢复")
                if adapter_state == "enabled":
                    problems.append(f"网卡 {iface} 仍处于启用状态（进程未确认终止，未执行禁用）")
                elif adapter_state == "unknown":
                    problems.append(f"无法确认网卡 {iface} 状态：{info.get('detail') or '查询失败'}")
                probs2, routes_now, _now6 = self._verify_routes_restored(
                    iface, adapter_state, self.st.get("routes_before"),
                    self.st.get("routes_before_v6"), bool(self.st.get("ipv6_managed", True)))
                problems += probs2
                self._step("adapter_cleanup", False, f"state={adapter_state}")
            ok = not problems
            self.st.update({
                "state": "off" if ok else "degraded",
                "pid": None if ok else self.st.get("pid"),
                "ended_at": _now(), "clean_exit": bool(ok),
                "last_error": "；".join(problems),
                "routes_after": routes_now if routes_now is not None else [],
            })
            if ok:
                self.st["adapter_identity"] = None
            self._save()
            if ok:
                self.log(f"TUN已关闭：网卡状态={adapter_state}，默认路由核对通过（无 TUN 残留）")
            else:
                self.log("TUN关闭不完整：" + "；".join(problems))
            return {"ok": ok, "state": self.st["state"], "problems": problems,
                    "routes_before": self.st.get("routes_before"), "routes_now": routes_now,
                    "adapter_state": adapter_state, "killed": killed}

    # ---------------------------------------------------------------- 出口热切换

    def _api(self, method, path, body=None, timeout=4.0):
        """打引擎的clash_api（回环）。显式不挂代理，避免被系统代理再绕一圈。"""
        base = f"http://{self.st.get('api') or '127.0.0.1:9091'}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", errors="replace")
        return json.loads(raw) if raw.strip() else {}

    def switch_outlet(self, kind, restart=False, ctx=None):
        """切selector：不重建网卡、不中断已建立的连接（UDP会话会重连）。

        kind: "socks" / "http"。与当前一致则直接返回ok。
        引擎API不可用时（旧版本 / 端口被占），只有restart=True才用受控重启兜底。
        """
        if self.st.get("state") != "running":
            return {"ok": False, "error": "TUN未运行，无需切换出口"}
        # 状态说 running 还不够：进程可能已经没了（或被别的实例顶掉），
        # 这时去 9091 改 selector 会改到别人的引擎上（单测里真踩到过）。
        pid_chk = self.st.get("pid")
        ident_chk = self._state_identity(pid_chk) if pid_chk else {"status": STATUS_EXITED}
        pstat = ident_chk.get("status") or STATUS_UNKNOWN
        if pstat in (STATUS_UNKNOWN, STATUS_UNVERIFIED):
            return {"ok": False, "error": "TUN引擎进程状态/身份无法确认，先重新启用或处理该进程再切换出口"}
        if pstat != STATUS_RUNNING:
            return {"ok": False, "error": "TUN引擎进程已不存在或 PID 已被复用，先重新启用再切换出口"}
        tag = cb.selector_tag(kind)
        cur = (self.st.get("outlet") or {}).get("type")
        if cur == ("socks" if tag == cb.SOCKS_TAG else "http"):
            return {"ok": True, "changed": False, "selector": tag}
        try:
            self._api("PUT", f"/proxies/{cb.OUTLET_TAG}", {"name": tag})
            now = self._api("GET", f"/proxies/{cb.OUTLET_TAG}")
            now_tag = str((now or {}).get("now") or "")
        except Exception as e:  # noqa: BLE001
            if not restart:
                return {"ok": False, "error": f"clash_api切换失败（{type(e).__name__}: {e}）",
                        "hint": "可改用受控重启：stop + start（会有短暂断流）"}
            if not ctx:
                return {"ok": False, "error": "受控重启缺少引擎上下文"}
            self.log(f"clash_api不可用（{e}），改用受控重启切换出口")
            try:
                stop_res = self.stop("出口类型变化，受控重启")
            except Exception as se:  # noqa: BLE001
                msg = (f"受控重启失败：停止旧TUN时发生异常"
                       f"（{type(se).__name__}: {se}）；拒绝启动新引擎")
                self.log(msg)
                return {"ok": False, "error": msg, "stage": "stop"}
            if not isinstance(stop_res, dict) or stop_res.get("ok") is not True:
                if isinstance(stop_res, dict):
                    detail = (stop_res.get("error")
                              or "；".join(str(x) for x in (stop_res.get("problems") or []))
                              or f"ok={stop_res.get('ok')!r}")
                else:
                    detail = f"stop 返回值不是对象（{type(stop_res).__name__}）"
                msg = f"受控重启失败：旧TUN未能确认停止（{detail}）；拒绝启动新引擎"
                self.log(msg)
                return {"ok": False, "error": msg, "stage": "stop",
                        "stop": stop_res}
            return self.start(ctx)
        if now_tag and now_tag != tag:
            return {"ok": False, "error": f"selector未生效（现在是 {now_tag}，期望 {tag}）"}
        self.st.setdefault("outlet", {})["type"] = "socks" if tag == cb.SOCKS_TAG else "http"
        self.st["switches"] = int(self.st.get("switches") or 0) + 1
        self._save()
        self._remember(f"switch->{tag}")
        self.log(f"出口类型切换为 {tag}（TUN网卡与路由未变动）")
        return {"ok": True, "changed": True, "selector": tag,
                "switches": self.st["switches"]}

    def update_outlet_label(self, label, preset=""):
        """出口内核换了（同端点）：只更新展示用的标签，不碰引擎。"""
        if self.st.get("outlet_label") != label or self.st.get("outlet_preset") != preset:
            self.st["outlet_label"] = label
            self.st["outlet_preset"] = preset
            self._save()
            self.log(f"出口内核标签更新为 {label}（端点未变，TUN不动）")
        return {"ok": True, "outlet_label": label}

    # ---------------------------------------------------------------- 状态与恢复

    def _remember(self, what):
        hist = self.st.setdefault("history", [])
        hist.append({"at": _now(), "what": what})
        self.st["history"] = hist[-20:]

    def status(self, ctx=None):
        """面板用状态：把「状态文件」「进程事实」「网卡事实」三者摆在一起。"""
        pid = self.st.get("pid")
        ident = self._state_identity(pid) if pid else {
            "status": STATUS_EXITED, "alive": False, "detail": "", "error": "", "info": None}
        info = ident.get("info") or {}
        pstat = ident.get("status") or STATUS_UNKNOWN
        ident_err = ident.get("detail") or ident.get("error") or info.get("error") or ""
        mismatch = pstat == STATUS_IDENTITY_MISMATCH
        unverified = pstat == STATUS_UNVERIFIED
        alive = bool(ident.get("alive")) and pstat == STATUS_RUNNING
        iface = self.st.get("interface") or ""
        ainfo = self._adapter_snapshot(iface) if iface else {"status": "absent", "detail": ""}
        astate = ainfo["status"]
        adapter = astate != "absent"
        routes_now = self.probe.default_v4_routes()
        st = self.st.get("state")
        warnings = list(self.st.get("warnings") or [])
        if mismatch:
            msg = "记录中的TUN引擎 PID 已被其他进程复用：" + (ident_err or "身份不符")
            warnings.append(msg)
            # PID 复用只证明原进程已退出，不代表网卡/路由已清理：清理完成前不能报 off，
            # 也不能清掉 PID 记录；后台复位会走 reset_state 的安全清理并据实更新状态。
            if st != "degraded":
                self.st.update({"state": "degraded", "clean_exit": False, "last_error": msg})
                self._save()
            elif not str(self.st.get("last_error") or "").strip():
                self.st.update({"clean_exit": False, "last_error": msg})
                self._save()
            st = "degraded"
            key = (pid, "mismatch")
            if self._reset_attempted != key:
                self._reset_attempted = key
                self._schedule_reset("引擎 PID 已被复用")
        elif st in ("running", "stopping") and pstat == STATUS_EXITED:
            # 引擎进程已经不在，接管事实上结束了：如实报 off 并在后台收拾残留。
            self._schedule_reset("引擎进程已退出")
            st = "off"
        elif st in ("starting", "running", "stopping") and pstat in (STATUS_UNKNOWN, STATUS_UNVERIFIED):
            msg = "引擎进程状态/身份无法确认：" + (ident_err or "查询失败")
            warnings.append(msg)
            if st in ("running", "stopping"):
                if st != "degraded" or self.st.get("last_error") != msg:
                    self.st.update({"state": "degraded", "clean_exit": False,
                                    "last_error": msg})
                    self._save()
                st = "degraded"
        elif (st == "degraded" and pstat == STATUS_RUNNING
              and str(self.st.get("last_error") or "").startswith("引擎进程状态/身份无法确认")):
            # 之前只是查询暂时失败；身份重新核实通过，恢复真实 running 状态
            self.st.update({"state": "running", "clean_exit": False, "last_error": ""})
            self._save()
            st = "running"
        if st == "degraded":
            warnings.append("上次未正常退出：" + (self.st.get("last_error") or "引擎进程已不存在"))
        if astate == "enabled" and st in ("off", "error"):
            warnings.append(f"网卡 {iface} 仍处于启用状态（残留），需要确认后再启用")
        elif astate == "unknown" and st in ("off", "error"):
            warnings.append(f"无法确认网卡 {iface} 状态：{ainfo.get('detail') or '查询失败'}")
        keep_pid = pstat in (STATUS_RUNNING, STATUS_UNKNOWN, STATUS_UNVERIFIED,
                             STATUS_IDENTITY_MISMATCH)
        return {
            "state": st, "running": bool(alive and st == "running"),
            "pid": pid if (keep_pid and pid) else None,
            "process_status": pstat,
            "process_error": ident_err,
            "interface": iface,
            "address": self.st.get("address") or "",
            "adapter_present": adapter,
            "adapter_state": astate,
            "adapter_detail": ainfo.get("detail") or "",
            "api": self.st.get("api") or "",
            "engine_exe": self.st.get("engine_exe") or "",
            "engine_version": self.st.get("engine_version") or "",
            "config": self.st.get("config") or "",
            "config_sha256": (self.st.get("config_sha256") or "")[:16],
            "outlet": self.st.get("outlet") or {},
            "outlet_preset": self.st.get("outlet_preset") or "",
            "outlet_label": self.st.get("outlet_label") or "",
            "started_at": self.st.get("started_at") or "",
            "ended_at": self.st.get("ended_at") or "",
            "switches": int(self.st.get("switches") or 0),
            "clean_exit": bool(self.st.get("clean_exit")),
            "last_error": self.st.get("last_error") or "",
            "warnings": warnings,
            "steps": self.st.get("steps") or [],
            "routes_before": self.st.get("routes_before") or [],
            "routes_now": routes_now if routes_now is not None else [],
            "dns_before": self.st.get("dns_before") or [],
            "active_adapter": self.st.get("active_adapter") or "",
            "history": (self.st.get("history") or [])[-6:],
            "attempts": (self.st.get("attempts") or [])[-4:],
        }

    def _schedule_reset(self, reason):
        """后台收拾残留（去重，避免每 3 秒轮询都启一次）。"""
        with self._reset_lock:
            if self._resetting:
                return
            self._resetting = True

        def run():
            try:
                # 后台线程真正复位前再确认一次：这期间可能已经进入新的 start/stop
                with self._lifecycle_lock:
                    cur = self.st.get("state")
                    pid = self.st.get("pid")
                    if cur == "starting":
                        return
                    if pid:
                        ident = self._state_identity(pid)
                        pstat = ident.get("status") or STATUS_UNKNOWN
                        detail = ident.get("detail") or ident.get("error") or "查询失败"
                        if pstat == STATUS_RUNNING:
                            return
                        if pstat in (STATUS_UNKNOWN, STATUS_UNVERIFIED):
                            self.log("自动复位跳过：TUN引擎 PID 状态/身份无法确认（"
                                     + str(detail) + "），保留现场不清理")
                            return
                        if pstat == STATUS_IDENTITY_MISMATCH:
                            self.log("自动复位：TUN引擎 PID 已被其他进程复用（"
                                     + str(detail) + "），不终止新进程，仅在核对网卡归属/路由安全后清理残留")
                        # exited 或 identity_mismatch 才继续；reset_state 对 mismatch 不 taskkill
                    self.reset_state(reason)
            except Exception as e:  # noqa: BLE001
                self.log(f"自动复位失败：{type(e).__name__}: {e}")
            finally:
                with self._reset_lock:
                    self._resetting = False

        threading.Thread(target=run, name="tun-reset", daemon=True).start()

    def reset_state(self, reason="复位"):
        """把「上次没退干净」的现场收拾成可再次启用的 off。

        与 stop() 共用同一套安全标准：
        1) 先按「映像+创建时间」核对并终止引擎；身份/状态未知或终止失败时，
           绝不去禁用它正在用的网卡；
        2) 进程确认终止后才尝试清理残留网卡（必要时先核对归属再禁用）；
        3) 检查网卡状态/残留路由 + 完整比对启用前后 IPv4/IPv6 默认路由；
        4) 探针读不到视为未知；只有全部确认通过才写 state=off / clean_exit=True，
           否则保留 PID/现场数据与错误信息，进入 degraded。
        """
        with self._lifecycle_lock:
            iface = self.st.get("interface") or cb.DEFAULT_IFACE
            problems = []
            killed = self._stop_proc()
            kstatus = killed.get("status")
            # identity_mismatch 说明原引擎已退出、PID 被其他进程复用：不能杀新进程，
            # 但可以按安全规则清理残留网卡/路由；其他 unknown/unverified 仍禁止清理。
            kill_ok = bool(killed.get("ok")) or kstatus == STATUS_IDENTITY_MISMATCH
            self._step("reset_kill", kill_ok, json.dumps(killed, ensure_ascii=False))
            adapter_state = "unknown"
            routes = None
            adapter_detail = ""
            if not kill_ok:
                problems.append(
                    f"引擎进程未能终止（pid={killed.get('pid') or self.st.get('pid')}）："
                    f"{killed.get('detail') or '原因未知'}")
            if kill_ok:
                problems2, adapter_state, routes = self._cleanup_adapter_and_verify(
                    iface, self.st.get("routes_before"), self.st.get("routes_before_v6"),
                    bool(self.st.get("ipv6_managed", True)), wait_secs=8)
                problems += problems2
                adapter_detail = adapter_state
                self._step("reset_adapter", adapter_state in ("absent", "disabled"),
                           f"state={adapter_state}")
            else:
                # 进程未确认终止：禁止禁用网卡；只读查询状态并核对路由以如实报告
                info = self._adapter_snapshot(iface)
                adapter_state = info["status"]
                if adapter_state == "absent":
                    adapter_detail = "网卡不存在"
                elif adapter_state in ("enabled", "disabled"):
                    adapter_detail = "进程未确认终止，跳过禁用网卡"
                    if adapter_state == "enabled":
                        problems.append(f"网卡 {iface} 仍处于启用状态（进程未确认终止，禁止禁用）")
                else:
                    adapter_detail = "无法确认网卡状态：" + (info.get("detail") or "查询失败")
                    problems.append(f"无法确认网卡 {iface} 状态：{info.get('detail') or '查询失败'}")
                self._step("reset_adapter", False, adapter_detail)
                probs2, routes, _now6 = self._verify_routes_restored(
                    iface, adapter_state, self.st.get("routes_before"),
                    self.st.get("routes_before_v6"), bool(self.st.get("ipv6_managed", True)))
                problems += probs2
            ok = not problems
            self.st.update({
                "state": "off" if ok else "degraded",
                "pid": None if ok else self.st.get("pid"),
                "ended_at": self.st.get("ended_at") or _now(),
                "clean_exit": bool(ok),
                "routes_after": routes if routes is not None else [],
                "last_error": "" if ok else "；".join(problems),
            })
            if ok:
                self.st["adapter_identity"] = None
            self._save()
            self.log(f"复位（{reason}）：{'已回到 off' if ok else '仍不干净：' + self.st['last_error']}")
            return {"ok": ok, "state": self.st["state"], "problems": problems,
                    "adapter": adapter_detail, "adapter_state": adapter_state,
                    "routes_now": routes, "killed": killed}

    def recover(self):
        """面板启动时调用：判断上次是不是「引擎还在但面板没了」/「引擎死了但网卡还在」。

        引擎还活着就接管其状态（不动它）；状态未知时保留现场不自动清理；
        确认已退出才走 reset_state 收拾（核对归属后才禁网卡、核对路由与默认路由）。
        """
        with self._lifecycle_lock:
            st = self.st.get("state")
            pid = self.st.get("pid")
            ident = self._state_identity(pid) if pid else {
                "status": STATUS_EXITED, "alive": False, "detail": "", "error": "", "info": None}
            pstat = ident.get("status") or STATUS_UNKNOWN
            info = ident.get("info") or {}
            ident_err = ident.get("detail") or ident.get("error") or info.get("error") or "查询失败"
            mismatch = pstat == STATUS_IDENTITY_MISMATCH
            if pstat in (STATUS_UNKNOWN, STATUS_UNVERIFIED):
                msg = (f"上次TUN引擎进程 pid={pid} 状态/身份无法确认：{ident_err}；"
                       f"保留现场，不自动清理，请人工确认该进程")
                self.log(msg)
                return {"state": st, "adopted": False, "problems": [msg], "detail": msg}
            if mismatch:
                pstat = STATUS_EXITED
                self.log(f"上次TUN引擎记录 pid={pid} 已被其他进程复用（{ident_err}），按已退出处理，不杀新进程")
            if st in ("starting", "running", "stopping") and pstat == STATUS_RUNNING:
                self.log(f"上次会话留下仍在运行的TUN引擎pid={pid}，面板接管其状态")
                return {"state": st, "adopted": True, "pid": pid}
            if st in ("starting", "running", "stopping") and pstat == STATUS_EXITED:
                r = self.reset_state("上次未完整退出" if not mismatch else "上次引擎 PID 已被复用")
                return {"state": r["state"], "adopted": False, "problems": r["problems"],
                        "detail": "；".join(r["problems"]) if r["problems"] else "已自动复位为 off",
                        "reset": r}
            if st in ("degraded", "error") and pstat == STATUS_EXITED:
                r = self.reset_state("上次失败或残留" if not mismatch else "上次引擎 PID 已被复用")
                return {"state": r["state"], "adopted": False, "problems": r["problems"],
                        "detail": "；".join(r["problems"]) if r["problems"] else "已自动复位为 off",
                        "reset": r}
            return {"state": st, "adopted": False, "problems": [],
                    "detail": "无运行中的TUN"}
