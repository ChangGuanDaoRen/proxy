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

import ctypes
import hashlib
import json
import os
import re
import subprocess
import threading
import time
import urllib.error
import urllib.request
from ctypes import wintypes
from pathlib import Path

from . import config_builder as cb
from . import windows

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
    "pid_created": None, "switches": 0, "history": [],
}


def _now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _json_atomic(path, obj):
    path = Path(path)
    tmp = path.with_name(path.name + ".new")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _proc_alive(pid):
    if not pid:
        return False
    try:
        r = subprocess.run(["tasklist", "/FI", f"PID eq {int(pid)}", "/NH"],
                           capture_output=True, timeout=8, creationflags=CREATE_NO_WINDOW)
    except Exception:
        return False
    return str(int(pid)) in r.stdout.decode("gbk", errors="replace")


def _proc_identity(pid):
    """只读查询 PID 的进程身份：{alive, exe, created}。

    created 是 FILETIME 整数（100ns 精度），与 exe 一起用于防止 PID 被系统复用后
    误杀其他程序。查询不到（进程不存在/无权限/非 Windows）时 alive=False。
    """
    out = {"alive": False, "exe": None, "created": None}
    if not pid:
        return out
    try:
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    except Exception:
        return out
    if not h:
        return out
    try:
        code = wintypes.DWORD(0)
        if k32.GetExitCodeProcess(h, ctypes.byref(code)) and code.value == STILL_ACTIVE:
            out["alive"] = True
        buf = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(32768)
        if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            out["exe"] = buf.value
        c, e, k, u = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
        if k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e), ctypes.byref(k), ctypes.byref(u)):
            out["created"] = (int(c.dwHighDateTime) << 32) | int(c.dwLowDateTime)
    except Exception:
        pass
    finally:
        try:
            k32.CloseHandle(h)
        except Exception:
            pass
    return out


def _route_key(r):
    return (str(r.get("gateway") or ""), str(r.get("interface") or ""),
            int(r.get("metric") or 0))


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
        running = (str(self.st.get("state") or "") == "running"
                   and _proc_alive(self.st.get("pid")))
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
        # 清理动作只能走 tun.recover / reset_state（那里会先核对进程身份再动网卡）。
        left = self.probe.adapter_exists(iface)
        add("adapter_clean", (not left) or running,
            "无残留网卡" if not left else
            (f"网卡 {iface} 是当前TUN引擎正在用的（运行中，正常）" if running
             else f"网卡 {iface} 残留（上次未退干净）：预检只报告不清理，请先执行「清理残留」(tun.recover) 或重启一次"))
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
        proc = subprocess.Popen(cmd, cwd=cwd, stdout=log_fp, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL,
                                creationflags=CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW)
        proc._log_fp = log_fp  # 关进程时一起关，避免句柄泄漏
        return proc

    def start(self, ctx):
        """启动TUN接管引擎（生命周期操作串行化）。"""
        with self._lifecycle_lock:
            return self._start_locked(ctx)

    def _start_locked(self, ctx):
        """启动TUN接管引擎。失败时保证把半成品清干净（进程杀掉、状态写error）。"""
        if self.st.get("state") in ("starting", "running") and _proc_alive(self.st.get("pid")):
            return {"ok": False, "error": "TUN已在运行；请先停止再启动", "state": self.st}
        if self.st.get("state") in ("starting", "running", "degraded", "error", "stopping") \
                and not _proc_alive(self.st.get("pid")):
            # 上次没退干净（包括状态还写 running 但进程已不在）：先收拾现场
            # （按身份核对、必要时禁用残留网卡），别让用户卡在「点启用就失败」。
            r = self.reset_state("启用前清理")
            if not r["ok"]:
                return {"ok": False, "error": "上次残留没清干净：" + "；".join(r["problems"]),
                        "reset": r}
        tun = ctx.get("tun") or {}
        engine = ctx.get("engine") or {}
        exe = str(engine.get("exe") or "")
        work_dir = str(engine.get("work_dir") or str(Path(exe).parent))

        pre = self.preflight(ctx)
        if not pre["ok"]:
            self.log(f"预检未通过：{','.join(pre['failed'])}")
            self.st.update({"state": "off", "last_error": "预检未通过：" + "、".join(pre["failed"]),
                            "steps": pre["checks"], "warnings": []})
            self._save()
            return {"ok": False, "error": self.st["last_error"], "preflight": pre}

        try:
            cfg = cb.build(ctx["rule_set"], tun, ctx["outlet"],
                           log_path=str(self.engine_log),
                           udp_capable=ctx.get("udp_capable"))
        except cb.ConfigError as e:
            self.st.update({"state": "off", "last_error": f"配置生成失败：{e}"})
            self._save()
            self.log(f"配置生成失败：{e}")
            return {"ok": False, "error": self.st["last_error"]}

        # 进入 starting 时清掉上一轮 pid/身份记录：否则并发的 status() 会把旧 pid 当成
        # 「引擎已退出」触发后台复位，打断本次启动。
        self.st.update({"state": "starting", "steps": list(pre["checks"]),
                        "warnings": list(ctx.get("warnings") or []),
                        "last_error": "", "pid": None, "pid_created": None})
        self._save()
        text = cb.dumps(cfg)
        self.conf_path.write_text(text, encoding="utf-8")
        sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
        ok, msg = self.check_config(self.conf_path, exe)
        self._step("config_check", ok, msg or "sing-box check通过")
        if not ok:
            self.st.update({"state": "error", "clean_exit": True,
                            "last_error": "引擎拒绝该配置：" + (msg or "未知")})
            self._save()
            self.log(f"引擎校验脚本失败：{msg}")
            return {"ok": False, "error": self.st["last_error"], "steps": self.st["steps"]}

        # 记下「有没有动过系统网络」的证据：路由、DNS、活动网卡（只读快照）
        routes_before = self.probe.default_v4_routes()
        try:
            routes_before_v6 = self.probe.default_routes(6)
        except Exception:
            routes_before_v6 = None
        ad = self.probe.active_adapter()
        dns_before = self.probe.dns_servers(ad) if ad else []
        iface = str(tun.get("interface_name") or cb.DEFAULT_IFACE)
        addr = str(cfg["inbounds"][0]["address"][0])
        api = str(cfg["experimental"]["clash_api"]["external_controller"])

        # 引擎日志只在一次启用内截断，避免跨启用日志混在一起
        try:
            self.engine_log.write_text("", encoding="utf-8")
        except Exception:
            pass

        # 建网卡失败要重试一次：Wintun 上一次会话刚结束（驱动 STOPPED）时，第一次
        # CreateAdapter 可能卡到超时（实测报 "open interface take too much time"），
        # 隔两秒再试通常就好了。只重试一次，第二次还失败就如实报错。
        proc = None
        for attempt in (1, 2):
            try:
                proc = self.spawn([exe, "run", "-c", str(self.conf_path)], work_dir)
            except Exception as e:  # noqa: BLE001
                self.st.update({"state": "error", "clean_exit": True,
                                "last_error": f"拉起引擎失败：{e}"})
                self._save()
                self.log(f"拉起引擎失败：{e}")
                return {"ok": False, "error": self.st["last_error"]}
            self._proc = proc
            self.st.update({"pid": proc.pid, "interface": iface, "address": addr, "api": api,
                            "engine_exe": exe, "engine_version": engine_version(exe)[0],
                            "config": str(self.conf_path), "config_sha256": sha,
                            "outlet": dict(ctx["outlet"]),
                            "outlet_preset": ctx.get("outlet_preset", ""),
                            "outlet_label": ctx.get("outlet_label", ""),
                            "routes_before": routes_before,
                            "routes_before_v6": routes_before_v6,
                            "dns_before": dns_before,
                            "active_adapter": ad, "clean_exit": False,
                            "pid_created": None})
            self._record_engine_identity(proc.pid)
            self._save()
            ok, secs, last = self.probe.wait_adapter(iface, True, addr, timeout=25)
            self._step("adapter", ok, f"第{attempt}次 {secs}s status={last or '无'}")
            alive = _proc_alive(proc.pid)
            if ok and alive:
                break
            tail = "\n".join(self.tail_engine_log(15))
            self._stop_proc(proc)
            self.probe.wait_adapter(iface, False, timeout=8)
            slow = "take too much time" in tail
            if attempt == 1 and (slow or not ok):
                # 实测：Wintun 驱动刚卸载后第一次 CreateAdapter 要 20~30 秒（甚至先失败一次），
                # 第二次通常就好。所以这里给足等待时间，再重试一次。
                self.log(f"第1次建网卡失败（{'驱动慢' if slow else '网卡没出现'}），3秒后重试一次")
                time.sleep(3)
                try:
                    self.engine_log.write_text("", encoding="utf-8")
                except Exception:
                    pass
                continue
            # 失败后回到 off（带 last_error），不要留 error/degraded：
            # 那些状态在面板上会被读成「上次未完整退出」，误导用户以为要手动收拾。
            self.st.update({"state": "off", "clean_exit": True, "pid": None,
                            "last_error": ("引擎启动后没建出网卡（或立刻退出）："
                                           + (tail[-600:] or "无日志")
                                           + "。Wintun 驱动刚卸载时首次建卡可能要 20~30 秒，"
                                             "等 10 秒再点一次通常就成功")})
            self._save()
            self.log(f"TUN 启动失败（已回到 off，可直接重试）：{self.st['last_error'][:200]}")
            return {"ok": False, "error": self.st["last_error"], "state": "off",
                    "retryable": True, "steps": self.st["steps"],
                    "engine_log": self.tail_engine_log(20)}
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

    def _record_engine_identity(self, pid):
        """记录本次引擎进程的映像与创建时间，供之后终止前核对身份（防 PID 复用误杀）。"""
        info = _proc_identity(pid)
        if info.get("exe"):
            self.st["engine_exe"] = info["exe"]
        if info.get("created") is not None:
            self.st["pid_created"] = int(info["created"])

    @staticmethod
    def _same_exe(a, b):
        if not a or not b:
            return False
        return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))

    def _close_proc(self, proc=None):
        try:
            fp = getattr(proc, "_log_fp", None) if proc is not None else None
            if fp:
                fp.close()
        except Exception:
            pass
        self._proc = None

    def _stop_proc(self, proc=None):
        """终止本项目拉起的 TUN 引擎。

        只凭 PID 调 taskkill 的隐患：PID 被 Windows 复用后会误杀其他程序。
        这里先核对「映像路径 + 进程创建时间」与启动记录一致；不一致或读不到身份时
        绝不 taskkill。taskkill 之后重新查询，只有确认原进程已退出才算终止成功。
        返回结构化结果：{ok, status, pid, killed, rc, detail}，status 取值：
        terminated / already_exited / identity_mismatch / unverified / still_running / failed。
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
        info = _proc_identity(pid)
        if not info.get("alive"):
            self._close_proc(proc)
            return {"ok": True, "status": "already_exited", "pid": pid,
                    "killed": False, "detail": "进程已退出"}
        cur_exe = info.get("exe")
        cur_created = info.get("created")
        if expected_exe and cur_exe and not self._same_exe(expected_exe, cur_exe):
            return {"ok": False, "status": "identity_mismatch", "pid": pid, "killed": False,
                    "detail": f"PID {pid} 的映像是 {cur_exe}，与记录的引擎 {expected_exe} 不符，拒绝终止"}
        if not expected_exe and expected_created is None:
            return {"ok": False, "status": "unverified", "pid": pid, "killed": False,
                    "detail": f"没有记录 PID {pid} 的引擎映像/创建时间，无法确认身份，拒绝终止"}
        if expected_created is not None:
            if cur_created is None:
                return {"ok": False, "status": "unverified", "pid": pid, "killed": False,
                        "detail": f"读不到 PID {pid} 的创建时间，无法确认身份，拒绝终止"}
            if int(cur_created) != int(expected_created):
                return {"ok": False, "status": "identity_mismatch", "pid": pid, "killed": False,
                        "detail": f"PID {pid} 的创建时间与启动记录不符（PID 已被系统复用），拒绝终止"}
        try:
            r = subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                               capture_output=True, timeout=15, creationflags=CREATE_NO_WINDOW)
            rc = r.returncode
            err = ((r.stderr or b"") + (r.stdout or b"")).decode("gbk", errors="replace").strip()[:200]
        except Exception as e:  # noqa: BLE001
            rc, err = None, f"{type(e).__name__}: {e}"
        deadline = time.time() + 5.0
        for _ in range(26):
            last = _proc_identity(pid)
            if not last.get("alive"):
                self._close_proc(proc)
                return {"ok": True, "status": "terminated", "pid": pid, "killed": True,
                        "rc": rc, "detail": ""}
            if (expected_created is not None and last.get("created") is not None
                    and int(last["created"]) != int(expected_created)):
                # 原进程已退出，PID 已被系统分配给另一个进程
                self._close_proc(proc)
                return {"ok": True, "status": "terminated", "pid": pid, "killed": True,
                        "rc": rc, "detail": "原进程已退出（PID 被复用）"}
            if time.time() >= deadline:
                break
            time.sleep(0.2)
        if rc is not None and rc != 0:
            return {"ok": False, "status": "failed", "pid": pid, "killed": False, "rc": rc,
                    "detail": f"taskkill 返回码 {rc}" + (f"：{err}" if err else "")}
        if rc is None:
            return {"ok": False, "status": "failed", "pid": pid, "killed": False,
                    "detail": f"执行 taskkill 失败：{err}"}
        return {"ok": False, "status": "still_running", "pid": pid, "killed": False,
                "rc": rc, "detail": f"taskkill 返回 {rc} 但进程仍在运行"}

    def _verify_routes_restored(self, iface, gone, before4, before6):
        """核对网卡残留路由与 IPv4/IPv6 默认路由（网关+接口+metric）。

        探针读不到（None）一律当作未知，不当作成功；返回 (problems, now4, now6)。
        """
        problems = []
        # TUN 自己加的路由必须已经消失（网卡还在才查；网卡没了 Windows 会随接口删路由，
        # 而 -InterfaceAlias 对不存在的接口会报错——那不代表「读不到」）。
        if not gone:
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
        now4 = self.probe.default_v4_routes()
        if now4 is None:
            problems.append("读不到 IPv4 默认路由（未知），无法确认网络已恢复直连")
        elif not now4:
            problems.append("当前读不到 IPv4 默认路由，网络可能仍处于接管状态")
        elif before4 is None:
            problems.append("缺少启用前 IPv4 默认路由快照，无法确认默认路由已恢复")
        elif sorted(_route_key(r) for r in before4) != sorted(_route_key(r) for r in now4):
            problems.append("IPv4 默认路由与启用前不一致（启用前 "
                            f"{_fmt_routes(before4)}，现在 {_fmt_routes(now4)}）")
        try:
            now6 = self.probe.default_routes(6)
        except Exception:
            now6 = None
        if now6 is None:
            problems.append("读不到 IPv6 默认路由（未知），无法确认 IPv6 已恢复")
        elif before6 is None:
            problems.append("缺少启用前 IPv6 默认路由快照，无法确认 IPv6 默认路由已恢复")
        elif sorted(_route_key(r) for r in before6) != sorted(_route_key(r) for r in now6):
            problems.append("IPv6 默认路由与启用前不一致（启用前 "
                            f"{_fmt_routes(before6)}，现在 {_fmt_routes(now6)}）")
        return problems, now4, now6

    def stop(self, reason="用户关闭"):
        """停引擎 + 校验网卡/路由回收。回收不完整就如实报degraded，不宣称「已关闭」。"""
        if self.st.get("state") == "off" and not _proc_alive(self.st.get("pid")):
            return {"ok": True, "state": "off", "already": True}
        with self._lifecycle_lock:
            iface = self.st.get("interface") or cb.DEFAULT_IFACE
            self.st["state"] = "stopping"
            self._save()
            self.log(f"停止TUN（{reason}）pid={self.st.get('pid')}")
            killed = self._stop_proc()
            kill_ok = bool(killed.get("ok"))
            self._step("kill_engine", kill_ok, json.dumps(killed, ensure_ascii=False))
            problems = []
            secs, last = 0.0, ""
            if kill_ok:
                gone, secs, last = self.probe.wait_adapter(iface, False, timeout=12)
                if not gone:
                    gone, detail = self._disable_stale_adapter(iface)
                    self._step("adapter_disable", gone, detail)
            else:
                # 进程没确认终止就别去禁用网卡：网卡还归它管，禁掉只会让它的流量全断。
                gone = not self.probe.adapter_exists(iface)
                problems.append(
                    f"引擎进程未能终止（pid={killed.get('pid') or self.st.get('pid')}）："
                    f"{killed.get('detail') or '原因未知'}；"
                    f"它可能仍在接管流量，请先处理该进程后重试关闭；"
                    f"在此之前不要假定网络已恢复")
            self._step("adapter_gone", gone, f"{secs}s status={last or '无'}")
            if not gone:
                problems.append(f"网卡 {iface} 仍在：引擎异常退出后驱动可能未卸载，"
                                f"请手动执行`netsh interface show interface name={iface}`查看，"
                                f"必要时重启一次系统；在此之前不要假定流量已恢复直连")
            before4 = self.st.get("routes_before")
            before6 = self.st.get("routes_before_v6")
            probs2, routes_now, _now6 = self._verify_routes_restored(iface, gone, before4, before6)
            problems += probs2
            ok = not problems
            self.st.update({
                "state": "off" if ok else "degraded",
                "pid": None if kill_ok else self.st.get("pid"),
                "ended_at": _now(), "clean_exit": bool(ok),
                "last_error": "；".join(problems),
                "routes_after": routes_now if routes_now is not None else [],
            })
            self._save()
            if ok:
                self.log(f"TUN已关闭：网卡回收 {secs}s，默认路由与启用前一致")
            else:
                self.log("TUN关闭不完整：" + "；".join(problems))
            return {"ok": ok, "state": self.st["state"], "problems": problems,
                    "routes_before": before4, "routes_now": routes_now,
                    "adapter_gone_secs": secs, "killed": killed}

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
        if self.st.get("pid") and not _proc_alive(self.st.get("pid")):
            return {"ok": False, "error": "TUN引擎进程已不存在，先重新启用再切换出口"}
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
            self.stop("出口类型变化，受控重启")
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
        alive = _proc_alive(pid) if pid else False
        iface = self.st.get("interface") or ""
        adapter = self.probe.adapter_exists(iface) if iface else False
        routes_now = self.probe.default_v4_routes()
        st = self.st.get("state")
        if st in ("running", "stopping") and not alive:
            # 引擎进程已经不在，接管事实上结束了。这里不要把它显示成「上次未完整退出」
            # （那会让人以为要手动收拾），而是如实报 off，并在后台把残留收拾掉。
            # 注意不包括 starting：启动中 pid 还没写/刚写，由 start() 自己处理失败，
            # 在这里触发后台复位会跟启动并发写乱状态。
            self._schedule_reset("引擎进程已退出")
            st = "off"
        warnings = list(self.st.get("warnings") or [])
        if st == "degraded":
            warnings.append("上次未正常退出：" + (self.st.get("last_error") or "引擎进程已不存在"))
        if adapter and st in ("off", "error"):
            warnings.append(f"网卡 {iface} 仍存在（残留），需要确认后再启用")
        return {
            "state": st, "running": bool(alive and st == "running"),
            "pid": pid if alive else None, "interface": iface,
            "address": self.st.get("address") or "",
            "adapter_present": adapter,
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
                    if cur == "starting" or (pid and _proc_alive(pid)):
                        return
                    self.reset_state(reason)
            except Exception as e:  # noqa: BLE001
                self.log(f"自动复位失败：{type(e).__name__}: {e}")
            finally:
                with self._reset_lock:
                    self._resetting = False

        threading.Thread(target=run, name="tun-reset", daemon=True).start()

    def _disable_stale_adapter(self, iface):
        """尝试把残留网卡禁掉；返回 (是否已消失, 说明)。"""
        if not self.probe.adapter_exists(iface):
            return True, "网卡不存在"
        fn = getattr(self.probe, "disable_adapter", None)
        if not fn:
            return False, "当前环境不支持禁用网卡"
        ok, detail = fn(iface)
        gone, _secs, _last = self.probe.wait_adapter(iface, False, timeout=8)
        if gone:
            return True, f"已禁用残留网卡 {iface}（{detail}）"
        return False, (f"禁用残留网卡失败（{detail}）；请手动执行 "
                       f"netsh interface set interface name={iface} admin=disable")

    def reset_state(self, reason="复位"):
        """把「上次没退干净」的现场收拾成可再次启用的 off。

        与 stop() 共用同一套安全标准：
        1) 先按「映像+创建时间」核对并终止引擎；身份无法确认或终止失败时，
           绝不去禁用它正在用的网卡；
        2) 进程确认终止后才尝试禁用残留网卡；
        3) 检查网卡残留路由 + 完整比对启用前后 IPv4/IPv6 默认路由（网关/接口/metric）；
        4) 探针读不到视为未知；只有全部确认通过才写 state=off / clean_exit=True，
           否则保留 PID、现场数据与错误信息，进入 degraded。
        """
        with self._lifecycle_lock:
            iface = self.st.get("interface") or cb.DEFAULT_IFACE
            problems = []
            killed = self._stop_proc()
            kill_ok = bool(killed.get("ok"))
            self._step("reset_kill", kill_ok, json.dumps(killed, ensure_ascii=False))
            if not kill_ok:
                problems.append(
                    f"引擎进程未能终止（pid={killed.get('pid') or self.st.get('pid')}）："
                    f"{killed.get('detail') or '原因未知'}")
            detail = ""
            if kill_ok:
                gone, detail = self._disable_stale_adapter(iface)
                self._step("reset_adapter", gone, detail)
                if not gone:
                    problems.append(detail)
            else:
                # 进程未确认终止：禁止禁用网卡（那会断掉一个可能仍在工作的引擎的网卡）
                gone = not self.probe.adapter_exists(iface)
                detail = "网卡不存在" if gone else "进程未确认终止，跳过禁用网卡"
                self._step("reset_adapter", gone, detail)
            before4 = self.st.get("routes_before")
            before6 = self.st.get("routes_before_v6")
            probs2, routes, _now6 = self._verify_routes_restored(iface, gone, before4, before6)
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
            self._save()
            self.log(f"复位（{reason}）：{'已回到 off' if ok else '仍不干净：' + self.st['last_error']}")
            return {"ok": ok, "state": self.st["state"], "problems": problems,
                    "adapter": detail, "routes_now": routes, "killed": killed}

    def recover(self):
        """面板启动时调用：判断上次是不是「引擎还在但面板没了」/「引擎死了但网卡还在」。

        引擎还活着就接管其状态（不动它）；已经不在才走 reset_state 自动收拾：
        核对进程身份 → 必要时禁掉残留网卡 → 核对残留路由与默认路由。
        """
        with self._lifecycle_lock:
            st = self.st.get("state")
            pid = self.st.get("pid")
            alive = _proc_alive(pid) if pid else False
            iface = self.st.get("interface") or cb.DEFAULT_IFACE
            if st in ("starting", "running", "stopping") and alive:
                self.log(f"上次会话留下仍在运行的TUN引擎pid={pid}，面板接管其状态")
                return {"state": st, "adopted": True, "pid": pid}
            if st in ("starting", "running", "stopping") and not alive:
                r = self.reset_state("上次未完整退出")
                return {"state": r["state"], "adopted": False, "problems": r["problems"],
                        "detail": "；".join(r["problems"]) if r["problems"] else "已自动复位为 off",
                        "reset": r}
            if st in ("degraded", "error") and not alive:
                r = self.reset_state("上次失败或残留")
                return {"state": r["state"], "adopted": False, "problems": r["problems"],
                        "detail": "；".join(r["problems"]) if r["problems"] else "已自动复位为 off",
                        "reset": r}
            return {"state": st, "adopted": False, "problems": [],
                    "detail": "无运行中的TUN"}
