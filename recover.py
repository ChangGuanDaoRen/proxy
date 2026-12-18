#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""proxy 代理链路开机自恢复（幂等）。

做四件事，任何一步已就绪就跳过：
  1. 面板（8801）没在听 → 用 pythonw 拉起 server.py
  2. 8801 面板没在听    → 用 pythonw 拉起 server.py
  3. 告诉面板「系统全局」生效（面板按 state.json 里选中的内核启动内核 + 写 HKCU 固定端口代理）
  4. 经 17890 实测 google / chatgpt，结果追加到 runtime\\recover.log

设计约束（与项目约定一致）：
  - 只经由面板的公开 action 动内核与系统代理，不自己改 HKCU、不自己起内核；
  - 面板不在时绝不改 HKCU（第 2 步失败就直接退出，保持系统代理原样）；
  - 幂等：重复运行不产生副作用；不动用户已开的浏览器窗口。
"""
import json
import os
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from lib.spawn import hidden_flags  # noqa: E402
from lib.procid import (query_process, open_verified_process,  # noqa: E402
                         STATUS_RUNNING, STATUS_EXITED, STATUS_UNKNOWN)

def _configure_stdio():
    """控制台编码可能不是 UTF-8（如英文 Windows cp1252）：不要因为打印中文而崩。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass


_configure_stdio()


ROOT = Path(__file__).resolve().parent          # 本文件所在目录（proxy）
PANEL_PORT = 8801
UNIFIED_PORT = 17890
LOG_PATH = ROOT / "runtime" / "recover.log"


def _pythonw():
    """无窗口解释器：优先当前解释器旁的 pythonw.exe，没有就退回当前解释器。"""
    w = Path(sys.executable).with_name("pythonw.exe")
    return w if w.is_file() else Path(sys.executable)


PYTHONW = _pythonw()
_REAL_QUERY_PROCESS = query_process


def log(msg):
    line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} | {msg}"
    print(line)
    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def port_open(port, host="127.0.0.1", timeout=0.6):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        return s.connect_ex((host, port)) == 0
    finally:
        s.close()


def wait_port(port, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if port_open(port):
            return True
        time.sleep(0.5)
    return False


def spawn_detached(args, cwd):
    # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP，并统一带 CREATE_NO_WINDOW
    p = subprocess.Popen(args, cwd=str(cwd),
                         creationflags=hidden_flags(0x00000008 | 0x00000200),
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, close_fds=True)
    return p.pid


def _read_config_source():
    """读取配置来源并区分：本机 config.json 缺失/不可读/解析失败/结构非法。

    只有 config.json 不存在时才允许读取 config.example.json 作为首次安装安全默认值；
    config.json 存在但损坏/无权限一律 fail-closed，绝不静默用模板替代用户配置。
    返回 (cfg, source_name, from_example, stage, error)。
    """
    path = ROOT / "config.json"
    example = ROOT / "config.example.json"
    try:
        path.stat()
        exists = True
    except FileNotFoundError:
        exists = False
    except Exception as e:  # noqa: BLE001
        return None, "config.json", False, "读取", \
            f"读取 config.json 失败：{type(e).__name__}: {e}"
    if exists:
        src_path, label, from_example = path, "config.json", False
    else:
        try:
            example.stat()
        except FileNotFoundError:
            return None, "config.json", False, "读取", \
                "config.json 不存在，且缺少 config.example.json，无法初始化本地配置"
        except Exception as e:  # noqa: BLE001
            return None, "config.example.json", True, "读取", \
                f"读取 config.example.json 失败：{type(e).__name__}: {e}"
        src_path, label, from_example = example, "config.example.json", True
    try:
        text = src_path.read_text(encoding="utf-8")
    except Exception as e:  # noqa: BLE001
        return None, label, from_example, "读取", \
            f"读取 {label} 失败：{type(e).__name__}: {e}"
    try:
        cfg = json.loads(text)
    except Exception as e:  # noqa: BLE001
        return None, label, from_example, "解析", \
            f"解析 {label} 失败：{type(e).__name__}: {e}"
    if not isinstance(cfg, dict):
        return None, label, from_example, "结构校验", \
            f"{label} 结构校验失败：根对象必须是对象(dict)，实际 {type(cfg).__name__}"
    return cfg, label, from_example, "", ""


def _tun_enabled_from_cfg(cfg, label="config.json", from_example=False):
    """从已加载配置校验 tun.enabled（兼容 Core 旧配置迁移语义）。"""
    if not isinstance(cfg, dict):
        return None, "结构校验", f"{label} 结构校验失败：根对象必须是对象(dict)"
    if "tun_enabled" in cfg and not isinstance(cfg.get("tun_enabled"), bool):
        return None, "结构校验", (f"{label} 结构校验失败：tun_enabled 必须是布尔值，"
                                   f"实际 {type(cfg.get('tun_enabled')).__name__}")
    if "tun" in cfg:
        tun = cfg.get("tun")
        if not isinstance(tun, dict):
            return None, "结构校验", f"{label} 结构校验失败：tun 必须是对象(dict)，实际 {type(tun).__name__}"
        if "enabled" not in tun:
            # Core _normalize_tun 会补默认 False；合法的旧/部分配置，不自动启用 TUN
            return False, "", ""
        en = tun.get("enabled")
        if not isinstance(en, bool):
            return None, "结构校验", (f"{label} 结构校验失败：tun.enabled 必须是布尔值，"
                                       f"实际 {type(en).__name__}")
        if from_example:
            # 模板只提供安全默认值，不代表用户运行意图，绝不因模板自动启用 TUN
            return False, "", ""
        if en and tun.get("_migrated_from") == "tun_enabled":
            # 旧 tun_enabled=true 的迁移结果：保留用户意图字段，但不是本次自动启用请求
            return False, "", ""
        return en, "", ""
    # 旧配置没有 tun 段：合法，Core 会迁移补默认值；本次不自动启用 TUN
    return False, "", ""


def _read_tun_enabled():
    """读取并校验配置的 tun.enabled（config.json 缺失时才回退模板）。

    返回 (enabled, stage, error)：任何读取/解析/结构错误都返回 enabled=None，
    调用方必须 fail-closed，不能把配置未知当成 tun.enabled=false。
    """
    cfg, label, from_example, stage, err = _read_config_source()
    if err:
        return None, stage, err
    return _tun_enabled_from_cfg(cfg, label, from_example)


def _service_config_error(svc):
    """service 配置严格类型校验（与 core.validate_service_config 语义一致）。"""
    if not isinstance(svc, dict):
        return "service 必须是对象"
    for k in ("allow_lan", "auth_enabled"):
        if k in svc and not isinstance(svc.get(k), bool):
            return f"service.{k} 必须是布尔值（实际 {type(svc.get(k)).__name__}）"
    if "auth_token" in svc and not isinstance(svc.get("auth_token"), str):
        return f"service.auth_token 必须是字符串（实际 {type(svc.get('auth_token')).__name__}）"
    if "bind" in svc and not isinstance(svc.get("bind"), str):
        return f"service.bind 必须是字符串（实际 {type(svc.get('bind')).__name__}）"
    port = svc.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        return "service.port 必须是 1-65535 的整数（不能是布尔值或字符串）"
    return ""


def _read_service_cfg():
    """读 service 段；config.json 缺失时才读取模板；存在但损坏 fail-closed。"""
    cfg, label, _from_example, _stage, err = _read_config_source()
    if err:
        return None, err
    svc = cfg.get("service")
    if svc is None:
        svc = {}
    if not isinstance(svc, dict):
        return None, f"{label} 的 service 不是对象"
    serr = _service_config_error(svc)
    if serr:
        return None, f"{label} 的 service 配置不合法：{serr}"
    return svc, ""


def _auth_headers(service):
    """根据 service 配置生成请求头；开启认证但没令牌时返回 (None, 错误)。"""
    if not isinstance(service, dict):
        return None, "service 不是对象"
    for k in ("allow_lan", "auth_enabled"):
        if k in service and not isinstance(service.get(k), bool):
            return None, f"service.{k} 必须是布尔值，拒绝使用不合法认证配置"
    allow_lan = service.get("allow_lan") is True
    auth_enabled = service.get("auth_enabled") is True
    if auth_enabled or allow_lan:
        tok = service.get("auth_token")
        if not isinstance(tok, str) or not tok.strip():
            return None, "面板已开启认证（或 allow_lan=true）但 config.json 没有 auth_token"
        return {"Authorization": "Bearer " + tok.strip()}, ""
    return {}, ""


def action(name, params=None, timeout=180):
    svc, err = _read_service_cfg()
    if svc is None:
        raise RuntimeError(err)
    auth, aerr = _auth_headers(svc)
    if auth is None:
        raise RuntimeError(aerr)
    body = json.dumps({"action": name, "params": params or {}}).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    headers.update(auth)
    req = urllib.request.Request(f"http://127.0.0.1:{PANEL_PORT}/api/action", data=body,
                                 headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 401:
            raise RuntimeError("面板认证失败（HTTP 401）：请检查 config.json 的 service.auth_token") from e
        raise RuntimeError(f"面板请求失败（HTTP {e.code}）") from e


def panel_health(timeout=5):
    """真实健康检查：GET /api/state 且返回 ok=true + state。返回 (ok, detail)。"""
    svc, err = _read_service_cfg()
    if svc is None:
        return False, err
    auth, aerr = _auth_headers(svc)
    if auth is None:
        return False, aerr
    req = urllib.request.Request(f"http://127.0.0.1:{PANEL_PORT}/api/state", headers=auth)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            if resp.status != 200:
                return False, f"HTTP {resp.status}"
            data = json.loads(resp.read().decode("utf-8"))
        if not (isinstance(data, dict) and data.get("ok") is True and isinstance(data.get("state"), dict)):
            return False, "响应不是预期的 /api/state 结构"
        return True, "ok"
    except urllib.error.HTTPError as e:
        if e.code == 401:
            return False, "面板认证失败（HTTP 401）"
        return False, f"HTTP {e.code}"
    except Exception as e:  # noqa: BLE001
        return False, f"{type(e).__name__}: {e}"


def probe(host, path="/generate_204", port=443, timeout=20):
    """经统一端口 17890 做 CONNECT + TLS + GET，返回状态行。"""
    t0 = time.time()
    s = socket.create_connection(("127.0.0.1", UNIFIED_PORT), timeout=timeout)
    try:
        s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
        head = s.recv(4096).decode("latin-1")
        if "200" not in head.split("\r\n")[0]:
            return f"CONNECT 失败: {head.split(chr(13))[0]}"
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        w = ctx.wrap_socket(s, server_hostname=host)
        w.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                  f"User-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".encode())
        line = w.recv(200).decode("latin-1").split("\r\n")[0]
        return f"{line} ({time.time() - t0:.2f}s)"
    finally:
        try:
            s.close()
        except Exception:
            pass


def _panel_pid(port):
    """谁在监听这个端口（用 netstat -ano，不依赖 PowerShell 的中文输出）。"""
    try:
        out = subprocess.run(["netstat", "-ano"], capture_output=True, text=True,
                             encoding="utf-8", errors="replace", timeout=20,
                             creationflags=hidden_flags()).stdout
    except Exception:
        return None
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[3].upper() == "LISTENING" \
                and parts[1].endswith(f":{port}"):
            try:
                return int(parts[4])
            except ValueError:
                continue
    return None


def _proc_start_epoch(pid):
    """进程启动时刻（epoch 秒）。拿不到返回 None。"""
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             f"(Get-Process -Id {int(pid)} -ErrorAction Stop).StartTime.ToFileTimeUtc()"],
            capture_output=True, text=True, timeout=30,
            creationflags=hidden_flags()).stdout.strip()
        return int(out.splitlines()[0]) / 1e7 - 11644473600
    except Exception:
        return None


def _pid_alive(pid):
    """精确按 PID 查询进程是否存活；状态未知时保守当作还活着。

    不再用 tasklist 文本里是否包含 PID 字符串判断（PID=123 会误命中 1234）。
    """
    try:
        info = query_process(int(pid))
    except Exception:
        return True
    st = info.get("status")
    if st == STATUS_EXITED:
        return False
    return True  # running 或 unknown（保守）


def _proc_cmdline(pid):
    """读进程命令行（只读）。拿不到返回空串。"""
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             f"(Get-CimInstance Win32_Process -Filter 'ProcessId={int(pid)}' "
             f"-ErrorAction SilentlyContinue).CommandLine"],
            capture_output=True, text=True, timeout=30,
            creationflags=hidden_flags()).stdout.strip()
        return out
    except Exception:
        return ""


def _panel_identity(pid):
    """读取并校验面板进程身份：必须 running、可读 EXE/创建时间，EXE 是 Python 解释器。

    返回 (snapshot_dict, error)；snapshot 含 pid/exe/created，供 taskkill 前再次比对。
    """
    try:
        pid_i = int(pid)
    except (TypeError, ValueError):
        return None, f"PID 非法：{pid!r}"
    try:
        info = query_process(pid_i)
    except Exception as e:  # noqa: BLE001
        return None, f"无法查询进程身份：{type(e).__name__}: {e}"
    st = info.get("status")
    if st == STATUS_EXITED:
        return None, "进程已退出"
    if st != STATUS_RUNNING:
        return None, f"进程状态无法确认：{info.get('error') or '查询失败'}"
    exe = info.get("exe")
    created = info.get("created")
    if not exe:
        return None, "读不到进程 EXE，无法确认身份"
    base = os.path.basename(exe).lower()
    if not (base.startswith("python") or base in ("py.exe", "pyw.exe")):
        return None, f"进程 EXE 不是 Python 解释器：{exe}"
    if created is None:
        return None, "读不到进程创建时间，无法确认身份"
    try:
        created_i = int(created)
    except (TypeError, ValueError):
        return None, "进程创建时间格式非法"
    return {"pid": pid_i, "exe": exe, "created": created_i}, ""


_REAL_PANEL_IDENTITY = _panel_identity


def _panel_seam_is_real():
    return (_panel_identity is _REAL_PANEL_IDENTITY
            and query_process is _REAL_QUERY_PROCESS
            and _pid_alive is _REAL_PID_ALIVE
            and _is_our_panel is _REAL_IS_OUR_PANEL)


def _panel_original_gone(pid, expected):
    """判断原面板进程是否已退出（即使 PID 已被其他进程复用也不算原进程仍活着）。"""
    try:
        info = query_process(int(pid))
    except Exception:
        return False
    st = info.get("status")
    if st == STATUS_EXITED:
        return True
    if st != STATUS_RUNNING:
        return False
    exe = info.get("exe")
    created = info.get("created")
    if not exe or created is None:
        return False
    if expected:
        exp_exe = str(expected.get("exe") or "")
        try:
            same_exe = bool(exp_exe) and os.path.normcase(os.path.abspath(exe)) == \
                os.path.normcase(os.path.abspath(exp_exe))
        except Exception:
            same_exe = False
        if not same_exe:
            return True
        try:
            if int(created) != int(expected.get("created")):
                return True
        except (TypeError, ValueError):
            return True
    return False


def _is_our_panel(pid, expected=None):
    """确认监听面板端口的进程属于本项目：EXE/创建时间/命令行都指向本目录 server.py。"""
    snap, err = _panel_identity(pid)
    if snap is None:
        return False, err
    if expected is not None:
        exp_exe = str(expected.get("exe") or "")
        exp_created = expected.get("created")
        same_exe = os.path.normcase(os.path.abspath(snap["exe"])) == \
            os.path.normcase(os.path.abspath(exp_exe)) if exp_exe else False
        if not same_exe or exp_created is None or int(snap["created"]) != int(exp_created):
            return False, "进程 EXE 或创建时间与重启前记录不一致"
    cmd = _proc_cmdline(pid)
    if not cmd:
        return False, "读不到进程命令行，无法确认身份"
    norm = cmd.replace("/", "\\").lower()
    want = str((ROOT / "server.py").resolve()).lower()
    root_s = str(ROOT).lower()
    if want in norm or ("server.py" in norm and (root_s + "\\") in norm):
        return True, "server.py"
    return False, "命令行不是本项目面板：" + cmd[:160]


_REAL_IS_OUR_PANEL = _is_our_panel
_REAL_PID_ALIVE = _pid_alive


_EXCLUDE_DIRS = {"runtime", "temp", "tests", "__pycache__", ".git", ".local", "kernels",
                 "node_modules", ".venv", "venv", "env", "dist", "build", "site-packages",
                 ".idea", ".vscode"}


def _iter_runtime_sources():
    """项目真正参与运行的 Python 源码 + config.json（排除 runtime/缓存/测试/第三方目录）。"""
    yield ROOT / "config.json"
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in _EXCLUDE_DIRS and not d.startswith(".")]
        for fn in filenames:
            if fn.endswith(".py"):
                yield Path(dirpath) / fn


def _newest_source_mtime():
    """源码与配置里最新的修改时刻：比面板启动还新，说明面板内存里是过期的东西。"""
    mt = 0.0
    for f in _iter_runtime_sources():
        try:
            mt = max(mt, f.stat().st_mtime)
        except OSError:
            pass
    return mt


def _wait_new_panel(spawned_pid, timeout=40):
    """等新面板就绪：监听者 pid 必须是刚拉起的那个，且 /api/state 健康检查通过。"""
    end = time.time() + timeout
    last = "未监听"
    while time.time() < end:
        if not _pid_alive(spawned_pid):
            return False, f"新面板进程 pid={spawned_pid} 已退出"
        if port_open(PANEL_PORT):
            lp = _panel_pid(PANEL_PORT)
            if lp != spawned_pid:
                last = f"端口 {PANEL_PORT} 监听者 pid={lp}，不是新拉起的 pid={spawned_pid}"
            else:
                ok, detail = panel_health()
                if ok:
                    return True, f"pid={spawned_pid} 健康检查通过"
                last = f"pid={lp} 已监听但健康检查失败：{detail}"
        time.sleep(0.5)
    return False, last


def main():
    log("=== recover 开始 ===")
    # 0) 配置读取/解析/结构校验必须最先完成：在任何恢复副作用（包括旧面板重启时的
    #    tun.stop / taskkill、kernel.ensure、tun.enable、spawn_detached）之前。
    #    配置未知时 fail-closed，不能当作 tun.enabled=false，也不能擅自启用/停止 TUN。
    cfg, cfg_source, from_example, cfg_stage, cfg_err = _read_config_source()
    if cfg_err:
        log(f"[配置阶段 {cfg_stage}] {cfg_err}；无法判断 TUN 是否应恢复，中止恢复"
            f"（配置未知，不启用或停止 TUN）")
        log(f"[结果] 配置{cfg_stage}失败，返回 10（未改动 TUN/代理/面板状态）")
        return 10
    want_tun, cfg_stage, cfg_err = _tun_enabled_from_cfg(cfg, cfg_source, from_example)
    if cfg_err:
        log(f"[配置阶段 {cfg_stage}] {cfg_err}；无法判断 TUN 是否应恢复，中止恢复"
            f"（配置未知，不启用或停止 TUN）")
        log(f"[结果] 配置{cfg_stage}失败，返回 10（未改动 TUN/代理/面板状态）")
        return 10
    if from_example:
        log(f"[配置阶段] 本机 config.json 不存在，使用通用模板 {cfg_source} 作为安全默认值"
            f"（tun.enabled={bool(want_tun)}，不代表用户运行意图）")
    # 1) 面板（2026-12-14 PAC 下线：不再有 8767 服务要拉）
    #    面板在听但源码/配置比它新 → 它内存里是过期规则，先优雅停 TUN 再重启面板。
    #    重启前先核对监听进程身份，taskkill 后必须确认旧 PID 消失且端口释放。
    listening = port_open(PANEL_PORT)
    pid = _panel_pid(PANEL_PORT) if listening else None
    if listening and not pid:
        log(f"端口 {PANEL_PORT} 在监听但查不到监听进程 PID；中止恢复，不启动第二个实例")
        return 6
    if pid:
        ours, why = _is_our_panel(pid)
        if not ours:
            log(f"端口 {PANEL_PORT} 被非本项目进程占用（pid={pid}：{why}）；中止恢复，不杀不明进程")
            return 6
        started = _proc_start_epoch(pid)
        newest = _newest_source_mtime()
        if started and newest > started + 1:
            log(f"面板 pid={pid} 起于 {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(started))}，"
                f"配置/源码改于 {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(newest))} → 重启面板")
            # 先停 TUN：必须 tun.stop 返回 ok is True，且 tun.status 明确确认 state=off；
            # 任何一步失败都保留旧面板，不 taskkill、不启动第二个面板。
            try:
                stop_res = action("tun.stop",
                                  {"reason": "recover: 面板过期，先停 TUN 再重启面板"})
            except Exception as e:  # noqa: BLE001
                log(f"TUN 停止失败：tun.stop 异常：{type(e).__name__}: {e}；"
                    f"保留旧面板 pid={pid}，不 taskkill、不启动新面板（退出码 11）")
                return 11
            if not isinstance(stop_res, dict) or stop_res.get("ok") is not True:
                if isinstance(stop_res, dict):
                    detail = (f"ok={stop_res.get('ok')!r} state={stop_res.get('state')!r} "
                              f"error={stop_res.get('error') or '未知原因'}")
                else:
                    detail = f"返回值不是对象（{type(stop_res).__name__}）"
                log(f"TUN 停止失败：tun.stop 未确认成功（{detail}）；"
                    f"保留旧面板 pid={pid}，不 taskkill、不启动新面板（退出码 11）")
                return 11
            try:
                status_res = action("tun.status")
            except Exception as e:  # noqa: BLE001
                log(f"TUN 停止后状态确认失败：tun.status 异常：{type(e).__name__}: {e}；"
                    f"保留旧面板 pid={pid}，不 taskkill、不启动新面板（退出码 12）")
                return 12
            if not isinstance(status_res, dict):
                log(f"TUN 停止后状态确认失败：tun.status 返回值不是对象"
                    f"（{type(status_res).__name__}）；保留旧面板 pid={pid}，"
                    f"不 taskkill、不启动新面板（退出码 12）")
                return 12
            if status_res.get("state") != "off":
                log(f"TUN 停止后状态确认失败：tun.status state={status_res.get('state')!r}"
                    f"（期望 'off'），last_error={status_res.get('last_error') or '无'}；"
                    f"保留旧面板 pid={pid}，不 taskkill、不启动新面板（退出码 12）")
                return 12
            log("TUN 已确认停止（tun.stop ok=true，tun.status state=off），继续重启旧面板")
            # taskkill 前重新核验：PID 仍监听、身份/EXE/创建时间/命令行未变
            snap, serr = _panel_identity(pid)
            lp_now = _panel_pid(PANEL_PORT)
            ok2, why2 = _is_our_panel(pid, expected=snap) if snap else (False, serr)
            started2 = _proc_start_epoch(pid) if ok2 else None
            if (snap is None or lp_now != pid or not ok2 or started2 is None
                    or started is None or abs(float(started2) - float(started)) > 0.05):
                log(f"旧面板 taskkill 前身份复核失败（pid={pid}，监听者={lp_now}，"
                    f"身份={why2 or 'ok'}，启动时间={started}->{started2}）；"
                    f"中止重启，不 taskkill、不启动第二个实例")
                return 13
            # 不再固定 sleep：复核通过后立刻终止，尽量缩短查询到终止的时间窗口。
            pinned = None
            panel_already_exited = False
            if _panel_seam_is_real():
                try:
                    pinned, pres = open_verified_process(
                        pid, snap.get("exe"), snap.get("created"))
                except Exception as e:  # noqa: BLE001
                    log(f"旧面板终止前打开已核验句柄失败（pid={pid}）：{type(e).__name__}: {e}；"
                        f"不 taskkill、不启动第二个实例")
                    return 13
                if pinned is None:
                    pst = (pres or {}).get("status") or STATUS_UNKNOWN
                    detail = ((pres or {}).get("detail") or (pres or {}).get("error")
                              or "句柄身份核验失败")
                    if pst == STATUS_EXITED:
                        panel_already_exited = True
                        log(f"旧面板 pid={pid} 在终止前已退出（{detail}）")
                    else:
                        log(f"旧面板终止前身份复核失败（pid={pid}，{pst}：{detail}）；"
                            f"不 taskkill、不启动第二个实例")
                        return 13
                else:
                    log(f"旧面板终止前身份核验通过并已钉住进程句柄：pid={pid}"
                        f"（EXE+创建时间匹配，监听者={lp_now}）")
            else:
                log(f"旧面板终止前身份复核通过：pid={pid}（EXE+创建时间+命令行匹配）")
            try:
                if panel_already_exited:
                    rc = 0
                else:
                    try:
                        r = subprocess.run(["taskkill", "/F", "/PID", str(pid)],
                                           capture_output=True, timeout=20,
                                           creationflags=hidden_flags())
                        rc = r.returncode
                        if rc != 0:
                            log(f"taskkill 返回码 {rc}（旧面板 pid={pid}）")
                    except Exception as e:  # noqa: BLE001
                        rc = None
                        log(f"taskkill 失败：{type(e).__name__}: {e}")
                    if pinned is not None and (rc is None or rc != 0):
                        ok_t, err_t = pinned.terminate()
                        log(f"旧面板 taskkill 未确认终止（rc={rc}），尝试用已核验句柄 "
                            f"TerminateProcess：ok={ok_t}" + (f" err={err_t}" if err_t else ""))
                gone = False
                for _ in range(30):
                    alive_now = _pid_alive(pid)
                    port_busy = port_open(PANEL_PORT)
                    if not port_busy and (not alive_now or _panel_original_gone(pid, snap)):
                        gone = True
                        break
                    time.sleep(0.5)
                if not gone:
                    log(f"旧面板未能完全退出（pid存活={_pid_alive(pid)}，端口占用={port_open(PANEL_PORT)}）；"
                        f"中止恢复，不启动第二个实例")
                    return 7
            finally:
                if pinned is not None:
                    pinned.close()
            log(f"旧面板已停止（pid={pid}），端口 {PANEL_PORT} 已释放")
            pid = None
    if pid:
        ok, detail = panel_health()
        if not ok:
            log(f"现有面板 pid={pid} 健康检查失败：{detail}；中止恢复")
            return 8
        log(f"面板已在 {PANEL_PORT} 监听（pid={pid}，配置不旧，健康检查通过），跳过")
    else:
        new_pid = spawn_detached([str(PYTHONW), str(ROOT / "server.py")], ROOT)
        ok, detail = _wait_new_panel(new_pid, 40)
        log(f"面板拉起 pid={new_pid} 就绪={ok}（{detail}）")
        if not ok:
            log("面板没起来或健康检查未通过，放弃（不改 HKCU）")
            return 2
    if from_example:
        # 首次安装：面板负责把 config.example.json 初始化为本机 config.json；
        # 模板不是用户运行意图，不能自动启动出口内核、TUN、出网探测或节点自动维护。
        local_cfg = ROOT / "config.json"
        if local_cfg.is_file():
            log(f"[首次安装] 面板已启动，本机 config.json 已生成：{local_cfg}")
        else:
            log("[首次安装] 面板已启动，等待面板完成本机 config.json 初始化")
        log("[结果] 首次安装：未自动启用出口内核或 TUN（等待用户在面板中操作）")
        return 0
    # 2) 确保出口内核在跑：只按选中内核启动内核，不改代理对象选择、不碰 TUN
    #    （旧实现调用 targets.set_active ["system"]，在系统全局卡被 TUN 取代后会
    #    被映射成选择 TUN 并自动启用 TUN，违反 tun.enabled 意图）。
    log("[阶段2 代理内核恢复] kernel.ensure 开始")
    try:
        r = action("kernel.ensure")
    except Exception as e:  # noqa: BLE001
        log(f"[阶段2 代理内核恢复] kernel.ensure 异常：{type(e).__name__}: {e}")
        return 3
    if not isinstance(r, dict) or not r.get("ok"):
        err = (r or {}).get("error") if isinstance(r, dict) else "返回值不是对象"
        log(f"[阶段2 代理内核恢复] kernel.ensure 失败：ok={r.get('ok') if isinstance(r, dict) else None} "
            f"error={err or '未知原因'}；中止恢复")
        return 3
    log(f"[阶段2 代理内核恢复] kernel.ensure -> ok=True "
        f"kernel_running={r.get('kernel_running')} pid={r.get('pid')} "
        f"already={r.get('already_running')} warning={r.get('warning') or ''}")
    if not wait_port(UNIFIED_PORT, 30):
        log(f"[阶段2 代理内核恢复] 统一端口 {UNIFIED_PORT} 仍未监听")
        return 4
    # 3) TUN 接管：config 里 tun.enabled 为真就让它起来，并核对最终状态
    tun_failed = False
    tun_fail_reason = ""
    if want_tun:
        log("[阶段3 TUN恢复] config.tun.enabled=true，执行 tun.enable")
        enable_ok = False
        try:
            r = action("tun.enable", {"on": True})
            enable_ok = bool(isinstance(r, dict) and r.get("ok"))
            if isinstance(r, dict):
                log(f"[阶段3 TUN恢复] tun.enable -> ok={r.get('ok')} state={r.get('state')} "
                    f"pid={r.get('pid')}"
                    + (f" error={r.get('error')}" if r.get("error") else ""))
                if not enable_ok:
                    tun_fail_reason = "tun.enable 返回 ok=false：" + str(r.get("error") or "未知原因")
            else:
                tun_fail_reason = "tun.enable 返回值不是对象"
                log(f"[阶段3 TUN恢复] {tun_fail_reason}")
        except Exception as e:  # noqa: BLE001
            tun_fail_reason = f"tun.enable 异常：{type(e).__name__}: {e}"
            log(f"[阶段3 TUN恢复] {tun_fail_reason}")
        # 即使 enable 返回成功，也必须通过 tun.status 核对最终 state 是否为 running
        tun_state, tun_err = None, ""
        try:
            st = action("tun.status")
            if isinstance(st, dict):
                tun_state = st.get("state")
                tun_err = str(st.get("last_error") or "")
            else:
                tun_err = "tun.status 返回值不是对象"
        except Exception as e:  # noqa: BLE001
            tun_err = f"tun.status 异常：{type(e).__name__}: {e}"
            log(f"[阶段3 TUN恢复] {tun_err}")
        if not enable_ok or tun_state != "running":
            tun_failed = True
            if not tun_fail_reason:
                tun_fail_reason = (f"tun.enable 返回 ok=true，但 tun.status 最终 state={tun_state!r}"
                                   f"（期望 running）")
                if tun_err:
                    tun_fail_reason += f"，last_error={tun_err}"
            elif tun_state != "running":
                tun_fail_reason += f"；tun.status 最终 state={tun_state!r}（期望 running）"
            log(f"[阶段3 TUN恢复] 失败：{tun_fail_reason}")
        else:
            log(f"[阶段3 TUN恢复] 成功：TUN state=running pid={st.get('pid') if isinstance(st, dict) else None}")
    else:
        log("[阶段3 TUN恢复] config.tun.enabled=false，跳过 TUN（不要求 TUN running）")
    # 4) 出口自检
    log("[阶段4 出网检测] 开始")
    bad = 0
    for host, path in (("www.google.com", "/generate_204"), ("chatgpt.com", "/")):
        try:
            res = probe(host, path)
        except Exception as e:  # noqa: BLE001
            res = f"{type(e).__name__}: {e}"
        log(f"[阶段4 出网检测] {host}{path} -> {res}")
        if " 200" not in res and " 204" not in res and " 302" not in res:
            bad += 1
    log(f"[阶段4 出网检测] 失败项={bad}")
    # 5) 节点池自动维护（独立后台任务；失败只记自己的结果，不覆盖代理恢复结论）
    nodes_status = "未启动"
    try:
        import nodes as nodes_mod
        try:
            with nodes_mod.file_lock(nodes_mod.AUTO_LOCK_FILE, timeout=0.0, label="节点自动维护"):
                busy = False
        except nodes_mod.LockError:
            busy = True
        if busy:
            nodes_status = "skipped(已有任务在跑)"
            log("[阶段5 节点池维护] 节点池自动维护已在运行，跳过重复启动")
        else:
            pid_auto = spawn_detached([str(PYTHONW), str(ROOT / "nodes.py"), "auto"], ROOT)
            nodes_status = f"started pid={pid_auto}"
            log(f"[阶段5 节点池维护] 已在后台启动 pid={pid_auto}"
                f"（日志 runtime\\nodes-auto.log；结果独立记录，不影响代理恢复判定）")
    except Exception as e:  # noqa: BLE001
        nodes_status = f"start_failed:{type(e).__name__}"
        log(f"[阶段5 节点池维护] 启动失败：{type(e).__name__}: {e}（不影响代理恢复判定）")
    # 6) 汇总：TUN 未恢复或出网探测失败都不能返回 0
    tun_text = "跳过(未启用)" if not want_tun else ("失败" if tun_failed else "成功")
    if tun_failed:
        log(f"[结果] 代理内核=成功 TUN=失败 出网探测失败项={bad} 节点池维护={nodes_status} "
            f"原因={tun_fail_reason}")
        return 9
    if bad:
        log(f"[结果] 代理内核=成功 TUN={tun_text} 出网探测失败项={bad} 节点池维护={nodes_status}")
        return 5
    log(f"[结果] 代理内核=成功 TUN={tun_text} 出网探测失败项=0 节点池维护={nodes_status}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
