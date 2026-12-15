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
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent          # 本文件所在目录（proxy）
PANEL_PORT = 8801
UNIFIED_PORT = 17890
LOG_PATH = ROOT / "runtime" / "recover.log"


def _pythonw():
    """无窗口解释器：优先当前解释器旁的 pythonw.exe，没有就退回当前解释器。"""
    w = Path(sys.executable).with_name("pythonw.exe")
    return w if w.is_file() else Path(sys.executable)


PYTHONW = _pythonw()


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
    flags = 0x00000008 | 0x00000200  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    p = subprocess.Popen(args, cwd=str(cwd), creationflags=flags,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, close_fds=True)
    return p.pid


def action(name, params=None, timeout=180):
    body = json.dumps({"action": name, "params": params or {}}).encode("utf-8")
    req = urllib.request.Request(f"http://127.0.0.1:{PANEL_PORT}/api/action", data=body,
                                 headers={"Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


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
                             encoding="utf-8", errors="replace", timeout=20).stdout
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
             f"(Get-Process -Id {pid} -ErrorAction Stop).StartTime.ToFileTimeUtc()"],
            capture_output=True, text=True, timeout=30).stdout.strip()
        return int(out.splitlines()[0]) / 1e7 - 11644473600
    except Exception:
        return None


def _newest_source_mtime():
    """源码与配置里最新的修改时刻：比面板启动还新，说明面板内存里是过期的东西。"""
    files = list(ROOT.glob("*.py")) + [ROOT / "config.json"]
    tun_dir = ROOT / "tun"
    if tun_dir.is_dir():
        files += list(tun_dir.glob("*.py"))
    mt = 0.0
    for f in files:
        try:
            mt = max(mt, f.stat().st_mtime)
        except OSError:
            pass
    return mt


def main():
    log("=== recover 开始 ===")
    # 1) 面板（2026-12-14 PAC 下线：不再有 8767 服务要拉）
    #    面板在听但源码/配置比它新 → 它内存里是过期规则，先优雅停 TUN 再重启面板。
    #    2026-12-15 就是这么翻的车：旧面板内存里的配置把新加的 35 条规则覆盖掉了。
    pid = _panel_pid(PANEL_PORT) if port_open(PANEL_PORT) else None
    if pid:
        started = _proc_start_epoch(pid)
        newest = _newest_source_mtime()
        if started and newest > started + 1:
            log(f"面板 pid={pid} 起于 {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(started))}，"
                f"配置/源码改于 {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(newest))} → 重启面板")
            try:
                action("tun.stop", {"reason": "recover: 面板过期，先停 TUN 再重启面板"})
            except Exception as e:  # noqa: BLE001
                log(f"停 TUN 失败（继续重启）：{type(e).__name__}: {e}")
            time.sleep(2)
            try:
                subprocess.run(["taskkill", "/F", "/PID", str(pid)],
                               capture_output=True, timeout=20)
            except Exception as e:  # noqa: BLE001
                log(f"taskkill 失败：{type(e).__name__}: {e}")
            for _ in range(20):
                if not port_open(PANEL_PORT):
                    break
                time.sleep(0.5)
            log(f"旧面板已停止，端口 {PANEL_PORT} 空闲={not port_open(PANEL_PORT)}")
            pid = None
    if pid:
        log(f"面板已在 {PANEL_PORT} 监听（pid={pid}，配置不旧），跳过")
    else:
        pid = spawn_detached([str(PYTHONW), str(ROOT / "server.py")], ROOT)
        ok = wait_port(PANEL_PORT, 40)
        log(f"面板拉起 pid={pid} 监听={ok}")
        if not ok:
            log("面板没起来，放弃（不改 HKCU）")
            return 2
    # 2) 让「系统全局」生效：面板按选中内核起内核并写固定端口代理
    try:
        r = action("targets.set_active", {"ids": ["system"]})
        log(f"targets.set_active -> ok={r.get('ok')} kernel_running={r.get('kernel_running')} "
            f"warning={r.get('warning') or ''}")
    except Exception as e:
        log(f"targets.set_active 失败: {type(e).__name__}: {e}")
        return 3
    if not wait_port(UNIFIED_PORT, 30):
        log(f"统一端口 {UNIFIED_PORT} 仍未监听")
        return 4
    # 3) TUN 接管：config 里 tun.enabled 为真就让它起来（开机自启要的是「一直开着」）。
    #    需要管理员令牌：本脚本若由「最高权限」计划任务拉起，面板会继承提权。
    try:
        cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
        want_tun = bool((cfg.get("tun") or {}).get("enabled"))
    except Exception as e:  # noqa: BLE001
        want_tun = False
        log(f"读 config.json 失败，跳过 TUN：{type(e).__name__}: {e}")
    if want_tun:
        try:
            r = action("tun.enable", {"on": True})
            log(f"tun.enable -> ok={r.get('ok')} state={r.get('state')} pid={r.get('pid')}"
                + (f" error={r.get('error')}" if r.get("error") else ""))
        except Exception as e:  # noqa: BLE001
            log(f"tun.enable 失败：{type(e).__name__}: {e}")
    # 4) 出口自检
    bad = 0
    for host, path in (("www.google.com", "/generate_204"), ("chatgpt.com", "/")):
        try:
            res = probe(host, path)
        except Exception as e:
            res = f"{type(e).__name__}: {e}"
        log(f"出口探测 {host}{path} -> {res}")
        if " 200" not in res and " 204" not in res and " 302" not in res:
            bad += 1
    # 5) 节点池自动维护（后台独立进程；用临时 sing-box 测速，不切在线内核、不碰 TUN）
    try:
        pid_auto = spawn_detached([str(PYTHONW), str(ROOT / "nodes.py"), "auto"], ROOT)
        log(f"节点池自动维护已在后台启动 pid={pid_auto}（日志 runtime\\nodes-auto.log）")
    except Exception as e:  # noqa: BLE001
        log(f"节点池自动维护启动失败：{type(e).__name__}: {e}")
    log(f"=== recover 结束 失败项={bad} ===")
    return 0 if bad == 0 else 5


if __name__ == "__main__":
    sys.exit(main())
