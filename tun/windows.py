"""Windows网络侧只读探针：权限、wintun驱动、网卡、路由、DNS。

这里**只读**：不增删网卡、不改路由、不改DNS、不写注册表。
TUN的网卡与路由由sing-box自己创建和回收；本项目只做「检查 + 记录 + 校验回落」，
避免两套东西同时改路由表导致说不清是谁改坏的。
"""
from __future__ import annotations

import ctypes
import os
import re
import socket
import subprocess
import time
from pathlib import Path

CREATE_NO_WINDOW = 0x08000000
_SYSWOW = r"C:\Windows\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
_PWSH = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def run(cmd, timeout=15, cwd=None):
    """跑一条只读命令，返回 (returncode, 文本)。编码按GBK兜底。"""
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, cwd=cwd,
                           creationflags=CREATE_NO_WINDOW)
    except Exception as e:  # noqa: BLE001 - 命令不存在或超时都要变成可读结果
        return 126, f"{type(e).__name__}: {e}"
    raw = r.stdout or b""
    for enc in ("utf-8", "gbk"):
        try:
            return r.returncode, raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return r.returncode, raw.decode("utf-8", errors="replace")


def powershell(script, timeout=20):
    exe = _SYSWOW if (os.environ.get("PROCESSOR_ARCHITEW6432") and Path(_SYSWOW).is_file()) else _PWSH
    if not Path(exe).is_file():
        exe = "powershell"
    return run([exe, "-NoProfile", "-NonInteractive", "-Command", script], timeout=timeout)


def is_admin():
    """当前进程是否已提权（TUN建网卡必需）。

    管理员组里的普通进程仍会返回False：UAC下「在组里」不等于「有令牌」。
    """
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def wintun_dll(*dirs):
    """找wintun.dll：先看给定目录（内核exe所在目录），再看系统PATH。

    sing-box / mihomo / xray的Windows TUN都靠wintun.dll建虚拟网卡，
    二进制里只有对 "wintun.dll" 的字符串引用（动态加载），不带内嵌副本。
    """
    for d in dirs:
        if not d:
            continue
        p = Path(d) / "wintun.dll"
        if p.is_file():
            return str(p)
    for d in (os.environ.get("PATH") or "").split(os.pathsep):
        if not d:
            continue
        p = Path(d) / "wintun.dll"
        try:
            if p.is_file():
                return str(p)
        except OSError:
            continue
    return ""


def port_listening(port, host="127.0.0.1", timeout=0.4):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((host, int(port)))
        return True
    except Exception:
        return False
    finally:
        s.close()


def adapter_exists(name):
    """网卡是否存在。用netsh（约0.1s）而不用Get-NetAdapter（约3s，模块加载慢）。

    判据只看返回码：同名接口不存在时netsh返回1，存在返回0；
    不解析「已连接/已启用」这类本地化文本。
    """
    rc, _out = run(["netsh", "interface", "show", "interface", f"name={name}"], timeout=8)
    return rc == 0


def adapter_has_address(name, address):
    """网卡上是否已挂上指定IP（用来确认TUN真的起来了，而不是只建了空网卡）。

    直接在自己的输出里找配置的地址字符串，避免依赖「IP地址」这类中文表头。
    """
    rc, out = run(["netsh", "interface", "ipv4", "show", "addresses", f"name={name}"],
                  timeout=8)
    if rc != 0:
        return False
    want = str(address).split("/")[0].strip()
    return bool(want) and want in out


def adapter_status(name):
    """网卡是否存在：存在 -> "exists"，不存在 -> ""。是否挂上地址由wait_adapter校验。"""
    return "exists" if adapter_exists(name) else ""


def disable_adapter(name):
    """把残留的 TUN 网卡禁用掉（需要管理员）。

    为什么不禁用之外还做别的：Wintun 的网卡随会话销毁，正常退出根本不会残留；
    真残留时最温和的补救是 admin=disable（可逆、不动驱动、不删设备），
    重启或下次启用时 Wintun 会重新接管同名网卡。
    """
    rc, out = run(["netsh", "interface", "set", "interface", f"name={name}",
                   "admin=disable"], timeout=10)
    return rc == 0, (out.strip() or f"rc={rc}")


def wintun_service_state():
    """Wintun 驱动服务状态（只读）。

    实测：一次 TUN 会话结束后驱动会回到 Stopped（exit 31），下一次建卡要
    20~30 秒才就绪。把状态摆出来，排错时一眼能看出「是驱动还没起来」。
    """
    rc, out = powershell("$s=Get-Service wintun -ErrorAction SilentlyContinue;"
                         "if($s){$s.Status.ToString() + '|' + $s.StartType.ToString()}")
    if rc != 0 or "|" not in out:
        return {"status": "", "start_type": "", "detail": out.strip()}
    status, start_type = out.strip().split("|", 1)
    return {"status": status.strip(), "start_type": start_type.strip(),
            "detail": f"{status.strip()}（{start_type.strip()}）"}


def tun_adapters():
    """列出名字像TUN的网卡（用于残留检查，只读）。含管理状态与设备身份辅助归属判断。"""
    rc, out = powershell(
        "Get-NetAdapter -IncludeHidden | Where-Object {$_.InterfaceDescription -match 'Wintun|sing-box|TUN'} "
        "| ForEach-Object {$_.Name + '|' + $_.Status + '|' + $_.InterfaceDescription + '|' + "
        "$_.AdminStatus + '|' + [string]$_.PnpDeviceID}")
    items = []
    if rc != 0:
        return items
    for line in out.splitlines():
        parts = [x.strip() for x in line.strip().split("|")]
        if len(parts) >= 3 and parts[0]:
            items.append({"name": parts[0], "status": parts[1], "desc": parts[2],
                          "admin_status": parts[3] if len(parts) > 3 else "",
                          "pnp": parts[4] if len(parts) > 4 else ""})
    return items


def adapter_details(name):
    """查询网卡真实状态：absent / enabled / disabled / unknown。

    用 Get-NetAdapter 的结构化字段（Status / AdminStatus / InterfaceDescription /
    PnpDeviceID），不解析本地化的 netsh 文本。查询失败或无法归类返回 unknown，
    调用方不得把 unknown 当作 absent 或 disabled。
    """
    q = _ps_single_quote(name)
    if q is None:
        return {"status": "unknown", "name": str(name or ""), "desc": "", "pnp": "",
                "admin_status": "", "link_status": "",
                "detail": "网卡名不安全或为空，拒绝查询"}
    script = (
        "try { $a = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop "
        "| Where-Object { $_.Name -eq " + q + " }); "
        "if ($a.Count -eq 0) { 'ABSENT' } else { $x = $a[0]; "
        "'OK|' + $x.Name + '|' + $x.Status + '|' + $x.AdminStatus + '|' + "
        "$x.InterfaceDescription + '|' + [string]$x.PnpDeviceID } } "
        "catch { 'ERROR|' + $_.Exception.Message }"
    )
    rc, out = powershell(script, timeout=20)
    if rc != 0:
        return {"status": "unknown", "name": name, "desc": "", "pnp": "",
                "admin_status": "", "link_status": "",
                "detail": "Get-NetAdapter 查询失败：" + ((out.strip() or f"powershell rc={rc}")[:200])}
    line = ""
    for ln in out.splitlines():
        t = ln.strip()
        if t == "ABSENT" or t.startswith("OK|") or t.startswith("ERROR|"):
            line = t
            break
    if line == "ABSENT":
        return {"status": "absent", "name": name, "desc": "", "pnp": "",
                "admin_status": "", "link_status": "",
                "detail": "Get-NetAdapter 未找到该网卡"}
    if line.startswith("OK|"):
        parts = line.split("|")
        if len(parts) >= 6:
            _ok, nm, link_s, admin_s, desc, pnp = parts[:6]
            low_s = link_s.strip().lower()
            low_a = admin_s.strip().lower()
            if low_a == "down" or "disabled" in low_s:
                state = "disabled"
            elif low_a == "up":
                state = "enabled"
            else:
                state = "unknown"
            return {"status": state, "name": nm.strip(), "desc": desc.strip(),
                    "pnp": pnp.strip(), "admin_status": admin_s.strip(),
                    "link_status": link_s.strip(),
                    "detail": f"Status={link_s.strip()} AdminStatus={admin_s.strip()}"}
    detail = (line or out.strip() or "无输出")[:200]
    return {"status": "unknown", "name": name, "desc": "", "pnp": "",
            "admin_status": "", "link_status": "",
            "detail": "Get-NetAdapter 查询失败：" + detail}


_ROUTE_LINE = re.compile(r"^\s*(0\.0\.0\.0)\s+(0\.0\.0\.0)\s+(\S+)\s+(\S+)\s+(\d+)\s*$")


_UNSAFE_PS_ARG = re.compile(r"[\r\n\x00-\x1f]")


def _ps_single_quote(value):
    """把值安全放进 PowerShell 单引号字符串：单引号双写，拒绝换行/控制字符。

    配置值（如 tun.interface_name）绝不能直接拼进脚本变成可执行语句。
    返回 None 表示值不安全，调用方必须拒绝执行而不是继续拼。
    """
    s = str(value if value is not None else "")
    if not s.strip() or _UNSAFE_PS_ARG.search(s):
        return None
    return "'" + s.replace("'", "''") + "'"


def default_v4_routes():
    """当前IPv4默认路由（0.0.0.0/0）：[{gateway, interface, metric}]，只读。

    读不到（命令失败）返回 None：调用方必须把 None 当作「未知」，不能当成空表。
    """
    rc, out = run(["route", "print", "-4"], timeout=15)
    if rc != 0:
        return None
    routes = []
    for line in out.splitlines():
        m = _ROUTE_LINE.match(line)
        if m:
            routes.append({"gateway": m.group(3), "interface": m.group(4),
                           "metric": int(m.group(5))})
    return routes


def default_routes(version=4):
    """默认路由（含网关、接口、metric），v4 与 v6 分开取。只读；读不到返回 None。"""
    if version == 4:
        return default_v4_routes()
    rc, out = powershell(
        "Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue | "
        "ForEach-Object {$_.NextHop + '|' + $_.InterfaceAlias + '|' + $_.RouteMetric}")
    if rc != 0:
        return None
    routes = []
    for line in out.splitlines():
        parts = [x.strip() for x in line.strip().split("|")]
        if len(parts) == 3 and parts[0]:
            try:
                routes.append({"gateway": parts[0], "interface": parts[1],
                               "metric": int(parts[2])})
            except ValueError:
                continue
    return routes


def routes_on_interface(alias):
    """某块网卡上的全部路由前缀（v4+v6），用于确认 TUN 加的路由已经撤掉。只读。"""
    q = _ps_single_quote(alias)
    if q is None:
        return None            # 网卡名不安全/为空：拒绝执行，按读不到处理
    rc, out = powershell(
        f"Get-NetRoute -InterfaceAlias {q} -ErrorAction SilentlyContinue | "
        f"ForEach-Object {{$_.DestinationPrefix + '|' + $_.NextHop}}")
    if rc != 0:
        return None            # 读不到要如实返回 None，不能当成「没有残留」
    items = []
    for line in out.splitlines():
        parts = [x.strip() for x in line.strip().split("|")]
        if len(parts) == 2 and parts[0]:
            items.append({"prefix": parts[0], "next_hop": parts[1]})
    return items


def dns_servers(adapter_name):
    """某个网卡上配置的DNS服务器（只在启用前记录一次，用来说明自己没动过DNS）。"""
    q = _ps_single_quote(adapter_name)
    if q is None:
        return []
    rc, out = powershell(
        f"(Get-DnsClientServerAddress -InterfaceAlias {q} -AddressFamily IPv4 "
        f"-ErrorAction SilentlyContinue).ServerAddresses")
    if rc != 0:
        return []
    return [x.strip() for x in out.splitlines() if x.strip()]


def active_adapter():
    """当前有默认路由的那块网卡的别名（用默认路由的接口IP反查）。"""
    routes = default_v4_routes()
    if not routes:
        return ""
    ip = routes[0]["interface"]
    q = _ps_single_quote(ip)
    if q is None:
        return ""
    rc, out = powershell(
        f"(Get-NetIPAddress -IPAddress {q} -ErrorAction SilentlyContinue "
        f"| Select-Object -First 1).InterfaceAlias")
    return out.strip() if rc == 0 else ""


def wait_adapter(name, want_up=True, address="", timeout=12.0):
    """等网卡出现（并挂上地址）/消失，返回 (ok, 用时秒, 最后状态)。"""
    t0 = time.time()
    last = ""
    while time.time() - t0 < timeout:
        try:
            if want_up:
                ok = adapter_exists(name) and (not address or adapter_has_address(name, address))
                last = "up" if ok else ("exists" if adapter_exists(name) else "")
            else:
                ok = not adapter_exists(name)
                last = "" if ok else "exists"
        except Exception as e:  # noqa: BLE001
            ok, last = False, f"probe-error: {e}"
        if ok:
            return True, round(time.time() - t0, 1), last
        time.sleep(0.4)
    return False, round(time.time() - t0, 1), last
