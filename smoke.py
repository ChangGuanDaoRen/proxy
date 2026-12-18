#!/usr/bin/env python3
"""smoke.py — proxy冒烟检查（只读，不改任何配置/进程）

用途：重构前的安全网。每次改代码后跑一遍，确认对外行为没坏。
    python smoke.py
退出码：0全过；1有FAIL。

检查项：
  1. 源码可编译（py_compile）
  2. config.json结构与端口
  3. state.json与内核进程一致性
  4. PAC服务内容（8767）
  5. 面板API（8801）
  6. 统一端口（17890）是否在听
"""
from __future__ import annotations

import json
import os
import py_compile
import socket
import sys
import urllib.request
from pathlib import Path
from lib.spawn import hidden_flags  # noqa: E402
from lib.procid import query_process, verify_identity, STATUS_RUNNING  # noqa: E402

def _configure_stdio():
    """控制台编码可能不是 UTF-8（如英文 Windows cp1252）：不要因为打印中文而崩。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass


_configure_stdio()


HERE = Path(__file__).resolve().parent
UNIFIED = 17890
PAC_PORT = 8767
PANEL_PORT = 8801
# 默认巡检本机 8801；隔离副本验收可用环境变量指向临时面板端口（不改变配置检查口径）
PANEL_CHECK_PORT = int(os.environ.get("PROXY_SMOKE_PANEL_PORT", str(PANEL_PORT)))

results: list[tuple[bool, str]] = []


def ok(cond: bool, msg: str, detail: str = "") -> None:
    results.append((bool(cond), msg + (f" — {detail}" if detail and not cond else "")))


def read_json(p: Path):
    return json.loads(p.read_text(encoding="utf-8-sig"))


def load_config_for_smoke():
    """优先读取本机运行配置；不存在时安全读取仓库通用模板（只读，绝不写入/覆盖）。"""
    local = HERE / "config.json"
    template = HERE / "config.example.json"
    if local.is_file():
        return read_json(local), local
    if template.is_file():
        return read_json(template), template
    raise FileNotFoundError("缺少 config.json 与 config.example.json")


def main() -> int:
    # 1) 编译
    for f in ("core.py", "server.py", "nodes.py", "recover.py", "proxy_bridge.py",
              "rules.py", "adapters.py", "lib/procid.py", "lib/ports.py", "lib/spawn.py",
              "tun/manager.py", "tun/config_builder.py", "tun/windows.py", "tun/detect.py"):
        p = HERE / f
        if not p.is_file():
            ok(False, f"缺少 {f}")
            continue
        try:
            py_compile.compile(str(p), doraise=True)
            ok(True, f"编译 {f}")
        except Exception as e:  # noqa: BLE001
            ok(False, f"编译 {f}", str(e))

    # 1b) PAC 已下线（2026-12-14）：确认仓库里不再有 PAC 资产，防止有人又把它拉回来
    ok(not (HERE / "pac.py").is_file(), "pac.py 已删除")
    ok(not (HERE / "pac.template.js").is_file(), "pac.template.js 已删除")

    # 2) 配置（本机 config.json 优先；不存在时只读仓库模板，不自动覆盖用户配置）
    cfg = None
    cfg_path = None
    try:
        cfg, cfg_path = load_config_for_smoke()
        if cfg_path.name != "config.json":
            print(f"INFO  本机 config.json 不存在，配置结构检查使用通用模板 {cfg_path.name}")
        kernels = cfg.get("kernels", [])
        ids = {k.get("id") for k in kernels}
        ok(len(kernels) >= 5, "config.kernels数量", f"实际 {len(kernels)}")
        ok(cfg.get("proxy", {}).get("unified_port") == UNIFIED, "统一端口 = 17890")
        tmpl = cfg.get("templates", [])
        bad = [t.get("preset_id") for t in tmpl if t.get("preset_id") not in ids]
        ok(not bad, "templates的preset_id都能对上kernels", str(bad))
        ok(all(k.get("exe") for k in kernels), "每个内核都有exe")
    except Exception as e:  # noqa: BLE001
        ok(False, "读取config.json或config.example.json", str(e))

    # 2b) TUN接管层（离线检查，不启引擎、不改网络）
    try:
        import rules as rule_mod

        ok(len(rule_mod.DOMESTIC_SUFFIXES) >= 300 and len(rule_mod.FORCE_PROXY_SUFFIXES) > 0,
           "TUN内置域名表已内嵌（PAC下线后不再读模板）",
           f"direct={len(rule_mod.DOMESTIC_SUFFIXES)} proxy={len(rule_mod.FORCE_PROXY_SUFFIXES)}")
        ok(len(rule_mod.CN_DIRECT_CIDRS) > 0, "TUN内置国内网段表非空",
           f"{len(rule_mod.CN_DIRECT_CIDRS)} 段")
        rs = rule_mod.build_rule_set({"use_builtin_rules": True},
                                     outlet_procs=["sing-box.exe"])
        ok(any(r["id"] == "exclude-outlet" for r in rs["rules"]),
           "TUN规则含出口内核进程排除（防路由循环）")
        from tun import config_builder as cb

        sb = HERE / "kernels" / "singbox" / "sing-box.exe"
        eng = (cfg or {}).get("tun", {}) or {}
        if sb.is_file():
            import subprocess
            import tempfile

            cfg_tun = cb.build(rs, eng, {"type": "socks", "host": "127.0.0.1",
                                         "port": UNIFIED})
            tmp = Path(tempfile.mkdtemp(prefix="smoke-tun-"))
            f = tmp / "tun.json"
            f.write_text(cb.dumps(cfg_tun), encoding="utf-8")
            r = subprocess.run([str(sb), "check", "-c", str(f)], capture_output=True,
                               text=True, timeout=60, creationflags=hidden_flags())
            # 地址列表必须与 config 的 tun.ipv6 一致：开=True 挂 v4+v6，关=False 只挂 v4
            # （2026-12-15 本机关掉 IPv6 接管：宿主没有 v6 出口，接了只会让每个 AAAA 目标白等 5 秒）
            want_v6 = bool(eng.get("ipv6"))
            addrs = cfg_tun["inbounds"][0]["address"]
            ok(any(":" in a for a in addrs) == want_v6,
               "生成的TUN地址与 tun.ipv6 一致", f"ipv6={want_v6} address={addrs}")
            ok(r.returncode == 0, "生成的TUN配置通过sing-box check",
               (r.stdout or "") + (r.stderr or ""))
            for x in tmp.glob("*"):
                x.unlink()
            tmp.rmdir()
        else:
            print("SKIP  sing-box check（仓库里没有kernels\\singbox\\sing-box.exe）")
    except Exception as e:  # noqa: BLE001
        ok(False, "TUN规则 / 配置生成", f"{type(e).__name__}: {e}")

    try:
        if not isinstance(cfg, dict):
            cfg, cfg_path = load_config_for_smoke()
        tun_cfg = cfg.get("tun") or {}
        ok("tun" in cfg, "配置有tun段（旧配置会自动迁移）")
        ok(isinstance(tun_cfg.get("enabled"), bool), "tun.enabled是布尔值")
        ok(int(tun_cfg.get("api_port") or 0) != 9090,
           "TUN引擎的clash_api端口避开节点池的9090", str(tun_cfg.get("api_port")))
        ok(isinstance(tun_cfg.get("ipv6"), bool), "tun.ipv6 是布尔值", str(tun_cfg.get("ipv6")))
    except Exception as e:  # noqa: BLE001
        ok(False, "读取配置的tun段", str(e))

    try:
        tun_state_path = HERE / "runtime" / "tun" / "state.json"
        if tun_state_path.is_file():
            ts = read_json(tun_state_path)
            state = ts.get("state")
            ok(state in ("off", "starting", "running", "stopping", "degraded", "error"),
               f"TUN状态文件合法（state={state}）")
            iface = ts.get("interface") or ""
            if iface:
                import subprocess

                probe = subprocess.run(["netsh", "interface", "show", "interface",
                                        f"name={iface}"], capture_output=True, timeout=8,
                                       creationflags=hidden_flags())
                exists = probe.returncode == 0
                if state == "off" and exists:
                    ok(False, f"TUN已关闭但网卡 {iface} 仍存在（残留，需要人工确认）")
                else:
                    ok(True, f"TUN网卡与状态一致（state={state}, exists={exists}）")
        else:
            print("SKIP  runtime/tun/state.json（从未启用过TUN，正常）")
    except Exception as e:  # noqa: BLE001
        ok(False, "读取runtime/tun/state.json", str(e))

    # 3) 状态
    state_file = HERE / "runtime" / "state.json"
    if not state_file.is_file():
        print("SKIP  runtime/state.json（尚未启动过内核/面板，无运行状态）")
    else:
        try:
            st = read_json(state_file)
            pid = st.get("kernel_pid")
            if pid:
                info = query_process(pid)
                exe, created = st.get("kernel_exe"), st.get("kernel_created")
                if exe and created is not None:
                    res = verify_identity(info, exe, created)
                    alive = res.get("status") == STATUS_RUNNING
                    detail = res.get("detail") or res.get("error") or ""
                else:
                    alive = info.get("status") == STATUS_RUNNING
                    detail = "历史 state 缺少 kernel_exe/kernel_created，无法核对身份"
                ok(alive, f"state.kernel_pid={pid} 对应进程存活且身份匹配",
                   f"status={info.get('status')} error={info.get('error') or ''} {detail}".strip())
            else:
                ok(True, "state.kernel_pid为空（内核未启动，正常）")
            if "system_proxy_modified" not in st:
                ok(False, "state缺system_proxy_modified标志")
            else:
                ok(True, "state.system_proxy_modified存在")
        except Exception as e:  # noqa: BLE001
            ok(False, "读取runtime/state.json", str(e))

    # 4) PAC 已下线：8767 不该再有服务在听（旧进程可能残留，只提示不判失败）
    try:
        import socket as _socket
        _s = _socket.socket(); _s.settimeout(1)
        _listening = _s.connect_ex(("127.0.0.1", 8767)) == 0
        _s.close()
    except Exception:  # noqa: BLE001
        _listening = False
    if _listening:
        print("WARN  8767 仍在监听：可能是 PAC 下线前拉起的旧进程，重启面板后应消失")
    else:
        ok(True, "PAC 8767 已无服务监听")

    # 5) 面板
    try:
        _opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with _opener.open(f"http://127.0.0.1:{PANEL_CHECK_PORT}/api/state", timeout=5) as r:
            data = json.loads(r.read().decode("utf-8"))
        ok(data.get("ok") is True, "面板 /api/state ok=true")
        ok("state" in data and "preset" in data["state"], "面板返回state.preset")
    except Exception as e:  # noqa: BLE001
        ok(False, f"面板{PANEL_CHECK_PORT}", str(e))

    # 6) 统一端口（内核没启动时跳过，不算失败）
    kernel_expected = False
    try:
        kernel_expected = bool(read_json(HERE / "runtime" / "state.json").get("kernel_pid"))
    except Exception:  # noqa: BLE001
        pass
    if not kernel_expected:
        print("SKIP  17890（内核未启动，按设计不检查）")
    else:
        s = socket.socket()
        s.settimeout(1.5)
        try:
            s.connect(("127.0.0.1", UNIFIED))
            ok(True, "17890可连接")
        except Exception:  # noqa: BLE001
            ok(False, "17890不可连接（内核在跑但端口不通）")
        finally:
            s.close()

    # 汇总
    fails = [m for good, m in results if not good]
    for good, m in results:
        print(("PASS  " if good else "FAIL  ") + m)
    print(f"\n{len(results) - len(fails)} PASS / {len(fails)} FAIL")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
