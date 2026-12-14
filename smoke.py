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
import py_compile
import socket
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
UNIFIED = 17890
PAC_PORT = 8767
PANEL_PORT = 8801

results: list[tuple[bool, str]] = []


def ok(cond: bool, msg: str, detail: str = "") -> None:
    results.append((bool(cond), msg + (f" — {detail}" if detail and not cond else "")))


def read_json(p: Path):
    return json.loads(p.read_text(encoding="utf-8-sig"))


def main() -> int:
    # 1) 编译
    for f in ("core.py", "server.py", "nodes.py", "recover.py", "proxy_bridge.py",
              "rules.py", "adapters.py", "tun/manager.py", "tun/config_builder.py",
              "tun/windows.py"):
        p = HERE / f
        if not p.is_file():
            ok(False, f"缺少 {f}")
            continue
        try:
            py_compile.compile(str(p), doraise=True)
            ok(True, f"编译 {f}")
        except Exception as e:  # noqa: BLE001
            ok(False, f"编译 {f}", str(e))

    # 1b) PAC资产
    add = ok
    add((HERE / "pac.py").is_file(), "pac.py存在")
    add((HERE / "pac.template.js").is_file(), "pac.template.js存在")
    if (HERE / "pac.py").is_file():
        try:
            py_compile.compile(str(HERE / "pac.py"), doraise=True)
            add(True, "编译pac.py")
        except Exception as e:  # noqa: BLE001
            add(False, "编译pac.py", str(e))

    # 2) 配置
    try:
        cfg = read_json(HERE / "config.json")
        kernels = cfg.get("kernels", [])
        ids = {k.get("id") for k in kernels}
        ok(len(kernels) >= 5, "config.kernels数量", f"实际 {len(kernels)}")
        ok(cfg.get("proxy", {}).get("unified_port") == UNIFIED, "统一端口 = 17890")
        tmpl = cfg.get("templates", [])
        bad = [t.get("preset_id") for t in tmpl if t.get("preset_id") not in ids]
        ok(not bad, "templates的preset_id都能对上kernels", str(bad))
        ok(all(k.get("exe") for k in kernels), "每个内核都有exe")
    except Exception as e:  # noqa: BLE001
        ok(False, "读取config.json", str(e))

    # 2b) TUN接管层（离线检查，不启引擎、不改网络）
    try:
        import rules as rule_mod

        force, domestic = rule_mod.load_pac_domains()
        ok(len(force) > 0 and len(domestic) > 0, "TUN规则能复用PAC域名表",
           f"force={len(force)} domestic={len(domestic)}")
        rs = rule_mod.build_rule_set({"use_builtin_rules": True},
                                     outlet_procs=["sing-box.exe"])
        ok(any(r["id"] == "exclude-outlet" for r in rs["rules"]),
           "TUN规则含出口内核进程排除（防路由循环）")
        from tun import config_builder as cb

        sb = HERE / "kernels" / "singbox" / "sing-box.exe"
        eng = read_json(HERE / "config.json").get("tun", {}) or {}
        if sb.is_file():
            import subprocess
            import tempfile

            cfg_tun = cb.build(rs, eng, {"type": "socks", "host": "127.0.0.1",
                                         "port": UNIFIED})
            tmp = Path(tempfile.mkdtemp(prefix="smoke-tun-"))
            f = tmp / "tun.json"
            f.write_text(cb.dumps(cfg_tun), encoding="utf-8")
            r = subprocess.run([str(sb), "check", "-c", str(f)], capture_output=True,
                               text=True, timeout=60)
            ok(any(":" in a for a in cfg_tun["inbounds"][0]["address"]),
               "生成的TUN配置含IPv6地址", str(cfg_tun["inbounds"][0]["address"]))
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
        tun_cfg = read_json(HERE / "config.json").get("tun") or {}
        ok("tun" in read_json(HERE / "config.json"), "config.json有tun段（旧配置会自动迁移）")
        ok(isinstance(tun_cfg.get("enabled"), bool), "tun.enabled是布尔值")
        ok(int(tun_cfg.get("api_port") or 0) != 9090,
           "TUN引擎的clash_api端口避开节点池的9090", str(tun_cfg.get("api_port")))
        ok(bool(tun_cfg.get("ipv6")), "tun.ipv6默认开启（IPv6也接管）", str(tun_cfg.get("ipv6")))
    except Exception as e:  # noqa: BLE001
        ok(False, "读取config.json的tun段", str(e))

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
                                        f"name={iface}"], capture_output=True, timeout=8)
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
    try:
        st = read_json(HERE / "runtime" / "state.json")
        pid = st.get("kernel_pid")
        if pid:
            alive = False
            try:
                import ctypes

                h = ctypes.windll.kernel32.OpenProcess(0x1000, False, int(pid))
                if h:
                    code = ctypes.c_ulong()
                    ctypes.windll.kernel32.GetExitCodeProcess(h, ctypes.byref(code))
                    ctypes.windll.kernel32.CloseHandle(h)
                    alive = code.value == 259  # STILL_ACTIVE
            except Exception:  # noqa: BLE001
                alive = False
            ok(alive, f"state.kernel_pid={pid} 对应进程存活")
        else:
            ok(True, "state.kernel_pid为空（内核未启动，正常）")
        if "system_proxy_modified" not in st:
            ok(False, "state缺system_proxy_modified标志")
        else:
            ok(True, "state.system_proxy_modified存在")
    except Exception as e:  # noqa: BLE001
        ok(False, "读取runtime/state.json", str(e))

    # 4) PAC（只有当真有东西在用 PAC 时才必须在线：系统代理指向它，或有浏览器对象在跑）
    pac_needed = True
    try:
        st4 = read_json(HERE / "runtime" / "state.json")
        cfg4 = read_json(HERE / "config.json")
        active4 = cfg4.get("proxy", {}).get("active_objects") or []
        pac_needed = bool(st4.get("system_proxy_modified")) or any(
            a not in ("none", "tun") for a in active4)
    except Exception:  # noqa: BLE001
        pac_needed = True
    if not pac_needed:
        print("SKIP  PAC 8767（无消费者：系统代理未被本项目修改，也没有浏览器对象）")
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{PAC_PORT}/proxy.pac", timeout=5) as r:
            body = r.read().decode("utf-8", "replace")
        ok(r.status == 200, "PAC 8767返回200")
        ok(f"PROXY 127.0.0.1:{UNIFIED}" in body, "PAC含统一端口17890")
        ok("FindProxyForURL" in body, "PAC含FindProxyForURL")
    except Exception as e:  # noqa: BLE001
        if pac_needed:
            ok(False, "PAC服务（8767）", str(e))
        else:
            print(f"SKIP  PAC 8767（无消费者，未在线：{e}）")

    # 5) 面板
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{PANEL_PORT}/api/state", timeout=5) as r:
            data = json.loads(r.read().decode("utf-8"))
        ok(data.get("ok") is True, "面板 /api/state ok=true")
        ok("state" in data and "preset" in data["state"], "面板返回state.preset")
    except Exception as e:  # noqa: BLE001
        ok(False, "面板8801", str(e))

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
