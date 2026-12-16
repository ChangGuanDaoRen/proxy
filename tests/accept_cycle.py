import json, socket, ssl, time, urllib.request, subprocess

BASE = "http://127.0.0.1:8801"
results = []

def post(action, params=None):
    body = json.dumps({"action": action, "params": params or {}}).encode()
    req = urllib.request.Request(BASE + "/api/action", data=body,
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=90) as r:
        return json.loads(r.read().decode())

def state():
    with urllib.request.urlopen(BASE + "/api/state", timeout=10) as r:
        return json.loads(r.read().decode())["state"]

def hkcu():
    ps = ("$k=Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';"
          "'{0}|{1}|{2}' -f $k.ProxyEnable,$k.ProxyServer,$k.AutoConfigURL")
    out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return out.stdout.strip()

def port_open(p, timeout=1):
    s = socket.socket(); s.settimeout(timeout)
    try:
        s.connect(("127.0.0.1", p)); return True
    except Exception:
        return False
    finally:
        s.close()

def outlet(host="www.google.com", path="/generate_204", timeout=15):
    try:
        s = socket.create_connection(("127.0.0.1", 17890), timeout=timeout)
        s.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
        resp = s.recv(200).decode("latin1").split("\r\n")[0]
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        w = ctx.wrap_socket(s, server_hostname=host)
        w.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        line = w.recv(100).decode("latin1").split("\r\n")[0]
        w.close()
        return line.split()[1] if len(line.split()) > 1 else "?"
    except Exception as e:
        return f"ERR {type(e).__name__}"

def check(label, cond, detail=""):
    results.append((label, bool(cond), detail))
    print(("PASS " if cond else "FAIL ") + label + ("" if cond else f"  <- {detail}"))

print("初始:", hkcu(), state().get("preset"))

# A. 启停 3 次
for i in range(1, 4):
    if state().get("pid"):
        post("kernel.stop"); time.sleep(2)
    check(f"[{i}] stop 后 17890 关闭", not port_open(17890))
    h = hkcu()
    check(f"[{i}] stop 后系统代理已还原", h.startswith("0|"), h)
    r = post("kernel.start", {"preset_id": "singbox"})
    check(f"[{i}] start 返回 ok", r.get("ok"), r)
    time.sleep(3)
    check(f"[{i}] start 后 17890 监听", port_open(17890))
    h = hkcu()
    check(f"[{i}] start 后系统代理指向统一端口", "127.0.0.1:17890" in h and h.startswith("1|"), h)
    code = outlet()
    check(f"[{i}] 出口可用", code in ("200", "204", "301", "302"), code)

# B. 换内核 2 次
r = post("kernel.switch", {"preset_id": "clash-meta"}); time.sleep(3)
check("切换到 clash-meta", r.get("ok") and state().get("preset") == "clash-meta", f"{r} / {state().get('preset')}")
check("切换后 17890 仍监听", port_open(17890))
h = hkcu(); check("切换后系统代理仍指向统一端口", "127.0.0.1:17890" in h, h)
r = post("kernel.switch", {"preset_id": "singbox"}); time.sleep(3)
check("切回 singbox", r.get("ok") and state().get("preset") == "singbox", f"{r} / {state().get('preset')}")
check("切回后 17890 仍监听", port_open(17890))

# 收尾：停掉并还原
post("kernel.stop"); time.sleep(2)
check("收尾 stop 后 17890 关闭", not port_open(17890))
h = hkcu(); check("收尾系统代理还原", h.startswith("0|"), h)

fails = [x for x in results if not x[1]]
print(f"\n{len(results)-len(fails)} PASS / {len(fails)} FAIL")
