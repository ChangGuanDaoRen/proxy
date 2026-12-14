"""出口内核适配器：把「某个内核能不能给TUN当出口」讲清楚。

三件事必须分开，不能混：
1. 内核**有没有**本地代理入站（socks5或http）——没有就不谈TUN；
2. **TCP** 能不能用——socks5 TCP可用不代表UDP可用；
3. **SOCKS5 UDP ASSOCIATE** 能不能用——这才是UDP流量能否过TUN的前提。

每条能力都带状态与依据：
    verified本机实测过（读数写进evidence）
    static有官方文档 / 仓库内配置文件为依据，但本机没跑过
    unverified查不到依据
    unsupported明确不支持

本文件不启停进程；启停仍走core.start/stop，避免两套生命周期逻辑。
能力表是**人工核对的静态数据**，改动时请带上依据与日期——不要凭印象把
某个内核写成「支持UDP」。
"""
from __future__ import annotations

STATUS_ORDER = {"unsupported": 0, "unverified": 1, "static": 2, "verified": 3}
COMPAT_LABELS = {
    "full": "完整兼容",
    "partial": "部分兼容（UDP未验证或不支持）",
    "unverified": "未验证",
    "unsupported": "暂不兼容",
}

# ---------------------------------------------------------------------------
# 能力表。caps里每项是 (状态, 依据)。
# 依据只写「怎么知道的」，不写凭据、不写节点地址。
# ---------------------------------------------------------------------------
CAPABILITY_TABLE = {
    "singbox": {
        "as_of": "2026-12-14",
        "version": "sing-box 1.13.13 windows/386 (with_gvisor,with_quic,...)",
        "caps": {
            "tcp": ("verified", "2026-12-14对运行中的17890做SOCKS5握手+CONNECT，返回05 00 00 01"),
            "socks5": ("verified", "同上，greeting 0500，CONNECT成功"),
            "http": ("verified", "2026-12-14经17890发HTTP绝对URI请求本机面板，返回200"),
            "socks5_udp": ("verified",
                           "2026-12-14 UDP ASSOCIATE拿到中继127.0.0.1:<随机端口>，"
                           "经中继向8.8.8.8:53发DNS查询收到93字节应答"),
            "ipv4": ("verified",
                     "2026-12-14：runtime/state.json protocol=mixed，run副本入站type=mixed "
                     "listen=127.0.0.1 listen_port=17890，netstat显示该pid独占17890"),
            "ipv6": ("unverified", "未做IPv6出口测试"),
            "process_routing": ("unverified", "Windows进程匹配未单独验证：防环主要靠 auto_detect_interface，进程排除是第二道保险"),
        },
        "note": "本项目默认出口与TUN引擎都用它；两者必须是两个独立实例（不同配置文件/端口）",
    },
    "pool": {
        "as_of": "2026-12-14",
        "version": "sing-box 1.13.13（pool.json由nodes.py生成）",
        "caps": {
            "tcp": ("static", "pool.json入站为type=mixed 127.0.0.1:17890（nodes.build_pool）"),
            "socks5": ("static", "同上，mixed同时提供socks5"),
            "http": ("static", "同上，mixed同时提供HTTP"),
            "socks5_udp": ("static", "与singbox同一引擎与同一入站实现，但本配置未单独实测"),
            "ipv4": ("static", "mixed入站监听回环"),
            "ipv6": ("unverified", "未实测"),
            "process_routing": ("unverified", "Windows进程匹配未单独验证：防环主要靠 auto_detect_interface，进程排除是第二道保险"),
        },
        "note": "clash_api固定127.0.0.1:9090；TUN引擎默认用9091，两者不冲突",
    },
    "clash-meta": {
        "as_of": "2026-12-14",
        "version": "Mihomo Meta v1.19.27 windows 386 (with_gvisor)",
        "caps": {
            "tcp": ("static", "config.yaml用mixed-port（HTTP+SOCKS5混合入站），本机未跑过TUN场景"),
            "socks5": ("static", "mixed-port同时接受socks5"),
            "http": ("static", "mixed-port同时接受HTTP"),
            "socks5_udp": ("unverified", "mixed入站理论上转发UDP，但本机未实测UDP ASSOCIATE"),
            "ipv4": ("static", "mixed-port绑定回环"),
            "ipv6": ("unverified", "未实测"),
            "process_routing": ("unverified", "Windows进程匹配未单独验证：防环主要靠 auto_detect_interface，进程排除是第二道保险"),
        },
        "note": "mihomo自己也能建TUN，但本项目不让内核各自建TUN，统一走接管层",
    },
    "xray": {
        "as_of": "2026-12-14",
        "version": "Xray 26.3.27 windows/386",
        "caps": {
            "tcp": ("static", "config.json声明socks(127.0.0.1:1080) + http(127.0.0.1:1081) 两个入站"),
            "socks5": ("static", "socks入站settings.udp=true"),
            "http": ("static", "http入站只承载TCP"),
            "socks5_udp": ("static", "socks入站显式settings.udp=true（Xray文档：SOCKS5 UDP需该项）"),
            "ipv4": ("static", "入站listen=127.0.0.1"),
            "ipv6": ("unverified", "未实测"),
            "process_routing": ("unverified", "Windows进程匹配未单独验证：防环主要靠 auto_detect_interface，进程排除是第二道保险"),
        },
        "note": "两个入站抢同一端口会bind失败；端口改写只动mixed/http，socks保留原端口",
    },
    "hysteria": {
        "as_of": "2026-12-14",
        "version": "hysteria v1.3.5 (2023-06-11)",
        "caps": {
            "tcp": ("static", "config.json socks5.listen=127.0.0.1:1080"),
            "socks5": ("static", "同上"),
            "http": ("unsupported", "v1没有HTTP代理入站"),
            "socks5_udp": ("static", "配置里disable_udp=false，v1文档说明该项控制SOCKS5 UDP"),
            "ipv4": ("static", "监听回环"),
            "ipv6": ("unverified", "未实测"),
            "process_routing": ("unverified", "Windows进程匹配未单独验证：防环主要靠 auto_detect_interface，进程排除是第二道保险"),
        },
        "note": "只有SOCKS5：浏览器/系统代理都得按socks5写",
    },
    "hysteria2": {
        "as_of": "2026-12-14",
        "version": "hysteria2（未取到可解析的版本串）",
        "caps": {
            "tcp": ("static", "config.json socks5.listen=127.0.0.1:1080"),
            "socks5": ("static", "同上"),
            "http": ("unsupported", "无HTTP代理入站"),
            "socks5_udp": ("unverified", "v2的socks5入站是否转发UDP，本机无依据"),
            "ipv4": ("static", "监听回环"),
            "ipv6": ("unverified", "未实测"),
            "process_routing": ("unverified", "Windows进程匹配未单独验证：防环主要靠 auto_detect_interface，进程排除是第二道保险"),
        },
        "note": "UDP未验证：TUN下UID不明的UDP流可能直接失败，面板会提示",
    },
    "naiveproxy": {
        "as_of": "2026-12-14",
        "version": "naive.exe 2026-06-14构建（版本串未取到）",
        "caps": {
            "tcp": ("static", "config.json listen=socks://127.0.0.1:1080"),
            "socks5": ("static", "同上"),
            "http": ("unverified", "naive的listen可写http://，但本机配置只写了socks://"),
            "socks5_udp": ("unsupported", "naiveproxy不转发UDP（协议本身只承载TCP）"),
            "ipv4": ("static", "监听回环"),
            "ipv6": ("unverified", "未实测"),
            "process_routing": ("unverified", "Windows进程匹配未单独验证：防环主要靠 auto_detect_interface，进程排除是第二道保险"),
        },
        "note": "UDP明确不支持：TUN下UDP只能拒绝或直连，不能claim全局接管",
    },
    "juicity": {
        "as_of": "2026-12-14",
        "version": "juicity-client v0.4.0",
        "caps": {
            "tcp": ("static", "config.json listen=127.0.0.1:1080"),
            "socks5": ("static", "listen语义为本地SOCKS5（项目旧脚本按socks5处理）"),
            "http": ("unverified", "无依据说明它另开HTTP入站"),
            "socks5_udp": ("unverified", "无依据"),
            "ipv4": ("static", "监听回环"),
            "ipv6": ("unverified", "未实测"),
            "process_routing": ("unverified", "Windows进程匹配未单独验证：防环主要靠 auto_detect_interface，进程排除是第二道保险"),
        },
        "note": "入站协议只按旧脚本推断，属static最低档；接入TUN前建议先实测一次",
    },
    "mieru": {
        "as_of": "2026-12-14",
        "version": "mieru（未取到可解析的版本串）",
        "caps": {
            "tcp": ("static", "config.json socks5Port=3080，由prepare_commands先apply config"),
            "socks5": ("static", "同上"),
            "http": ("unsupported", "mieru不提供HTTP代理入站"),
            "socks5_udp": ("unverified", "无依据"),
            "ipv4": ("static", "socks5Port监听回环"),
            "ipv6": ("unverified", "未实测"),
            "process_routing": ("unverified", "Windows进程匹配未单独验证：防环主要靠 auto_detect_interface，进程排除是第二道保险"),
        },
        "note": "start可能daemon化，PID回收未必覆盖后台进程（README已注明）",
    },
    "shadowquic": {
        "as_of": "2026-12-14",
        "version": "shadowquic.exe 2026-06-16构建",
        "caps": {
            "tcp": ("static", "client.yaml inbound.type=socks, bind-addr=127.0.0.1:4080"),
            "socks5": ("static", "同上"),
            "http": ("unsupported", "无HTTP入站"),
            "socks5_udp": ("unverified", "无依据"),
            "ipv4": ("static", "监听回环"),
            "ipv6": ("unverified", "未实测"),
            "process_routing": ("unverified", "Windows进程匹配未单独验证：防环主要靠 auto_detect_interface，进程排除是第二道保险"),
        },
        "note": "bind-addr是host:port字符串，端口改写走port_path=bind-addr",
    },
    "psiphon": {
        "as_of": "2026-12-14",
        "version": "psiphon3.exe 2025-06-04构建",
        "caps": {
            "tcp": ("unverified", "无外部配置文件，端口由程序内部决定；启动后由本项目的"
                                  "本地入站识别（netstat + SOCKS5/HTTP 握手）判定，尚未实测"),
            "socks5": ("unverified", "同上：二进制里查不到 socks 字样，只能运行时握手确认"),
            "http": ("unverified", "同上"),
            "socks5_udp": ("unverified", "未实测"),
            "ipv4": ("unverified", "未实测"),
            "ipv6": ("unverified", "未实测"),
            "process_routing": ("unverified", "Windows进程匹配未单独验证：防环主要靠 auto_detect_interface，进程排除是第二道保险"),
        },
        "note": "不读外部配置；TUN 会在它启动后自动识别其本地代理端口，识别不到就明确报错，"
                "不会静默换成别的内核",
    },
}

CAP_KEYS = ("tcp", "socks5", "http", "socks5_udp", "ipv4", "ipv6", "process_routing")


def _norm_protocol(p):
    p = str(p or "").lower()
    return {"mixed": "mixed", "http": "http", "socks5": "socks5", "socks": "socks5",
            "internal": "internal"}.get(p, p or "unknown")


class KernelAdapter:
    """一个内核的适配视图。core非空时才具备启停能力（其余方法都是纯查询）。"""

    def __init__(self, preset, core=None, table=None):
        self.preset = dict(preset or {})
        self.core = core
        self.table = table if table is not None else CAPABILITY_TABLE
        self.id = str(self.preset.get("id") or "")
        self.entry = self.table.get(self.id) or {}
        self.protocol = _norm_protocol(self.preset.get("protocol"))

    # ---------------------------------------------------------------- 能力

    def capabilities(self):
        """展开成 {能力: {status, evidence}}，缺项按unverified处理（不猜成可用）。"""
        caps = self.entry.get("caps") or {}
        out = {}
        for k in CAP_KEYS:
            st, ev = caps.get(k, ("unverified", "能力表里没有该内核的这项记录"))
            out[k] = {"status": st, "evidence": ev}
        return out

    def has(self, key, at_least=("static", "verified")):
        st = (self.capabilities().get(key) or {}).get("status", "unverified")
        return st in at_least

    def preferred_endpoint(self, port=None):
        """给TUN用的本地端点：优先socks5（能带UDP），否则http。

        三轮判定，一轮比一轮宽松，目的是「别因为没登记就把一个能用的内核判死」：
        1. 能力表里明确 socks5 可用 → socks；
        2. 能力表里明确 http 可用 → http；
        3. 能力表没有这项（新内核）或都是未验证 → 按预设声明的入站协议试。
        返回 None 只留给「能力表明确写了它没有本地入站」的情况。
        """
        port = int(port or self.preset.get("port") or 17890)
        if self.has("socks5"):
            return {"type": "socks", "host": "127.0.0.1", "port": port}
        if self.has("http"):
            return {"type": "http", "host": "127.0.0.1", "port": port}
        caps = self.capabilities()
        if all(caps.get(k, {}).get("status") == "unsupported" for k in ("socks5", "http")):
            return None
        if self.protocol in ("mixed", "socks5"):
            return {"type": "socks", "host": "127.0.0.1", "port": port}
        if self.protocol == "http":
            return {"type": "http", "host": "127.0.0.1", "port": port}
        return None

    def inbound_candidates(self, config_path=None):
        """按生效配置里**真实声明**的入站，列出候选端点（端口 + 协议）。

        为什么不能只用 preset.port：xray 的端口改写只动 mixed/http 入站，socks 入站
        保留原端口（1080），于是统一端口 17890 上说的是 http；按能力表选 socks 就会
        连错端口（2026-12-14 实测：probe(17890)='http'）。这里从配置里把每个入站都
        捞出来，让调用方逐个握手定夺。
        """
        from pathlib import Path
        import json as _json
        import re as _re

        out = []

        def add(port, kind):
            try:
                port = int(port)
            except (TypeError, ValueError):
                return
            if not (1 <= port <= 65535):
                return
            kind = "socks" if str(kind).lower() in ("socks", "socks5", "mixed") else (
                "http" if str(kind).lower() == "http" else "")
            if not kind:
                return
            if all(c["port"] != port for c in out):
                out.append({"port": port, "type": kind})

        # 统一端口放最前：这是预设声明的对外端口
        declared = int(self.preset.get("port") or 17890)
        text = ""
        if config_path:
            try:
                text = Path(config_path).read_text(encoding="utf-8", errors="replace")
            except Exception:
                text = ""
        if text.strip().startswith("{"):
            try:
                cfg = _json.loads(text)
            except Exception:
                cfg = None
            if isinstance(cfg, dict):
                for inb in (cfg.get("inbounds") or []):
                    if not isinstance(inb, dict):
                        continue
                    port = inb.get("port") or inb.get("listen_port")
                    proto = inb.get("protocol") or inb.get("type")
                    add(port, proto)
                # clash 风格（json 里也可能有 mixed-port）
                for key, kind in (("mixed-port", "socks"), ("socks-port", "socks"),
                                  ("port", "http")):
                    if key in cfg:
                        add(cfg[key], kind)
        elif text:
            # 只认 clash 的入站键：裸 `port:` 在 clash 配置里是**节点端口**，
            # 之前把它当 http 入站解析，clash-meta 会多出一个 24667 的假候选。
            for key, kind in (("mixed-port", "socks"), ("socks-port", "socks"),
                              ("http-port", "http")):
                m = _re.search(rf"(?m)^\s*{key}\s*:\s*['\"]?(?:[0-9.]+:)?(\d{{2,5}})", text)
                if m:
                    add(m.group(1), kind)
            # hysteria 系列：socks5.listen: "127.0.0.1:1080"
            m = _re.search(r"(?m)^\s*socks5:\s*\n\s*listen:\s*['\"]?[0-9.]+:(\d{2,5})", text)
            if m:
                add(m.group(1), "socks")
        add(declared, self.protocol if self.protocol in ("http", "socks5", "mixed") else "socks")
        return out

    def udp_policy(self, requested="auto"):
        """这一档出口该怎么处理 UDP。

        出口明确不支持 UDP 时不再交给内核去悄悄丢包，而是让 TUN 显式拒绝，
        用户一眼能看出「UDP 走不了」；未验证的仍按请求值，但会带警告。
        返回 (policy, reason)；reason 为空表示无需提示。
        """
        state = self.udp_state()
        if state is False:
            return "block", ("出口内核明确不支持 SOCKS5 UDP：本次TUN会把UDP显式拒绝，"
                             "TCP 不受影响")
        if state is None:
            return str(requested or "auto"), "出口内核的 UDP 能力未验证：UDP 可能不通"
        return str(requested or "auto"), ""

    def local_inbound_hint(self):
        """预设自己写不出端口时（protocol=internal）说明要靠运行时识别。"""
        return self.protocol == "internal"

    def get_local_endpoint(self):
        return self.preferred_endpoint()

    def udp_state(self):
        """UDP三态：True / False / None（未验证）。None时绝不宣称可用。"""
        st = (self.capabilities().get("socks5_udp") or {}).get("status", "unverified")
        if st == "verified":
            return True
        if st == "unsupported":
            return False
        return None

    def compat(self):
        """给面板的兼容性结论（完整/部分/未验证/暂不兼容）+ 原因。

        三种「不能用」必须区分开：
        - 能力表里根本没有这个内核（新加的、或忘了登记）→ 未验证，不是「不支持」；
        - 能力表明确写了没有本地入站（如psiphon端口内部决定）→ 暂不兼容；
        - 有入站但TCP侧没依据 → 未验证。
        """
        if not self.entry:
            return {"label": COMPAT_LABELS["unverified"], "key": "unverified",
                    "reason": "能力表里没有这个内核的记录：接入TUN前必须先实测本地入站与UDP",
                    "udp": None}
        caps = self.capabilities()
        if not self.has("socks5") and not self.has("http"):
            return {"label": COMPAT_LABELS["unsupported"], "key": "unsupported",
                    "reason": (self.entry.get("note") or "没有可用的本地代理入站"),
                    "udp": self.udp_state()}
        udp = self.udp_state()
        tcp = caps["tcp"]["status"]
        if tcp == "verified" and udp is True:
            return {"label": COMPAT_LABELS["full"], "key": "full",
                    "reason": "socks5 TCP与UDP均已本机实测", "udp": True}
        if udp is False:
            return {"label": COMPAT_LABELS["partial"], "key": "partial",
                    "reason": "SOCKS5 UDP明确不支持：TUN下UDP无法转发",
                    "udp": False}
        if tcp in ("verified", "static"):
            return {"label": COMPAT_LABELS["partial"], "key": "partial",
                    "reason": "TCP可用，UDP未验证（不要假设能转发UDP）", "udp": udp}
        return {"label": COMPAT_LABELS["unverified"], "key": "unverified",
                "reason": "缺少TCP侧依据", "udp": udp}

    def outbound_process_names(self):
        """出口内核自己的进程名：TUN里按进程直连，切断路由循环。"""
        exe = str(self.preset.get("exe") or "")
        name = exe.replace("\\", "/").rstrip("/").split("/")[-1]
        return [name] if name else []

    # ---------------------------------------------------------------- 生命周期（转给core）

    def prepare(self):
        """检查exe与生效配置是否就绪（不启进程）。"""
        from pathlib import Path  # 局部导入：纯查询路径不依赖Windows

        import core as core_mod  # noqa: WPS433 - 只在真正要解析路径时才用
        exe = core_mod.resolve_path(self.preset.get("exe"))
        cfg_src = core_mod.resolve_path(self.preset.get("config_path"))
        ok_exe = bool(exe) and Path(exe).is_file()
        ok_cfg = bool(cfg_src) and Path(cfg_src).is_file()
        return {"ok": ok_exe and (ok_cfg or self.protocol == "internal"),
                "exe": exe, "exe_ok": ok_exe,
                "config": cfg_src, "config_ok": ok_cfg,
                "protocol": self.protocol,
                "error": "" if ok_exe else ("内核exe不存在" if not ok_exe else "")}

    def start(self, apply_scope=False):
        if self.core is None:
            return {"ok": False, "error": "适配器未绑定core，不能启停"}
        return self.core.start(self.id, apply_scope=apply_scope)

    def stop(self):
        if self.core is None:
            return {"ok": False, "error": "适配器未绑定core，不能启停"}
        return self.core.stop()

    def health_check(self, timeout=0.6):
        from tun import windows

        port = int(self.preset.get("port") or 17890)
        listening = windows.port_listening(port, timeout=timeout)
        pid = None
        if self.core is not None:
            st = self.core.st
            if st.get("kernel_preset") == self.id:
                pid = st.get("kernel_pid")
        return {"ok": listening, "port": port, "listening": listening, "pid": pid,
                "endpoint": self.get_local_endpoint()}

    def describe(self):
        caps = self.capabilities()
        compat = self.compat()
        return {
            "id": self.id, "label": self.preset.get("label") or self.id,
            "protocol": self.protocol,
            "port": int(self.preset.get("port") or 17890),
            "version": self.entry.get("version") or "未记录",
            "as_of": self.entry.get("as_of") or "",
            "note": self.entry.get("note") or "",
            "capabilities": caps,
            "endpoint": self.get_local_endpoint(),
            "udp": self.udp_state(),
            "compat": compat,
            # 端口由程序内部决定的内核（psiphon 这类）也允许「试一试」：
            # TUN 会先把它启动起来，再按实际监听端口握手识别，识别不到才报错。
            "tun_eligible": compat["key"] in ("full", "partial") or self.local_inbound_hint(),
        }


def all_adapters(kernels, core=None, table=None):
    return [KernelAdapter(k, core=core, table=table) for k in (kernels or [])]


def capability_matrix(kernels, core=None):
    """兼容性矩阵（面板展示 + 测试断言用）。"""
    rows = []
    for a in all_adapters(kernels, core=core):
        rows.append(a.describe())
    order = {"full": 0, "partial": 1, "unverified": 2, "unsupported": 3}
    rows.sort(key=lambda r: (order.get(r["compat"]["key"], 9), r["id"]))
    return rows
