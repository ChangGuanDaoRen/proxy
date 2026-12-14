"use strict";

let CFG = {
  kernels: [], sources: [], templates: [],
  proxy: { unified_port: 17890, scope: "none", browser: {} },
  service: { bind: "127.0.0.1", port: 8801 },
  snapshots: { keep:10 }
};
let PENDING_TOKEN = "";
let PICKS = null;       // 最近一次 /api/state里的picks（被代理对象 + 内核）
let SVC_ONLINE = false; // 面板服务是否在线；离线时把视图强制切回「关闭」
let MATRIX = null;
// 每一格「测试 / 拉取」的实测结果，键template_id|slot。源级状态不再直接刷满整页。
let TEST_RESULTS = new Map();
let PIPELINE = null, PIPELINE_STEP = 3;
let NODES = null;        // 最近一次 /api/nodes：{ meta, gen, clash_api, nodes[] }
let NODES_OPEN = false;  // 当前是否停在「节点管理」页（只看这个页的3秒轻刷新）
let NODES_KERNEL = null; // 最近一次 /api/nodes.kernel：{ running, preset, pid, pool }
let NODES_START_TRIED = false; // 进节点页「没内核就自动起一次」是否已试过（本次页面加载只试一次）

const KERNEL_FIELDS = [
  ["id", "ID"], ["label", "名称"], ["exe", "exe路径"],
  ["args_template", "参数模板"], ["port", "端口"], ["protocol", "入站协议"],
  ["config_path", "本地配置路径"], ["work_dir", "工作目录"],
  ["port_path", "端口键路径"]
];
const SOURCE_FIELDS = [
  ["id", "ID"], ["label", "名称"], ["base_url", "base_url"],
  ["enabled", "启用"], ["verify_tls", "校验证书"],
  ["status", "状态"], ["last_ok", "上次成功"], ["last_error", "上次错误"]
];
const TEMPLATE_FIELDS = [
  ["id", "ID"], ["preset_id", "绑定内核"], ["source_id", "源站id"], ["channel", "通道"],
  ["variant", "变体"], ["path_pattern", "路径模板"], ["slots", "槽位"],
  ["target_file", "目标文件"], ["enabled", "启用"]
];
const BOOL_KEYS = new Set(["enabled", "verify_tls"]);
const NUM_KEYS = new Set(["port"]);

function esc(v) {
  return String(v == null ? "" : v)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
function getPath(o, path) {
  let n = o;
  for (const k of path.split(".")) { if (n == null) return ""; n = n[k]; }
  return n == null ? "" : n;
}
function setPath(o, path, v) {
  const ks = path.split("."); let n = o;
  for (let i = 0; i < ks.length - 1; i++) { if (n[ks[i]] == null) n[ks[i]] = {}; n = n[ks[i]]; }
  n[ks[ks.length - 1]] = v;
}
function toast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg; t.style.display = "block";
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { t.style.display = "none"; }, 4200);
}
async function api(action, params) {
  try {
    const r = await fetch("/api/action", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: action, params: params || {} })
    });
    return await r.json();
  } catch (e) { return { ok: false, error: String(e) }; }
}
async function jget(url) {
  const r = await fetch(url); return await r.json();
}

function fieldValue(obj, key) {
  const v = obj[key];
  if (Array.isArray(v)) return v.join(",");
  if (v === true) return "true";
  if (v === false) return "false";
  return v == null ? "" : v;
}
function renderTable(id, fields) {
  const arr = CFG[id] || [];
  const head = "<thead><tr>" + fields.map(f => "<th>" + f[1] + "</th>").join("") + "<th>操作</th></tr></thead>";
  const rows = arr.map((o, i) => "<tr>" + fields.map(f =>
    '<td><input data-g="' + id + '" data-i="' + i + '" data-k="' + f[0] +
    '" value="' + esc(fieldValue(o, f[0])) + '"></td>').join("") +
    '<td><button onclick="delRow(\'' + id + '\',' + i + ')">删</button></td></tr>').join("");
  document.getElementById("tbl-" + id).innerHTML = head + "<tbody>" + rows + "</tbody>";
}
function fillSelects() {
  // 配置页与总览启停卡已合并移除，预设 / 模板选择器不再存在；保留空实现以兼容renderAll。
}
function renderAll() {
  renderTable("kernels", KERNEL_FIELDS);
  fillSelects();
  document.querySelectorAll("[data-single]").forEach(el => {
    const cur = getPath(CFG, el.dataset.single);
    if (el.type === "checkbox") el.checked = !!cur;
    else el.value = cur;
  });
}
function collect() {
  document.querySelectorAll("input[data-g]").forEach(el => {
    const g = el.dataset.g, i = Number(el.dataset.i), k = el.dataset.k;
    let v = el.value;
    if (BOOL_KEYS.has(k)) v = (v === "true" || v === "1");
    else if (NUM_KEYS.has(k)) v = parseInt(v, 10) || 0;
    else if (k === "slots") v = v.split(",").map(s => parseInt(s.trim(), 10)).filter(n => !isNaN(n));
    if (CFG[g] && CFG[g][i]) CFG[g][i][k] = v;
  });
  document.querySelectorAll("[data-single]").forEach(el => {
    let v = el.type === "checkbox" ? el.checked : el.value;
    if (el.type === "number") v = parseInt(v, 10) || 0;
    if (el.dataset.single === "service.auth_token" && v === "***") return;
    setPath(CFG, el.dataset.single, v);
  });
}
function addRow(group) {
  const base = {
    kernels: { id: "kernel-" + Date.now().toString(36), label: "新内核", exe: "", args_template: "-c {config}", port: 17890, protocol: "mixed", config_path: "", work_dir: "", port_path: "" },
    sources: { id: "src-" + Date.now().toString(36), label: "新源站", base_url: "", enabled: true, verify_tls: true, status: "未验证", last_ok: "", last_error: "" },
    templates: { id: "tpl-" + Date.now().toString(36), preset_id: "", source_id: "", channel: "", variant: "ipp", path_pattern: "backup/img/1/2/ipp/{channel}/{n}/{file}", slots: [1], target_file: "config.yaml", enabled: true }
  }[group];
  if (!CFG[group]) CFG[group] = [];
  CFG[group].push(base); renderAll();
  toast("已新增一行，记得点「保存配置」");
}
function delRow(group, i) {
  CFG[group].splice(i, 1); renderAll();
  toast("已从界面移除，记得点「保存配置」");
}
async function saveCfg() {
  collect();
  const r = await fetch("/api/config", {
    method: "PUT", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(CFG)
  }).then(x => x.json()).catch(e => ({ ok: false, error: String(e) }));
  toast(r.ok ? "配置已保存（旧版已自动备份）" : "保存失败：" + r.error);
}
function exportCfg() {
  collect();
  const blob = new Blob([JSON.stringify(CFG, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = "go-config.json"; a.click();
  URL.revokeObjectURL(a.href);
}
function importCfg(input) {
  const f = input.files && input.files[0]; if (!f) return;
  const rd = new FileReader();
  rd.onload = async () => {
    try {
      CFG = JSON.parse(rd.result); renderAll(); await saveCfg();
      toast("配置已导入并保存");
    } catch (e) { toast("导入失败：" + e); }
  };
  rd.readAsText(f, "utf-8"); input.value = "";
}
async function loadLogs() {
  const r = await jget("/api/logs");
  document.getElementById("pre-logs").textContent = ((r && r.lines) || []).join("\n");
}
async function refreshState() {
  try {
    const r = await jget("/api/state");
    const s = r.state || {};
    SVC_ONLINE = true;
    document.getElementById("svc").textContent =
      "服务在线 " + (s.service_bind || "") + ":" + (s.service_port || "");
    // 实时日志页「原始状态（调试用）」字段表
    const rows = [
      ["运行内核数", s.kernels_running], ["PID", s.pid || "—"],
      ["监听端口", s.port], ["统一端口", s.unified_port],
      ["当前预设", s.preset || "—"], ["入站协议", s.protocol || "—"],
      ["配置来源", s.config_source || "—"],
      ["配置hash", (s.config_sha256 || "—").slice(0, 20)],
      ["启动时间", s.started_at || "—"],
      ["系统代理被本项目改过", s.system_proxy_modified ? "是" : "否"],
      ["端口改写", (s.port_changes || []).length + " 处"],
      ["提示", s.port_warning || "—"]
    ];
    const stEl = document.getElementById("state");
    if (stEl) stEl.innerHTML = rows.map(x =>
      '<div><div class="k">' + esc(x[0]) + '</div><div class="v">' + esc(x[1]) + "</div></div>").join("");
    const rawEl = document.getElementById("state-raw");
    if (rawEl) rawEl.textContent = JSON.stringify(s, null, 2);
    PICKS = s.picks || null;
    renderRichState(s);
    renderObjects();
    renderKernelPicks(s.picks);
    renderTun(s.tun);
    renderKernelUpdates();
    if (NODES_OPEN) refreshNodesLight();
  } catch (e) {
    renderOffline(e);
  }
}

/* 面板服务离线（最常见：控制台按了Ctrl+C）。
   后端shutdown() 已经停内核、还原系统代理、清空active_objects；
   这里把已经打开的页面同步成「关闭」，避免页面停留在旧的高亮上骗人。 */
function renderOffline(e) {
  const was = SVC_ONLINE;
  SVC_ONLINE = false;
  const svc = document.getElementById("svc");
  if (svc) svc.textContent = "服务未连接 · 代理已关闭";

  // 清空激活集合并抹掉运行徽章，让「关闭」块高亮、对象卡片全部不高亮
  const p = Object.assign({}, PICKS || {});
  p.active_objects = [];
  p.kernel_running = false;
  p.browser_running = false;
  p.targets = (p.targets || []).map(x => Object.assign({}, x, { running: false, pid: null }));
  p.kernels = (p.kernels || []).map(k => Object.assign({}, k, { running: false }));
  PICKS = p;
  renderObjects();
  renderKernelPicks(p);

  const note = document.getElementById("objects-note");
  if (note) note.textContent = "面板服务已停止 · 系统代理已还原 · 代理对象已切回「关闭」";
  const kn = document.getElementById("kernel-picks-note-k");
  if (kn) kn.textContent = "面板服务已停止 · 内核未运行";

  const stEl = document.getElementById("state");
  if (stEl) stEl.innerHTML = '<div><div class="k">面板服务</div><div class="v">未连接（内核已停）</div></div>';
  const rawEl = document.getElementById("state-raw");
  if (rawEl) rawEl.textContent = "面板服务未连接：" + String(e);
  const extra = document.getElementById("status-extra");
  if (extra) extra.innerHTML = statusItem("面板服务", badge("未连接", "badge-dim"),
    "Ctrl+C后已自动停止内核、还原系统代理、把代理对象切回「关闭」");
  const chain = document.getElementById("pipeline-chain");
  if (chain) chain.textContent = "面板服务已停止 · 代理链路关闭";
  const steps = document.getElementById("pipeline-steps");
  if (steps) steps.innerHTML = "";
  const nx = document.getElementById("pipeline-next");
  if (nx) nx.textContent = "重新启动go面板后可再次选择代理对象";
  const out = document.getElementById("outlet-result");
  if (out) out.textContent = "面板服务未连接，出口探测不可用";

  if (was) toast("面板服务已停止（Ctrl+C）：系统代理已还原，代理对象已自动切回「关闭」");
}
function setText(id, v) { const el = document.getElementById(id); if (el) el.textContent = v; }

async function loadCfg() {
  try {
    const r = await jget("/api/config");
    if (r && r.ok && r.config) { CFG = r.config; renderAll(); return; }
  } catch (e) { }
  renderAll();
}

/* ---------------------------------------------------------------- 运行链路 */
function badge(text, kind) { return '<span class="badge ' + (kind || "") + '">' + text + "</span>"; }
function statusItem(label, value, sub) {
  return '<div class="status-item"><div class="label">' + esc(label) + "</div>" +
         '<div class="val">' + value + "</div>" +
         (sub ? '<div class="sub">' + esc(sub) + "</div>" : "") + "</div>";
}
function renderPipeline(s) {
  const p = s && s.pipeline;
  if (!p) return;
  PIPELINE = p;
  const chain = document.getElementById("pipeline-chain");
  if (chain) chain.textContent = p.chain_text || "";
  const box = document.getElementById("pipeline-steps");
  if (box) box.innerHTML = (p.steps || []).map((st, i) =>
    '<button class="chain-node tone-' + esc(st.tone) + (i === PIPELINE_STEP ? " is-active" : "") +
    '" onclick="showStep(' + i + ')">' +
    '<span class="chain-no">' + st.n + '</span>' +
    '<span class="chain-title">' + esc(st.title) + '</span>' +
    '<span class="chain-main">' + esc(st.main) + '</span>' +
    '<span class="chain-sub">' + esc(st.sub) + '</span></button>').join("");
  renderPipelineDetail();
  const nx = document.getElementById("pipeline-next");
  if (nx) nx.textContent = p.next_action || "";
}
function showStep(i) {
  PIPELINE_STEP = i;
  if (PIPELINE) renderPipeline({ pipeline: PIPELINE });
}
function renderPipelineDetail() {
  const el = document.getElementById("pipeline-detail");
  if (!el || !PIPELINE) return;
  const st = (PIPELINE.steps || [])[PIPELINE_STEP];
  if (!st) return;
  el.innerHTML = '<div class="chain-detail-head">第 ' + st.n + ' 步 · ' + esc(st.title) +
    ' <span class="probe-note">点上方任一节点切换明细</span></div>' +
    '<table class="chain-table"><tbody>' + st.rows.map(r =>
      '<tr><th>' + esc(r[0]) + '</th><td>' + esc(String(r[1] == null ? "—" : r[1])) + '</td></tr>'
    ).join("") + '</tbody></table>';
}

function renderRichState(s) {
  renderPipeline(s);
  const pc = s.proxy_current || {}, po = s.proxy_original || {}, probe = s.probe;
  const sysMod = !!s.system_proxy_modified;
  const html = [
    statusItem("系统代理（HKCU当前值）",
      "ProxyEnable=" + (pc.enable === undefined ? "—" : pc.enable) + (pc.server ? " · " + esc(pc.server) : ""),
      sysMod ? "本项目已修改，停止时自动还原" : "未被本项目修改"),
    statusItem("受管浏览器", s.browser_running ? badge(s.browser_pids.length + " 个运行中", "badge-ok") : badge("未运行", "badge-dim"),
      "由「代理对象」页勾选并启动"),
    statusItem("当前预设 / 协议", esc(s.preset || "—") + " · " + esc(s.protocol || "—"), "内核进程状态见运行链路第1步"),
    statusItem("统一代理地址", "127.0.0.1:" + (s.unified_port || 17890), "所有内核共用，切换内核不用重配浏览器"),
    statusItem("出口探测", probe ? badge("HTTP " + probe.http, probe.ok ? "badge-ok" : "badge-bad") : badge("未探测", "badge-dim"),
      "点右侧「测出口」按钮，只联网一次"),
  ].join("");
  const el = document.getElementById("status-extra");
  if (el) el.innerHTML = html;

  const out = document.getElementById("outlet-result");
  if (out) {
    if (!probe) out.textContent = "尚未探测（点右侧「测出口」按钮，只联网一次）";
    else {
      const body = (probe.body || "").replace(/\s+/g, " ").slice(0, 60);
      out.innerHTML = "上次探测 " +
        badge("HTTP " + probe.http + " · " + probe.sec + "s", probe.ok ? "badge-ok" : "badge-bad") +
        ' <span class="probe-time">' + esc(probe.at || "") + "</span>" +
        (probe.client ? ' <span class="probe-note">客户端 ' + esc(probe.client) + "</span>" : "") +
        (body ? ' <span class="probe-note">出口 ' + esc(body) + "</span>" : "") +
        (probe.error ? ' <span class="probe-note">' + esc(probe.error) + "</span>" : "");
    }
  }
}
async function probeOutlet() {
  toast("正在经统一代理端口探测出口（Python TLS栈，只联网一次）…");
  const u = (document.getElementById("probe-url") || {}).value || "";
  const params = { timeout: 6 };
  if (u.trim()) params.url = u.trim();
  const r = await api("outlet.probe", params);
  toast(r.ok ? "出口可达：HTTP " + r.http + "，耗时 " + r.sec + "s"
             : "出口探测失败：HTTP " + (r.http || "?") + "（若内核未启动，代理端口连不上属正常）");
  await refreshState();
}
/* ---------------------------------------------------------------- 被代理对象：多选切换卡片 */
function pickArg(v) { return String(v == null ? "" : v).replace(/[^A-Za-z0-9_:\-]/g, "_"); }
function pickCard(o) {
  const cls = "pick-card" + (o.on ? " is-on" : "") + (o.disabled ? " is-disabled" : "");
  const fn = o.kind === "kernel" ? "selectKernel" : "";
  const state = o.on ? '<span class="pick-state">' + (o.running ? "选中 · 运行中" : "已选中") + "</span>" :
    (o.running ? '<span class="pick-state pick-state-run">运行中</span>' : "");
  return '<button class="' + cls + '" onclick="' + fn + "('" + pickArg(o.id) + "')\"" +
    ' title="' + esc(o.tip || "") + '">' +
    '<span class="pick-top"><span class="pick-name">' + esc(o.name) + "</span>" + state + "</span>" +
    '<span class="pick-meta">' + esc(o.meta) + "</span>" +
    '<span class="pick-foot">' + esc(o.foot) + "</span>" +
    "</button>";
}
function renderKernelPicks(p) {
  if (!p) return;
  /* 点卡片即切换：高亮跟着「正在跑的那条线」走，没有在跑才回退到选中态 */
  const cur = p.kernel_running ? (p.current_kernel || p.selected_kernel) : p.selected_kernel;
  const kg = (p.kernels || []).map(k => pickCard({
    kind: "kernel", id: k.id, name: k.label, on: k.id === cur, running: k.running,
    disabled: !k.usable,
    meta: (k.protocol || "—") + " · 17890 · " + (k.config_file || "—"),
    foot: k.note + (k.has_config ? " · " + k.config_size + " B" : ""),
    tip: k.id + " · " + k.note
  })).join("");
  const el = document.getElementById("kernel-picks-k");
  if (el) el.innerHTML = kg;
  const sel = p.selected_kernel || "";
  const kn = "共 " + (p.kernels || []).length + " 个内核 · 选中：" + (sel || "无") +
    (p.kernel_running ? " · 运行中：" + (p.current_kernel || sel)
                      : " · 内核未运行（到「代理对象」页选对象即启动）") +
    " · 统一端口127.0.0.1:" + (p.port || 17890);
  const note = document.getElementById("kernel-picks-note-k");
  if (note) note.textContent = kn;
}
/* 点卡片即切换：目标是pool走pool.apply（先出配置再换池），其它预设走kernel.apply（先停再起） */
let SWITCHING = null;
function markSwitching(id) {
  document.querySelectorAll("#kernel-picks-k .pick-card").forEach(function (b) {
    b.classList.add("is-disabled");
    const on = b.getAttribute("onclick") || "";
    const foot = b.querySelector(".pick-foot");
    if (foot && on.indexOf("'" + id + "'") >= 0) foot.textContent = "切换中…（先停掉另一条线的内核）";
  });
  const note = document.getElementById("kernel-picks-note-k");
  if (note) note.textContent = "正在切到 " + id + "：会先停当前内核再启动，端口17890短暂断开…";
}
async function selectKernel(id) {
  if (SWITCHING) { toast("正在切到 " + SWITCHING + "，请稍候…"); return; }
  SWITCHING = id;
  markSwitching(id);
  let r;
  try {
    r = (id === "pool") ? await api("pool.apply", {}) : await api("kernel.apply", { preset: id });
  } catch (e) {
    r = { ok: false, error: String(e) };
  } finally {
    SWITCHING = null;
  }
  if (r && r.ok) {
    toast(r.already_running ? ("已经在运行 " + id + "，没有重启")
      : ("已切到 " + id + "（" + (r.from || "未运行") + " → " + r.to + "）：停 " +
         (r.stopped == null ? "—" : r.stopped) + " → 起 " + (r.started == null ? "?" : r.started)));
  } else {
    toast("切换失败：" + ((r && r.error) || "未知错误"));
  }
  await refreshState(); await loadMatrix();
  return r;
}

/* ---------------------------------------------------------------- 代理对象表（增删改选） */
function renderObjects() {
  const box = document.getElementById("objects-grid");
  if (!box || !PICKS) return;
  const active = new Set(PICKS.active_objects || []);
  const items = (PICKS.targets || []).filter(x => x.kind !== "none");
  const selCount = (PICKS.active_objects || []).filter(x => x !== "none").length;
  // 「关闭」块：当前没有任何被代理对象时高亮；点它=停内核+还原系统代理
  const offOn = selCount === 0;
  const offCard = '<div class="pick-card obj-off' + (offOn ? " is-on" : "") + '" onclick="turnOffProxy()">' +
    '<span class="pick-top"><span class="pick-name">关闭</span>' +
    (offOn ? '<span class="pick-state">已关闭</span>' : '<span class="pick-state pick-state-run">运行中</span>') +
    "</span>" +
    '<span class="pick-meta">点此关闭代理</span>' +
    '<span class="pick-foot">停内核与TUN，系统代理还原</span></div>';
  const cards = items.map(x => {
    // 选中态只看「是否在激活集合里」；运行态由徽章单独表达，两者不再绑定
    const on = active.has(x.id);
    const isTun = x.kind === "tun";
    if (isTun) {
      const st = x.tun_state || "off";
      const state = x.running
        ? badge("接管中", "badge-ok")
        : (st === "error" || st === "degraded"
            ? badge(TUN_STATE_CN[st] || st, "badge-bad")
            : badge("未启用", "badge-dim"));
      const meta = "全部流量 · 入口 TUN · 出口" + (x.compat ? "（" + x.compat + "）" : "");
      const foot = x.running
        ? ("网卡" + (x.interface || "—") + " · " + (x.address || "") + " · 引擎" + (x.engine || "未知版本"))
        : (x.elevated === false
            ? "面板未提权：以管理员重开面板后才能启用"
            : (x.exists === false ? "TUN模块未加载"
                : (x.last_error ? ("上次没成功：" + String(x.last_error).slice(0, 60)) : "点此把系统全部流量交给TUN分流")));
      return '<div class="pick-card obj-tun' + (on ? " is-on" : "") + '" data-obj-id="' + esc(x.id) +
        '" onclick="toggleObjectCard(\'' + esc(x.id) + '\')" title="' + esc(x.desc || "") + '">' +
        '<span class="pick-top"><span class="pick-name">' + esc(x.label || "TUN全局接管") + "</span>" +
        state + "</span>" +
        '<span class="pick-meta">' + esc(meta) + "</span>" +
        '<span class="pick-foot">' + esc(foot) + "</span></div>";
    }
    const state = x.running ? badge("运行中PID " + x.pid, "badge-ok") : badge("未运行", "badge-dim");
    const meta = x.path || "未配置路径";
    const foot = x.profile || x.desc || "";
    const name = x.label || x.id;
    return '<div class="pick-card' + (on ? " is-on" : "") + '" data-obj-id="' + esc(x.id) +
      '" onclick="toggleObjectCard(\'' + esc(x.id) + '\')">' +
      '<span class="pick-top"><span class="pick-name">' + esc(name) + "</span>" + state + "</span>" +
      '<span class="pick-meta">' + esc("浏览器 · " + meta) + "</span>" +
      '<span class="pick-foot">' + esc(foot) + "</span>" +
      '<span class="obj-actions">' +
        '<button class="mini-btn" onclick="event.stopPropagation();editObject(\'' + esc(x.id) + '\')">编辑</button>' +
        '<button class="mini-btn mini-danger" onclick="event.stopPropagation();deleteObject(\'' + esc(x.id) + '\')">删除</button>' +
      "</span></div>";
  }).join("");
  const addCard = '<div class="pick-card obj-add" onclick="openNewObject()">' +
    '<span class="pick-top"><span class="pick-name">＋ 新建代理对象</span></span>' +
    '<span class="pick-meta">点击开始配置</span></div>';
  box.innerHTML = offCard + (cards || "") + addCard;
  const note = document.getElementById("objects-note");
  if (note) note.textContent = "共 " + items.length + " 个对象 · 当前生效 " +
    selCount + " 个 · " + (offOn ? "代理已关闭" : "代理已开");
}
function toggleObjectCard(id) {
  const cur = new Set((PICKS && PICKS.active_objects) || []);
  if (cur.has(id)) cur.delete(id); else cur.add(id);
  const ids = Array.from(cur);
  if (ids.length === 0) { turnOffProxy(); return; }   // 取消到空 = 关闭代理
  setActiveObjects(ids);   // 后端在内核没跑时会自动拉起当前内核
}
function turnOffProxy() {
  toast("正在关闭代理…");
  api("kernel.stop", {}).then(r => {
    if (!r.ok) {
      // TUN 没确认关闭时后端会中止后续动作：这里绝不能提示成功
      toast("关闭失败：" + (r.error || "未知原因") + "（出口内核保持运行，网络仍在接管）");
      refreshState(); return;
    }
    if (r.tun && r.tun.ok === false) {
      toast("TUN 未确认关闭：" + ((r.tun.problems || []).join("；") || "未知原因"));
      refreshState(); return;
    }
    api("targets.set_active", { ids: [] }).then(r2 => {
      if (!r2 || !r2.ok) { toast("关闭失败：" + ((r2 && r2.error) || "未知原因")); refreshState(); return; }
      toast("代理已关闭（内核已停，系统代理已还原）");
      refreshState();
    });
  });
}
function openNewObject() {
  resetObjForm();
  const delBtn = document.getElementById("obj-del-btn");
  if (delBtn) delBtn.style.display = "none";
  showObjModal();
}
function showObjModal() {
  const bd = document.getElementById("obj-backdrop");
  if (bd) bd.classList.add("is-open");
}
function closeObjModal() {
  const bd = document.getElementById("obj-backdrop");
  if (bd) bd.classList.remove("is-open");
}
function deleteObjectFromModal() {
  const id = (document.getElementById("obj-id") || {}).value || "";
  if (!id) return;
  deleteObject(id).then(closeObjModal);
}
function setActiveObjects(ids) {
  const applyIt = () => {
    toast("正在应用代理对象…");
    api("targets.set_active", { ids: ids }).then(r => {
      toast(r.ok ? "已应用：" + (r.active_objects || []).join(" · ") + (r.warning ? " · " + r.warning : "")
                 : "失败：" + (r.error || ""));
      refreshState();
    });
  };
  // 选了被代理对象但内核没跑：先启动「内核页选中的内核」，再应用作用域
  if (ids.length && PICKS && !PICKS.kernel_running) {
    const preset = (PICKS.selected_kernel || PICKS.current_kernel ||
                    (PICKS.kernels && (PICKS.kernels.find(k => k.usable) || {}).id) || "");
    if (!preset) { toast("没有可用内核，请先在内核页选择一个内核"); return; }
    toast("正在启动内核 " + preset + " …");
    api("kernel.start", { preset_id: preset }).then(r => {
      if (!r.ok) { toast("内核启动失败：" + (r.error || "")); refreshState(); return; }
      applyIt();
    });
  } else {
    applyIt();
  }
}
function editObject(id) {
  const o = ((PICKS && PICKS.targets) || []).find(x => x.id === id);
  if (!o) return;
  document.getElementById("obj-id").value = id;
  document.getElementById("obj-name").value = o.label || "";
  document.getElementById("obj-path").value = o.path || "";
  document.getElementById("obj-profile").value = o.profile || "";
  document.getElementById("obj-proxy").value = o.proxy_server || o.proxy || "";
  document.getElementById("obj-extra").value = o.extra_args || "";
  document.getElementById("obj-home").value = o.home_url || "about:blank";
  document.getElementById("obj-form-title").textContent = "编辑代理对象：" + (o.label || id);
  const delBtn = document.getElementById("obj-del-btn");
  if (delBtn) delBtn.style.display = "";
  showObjModal();
}
function resetObjForm() {
  document.getElementById("obj-id").value = "";
  ["obj-name","obj-path","obj-profile","obj-proxy","obj-extra","obj-home"].forEach(i => {
    const el = document.getElementById(i); if (el) el.value = (i === "obj-home") ? "about:blank" : "";
  });
  document.getElementById("obj-form-title").textContent = "新建代理对象";
}
function onObjSelect() {
  const sel = document.getElementById("obj-select");
  const p = document.getElementById("obj-path");
  if (sel && p && sel.value) p.value = sel.value;
}
async function saveObject() {
  const id = document.getElementById("obj-id").value.trim();
  const name = document.getElementById("obj-name").value.trim();
  const path = document.getElementById("obj-path").value.trim();
  if (!name) return toast("请填写对象名称（自定义命名）");
  if (!path) return toast("请填写浏览器exe路径，或先点「扫描浏览器」选择");
  const obj = {
    name: name, path: path,
    profile: document.getElementById("obj-profile").value.trim(),
    proxy_server: document.getElementById("obj-proxy").value.trim(),
    extra_args: document.getElementById("obj-extra").value.trim(),
    home_url: document.getElementById("obj-home").value.trim() || "about:blank",
  };
  let r;
  if (id) {
    r = await api("object.update", { id: id, patch: obj });
  } else {
    r = await api("object.add", { obj: obj });
  }
  toast(r.ok ? (id ? "已更新对象" : "已新建对象 " + name) : "失败：" + (r.error || ""));
  resetObjForm();
  closeObjModal();
  await loadCfg(); await refreshState();
}
async function deleteObject(id) {
  if (!confirm("确定删除该代理对象？")) return;
  const r = await api("object.delete", { id: id });
  toast(r.ok ? "已删除" : "失败：" + (r.error || ""));
  await refreshState();
}

/* ---------------------------------------------------------------- 浏览器扫描（对象弹窗exe下拉） */
async function scanBrowsers() {
  toast("正在只读扫描本机浏览器…");
  const r = await api("browser.scan", {});
  if (!r.ok) return toast("扫描失败：" + r.error);
  const sel = document.getElementById("obj-select");
  if (sel) {
    const keep = '<option value="">— 手动填写或扫描后选择 —</option>';
    sel.innerHTML = keep + (r.items || []).map(x =>
      '<option value="' + esc(x.path) + '">' + esc(x.label) + "</option>").join("");
  }
  toast("扫描完成：找到 " + r.count + " 个浏览器exe");
}

/* ---------------------------------------------------------------- 内核页：作用域更新矩阵 */
async function loadMatrix() {
  try { MATRIX = await jget("/api/matrix"); } catch (e) { MATRIX = null; }
  renderKernelUpdates();
}
function renderKernelUpdates() {
  const t = document.getElementById("kernel-update-matrix");
  if (!t || !MATRIX) return;
  const cur = (PICKS && (PICKS.selected_kernel || PICKS.current_kernel)) || "";
  const k = (MATRIX.kernels || []).find(x => x.id === cur);
  if (!k) { t.innerHTML = "<tbody><tr><td class='empty-row'>先在上方选中一个内核，再看它的更新方式</td></tr></tbody>"; return; }
  let rows = "";
  if (!k.ways.length) {
    rows = '<tr><td colspan="6" class="empty-row">该内核没有外部配置文件，不提供更新方式（端口由程序内部决定）。</td></tr>';
  } else {
    for (const w of k.ways) {
      const key = w.template_id + "|" + w.slot;
      const own = TEST_RESULTS.get(key);
      let st, kind, tip;
      if (own) {
        st = own.ok ? "可用" : "失败";
        kind = own.ok ? "badge-ok" : "badge-bad";
        tip = own.ok ? ("实测成功 " + own.size + " B / " + own.label) : ("实测失败：" + own.error);
      } else if (!w.enabled) {
        st = "停用"; kind = "badge-bad"; tip = "该更新方式已停用";
      } else {
        st = "未测试"; kind = "badge-dim";
        tip = "本行尚未测试；源站 " + (w.source_label || w.source_id) +
              " 上次状态：" + (w.source_status || "未验证") +
              (w.last_error ? "（" + w.last_error + "）" : "");
      }
      rows += "<tr><td>" + badge(esc(w.source_label || w.source_id), "badge-dim") + "</td>" +
        "<td>" + esc(w.channel) + "</td><td>slot " + w.slot + "</td>" +
        "<td>" + esc(w.target_file) + "</td>" +
        '<td title="' + esc(tip) + '">' + badge(esc(st), kind) + "</td>" +
        '<td class="ops-cell">' +
          '<button class="mini-btn" onclick="updTest(\'' + esc(w.template_id) + '\',' + w.slot + ')">测试</button>' +
          '<button class="mini-btn mini-primary" onclick="updPrepare(\'' + esc(w.template_id) + '\',' + w.slot + ',\'' + esc(k.id) + '\')">拉取</button>' +
        "</td></tr>";
    }
  }
  t.innerHTML = "<thead><tr><th>源站</th><th>通道</th><th>槽位</th><th>目标文件</th><th>状态</th><th>操作</th></tr></thead><tbody>" + rows + "</tbody>";
}

/* ---------------------------------------------------------------- TUN全局接管
   只管展示与发动作：状态全部来自core.tun_status()，前端不自己推断「是否接管」。 */
const TUN_STATE_CN = {
  off: "未启用", starting: "启动中", running: "接管中", stopping: "停止中",
  degraded: "有残留待清理", error: "启动失败", unavailable: "模块未加载"
};
const TUN_STATE_KIND = { running: "badge-ok", starting: "badge-dim", stopping: "badge-dim",
  off: "badge-dim", degraded: "badge-bad", error: "badge-bad", unavailable: "badge-bad" };

function capCell(c) {
  if (!c) return "—";
  const map = { verified: ["已实测", "badge-ok"], static: ["有依据未实测", "badge-dim"],
    unverified: ["未验证", "badge-dim"], unsupported: ["不支持", "badge-bad"] };
  const v = map[c.status] || [c.status || "?", "badge-dim"];
  return '<span title="' + esc(c.evidence || "") + '">' + badge(v[0], v[1]) + "</span>";
}

function renderTun(t) {
  const bd = document.getElementById("tun-badge");
  const el = document.getElementById("tun-status");
  const note = document.getElementById("tun-note");
  if (!bd || !el) return;
  if (!t) { el.innerHTML = '<p class="hint">状态不可读</p>'; return; }
  const st = t.state || (t.available === false ? "unavailable" : "off");
  bd.innerHTML = badge(TUN_STATE_CN[st] || st, TUN_STATE_KIND[st] || "badge-dim");
  const k = t.kernel || {};
  const compat = k.compat || {};
  const udp = (k.udp === true) ? "支持（已实测）" : (k.udp === false ? "不支持" : "未验证");
  const rows = [
    ["接管状态", (TUN_STATE_CN[st] || st) + (t.desired ? " · 已勾选启用" : " · 未勾选")],
    ["接管引擎", (t.engine_version || "未知版本") + " · " + (t.interface || "—") +
      (t.address ? " · " + t.address : "")],
    ["引擎进程", t.pid ? ("PID " + t.pid) : "未运行"],
    ["网卡存在", t.adapter_present ? "是（引擎运行中应如此）" : "否"],
    ["面板权限", t.elevated ? "已提权（可建 TUN 网卡）" : "未提权（TUN 不可用，用「以管理员身份」重开面板）"],
    ["出口内核", (k.label || "—") + " · " + (k.protocol || "—") +
      (k.running ? " · 运行中" : " · 未运行")],
    ["输出端点", t.outlet && t.outlet.port ? (t.outlet.type + " · 127.0.0.1:" + t.outlet.port) : "—"],
    ["出口能力", (compat.label || "—") + " · UDP " + udp],
    ["规则", (t.rules ? (t.rules.total + " 条 · 直连 " + ((t.rules.by_action || {}).direct || 0) +
      " / 走代理 " + ((t.rules.by_action || {}).proxy || 0) +
      " / 拦截 " + ((t.rules.by_action || {}).block || 0)) : "—")],
    ["DNS", (t.settings ? (t.settings.dns_local + " / " + t.settings.dns_remote) : "—") +
      (t.settings && t.settings.dns_hijack ? " · TUN内劫持（不改系统DNS）" : "")],
    ["配置hash", t.config_sha256 || "—"],
    ["上次结果", t.last_error || (t.clean_exit ? "正常" : "—")]
  ];
  el.innerHTML = rows.map(x =>
    '<div><div class="k">' + esc(x[0]) + '</div><div class="v">' + esc(x[1]) + "</div></div>").join("");
  const warns = []
    .concat(t.available === false ? [t.error || "TUN模块未加载"] : [])
    .concat(t.warnings || [])
    .concat(t.rule_warnings || []);
  if (note) note.textContent = warns.length ? ("注意：" + warns.join("；")) : "";
}

function tunOut(obj) {
  const pre = document.getElementById("tun-out");
  if (!pre) return;
  pre.style.display = "block";
  pre.textContent = JSON.stringify(obj, null, 2);
}

async function tunPreflight() {
  toast("预检中（只读检查，不启进程）…");
  const r = await api("tun.preflight", {});
  tunOut(r);
  toast(r.ok ? "预检通过" : ("预检未通过：" + (r.failed || []).join(" / ")));
}

async function tunEnable(on) {
  if (on && !confirm("启用TUN会接管系统全部流量（需管理员权限 + wintun.dll）。" +
      "启用前会先还原系统代理，关佰后系统代理保持你原本的设置。继续？")) return;
  toast(on ? "正在启用TUN…" : "正在关闭TUN…");
  const r = await api("tun.enable", { on: !!on });
  tunOut(r);
  if (r.ok) toast(on ? "TUN已接管" : "TUN已关闭");
  else if (r.retry && r.retry.scheduled) {
    toast("首次建卡失败（Wintun驱动冷启动），10秒后自动重试一次，别重复点");
  } else toast("失败：" + (r.error || (r.failed || []).join(" / ") || "未知"));
  refreshState();
}

async function tunRecover() {
  toast("正在收拾上次没退干净的现场…");
  const r = await api("tun.recover", {});
  tunOut(r);
  const st = r.reset || r;
  if (st.ok) toast("已复位：" + (st.state || "off"));
  else toast("仍未清干净：" + ((st.problems || []).join("；") || r.detail || "未知"));
  refreshState();
}

async function tunAdapters() {
  const r = await api("tun.adapters", {});
  const t = document.getElementById("tun-matrix");
  if (!t) return;
  if (!r.ok) { t.innerHTML = '<tbody><tr><td class="empty-row">' + esc(r.error || "读取失败") + "</td></tr></tbody>"; return; }
  const keys = ["tcp", "socks5", "http", "socks5_udp", "ipv4", "ipv6"];
  let rows = "";
  for (const row of (r.rows || [])) {
    rows += "<tr><td>" + esc(row.label) + "<div class='group-meta'>" + esc(row.protocol) +
      " · " + esc(row.version) + "</div></td>";
    for (const key of keys) rows += "<td>" + capCell((row.capabilities || {})[key]) + "</td>";
    rows += '<td title="' + esc(row.compat.reason || "") + '">' + badge(esc(row.compat.label), row.tun_eligible ? "badge-ok" : "badge-bad") + "</td></tr>";
  }
  t.innerHTML = "<thead><tr><th>内核</th><th>TCP</th><th>SOCKS5</th><th>HTTP</th><th>SOCKS5 UDP</th><th>IPv4</th><th>IPv6</th><th>可否做TUN出口</th></tr></thead><tbody>" + rows + "</tbody>";
}

/* ---------------------------------------------------------------- 更新（内核页矩阵复用） */
async function updTest(tpl, slot) {
  toast("正在测试 " + tpl + " / slot" + slot + " …");
  const r = await api("source.test", { template_id: tpl, slot: slot });
  TEST_RESULTS.set(tpl + "|" + slot, r.ok
    ? { ok: true, size: r.size, label: r.label || tpl }
    : { ok: false, error: r.error || "未知错误" });
  toast(r.ok ? "源站可用：" + r.label + " / " + r.size + " B" : "源站失败：" + r.error);
  renderKernelUpdates();
  await loadCfg(); await loadMatrix();
}
async function updPrepare(tpl, slot, preset) {
  const r = await api("config.prepare", { template_id: tpl, slot: slot, preset_id: preset });
  if (!r.ok) {
    TEST_RESULTS.set(tpl + "|" + slot, { ok: false, error: r.error || "未知错误" });
    renderKernelUpdates();
    toast("拉取失败（未覆盖本地配置）：" + r.error); return;
  }
  TEST_RESULTS.set(tpl + "|" + slot, { ok: true, size: r.size, label: r.source || tpl });
  renderKernelUpdates();
  PENDING_TOKEN = r.token;
  const d = document.getElementById("upd-diff"), box = document.getElementById("upd-diff-box");
  if (d) d.textContent = r.diff || "（内容无差异）";
  if (box) { box.style.display = "block"; box.scrollIntoView({ behavior: "smooth", block: "nearest" }); }
  toast("已下载到暂存，来源 " + r.source + "；确认后才落盘");
}
async function updCommit() {
  if (!PENDING_TOKEN) return toast("没有待确认的暂存内容");
  const r = await api("config.commit", { token: PENDING_TOKEN });
  PENDING_TOKEN = "";
  const box = document.getElementById("upd-diff-box");
  if (box) box.style.display = "none";
  toast(r.ok ? "已落盘并记录hash与来源；可重新启动内核" : "落盘失败：" + r.error);
  await loadCfg(); await refreshState(); await loadMatrix();
}
function updCancel() {
  PENDING_TOKEN = "";
  const box = document.getElementById("upd-diff-box");
  if (box) box.style.display = "none";
  toast("已取消本次暂存");
}

/* ---------------------------------------------------------------- 节点管理（本地节点池） */
function nodeDelayCell(ms) {
  if (ms == null || ms === "" || isNaN(Number(ms))) return badge("—", "badge-dim");
  const n = Number(ms);
  const kind = n < 300 ? "badge-ok" : (n < 800 ? "badge-mid" : (n < 2000 ? "badge-warn" : "badge-bad"));
  return badge(n + " ms", kind);
}
function nodeTime(s) {
  if (!s) return "—";
  const t = String(s);
  return t.length >= 16 ? t.slice(5, 16) : t;   // 2026-11-23 15:02:40 -> 11-23 15:02
}
function nodeRow(n, cur) {
  const remark = esc(n.remark || n.tag);
  const isCur = !!(cur && n.tag === cur);
  return '<tr data-tag="' + esc(n.tag) + '">' +
    '<td><input type="checkbox" ' + (n.enabled ? "checked" : "") +
      ' onchange="saveNode(\'' + esc(n.tag) + '\',{enabled:this.checked})"></td>' +
    '<td title="' + remark + '">' + remark + "</td>" +
    "<td>" + esc(n.type) + "</td>" +
    "<td>" + esc((n.server || "") + ":" + (n.port == null ? "" : n.port)) + "</td>" +
    "<td>" + esc(n.source === "v2rayn" ? "v2rayN" : n.source) + "</td>" +
    '<td class="delay-cell">' + nodeDelayCell(n.delay_ms) + "</td>" +
    '<td title="' + esc(n.last_test || "") + '">' + esc(nodeTime(n.last_test)) + "</td>" +
    '<td class="cur-cell">' + (isCur ? badge("当前", "badge-ok") : "") + "</td>" +
    '<td class="ops-cell">' +
      '<button class="mini-btn" onclick="useNode(\'' + esc(n.tag) + '\')">使用</button>' +
      '<button class="mini-btn mini-danger" onclick="delNode(\'' +
      esc(n.tag) + '\')">删除</button></td></tr>';
}
function renderNodesMeta(r) {
  const m = (r && r.meta) || {}, all = (r && r.nodes) || [];
  const got = all.filter(n => n.delay_ms != null && n.delay_ms !== "").length;
  const cur = (r && r.current) || "";
  const curRec = all.find(n => n.tag === cur) || null;
  let curTxt = "当前：—";
  if (r && r.mode === "auto") curTxt = "当前：自动（最快）" + (curRec ? "·" + (curRec.remark || cur) : "");
  else if (r && r.mode === "manual" && cur) curTxt = "当前：" + ((curRec && curRec.remark) || cur);
  setText("nodes-meta", "共 " + all.length + " 个节点 · 启用 " + all.filter(n => n.enabled).length +
    " · 有延迟 " + got + " · 可用 " + (m.ok == null ? "—" : m.ok) +
    " · 失败 " + (m.fail == null ? "—" : m.fail) + " · 最近测速 " + (m.tested_at || "—") +
    " · " + curTxt);
  const btn = document.getElementById("node-auto");
  if (btn) btn.classList.toggle("is-on", !!(r && r.mode === "auto"));
}
function renderNodesRaw(r) {
  const el = document.getElementById("nodes-raw");
  if (!el) return;
  const g = (r && r.gen) || {};
  el.innerHTML = statusItem("pool.json", esc(g.path || "—"), "上次生成 " + (g.mtime || "—")) +
    statusItem("文件大小", esc((g.size || 0) + " B"), "由nodes.py生成") +
    statusItem("clash_api", esc((r && r.clash_api) || "127.0.0.1:9090"), "测速与自动选择用");
}
async function renderNodes() {
  const t = document.getElementById("tbl-nodes");
  if (!t) return;
  NODES_OPEN = true;
  let r;
  try { r = await jget("/api/nodes"); } catch (e) { r = { ok: false, error: String(e) }; }
  if (!r || !r.ok) {
    t.innerHTML = "<tbody><tr><td class='empty-row'>节点池读取失败：" +
      esc((r && r.error) || "未知错误") + "</td></tr></tbody>";
    setText("nodes-meta", "节点池不可用");
    return;
  }
  NODES = r;
  // 延迟升序、无延迟排最后
  const list = (r.nodes || []).slice().sort((a, b) => {
    const av = (a.delay_ms == null || a.delay_ms === "") ? Infinity : Number(a.delay_ms);
    const bv = (b.delay_ms == null || b.delay_ms === "") ? Infinity : Number(b.delay_ms);
    return av === bv ? 0 : (av < bv ? -1 : 1);
  });
  t.innerHTML = "<thead><tr><th>启用</th><th>备注</th><th>协议</th><th>服务器:端口</th>" +
    "<th>来源</th><th>延迟</th><th>最近测速</th><th>当前</th><th>操作</th></tr></thead><tbody>" +
    list.map(n => nodeRow(n, r.current)).join("") + "</tbody>";
  renderNodesMeta(r);
  renderNodesRaw(r);
  applyNodeKernel(r);
}
/* 节点页「启动/停止节点池」按钮的文案由内核状态决定，三秒轻刷新里一并更新 */
function updateNodePower(k) {
  const b = document.getElementById("node-power");
  if (!b) return;
  k = k || {};
  if (k.running && k.pool) {
    b.textContent = "停止节点池";
    b.className = "";
    b.dataset.act = "stop";
  } else if (k.running) {
    b.textContent = "切换到节点池（当前：" + (k.preset || "其它") + "）";
    b.className = "btn-primary";
    b.dataset.act = "switch";
  } else {
    b.textContent = "启动节点池";
    b.className = "btn-primary";
    b.dataset.act = "start";
  }
}
function applyNodeKernel(r) {
  NODES_KERNEL = (r && r.kernel) || null;
  updateNodePower(NODES_KERNEL);
  autoStartPool();
}
/* 进节点页时：没有任何内核在跑 → 自动起一次节点池；有内核在跑（哪怕是别的预设）→ 不擅自切 */
async function autoStartPool() {
  if (NODES_START_TRIED) return;
  if (!document.getElementById("node-power")) return;
  NODES_START_TRIED = true;
  const k = NODES_KERNEL || {};
  if (k.running) return;
  const r = await api("kernel.start", { preset_id: "pool" });
  if (r && r.ok) {
    toast("节点池已启动（pid=" + r.pid + "）");
    await renderNodes();
  } else {
    toast("自动启动节点池失败：" + ((r && r.error) || "未知错误"));
    updateNodePower(NODES_KERNEL);
  }
}
async function togglePool() {
  const act = (document.getElementById("node-power") || {}).dataset.act || "start";
  let r;
  if (act === "stop") r = await api("kernel.stop", {});
  else if (act === "switch") r = await api("kernel.apply", { preset: "pool" });
  else r = await api("kernel.start", { preset_id: "pool" });
  if (!r || !r.ok) {
    toast((r && r.error) || "操作失败");
    updateNodePower(NODES_KERNEL);
    return;
  }
  toast(act === "stop" ? "节点池已停止"
    : "节点池已启动" + (r.pid ? "（pid=" + r.pid + "）" : ""));
  await renderNodes();
}
/* 每3秒的轻刷新：只更新状态条与延迟列，不重建整表 */
async function refreshNodesLight() {
  let r;
  try { r = await jget("/api/nodes"); } catch (e) { return; }
  if (!r || !r.ok) return;
  NODES = r;
  applyNodeKernel(r);
  renderNodesMeta(r);
  renderNodesRaw(r);
  const t = document.getElementById("tbl-nodes");
  if (!t) return;
  (r.nodes || []).forEach(n => {
    const tr = t.querySelector('tr[data-tag="' + String(n.tag || "").replace(/"/g, "") + '"]');
    if (!tr) return;
    const cell = tr.querySelector(".delay-cell");
    if (cell) cell.innerHTML = nodeDelayCell(n.delay_ms);
    const cc = tr.querySelector(".cur-cell");
    if (cc) cc.innerHTML = (r.current && n.tag === r.current) ? badge("当前", "badge-ok") : "";
    const box = tr.querySelector('input[type="checkbox"]');
    if (box) box.checked = !!n.enabled;
  });
}
/* 手动指定出口：tag为空 = 切回自动（urltest每5分钟挑最快） */
async function useNode(tag) {
  const r = await api("pool.select", { tag: tag || "" });
  if (!r.ok) { toast(r.error || "切换失败"); return; }
  const rec = (((NODES || {}).nodes) || []).find(n => n.tag === tag);
  toast(r.mode === "auto" ? "已切回自动（最快）"
        : "已切到 " + ((rec && rec.remark) || tag) + "（当前出口：" + (r.now || tag) + "）");
  await renderNodes();
}
async function saveNode(tag, patch) {
  const r = await api("nodes.patch", { tag: tag, patch: patch || {} });
  if (!r.ok) toast("保存失败：" + (r.error || ""));
  else toast("已保存 " + tag + "（配置需重新生成才生效）");
  await renderNodes();
}
async function delNode(tag) {
  if (!confirm("确定删除节点 " + tag + " ？")) return;
  const r = await api("nodes.delete", { tag: tag });
  toast(r.ok ? "已删除 " + tag : "删除失败：" + (r.error || ""));
  await renderNodes();
}
async function addNodeForm() {
  const uri = prompt("粘贴节点分享链接（vmess:// / vless:// / trojan:// / ss://）：", "");
  if (!uri || !uri.trim()) return;
  toast("正在解析并加入节点池…");
  const r = await api("nodes.add", { node: { uri: uri.trim() } });
  toast(r.ok ? "已加入：" + r.tag : "添加失败：" + (r.error || ""));
  await renderNodes();
}
async function testNodes() {
  toast("正在经clash_api全量测速（8并发，可能需要几分钟）…");
  const r = await api("nodes.test", {});
  toast(r.ok ? "测速完成：可用 " + r.ok_count + " / " + r.tested + "，耗时 " + r.elapsed_s + "s"
             : "测速失败：" + (r.error || ""));
  await renderNodes();
}
async function updateSubs() {
  toast("正在更新订阅并重建池（会联网，约1分钟）…");
  const r = await api("nodes.update", {});
  toast(r.ok ? "订阅已更新：共 " + r.total + " 条、启用 " + r.enabled + "，耗时 " + r.elapsed_s + "s"
             : "更新失败：" + (r.error || ""));
  await renderNodes();
}
async function buildOnly() {
  toast("正在按现有nodes.json重建pool.json…");
  const r = await api("pool.build", {});
  toast(r.ok ? "已重建：outbounds " + r.outbounds + "（" + r.gen.before + " B → " + r.gen.after + " B）"
             : "重建失败：" + (r.error || ""));
  await renderNodes();
}
async function applyPool() {
  if (!confirm("会先重抓订阅、重建配置，再停掉正在运行的内核并以节点池启动（断网十几秒）。继续？")) return;
  toast("正在更新节点池并切换内核…");
  const r = await api("pool.apply", { full: true });
  toast(r.ok ? ("节点池已接管（" + (r.from || "未运行") + " → pool）：pid " + r.started +
    (r.stopped ? "，已停 " + r.stopped : "")) : "切换失败：" + (r.error || ""));
  await refreshState(); await renderNodes();
}
/* 进入 / 离开「节点管理」视图时按需渲染（ui.js用pushState切页，不触发hashchange） */
document.addEventListener("click", function (e) {
  const a = e.target && e.target.closest ? e.target.closest(".nav-item") : null;
  if (!a) return;
  setTimeout(function () {
    if (location.hash === "#nodes") renderNodes();
    else NODES_OPEN = false;
  }, 0);
});
window.addEventListener("popstate", function () {
  if (location.hash === "#nodes") renderNodes(); else NODES_OPEN = false;
});

async function loadLogsSafe() { try { await loadLogs(); } catch (e) { } }
(async function init() {
  await loadCfg();
  await refreshState();
  await loadLogsSafe();
  await loadMatrix();
  if (location.hash === "#nodes") await renderNodes();
  setInterval(refreshState, 3000);
})();
