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
let LAST_STATE = null;    // 最后一次成功读取的 /api/state（断连时保留，仅标记过期）
let LAST_OK_AT = "";     // 最后一次成功读取状态的时间
let SVC_STALE = false;    // 当前展示的是否为「过期状态」
let FAIL_COUNT = 0;       // 连续请求失败次数（用于防抖）
let STALE_SINCE = 0;      // 连续失败开始的时间戳
let STALE_TOASTED = false;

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
/* ---------------------------------------------------------------- 长操作进度条与统一协调
   toast 4.2 秒就消失，而测速/更新订阅/重建配置要几十秒到几分钟。这里给一个常驻条：
   操作名 + 当前阶段 + 已经过的真实秒数（不编造百分比，也没有假进度）。
   协调器：同一时刻只有一个长操作占用（COORD.active = 名称/作用域/拥有者/状态）；
   互斥操作用 runOp 进入；浏览器对象队列用 coordClaim(owner="objects-queue") 进入，
   允许连续点击把最新意图合并进 OBJ_WANT，但不允许与 TUN/内核切换/关闭代理并发。 */
const OP = { name: "", t0: 0, timer: null };
let OP_BUSY = 0;
const COORD = { active: null };   // { id, name, scopes, owner, state, t0 }
const LOCKS = {};                 // scope -> Set(持有者 token id)
function opEl(id) { return document.getElementById(id); }
function opDetail(text) { const d = opEl("op-detail"); if (d) d.textContent = text || ""; }
function opShow(name, detail) {
  const bar = opEl("op-bar");
  if (!bar) return;
  bar.hidden = false;
  if (OP.name !== name || !OP.t0) { OP.t0 = Date.now(); OP.name = name; }
  const n = opEl("op-name"); if (n) n.textContent = name;
  opDetail(detail || "");
  const t = opEl("op-time"); if (t) t.textContent = "0s";
  clearInterval(OP.timer);
  OP.timer = setInterval(function () {
    const el = opEl("op-time");
    if (el) el.textContent = Math.max(0, Math.round((Date.now() - OP.t0) / 1000)) + "s";
  }, 1000);
}
function opHide() {
  clearInterval(OP.timer); OP.timer = null; OP.t0 = 0; OP.name = "";
  const bar = opEl("op-bar"); if (bar) bar.hidden = true;
}
function lockHas(scope) { return !!(LOCKS[scope] && LOCKS[scope].size); }
/* 把锁状态同步到所有带 data-lock 的控件（含动态生成的卡片/行内按钮）：
   - data-base-disabled="1" 表示控件自身不可用（如缺配置的内核），锁释放后也不能启用；
   - data-lock-merge="1" 的控件在「对象队列自己占用」时仍然允许点击（合并多选意图）。 */
function applyLocks() {
  if (!document.querySelectorAll) return;
  document.querySelectorAll("[data-lock]").forEach(function (el) {
    const raw = el.getAttribute("data-lock") || "";
    const scopes = raw.split(/\s+/).filter(Boolean);
    let locked = scopes.some(function (s) { return lockHas(s); });
    const merge = el.getAttribute("data-lock-merge") === "1";
    if (locked && merge) {
      locked = !!(COORD.active && COORD.active.owner !== "objects-queue");
    }
    const base = el.getAttribute("data-base-disabled") === "1";
    el.disabled = base || locked;
    el.classList.toggle("is-locked", locked);
    if (locked) el.setAttribute("aria-disabled", "true");
    else if (!base) el.removeAttribute("aria-disabled");
  });
}
function setLock(scope, on, token) {
  if (!LOCKS[scope]) LOCKS[scope] = new Set();
  const tk = token || "lock";
  if (on) LOCKS[scope].add(tk); else LOCKS[scope].delete(tk);
  applyLocks();
}
function coordClaim(name, scopes, owner) {
  if (COORD.active) return null;
  const token = {
    id: "op-" + Date.now() + "-" + Math.random().toString(36).slice(2),
    name: name || "处理", scopes: (scopes || []).slice(), owner: owner || name || "op",
    state: "running", t0: Date.now()
  };
  COORD.active = token;
  OP_BUSY = 1;
  token.scopes.forEach(function (sc) { setLock(sc, true, token.id); });
  return token;
}
function coordRelease(token) {
  if (!token) return;
  if (COORD.active === token) COORD.active = null;
  OP_BUSY = 0;
  token.scopes.forEach(function (sc) { setLock(sc, false, token.id); });
  applyLocks();
}
function coordInfo() {
  const a = COORD.active;
  return a ? { name: a.name, scopes: a.scopes.slice(), owner: a.owner, state: a.state } : null;
}
function coordBusyMsg() {
  return COORD.active ? ("正在「" + (COORD.active.name || "处理") + "」，请等它结束…") : "";
}
/* 同一个互斥域里只允许一个长操作；重复点击直接提示，不发第二个请求。 */
async function runOp(name, detail, locks, fn) {
  if (COORD.active) {
    toast(coordBusyMsg());
    return { ok: false, busy: true, busy_with: COORD.active.name };
  }
  const token = coordClaim(name, locks || [], name);
  if (!token) { toast(coordBusyMsg()); return { ok: false, busy: true }; }
  opShow(name, detail);
  try {
    return await fn(opDetail);
  } catch (e) {
    return { ok: false, error: String(e) };
  } finally {
    coordRelease(token);
    opHide();
  }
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
    '<td><button type="button" data-action="del-row" data-group="' + esc(id) +
    '" data-index="' + i + '">删</button></td></tr>').join("");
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
  const r = await runOp("保存配置", "正在写入 config.json（旧版会自动备份）…", ["objects", "nodes"],
    async function () {
      return await fetch("/api/config", {
        method: "PUT", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(CFG)
      }).then(x => x.json()).catch(e => ({ ok: false, error: String(e) }));
    });
  if (!r || r.busy) return;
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
let LOG_TIMER = null, LOG_TEXT = "";
async function loadLogs(manual) {
  let r;
  try { r = await jget("/api/logs"); } catch (e) { return; }
  const pre = document.getElementById("pre-logs");
  if (!pre) return;
  const text = ((r && r.lines) || []).join("\n");
  if (text === LOG_TEXT) { setText("log-updated", "无新记录"); return; }
  // 用户正在选日志文字时先不动 DOM，免得选中被打断
  let picking = false;
  try { picking = !!(window.getSelection && String(window.getSelection())); } catch (e) { }
  if (picking && !manual) return;
  const at = pre.scrollTop, stickBottom = at + pre.clientHeight >= pre.scrollHeight - 8;
  LOG_TEXT = text;
  pre.textContent = text;
  pre.scrollTop = stickBottom ? pre.scrollHeight : at;
  setText("log-updated", "上次刷新 " + new Date().toTimeString().slice(0, 8) +
    (manual ? "（手动）" : "（自动）"));
}
function logAutoOn() {
  setText("log-meta", "每 3 秒自动刷新 · 离开本页即停");
  if (LOG_TIMER) return;
  loadLogs(false);
  LOG_TIMER = setInterval(function () {
    if (document.hidden) return;      // 窗口在后台就不请求
    loadLogs(false);
  }, 3000);
}
function logAutoOff() {
  setText("log-meta", "离开本页已停止刷新");
  if (LOG_TIMER) { clearInterval(LOG_TIMER); LOG_TIMER = null; }
}
async function refreshState() {
  try {
    const r = await jget("/api/state");
    if (!r || r.ok === false) throw new Error((r && r.error) || "状态接口返回失败");
    const s = r.state || {};
    const wasStale = SVC_STALE;
    FAIL_COUNT = 0; STALE_SINCE = 0; SVC_STALE = false; STALE_TOASTED = false;
    SVC_ONLINE = true;
    LAST_STATE = s;
    LAST_OK_AT = new Date().toTimeString().slice(0, 8);
    setStaleUi(false);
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
    renderProxyDiag(s.proxy_diag);
    renderObjects();
    renderKernelPicks(s.picks);
    renderTun(s.tun);
    renderKernelUpdates();
    if (NODES_OPEN) refreshNodesLight();
    if (wasStale) toast("已重新连接面板服务，状态已刷新");
  } catch (e) {
    onStateFailure(e);
  }
}

/* 面板服务暂时不可达 ≠ 代理已关闭。
   单次失败：保持上次成功读取的状态与卡片，不做任何推断；
   连续失败（防抖后）：标记为「状态暂时不可用 / 正在重新连接」，保留 LAST_STATE；
   绝不把 PICKS 清空、不把内核/TUN 标成关闭、不声称系统代理已还原。 */
function setStaleUi(on, msg) {
  const banner = document.getElementById("status-stale");
  if (banner) {
    banner.hidden = !on;
    if (on && msg) banner.textContent = msg;
  }
}
function prefixStaleText(id) {
  const el = document.getElementById(id);
  if (!el) return;
  const cur = el.textContent || "";
  if (!cur.startsWith("状态暂时不可用")) el.dataset.staleOrig = cur;
  el.textContent = "状态暂时不可用（正在重连）· " + (el.dataset.staleOrig || "");
}
function onStateFailure(e) {
  FAIL_COUNT++;
  SVC_ONLINE = false;
  if (!STALE_SINCE) STALE_SINCE = Date.now();
  const elapsed = Date.now() - STALE_SINCE;
  // 防抖：单次网络抖动不弹错、不改界面；连续两次失败或持续超过 5 秒才标记过期
  const showStale = FAIL_COUNT >= 2 || elapsed >= 5000;
  if (!showStale) return;
  SVC_STALE = true;
  const svc = document.getElementById("svc");
  if (svc) svc.textContent = "状态暂时不可用 · 正在重连";
  const when = LAST_OK_AT || "从未成功读取";
  const msg = "状态暂时不可用（最后一次成功读取 " + when + "），正在重新连接面板服务。" +
    "界面保留最后一次状态并标记为过期；代理是否关闭、系统代理是否还原当前未知，不代表已关闭。";
  setStaleUi(true, msg);
  prefixStaleText("objects-note");
  prefixStaleText("kernel-picks-note-k");
  prefixStaleText("tun-note");
  if (!STALE_TOASTED) {
    STALE_TOASTED = true;
    toast("暂时无法连接面板服务，正在重新连接；界面保留最后一次状态，不代表代理已关闭");
  }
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
  const stepHtml = (p.steps || []).map((st, i) =>
    '<button class="chain-node tone-' + esc(st.tone) + (i === PIPELINE_STEP ? " is-active" : "") +
    '" data-action="show-step" data-index="' + i + '">' +
    '<span class="chain-no">' + st.n + '</span>' +
    '<span class="chain-title">' + esc(st.title) + '</span>' +
    '<span class="chain-main">' + esc(st.main) + '</span>' +
    '<span class="chain-sub">' + esc(st.sub) + '</span></button>').join("");
  if (box) {
    const sig = (p.chain_text || "") + "|" + PIPELINE_STEP + "|" + stepHtml;
    if (box.dataset.sig !== sig) { box.dataset.sig = sig; box.innerHTML = stepHtml; }
  }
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
  const probe = s.probe;
  const p = PICKS || {};
  const running = !!(s.pid && s.kernels_running);
  const selLabel = p.current_target_label || (running ? (s.preset || "运行中") : "仅内核");
  const k = (p.kernels || []).find(x => x.id === s.preset) || {};
  // 首屏只放三件事：现在有没有在接管、出口是谁、出口通不通
  const html = [
    statusItem("代理总状态",
      running ? badge("接管中", "badge-ok") : badge("已关闭", "badge-dim"),
      running ? ("生效：" + selLabel) : "没有对象被代理（点卡片选择，或启用 TUN）"),
    statusItem("出口内核",
      esc(k.label || s.preset || "—") + " · " + esc(s.protocol || "—"),
      running ? ("PID " + s.pid + " · 端口 " + s.port) : "未运行"),
    statusItem("出口探测",
      probe ? badge("HTTP " + probe.http, probe.ok ? "badge-ok" : "badge-bad") : badge("未探测", "badge-dim"),
      probe ? (esc((probe.at || "").slice(0, 19)) + " · " + probe.sec + "s") : "点下方「测出口」，只联网一次"),
  ].join("");
  const el = document.getElementById("status-extra");
  if (el) el.innerHTML = html;

  // 技术细节收进折叠区：普通用户不需要先看到注册表值和 hash
  const pc = s.proxy_current || {};
  const sysMod = !!s.system_proxy_modified;
  const tech = [
    statusItem("系统代理（HKCU 当前值）",
      "ProxyEnable=" + (pc.enable === undefined ? "—" : pc.enable) + (pc.server ? " · " + esc(pc.server) : " · 无服务器"),
      sysMod ? "本项目改过，停止时会自动还原" : "未被本项目修改"),
    statusItem("统一代理地址", "127.0.0.1:" + (s.unified_port || 17890),
      "所有内核共用，换内核不用重配浏览器"),
    statusItem("配置 hash", esc((s.config_sha256 || "—").slice(0, 20)), "启动时记录的生效配置指纹"),
    statusItem("启动时间", esc(s.started_at || "—"), "本次内核启动时间"),
    statusItem("端口改写", esc((s.port_changes || []).length + " 处"), esc(s.port_warning || "无")),
    statusItem("服务绑定", esc((s.service_bind || "—") + ":" + (s.service_port || "—")), "面板自身监听地址"),
  ].join("");
  const techEl = document.getElementById("status-tech");
  if (techEl) techEl.innerHTML = tech;

  const out = document.getElementById("outlet-result");
  if (out) {
    if (!probe) out.textContent = "尚未探测（点「测出口」按钮，只联网一次）";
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
/* ---------------------------------------------------------------- 弹窗可访问性与焦点管理 */
const MODAL_FOCUS = {};
function modalFocusables(bd) {
  if (!bd || !bd.querySelectorAll) return [];
  const sel = 'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
  return Array.prototype.slice.call(bd.querySelectorAll(sel)).filter(function (el) {
    return !el.hidden && !(el.style && el.style.display === "none") && el.getAttribute("aria-hidden") !== "true";
  });
}
function anyModalOpen() {
  if (!document.querySelectorAll) return false;
  return document.querySelectorAll(".modal-backdrop.is-open").length > 0;
}
function showModal(backdropId, focusSelector) {
  const bd = document.getElementById(backdropId);
  if (!bd) return;
  if (!bd.classList.contains("is-open")) {
    const ae = document.activeElement;
    MODAL_FOCUS[backdropId] = (ae && ae !== document.body) ? ae : null;
  }
  bd.classList.add("is-open");
  const shell = document.getElementById("app-shell");
  if (shell) { shell.inert = true; shell.setAttribute("aria-hidden", "true"); }
  let target = null;
  if (focusSelector && bd.querySelector) target = bd.querySelector(focusSelector);
  if (!target && bd.querySelector) target = bd.querySelector(".modal");
  if (!target) target = document.getElementById(backdropId + "-ok");
  if (target && target.focus) { try { target.focus(); } catch (e) { } }
}
function hideModal(backdropId) {
  const bd = document.getElementById(backdropId);
  if (!bd) return;
  bd.classList.remove("is-open");
  if (!anyModalOpen()) {
    const shell = document.getElementById("app-shell");
    if (shell) { shell.inert = false; shell.removeAttribute("aria-hidden"); }
  }
  const prev = MODAL_FOCUS[backdropId];
  MODAL_FOCUS[backdropId] = null;
  if (prev && prev.focus) { try { prev.focus(); } catch (e) { } }
}
if (document.addEventListener) {
  document.addEventListener("keydown", function (e) {
    if (!document.querySelectorAll) return;
    const open = Array.prototype.slice.call(document.querySelectorAll(".modal-backdrop.is-open"));
    if (!open.length) return;
    const top = open[open.length - 1];
    if (e.key === "Escape") {
      e.preventDefault();
      if (top.id === "tun-backdrop") closeTunModal();
      else if (top.id === "obj-backdrop") closeObjModal();
      else if (top.id === "addnode-backdrop") closeAddNodeModal();
      else if (top.id === "confirm-backdrop") closeConfirmModal();
      return;
    }
    if (e.key === "Tab") {
      const f = modalFocusables(top);
      if (!f.length) { e.preventDefault(); const d = top.querySelector && top.querySelector(".modal"); if (d && d.focus) d.focus(); return; }
      const first = f[0], last = f[f.length - 1], active = document.activeElement;
      if (e.shiftKey) {
        if (active === first || !top.contains(active)) { e.preventDefault(); last.focus(); }
      } else {
        if (active === last || !top.contains(active)) { e.preventDefault(); first.focus(); }
      }
    }
  });
}

/* ---------------------------------------------------------------- 系统代理诊断与人工修复 */
function renderProxyDiag(d) {
  const box = document.getElementById("proxy-diag");
  const note = document.getElementById("proxy-diag-note");
  const fixBtn = document.getElementById("proxy-fix-btn");
  const restoreBtn = document.getElementById("proxy-restore-btn");
  if (!box) return;
  if (!d || !d.current) {
    box.innerHTML = statusItem("系统代理检测", badge("暂无数据", "badge-dim"),
      "等待面板返回诊断结果（只读检测，不会自动修改系统代理）");
    if (fixBtn) fixBtn.style.display = "none";
    if (restoreBtn) restoreBtn.style.display = "none";
    if (note) note.textContent = "";
    return;
  }
  const cur = d.current || {};
  const cn = ({
    ok: "正常（端口有监听）", unreachable: "失效本地代理（已确认端口无监听）",
    unverified: "端口暂未监听（复检中）", managed_by_panel: "本项目设置的固定端口代理（不处理）",
    disabled: "系统代理未启用", pac: "使用PAC自动配置（外部设置，不处理）",
    remote_or_other: "远程代理/其它（不处理）", not_applicable: "不适用", unknown: "未知"
  })[d.conclusion] || (d.conclusion || "—");
  const rows = [
    statusItem("ProxyEnable", String(cur.enable == null ? "—" : cur.enable), "0=关闭；1=启用"),
    statusItem("ProxyServer", esc(cur.server || "(空)"), "原值会保留并记录，不丢失"),
    statusItem("AutoConfigURL", esc(cur.autoconfig || "(空)"), "PAC 地址（外部设置，不按本地固定端口处理）"),
    statusItem("本地代理检测",
      badge(cn, d.conclusion === "ok" ? "badge-ok" : (d.conclusion === "unreachable" ? "badge-bad" : "badge-dim")),
      (d.local ? ((d.host || "") + ":" + (d.port == null ? "" : d.port) + " · ") : "") +
      (d.listening === true ? "端口有监听" : (d.listening === false ? "端口无监听" : "未探测端口")) +
      " · 检测时间 " + (d.checked_at || "—")),
    statusItem("检测结论", d.reason || "—", d.suggested_action || "只读检测，不会自动修改系统代理"),
  ];
  if (d.repair && d.repair.original) {
    const o = d.repair.original;
    rows.push(statusItem("已保存的修复前原值", "ProxyEnable=" + o.enable + " · " + (o.server || "(空)"),
      "记录时间 " + (d.repair.at || "—") + " · 可逐字段恢复"));
  }
  box.innerHTML = rows.join("");
  if (fixBtn) fixBtn.style.display = d.can_disable ? "" : "none";
  if (restoreBtn) restoreBtn.style.display = d.can_restore_repair ? "" : "none";
  if (note) note.textContent = d.can_disable
    ? "检测到失效本地代理；不会自动关闭，点按钮确认后才会修改注册表。"
    : (d.can_restore_repair ? "有修改前的原始系统代理记录，可点「恢复修改前的系统代理」逐字段还原。" : "");
  applyLocks();
}
let CONFIRM_CB = null;
function openConfirmModal(opts) {
  CONFIRM_CB = opts.onOk || null;
  setText("confirm-title", opts.title || "确认操作");
  setText("confirm-lead", opts.lead || "");
  const d = document.getElementById("confirm-detail");
  if (d) {
    if (opts.detail) { d.textContent = opts.detail; d.style.display = "block"; }
    else { d.textContent = ""; d.style.display = "none"; }
  }
  const ok = document.getElementById("confirm-ok");
  if (ok) {
    ok.textContent = opts.okText || "确认";
    ok.className = opts.danger === false ? "btn-primary" : "btn-danger";
  }
  showModal("confirm-backdrop", "#confirm-ok");
}
function closeConfirmModal() {
  CONFIRM_CB = null;
  hideModal("confirm-backdrop");
}
function confirmModalOk() {
  const cb = CONFIRM_CB;
  closeConfirmModal();
  if (cb) cb();
}
function disableDeadProxy() {
  if (COORD.active) { toast(coordBusyMsg()); return; }
  const d = (LAST_STATE && LAST_STATE.proxy_diag) || null;
  if (!d || !d.current) { toast("还没有可用的本地代理检测结果"); return; }
  const cur = d.current || {};
  // 确认弹窗展示的那份快照：用户确认后原样交给后端，让它在写注册表前核对
  // 「现在还是不是我看到的那一份」——期间被别的程序改过就取消。
  const src = (d.snapshot && typeof d.snapshot === "object") ? d.snapshot : cur;
  const snap = {
    enable: src.enable, server: src.server || "", autoconfig: src.autoconfig || "",
    has_enable: src.has_enable !== false, has_server: src.has_server !== false,
    has_autoconfig: src.has_autoconfig !== undefined ? !!src.has_autoconfig : !!(src.autoconfig),
  };
  const hasText = function (v) { return v ? "有" : "无"; };
  openConfirmModal({
    title: "关闭失效本地代理",
    lead: "检测到系统代理指向本机 " + (d.host || "?") + ":" + (d.port || "?") + "，端口当前没有监听。" +
      "关闭只会把 ProxyEnable 设为 0，不会删除或改写 ProxyServer 与 AutoConfigURL；完整原始状态会保存下来，" +
      "之后可用「恢复修改前的系统代理」逐字段还原。",
    detail: "当前 ProxyEnable=" + cur.enable + "\n当前 ProxyServer=" + (cur.server || "(空)") +
      "\n当前 AutoConfigURL=" + (cur.autoconfig || "(空)") +
      "\n注册表值存在性：ProxyEnable=" + hasText(snap.has_enable) +
      " · ProxyServer=" + hasText(snap.has_server) + " · AutoConfigURL=" + hasText(snap.has_autoconfig) +
      "\n检测时间=" + (d.checked_at || "—") +
      "\n执行前会重新检测：注册表被改、或端口又开监听，都会取消。",
    okText: "确认关闭失效本地代理",
    danger: true,
    onOk: async function () {
      const r = await runOp("关闭失效本地代理", "正在保存原始状态并关闭 ProxyEnable…", ["objects"],
        async function () {
          return await api("proxy.disable_dead", { confirm: true, snapshot: snap });
        });
      if (!r || r.busy) return;
      if (r.ok) toast("已关闭失效本地代理（原 ProxyServer 已保留并记录，可随时恢复）");
      else toast("关闭失败：" + (r.error || "未知原因"));
      await refreshState();
    }
  });
}
function restoreRepairedProxy() {
  if (COORD.active) { toast(coordBusyMsg()); return; }
  const d = (LAST_STATE && LAST_STATE.proxy_diag) || null;
  openConfirmModal({
    title: "恢复修改前的系统代理",
    lead: "将把 ProxyEnable、ProxyServer、AutoConfigURL 逐字段恢复为关闭失效本地代理之前的原始值（包括原值是否存在）。",
    okText: "确认恢复原始系统代理",
    danger: false,
    onOk: async function () {
      const r = await runOp("恢复修改前的系统代理", "正在把注册表写回修复前的原始值…", ["objects"],
        async function () { return await api("proxy.restore_repair", {}); });
      if (!r || r.busy) return;
      if (r.ok && r.restored === false) toast(r.detail || "没有需要恢复的原始系统代理记录");
      else if (r.ok) toast("已恢复修改前的系统代理（逐字段还原）");
      else toast("恢复失败：" + (r.error || "未知原因"));
      await refreshState();
    }
  });
}

async function probeOutlet() {
  const u = (document.getElementById("probe-url") || {}).value || "";
  const params = { timeout: 6 };
  if (u.trim()) params.url = u.trim();
  const r = await runOp("测出口", "正在经统一代理端口探测一次（Python TLS 栈）…", ["probe"],
    async function () { return await api("outlet.probe", params); });
  if (!r || r.busy) return;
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
  // 不可用＝真的点不动（disabled 属性），不是只加个灰掉的 class
  return '<button type="button" class="' + cls + '" data-focus-key="kernel:' + esc(o.id) + '"' +
    ' aria-pressed="' + (o.on ? "true" : "false") + '"' +
    (fn ? ' data-lock="kernel"' : "") +
    (o.disabled ? ' data-base-disabled="1" disabled aria-disabled="true"' :
      (fn ? ' data-action="select-kernel" data-id="' + esc(o.id) + '"' : "")) +
    ' title="' + esc(o.tip || "") + '">' +
    '<span class="pick-top"><span class="pick-name">' + esc(o.name) + "</span>" + state + "</span>" +
    '<span class="pick-meta">' + esc(o.meta) + "</span>" +
    '<span class="pick-foot">' + esc(o.foot) + "</span>" +
    "</button>";
}
function captureFocusKey(box) {
  const a = document.activeElement;
  if (!a || !box || !box.contains || !box.contains(a)) return "";
  return (a.getAttribute && a.getAttribute("data-focus-key")) || "";
}
function restoreFocusKey(box, key) {
  if (!key || !box || !box.querySelectorAll) return;
  const list = box.querySelectorAll("[data-focus-key]");
  for (let i = 0; i < list.length; i++) {
    const el = list[i];
    if (el.getAttribute && el.getAttribute("data-focus-key") === String(key)) {
      if (!el.disabled && el.focus) { try { el.focus(); } catch (e) { } }
      return;
    }
  }
}
function renderKernelPicks(p) {
  if (!p) return;
  /* 点卡片即切换：高亮跟着「正在跑的那条线」走，没有在跑才回退到选中态 */
  const cur = p.kernel_running ? (p.current_kernel || p.selected_kernel) : p.selected_kernel;
  const kg = (p.kernels || []).map(k => {
    const why = k.usable === false ? ("不可用：" + (k.note || "缺少可执行文件或没有外部配置")) : "";
    return pickCard({
      kind: "kernel", id: k.id, name: k.label, on: k.id === cur, running: k.running,
      disabled: k.usable === false,
      meta: (k.protocol || "—") + " · 17890 · " + (k.config_file || "—"),
      foot: why || ((k.note || "go 自带配置已就绪") + (k.has_config ? " · " + k.config_size + " B" : "")),
      tip: k.id + (why ? " · " + why : " · 点一下即切换（会先停当前内核）")
    });
  }).join("");
  const el = document.getElementById("kernel-picks-k");
  if (el && el.dataset.sig !== kg) {
    const fk = captureFocusKey(el);
    el.dataset.sig = kg; el.innerHTML = kg;
    applyLocks(); restoreFocusKey(el, fk);
  }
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
    const foot = b.querySelector(".pick-foot");
    if (foot && b.getAttribute("data-id") === id) foot.textContent = "切换中…（先停掉另一条线的内核）";
  });
  const note = document.getElementById("kernel-picks-note-k");
  if (note) note.textContent = "正在切到 " + id + "：会先停当前内核再启动，端口17890短暂断开…";
}
async function selectKernel(id) {
  if (SWITCHING) { toast("正在切到 " + SWITCHING + "，请稍候…"); return; }
  const r = await runOp("切换出口内核", "正在停当前内核并启动 " + id + "（端口 17890 会短暂断开）…",
    ["kernel", "objects"], async function (step) {
      SWITCHING = id;
      markSwitching(id);
      try {
        step("目标 " + id + "：" + (id === "pool" ? "重建并应用节点池" : "启动该预设"));
        return (id === "pool") ? await api("pool.apply", {}) : await api("kernel.apply", { preset: id });
      } catch (e) {
        return { ok: false, error: String(e) };
      } finally {
        SWITCHING = null;
      }
    });
  if (r && r.ok) {
    toast(r.already_running ? ("已经在运行 " + id + "，没有重启")
      : ("已切到 " + id + "（" + (r.from || "未运行") + " → " + r.to + "）：停 " +
         (r.stopped == null ? "—" : r.stopped) + " → 起 " + (r.started == null ? "?" : r.started)));
  } else if (!r.busy) {
    toast("切换失败：" + ((r && r.error) || "未知错误"));
  }
  await refreshState(); await loadMatrix();
  return r;
}

/* ---------------------------------------------------------------- 代理对象表（增删改选） */
/* ---------------------------------------------------------------- 代理对象卡片
   要点：
   1) 卡片是 <button>，键盘 Tab + Enter/Space 都能操作；编辑/删除是卡片旁边的独立按钮，
      不做「可点卡片里再套按钮」那种嵌套交互。
   2) 点选不使用「上一次轮询到的 PICKS」作为基集合：本地先记一份期望状态 OBJ_WANT，
      请求串行提交；在途期间的点击改的是 OBJ_WANT，等当前请求回来再提交最新意图。
      这样快速点 A、B 不会出现第二个请求拿旧集合把 A 覆盖掉。
   3) 成功后以服务端 /api/state 为准重画；失败回滚到服务端状态并把原因说清楚。 */
let OBJ_WANT = null;        // Set：还没提交的最新意图（null = 没有待提交的改动）
let OBJ_LAST = null;        // Set：用户最近一次点出来的集合（含正在飞的那次），点击以它为基集合
let OBJ_INFLIGHT = false;   // 是否有一次提交在飞

function objSelSet() { return new Set((PICKS && PICKS.active_objects) || []); }
function tunRunningNow() {
  const t = ((PICKS && PICKS.targets) || []).find(x => x.kind === "tun");
  return !!(t && t.running);
}
function objWantSet() {
  const base = OBJ_WANT ? new Set(OBJ_WANT)
             : (OBJ_LAST ? new Set(OBJ_LAST) : objSelSet());   // 在飞期间以最近一次意图为基
  // 选中集里留着「已经停掉的 tun」是历史残留：下一次点击不该把它重新拉起来
  if (!tunRunningNow()) base.delete("tun");
  return base;
}
function objLabel(id) {
  const x = ((PICKS && PICKS.targets) || []).find(t => t.id === id);
  return (x && x.label) || id;
}
function objCellButton(inner, cls, action, tip, opts) {
  opts = opts || {};
  const attrs = ['data-lock="' + esc(opts.lock || "objects") + '"'];
  if (action) attrs.push('data-action="' + esc(action) + '"');
  if (opts.id) attrs.push('data-id="' + esc(opts.id) + '"');
  if (opts.merge) attrs.push('data-lock-merge="1"');
  if (opts.focusKey) attrs.push('data-focus-key="' + esc(opts.focusKey) + '"');
  if (opts.pressed !== undefined) attrs.push('aria-pressed="' + (opts.pressed ? "true" : "false") + '"');
  return '<button type="button" class="' + esc(cls) + '" ' + attrs.join(" ") +
    ' title="' + esc(tip || "") + '">' + inner + "</button>";
}

function renderObjects() {
  const box = document.getElementById("objects-grid");
  if (!box || !PICKS) return;
  const active = objSelSet();
  const want = objWantSet();
  const items = (PICKS.targets || []).filter(x => x.kind !== "none");
  const pend = (id) => (OBJ_INFLIGHT || OBJ_WANT) && (want.has(id) !== active.has(id));
  // TUN 在跑也算「正在接管」：不能因为 active_objects 里没写 tun 就显示成「已关闭」
  const tunRunning = tunRunningNow();
  const offOn = want.size === 0 && !tunRunning;
  const offBusy = offOn && (OBJ_INFLIGHT || OBJ_WANT);
  // 「关闭」= 停内核与 TUN、还原系统代理；它不是错误状态，别用红色渲染成故障
  const offCard = objCellButton(
    '<span class="pick-top"><span class="pick-name">关闭代理</span>' +
    (offOn ? '<span class="pick-state">' + (offBusy ? "关闭中…" : "已关闭") + "</span>"
            : '<span class="pick-state pick-state-run">运行中</span>') + "</span>" +
    '<span class="pick-meta">点此关闭代理</span>' +
    '<span class="pick-foot">停内核与 TUN，系统代理还原</span>',
    "pick-card obj-off" + (offOn ? " is-on" : ""), "turn-off-proxy",
    "关闭代理：停掉内核与 TUN，并把系统代理还原成你原来的设置",
    { merge: true, focusKey: "obj:off", pressed: offOn });

  const cards = items.map(x => {
    const on = (x.kind === "tun") ? (!!x.running || want.has(x.id)) : want.has(x.id);
    const isPend = pend(x.id) ? '<span class="pick-state pick-state-pend">' + (OBJ_INFLIGHT ? "应用中…" : "待应用") + "</span>" : "";
    if (x.kind === "tun") {
      const st = x.tun_state || "off";
      const state = x.running
        ? badge("接管中", "badge-ok")
        : (st === "error" || st === "degraded"
            ? badge(TUN_STATE_CN[st] || st, "badge-bad")
            : badge("未启用", "badge-dim"));
      const meta = "全部流量 · 入口 TUN · 出口" + (x.compat ? "（" + x.compat + "）" : "");
      const foot = x.running
        ? ("网卡 " + (x.interface || "—") + " · " + (x.address || "") + " · 引擎 " + (x.engine || "未知版本"))
        : (x.elevated === false
            ? "面板未提权：点此看预检结果，需要以管理员重开面板"
            : (x.exists === false ? "TUN 模块未加载：点此看原因"
                : (x.last_error ? ("上次没成功：" + String(x.last_error).slice(0, 60))
                                : "点此先预检、再确认启用（会接管全机流量）")));
      return objCellButton(
        '<span class="pick-top"><span class="pick-name">' + esc(x.label || "TUN全局接管") + "</span>" +
        state + isPend + "</span>" +
        '<span class="pick-meta">' + esc(meta) + "</span>" +
        '<span class="pick-foot">' + esc(foot) + "</span>",
        "pick-card obj-tun" + (on ? " is-on" : ""), "tun-card",
        x.desc || "TUN 全局接管：先预检并确认，再接管整台机器的流量",
        { lock: "tun objects", focusKey: "obj:tun", pressed: on });
    }
    const state = x.running ? badge("运行中 PID " + x.pid, "badge-ok") : badge("未运行", "badge-dim");
    const meta = x.path || "未配置路径";
    const foot = x.profile || x.desc || "";
    const name = x.label || x.id;
    return '<div class="obj-cell">' + objCellButton(
      '<span class="pick-top"><span class="pick-name">' + esc(name) + "</span>" + state + isPend + "</span>" +
      '<span class="pick-meta">' + esc("浏览器 · " + meta) + "</span>" +
      '<span class="pick-foot">' + esc(foot) + "</span>",
      "pick-card" + (on ? " is-on" : ""), "toggle-object",
      "点此代理/取消代理这个浏览器（可多选）",
      { id: x.id, merge: true, focusKey: "obj:" + x.id, pressed: on }) +
      '<div class="obj-actions">' +
      '<button type="button" class="mini-btn" data-lock="objects" data-focus-key="obj-edit:' + esc(x.id) +
      '" data-action="edit-object" data-id="' + esc(x.id) + '">编辑</button>' +
      '<button type="button" class="mini-btn mini-danger" data-lock="objects" data-focus-key="obj-del:' + esc(x.id) +
      '" data-action="delete-object" data-id="' + esc(x.id) + '">删除</button>' +
      "</div></div>";
  }).join("");
  const addCard = objCellButton(
    '<span class="pick-top"><span class="pick-name">＋ 新建代理对象</span></span>' +
    '<span class="pick-meta">点击开始配置</span>',
    "pick-card obj-add", "open-new-object", "新建一个只代理某个浏览器的对象",
    { focusKey: "obj:add" });
  const sig = JSON.stringify([Array.from(want).sort(), Array.from(active).sort(),
    items.map(x => [x.id, x.running, x.pid, x.tun_state, x.elevated, x.exists, x.last_error]),
    OBJ_INFLIGHT, !!OBJ_WANT]);
  if (box.dataset.sig === sig) return;      // 内容没变：保持 DOM，避免焦点与滚动被重置
  const fk = captureFocusKey(box);
  box.dataset.sig = sig;
  box.innerHTML = offCard + cards + addCard;
  applyLocks();
  restoreFocusKey(box, fk);

  const note = document.getElementById("objects-note");
  if (note) {
    const selCount = want.size;
    const cur = Array.from(want).map(objLabel).join(" · ") || "无";
    const notRun = items.filter(x => active.has(x.id) && !x.running).map(x => x.label || x.id);
    note.textContent = "共 " + items.length + " 个对象 · " +
      (OBJ_INFLIGHT ? ("正在应用，最新选择：" + cur)
                    : (offOn ? "代理已关闭" : ("生效中 " + selCount + " 个：" + cur +
                       (notRun.length ? ("（其中 " + notRun.length + " 个尚未运行：" + notRun.join("、") + "）") : "") +
                       (tunRunning ? " · TUN 正在接管全机" : ""))));
  }
}

/* 点一张卡片 = 改本地期望状态，然后交给串行泵提交 */
function toggleObjectCard(id) {
  if (COORD.active && COORD.active.owner !== "objects-queue") {
    toast(coordBusyMsg()); return;
  }
  if (id === "tun") { tunCardFlow(); return; }   // TUN 走统一的「预检 + 确认」流程
  const cur = objWantSet();
  if (cur.has(id)) cur.delete(id); else cur.add(id);
  queueObjects(cur);
}
function queueObjects(set) {
  if (COORD.active && COORD.active.owner !== "objects-queue") {
    toast(coordBusyMsg()); return;
  }
  OBJ_WANT = new Set(set || []);
  OBJ_LAST = new Set(set || []);
  renderObjects();
  pumpObjects();
}
async function pumpObjects() {
  if (OBJ_INFLIGHT) return;            // 在飞：等它回来再取最新意图
  if (COORD.active && COORD.active.owner !== "objects-queue") {
    toast(coordBusyMsg());
    OBJ_WANT = null; OBJ_LAST = null;
    renderObjects();
    return;
  }
  OBJ_INFLIGHT = true;
  const token = coordClaim("应用代理对象", ["objects", "kernel", "tun", "nodes"], "objects-queue");
  if (!token) {
    OBJ_INFLIGHT = false; OBJ_WANT = null; OBJ_LAST = null;
    renderObjects();
    return;
  }
  try {
    while (OBJ_WANT) {
      const want = Array.from(OBJ_WANT);
      OBJ_WANT = null;
      COORD.active.name = want.length ? "应用代理对象" : "关闭代理";
      let ok;
      if (want.length === 0) ok = await doTurnOff();
      else ok = await applyObjects(want);
      if (!ok) { OBJ_WANT = null; OBJ_LAST = null; break; }
      if (!OBJ_WANT) OBJ_LAST = null;   // 最新意图已落库：之后以服务端状态为准
    }
  } catch (e) {
    OBJ_WANT = null; OBJ_LAST = null;
    toast("操作异常，已按服务端状态恢复：" + String(e));
  } finally {
    coordRelease(token);
    OBJ_INFLIGHT = false;
    renderObjects();
  }
}
async function applyObjects(ids) {
  const label = ids.map(objLabel).join(" · ");
  opShow("应用代理对象", "正在应用：" + label);
  let ok = false;
  try {
    let r = null;
    try {
      if (PICKS && !PICKS.kernel_running) {
        const preset = PICKS.selected_kernel ||
          ((PICKS.kernels || []).find(k => k.usable !== false) || {}).id || "";
        if (!preset) {
          r = { ok: false, error: "没有可用内核：请先到「出口内核」页选一个" };
          toast("没有可用内核：已按服务端状态回滚");
          return false;
        }
        opDetail("正在启动出口内核 " + preset + " …");
        const kr = await api("kernel.start", { preset_id: preset });
        if (!kr || !kr.ok) {
          r = { ok: false, error: "内核启动失败：" + ((kr && kr.error) || "未知原因") };
          toast("内核启动失败：" + ((kr && kr.error) || "未知原因") + "；已按服务端状态回滚");
          return false;
        }
      }
      opDetail("正在写入选择：" + label + "（后端会按差异启停浏览器）");
      r = await api("targets.set_active", { ids: ids });
    } catch (e) {
      r = { ok: false, error: String(e) };
    }
    if (!r || !r.ok) {
      toast("没应用成功：" + ((r && r.error) || "未知原因") + "；已按服务端状态回滚");
      return false;
    }
    const got = (r.active_objects || []).map(objLabel).join(" · ");
    const partial = (r.applied === false) || r.status === "partial";
    const detail = r.status_text || r.error || r.warning || "";
    if (partial) {
      toast("已记住选择，但代理尚未生效：" + (detail || "请查看状态区"));
    } else if (got) {
      toast("已生效：" + got + (r.warning ? "（" + r.warning + "）" : ""));
    } else {
      toast("已清空代理对象选择" + (r.warning ? "（" + r.warning + "）" : ""));
    }
    ok = true;
    return true;
  } finally {
    if (!ok) { OBJ_WANT = null; OBJ_LAST = null; }   // 回滚：不留下过期的本地意图
    try { await refreshState(); } catch (e) { }      // 以服务端为准
    opHide();
  }
}
async function doTurnOff() {
  opShow("关闭代理", "正在停内核与 TUN、还原系统代理…");
  let ok = false;
  try {
    let r;
    try { r = await api("kernel.stop", {}); } catch (e) { r = { ok: false, error: String(e) }; }
    if (!r || !r.ok) {
      // TUN 没确认关闭时后端会中止后续动作：这里绝不能提示成功
      toast("关闭失败：" + ((r && r.error) || "未知原因") + "（出口内核保持运行，网络仍在接管）");
      return false;
    }
    if (r.tun && r.tun.ok === false) {
      toast("TUN 未确认关闭：" + ((r.tun.problems || []).join("；") || "未知原因"));
      return false;
    }
    opDetail("正在清空代理对象选择…");
    let r2;
    try { r2 = await api("targets.set_active", { ids: [] }); } catch (e) { r2 = { ok: false, error: String(e) }; }
    if (!r2 || !r2.ok) {
      toast("关闭失败：" + ((r2 && r2.error) || "未知原因"));
      return false;
    }
    if (!OBJ_WANT) OBJ_LAST = null;   // 关闭期间若又点了对象，保留新意图交给泵继续
    toast("代理已关闭（内核已停，系统代理已还原，TUN 已关闭）");
    ok = true;
    return true;
  } finally {
    if (!ok) { OBJ_WANT = null; OBJ_LAST = null; }
    try { await refreshState(); } catch (e) { }
    opHide();
  }
}
function openNewObject() {
  resetObjForm();
  const delBtn = document.getElementById("obj-del-btn");
  if (delBtn) delBtn.style.display = "none";
  showObjModal();
}
function showObjModal() {
  showModal("obj-backdrop", "#obj-name");
}
function closeObjModal() {
  hideModal("obj-backdrop");
}
function deleteObjectFromModal() {
  const id = (document.getElementById("obj-id") || {}).value || "";
  if (!id) return;
  closeObjModal();
  deleteObject(id);
}
function turnOffProxy() { queueObjects([]); }
function setActiveObjects(ids) { queueObjects(new Set(ids || [])); }   // 兼容旧调用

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
  const r = await runOp(id ? "更新代理对象" : "新建代理对象", "正在写入代理对象配置…", ["objects"],
    async function () {
      return id ? await api("object.update", { id: id, patch: obj })
                : await api("object.add", { obj: obj });
    });
  if (!r || r.busy) return;
  toast(r.ok ? (id ? "已更新对象" : "已新建对象 " + name) : "失败：" + (r.error || ""));
  if (r.ok) { resetObjForm(); closeObjModal(); }
  await loadCfg(); await refreshState();
}
async function deleteObject(id) {
  if (!confirm("确定删除该代理对象？\n删除会从配置中移除这个对象；若它正在代理，会同时立即关闭它拉起的浏览器。\n不会删除浏览器本身、profile 目录或其它配置外的文件。")) return;
  const r = await runOp("删除代理对象", "正在删除并摘掉它的浏览器进程…", ["objects"],
    async function () { return await api("object.delete", { id: id }); });
  if (!r || r.busy) return;
  toast(r.ok ? "已删除" : "失败：" + (r.error || ""));
  await refreshState();
}

/* ---------------------------------------------------------------- 浏览器扫描（对象弹窗exe下拉） */
async function scanBrowsers() {
  const r = await runOp("扫描本机浏览器", "正在只读扫描（不改任何设置）…", ["objects"],
    async function () { return await api("browser.scan", {}); });
  if (!r || r.busy) return;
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
  if (!k) {
    const empty = "<tbody><tr><td class='empty-row'>先在上方选中一个内核，再看它的更新方式</td></tr></tbody>";
    if (t.dataset.sig !== empty) { t.dataset.sig = empty; t.innerHTML = empty; applyLocks(); }
    return;
  }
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
          '<button type="button" class="mini-btn" data-lock="kernel" data-action="upd-test" data-template-id="' +
            esc(w.template_id) + '" data-slot="' + esc(w.slot) + '">测试</button>' +
          '<button type="button" class="mini-btn mini-primary" data-lock="kernel" data-action="upd-prepare" data-template-id="' +
            esc(w.template_id) + '" data-slot="' + esc(w.slot) + '" data-kernel-id="' + esc(k.id) + '">拉取</button>' +
        "</td></tr>";
    }
  }
  const html = "<thead><tr><th>源站</th><th>通道</th><th>槽位</th><th>目标文件</th><th>状态</th><th>操作</th></tr></thead><tbody>" + rows + "</tbody>";
  if (t.dataset.sig !== html) { t.dataset.sig = html; t.innerHTML = html; applyLocks(); }
}

/* ---------------------------------------------------------------- TUN全局接管
   前端只管展示与发动作：状态全部来自 core.tun_status()，不自己推断「是否接管」。
   启用/关闭都必须经过同一个流程：读状态 → 预检（启用时）→ 明确确认 → 发请求。 */
const TUN_STATE_CN = {
  off: "未启用", starting: "启动中", running: "接管中", stopping: "停止中",
  degraded: "有残留待清理", error: "启动失败", unavailable: "模块未加载"
};
const TUN_STATE_KIND = { running: "badge-ok", starting: "badge-dim", stopping: "badge-dim",
  off: "badge-dim", degraded: "badge-bad", error: "badge-bad", unavailable: "badge-bad" };
const TUN_CHECK_CN = {
  admin: "管理员权限", elevated: "管理员权限", wintun: "wintun.dll", engine: "TUN 引擎",
  api_port: "引擎管理端口", adapter_clean: "残留网卡", outlet: "出口入站端口",
  port: "统一端口"
};

function capCell(c) {
  if (!c) return "—";
  const map = { verified: ["已实测", "badge-ok"], static: ["有依据未实测", "badge-dim"],
    unverified: ["未验证", "badge-dim"], unsupported: ["不支持", "badge-bad"] };
  const v = map[c.status] || [c.status || "?", "badge-dim"];
  return '<span title="' + esc(c.evidence || "") + '">' + badge(v[0], v[1]) + "</span>";
}
function checkItem(c) {
  const label = TUN_CHECK_CN[c.key] || c.key;
  return '<div class="' + (c.ok ? "chk-ok" : "chk-bad") + '">' +
    '<div class="k">' + esc(label) + (c.required === false ? "（非必需）" : "") + "</div>" +
    '<div class="v">' + (c.ok ? "通过" : "不通过") + "</div>" +
    '<div class="sub">' + esc(c.detail || "") + "</div></div>";
}

function renderTun(t) {
  const bd = document.getElementById("tun-badge");
  const el = document.getElementById("tun-status");
  const note = document.getElementById("tun-note");
  const toggle = document.getElementById("tun-toggle");
  if (!bd || !el) return;
  if (!t) { el.innerHTML = '<p class="hint">状态不可读（面板服务可能没连上）</p>'; return; }
  const st = t.state || (t.available === false ? "unavailable" : "off");
  bd.innerHTML = badge(TUN_STATE_CN[st] || st, TUN_STATE_KIND[st] || "badge-dim");
  if (toggle) toggle.textContent = (st === "running" || st === "starting") ? "关闭 TUN" : "启用 TUN";
  const k = t.kernel || {};
  const compat = k.compat || {};
  const udp = (k.udp === true) ? "支持（已实测）" : (k.udp === false ? "不支持" : "未验证");
  const health = t.outlet_health || {};
  const rows = [
    ["接管状态", (TUN_STATE_CN[st] || st) + (t.desired ? " · 已勾选启用" : " · 未勾选")],
    ["接管引擎", (t.engine_version || "未运行") + " · " + (t.interface || "—") +
      (t.address ? " · " + t.address : "")],
    ["引擎进程", t.pid ? ("PID " + t.pid) : "未运行"],
    ["面板权限", t.elevated ? "已提权（可建 TUN 网卡）" : "未提权（用「以管理员身份」重开面板）"],
    ["出口内核", (k.label || "—") + " · " + (k.protocol || "—") +
      (k.running ? " · 运行中" : " · 未运行") +
      (health.port ? " · 端口" + health.port + (health.port_listening ? "在听" : "不在听") : "")],
    ["输出端点", t.outlet && t.outlet.port ? (t.outlet.type + " · 127.0.0.1:" + t.outlet.port) : "—"],
    ["出口能力", (compat.label || "—") + " · UDP " + udp],
    ["规则", (t.rules ? (t.rules.total + " 条 · 直连 " + ((t.rules.by_action || {}).direct || 0) +
      " / 走代理 " + ((t.rules.by_action || {}).proxy || 0) +
      " / 拦截 " + ((t.rules.by_action || {}).block || 0)) : "—")],
    ["DNS", (t.settings ? (t.settings.dns_local + " / " + t.settings.dns_remote) : "—") +
      (t.settings && t.settings.dns_hijack ? " · TUN 内劫持（不改系统 DNS）" : "")],
    ["上次结果", t.last_error || (t.clean_exit ? "正常" : "—")]
  ];
  const html = rows.map(x =>
    '<div><div class="k">' + esc(x[0]) + '</div><div class="v">' + esc(x[1]) + "</div></div>").join("");
  if (el.dataset.sig !== html) { el.dataset.sig = html; el.innerHTML = html; }
  const warns = []
    .concat(t.available === false ? [t.error || "TUN 模块未加载"] : [])
    .concat(t.warnings || [])
    .concat(t.rule_warnings || []);
  if (note) {
    note.textContent = warns.length ? ("注意：" + warns.join("；")) : "启用前会先跑预检，通过后才接管；关闭时会核对网卡与路由是否撤干净。";
  }
}

function tunOut(obj) {
  const pre = document.getElementById("tun-out");
  if (!pre || obj == null) return;
  pre.style.display = "block";
  pre.textContent = JSON.stringify(obj, null, 2);
}

/* ---------------------------------------------------------------- TUN 确认框 */
let TUN_MODAL = { mode: "" };
function openTunModal(opts) {
  TUN_MODAL = { mode: opts.mode || "" };
  setText("tun-modal-title", opts.title || "TUN 全局接管");
  setText("tun-modal-lead", opts.lead || "");
  const box = document.getElementById("tun-modal-checks");
  if (box) box.innerHTML = opts.html || "";
  setText("tun-modal-note", opts.note || "");
  const ok = document.getElementById("tun-modal-ok");
  if (ok) {
    ok.textContent = opts.okText || "确认启用（全局接管）";
    ok.style.display = opts.canDo === false ? "none" : "";
  }
  const canDo = opts.canDo !== false;
  showModal("tun-backdrop", canDo ? "#tun-modal-ok" : ".modal");
}
function closeTunModal() {
  hideModal("tun-backdrop");
  TUN_MODAL = { mode: "" };
}
async function tunModalConfirm() {
  const mode = TUN_MODAL.mode;
  closeTunModal();
  if (mode === "enable") await tunEnable(true);
  else if (mode === "disable") await tunEnable(false);
}

/* 卡片 / 「启用 TUN」按钮 / TUN 卡点击都走这里：先读状态，再决定是确认启用还是确认关闭 */
async function tunCardFlow() {
  if (COORD.active) { toast(coordBusyMsg()); return; }
  let t = null;
  try {
    const r = await fetch("/api/tun");
    t = (await r.json()).tun;
  } catch (e) { t = null; }
  if (!t) { toast("读不到 TUN 状态：面板服务可能没连上"); return; }
  renderTun(t);
  const running = t.state === "running" || t.state === "starting" || t.running === true;
  if (running) {
    const k = t.kernel || {};
    openTunModal({
      mode: "disable",
      title: "关闭 TUN 全局接管",
      lead: "TUN 现在正在接管整台机器的流量（引擎 PID " + (t.pid || "?") + "，网卡 " +
        (t.interface || "—") + "，出口 " + (k.label || "—") + "）。关闭后：停 TUN 引擎、撤销 TUN 路由，系统代理保持你原本的设置。",
      html: '<div><div class="k">当前状态</div><div class="v">' + esc(TUN_STATE_CN[t.state] || t.state) +
        '</div><div class="sub">' + esc(t.interface || "") + (t.address ? " · " + t.address : "") + "</div></div>" +
        '<div><div class="k">出口内核</div><div class="v">' + esc(k.label || "—") +
        '</div><div class="sub">关闭 TUN 不会停出口内核（浏览器对象若还在用它会继续工作）</div></div>',
      note: "关闭失败时会保留现场并报错，不会假装成功。",
      okText: "确认关闭 TUN",
      canDo: true
    });
    return;
  }
  // 启用：先只读预检，把逐项结果给出来，再让用户确认
  let pre = null;
  try { pre = await api("tun.preflight", {}); } catch (e) { pre = { ok: false, error: String(e) }; }
  tunOut(pre);
  const checks = (pre && pre.checks) || [];
  const failed = (pre && pre.failed) || [];
  const failTxt = failed.map(k => TUN_CHECK_CN[k] || k).join(" / ");
  openTunModal({
    mode: "enable",
    title: "启用 TUN 全局接管",
    lead: "这不是只代理浏览器：启用后整台机器的流量都会进 TUN 虚拟网卡，按统一规则分 DIRECT / PROXY / BLOCK，" +
      "包括命令行、游戏、WSL。需要管理员权限与 wintun.dll；出口仍是当前出口内核。启用前会先还原系统代理，关闭后系统代理保持你原本的设置。",
    html: checks.length ? checks.map(checkItem).join("")
      : '<div class="chk-bad"><div class="k">预检</div><div class="v">没有返回逐项结果</div><div class="sub">' +
        esc((pre && pre.error) || "未知原因") + "</div></div>",
    note: pre && pre.ok
      ? ((pre.warnings || []).join("；") || "预检通过。确认后开始启用，首次建卡可能需要 20~30 秒。")
      : ("预检未通过（" + (failTxt || "未知原因") + "）：先按上面的不通过项处理，再回来启用。"),
    okText: "确认启用（全局接管）",
    canDo: !!(pre && pre.ok)
  });
}

/* 只读预检：不启内核、不动系统代理、不建网卡 */
async function tunPreflight(fromButton) {
  const r = await runOp("TUN 预检", "只读检查：权限 / wintun / 引擎 / 管理端口 / 残留网卡 / 出口入站",
    ["tun"], async function () { return await api("tun.preflight", {}); });
  if (!r || r.busy) return;
  tunOut(r);
  if (fromButton) {
    const checks = r.checks || [];
    const el = document.getElementById("tun-status");
    if (el && checks.length) el.innerHTML = checks.map(checkItem).join("");
    const fails = (r.failed || []).map(k => TUN_CHECK_CN[k] || k);
    toast(r.ok ? "预检通过（只读，没有启动任何进程）" : ("预检未通过：" + (fails.join(" / ") || r.error || "未知原因")));
    return;
  }
  return r;
}

async function tunEnable(on) {
  const r = await runOp(on ? "启用 TUN 全局接管" : "关闭 TUN",
    on ? "正在准备出口、生成规则、拉起引擎（首次建卡可能 20~30 秒）…"
       : "正在停引擎，并核对网卡与路由是否撤干净…",
    ["tun", "objects"], async function (step) {
      step(on ? "拉起 TUN 引擎…" : "停止 TUN 引擎…");
      return await api("tun.enable", { on: !!on });
    });
  if (r && r.busy) return;
  tunOut(r);
  if (r && r.ok) toast(on ? "TUN 已接管：整机流量按规则分流" : "TUN 已关闭，系统代理保持你原本的设置");
  else if (r && r.retry && r.retry.scheduled) toast("首次建卡失败（Wintun 冷启动），10 秒后自动重试一次，别重复点");
  else toast("TUN " + (on ? "启用" : "关闭") + "失败：" + ((r && (r.error || (r.failed || []).join(" / "))) || "未知原因"));
  await refreshState();
}

async function tunRecover() {
  const r = await runOp("清理 TUN 残留", "正在停残留引擎、禁用残留网卡、核对路由…", ["tun"],
    async function () { return await api("tun.recover", {}); });
  if (!r || r.busy) return;
  tunOut(r);
  const st = r.reset || r;
  if (r.ok || (st && st.ok)) toast("已清理：" + ((st && st.state) || "off"));
  else toast("仍未清干净：" + (((st && st.problems) || []).join("；") || r.detail || r.error || "未知原因"));
  await refreshState();
}

async function tunAdapters() {
  const r = await runOp("读取兼容性矩阵", "正在读各出口内核的能力与验证状态（只读）", ["tun"],
    async function () { return await api("tun.adapters", {}); });
  if (!r || r.busy) return;
  const t = document.getElementById("tun-matrix");
  if (!t) return;
  if (!r.ok) {
    t.innerHTML = '<tbody><tr><td class="empty-row">' + esc(r.error || "读取失败") + "</td></tr></tbody>";
    toast("兼容性矩阵读取失败：" + (r.error || "未知原因"));
    return;
  }
  const keys = ["tcp", "socks5", "http", "socks5_udp", "ipv4", "ipv6", "process_routing"];
  let rows = "";
  for (const row of (r.rows || [])) {
    rows += "<tr><td>" + esc(row.label) + "<div class='group-meta'>" + esc(row.protocol) +
      " · " + esc(row.version) + "</div></td>";
    for (const key of keys) rows += "<td>" + capCell((row.capabilities || {})[key]) + "</td>";
    rows += '<td title="' + esc((row.compat || {}).reason || "") + '">' +
      badge(esc(((row.compat || {}).label) || "—"), row.tun_eligible ? "badge-ok" : "badge-bad") + "</td></tr>";
  }
  t.innerHTML = "<thead><tr><th>内核</th><th>TCP</th><th>SOCKS5</th><th>HTTP</th>" +
    "<th>SOCKS5 UDP</th><th>IPv4</th><th>IPv6</th><th>进程绕过</th><th>可否做 TUN 出口</th></tr></thead><tbody>" +
    (rows || '<tr><td class="empty-row" colspan="9">没有内核</td></tr>') + "</tbody>";
  toast("兼容性矩阵已更新（" + (r.rows || []).length + " 个内核）");
}

/* ---------------------------------------------------------------- 更新（内核页矩阵复用） */
async function updTest(tpl, slot) {
  const r = await runOp("测试源站", "正在联网校验 " + tpl + " / slot" + slot + "（只测不落盘）…", ["kernel"],
    async function () { return await api("source.test", { template_id: tpl, slot: slot }); });
  if (!r || r.busy) return;
  TEST_RESULTS.set(tpl + "|" + slot, r.ok
    ? { ok: true, size: r.size, label: r.label || tpl }
    : { ok: false, error: r.error || "未知错误" });
  toast(r.ok ? "源站可用：" + r.label + " / " + r.size + " B" : "源站失败：" + r.error);
  renderKernelUpdates();
  await loadCfg(); await loadMatrix();
}
async function updPrepare(tpl, slot, preset) {
  const r = await runOp("拉取配置", "正在下载到暂存区（确认前不覆盖本地配置）…", ["kernel"],
    async function () { return await api("config.prepare", { template_id: tpl, slot: slot, preset_id: preset }); });
  if (!r || r.busy) return;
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
  const r = await runOp("确认落盘", "正在写入生效配置并记录 hash…", ["kernel"],
    async function () { return await api("config.commit", { token: PENDING_TOKEN }); });
  if (!r || r.busy) return;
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

/* ---------------------------------------------------------------- 节点管理（本地节点池）
   进本页只读状态：不自动启停任何东西。启停只有「启动 / 停止节点池」一个入口；
   测速、自动选择、固定某节点都要求节点池在跑，前端先检查并给明确提示。 */
function poolRunningNow() { return !!(NODES_KERNEL && NODES_KERNEL.running); }
function needPool(feature) {
  if (poolRunningNow()) return true;
  toast(feature + "需要节点池在运行：先在本页「运行控制」点「启动节点池」");
  const b = document.getElementById("node-power");
  if (b) { b.classList.add("is-nudge"); setTimeout(function () { b.classList.remove("is-nudge"); }, 1400); }
  return false;
}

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
    '<td><input type="checkbox" data-lock="nodes" data-node-toggle="1" data-focus-key="node-en:' + esc(n.tag) + '" ' +
      'data-tag="' + esc(n.tag) + '" ' + (n.enabled ? "checked" : "") + "></td>" +
    '<td title="' + remark + '">' + remark + "</td>" +
    "<td>" + esc(n.type) + "</td>" +
    "<td>" + esc((n.server || "") + ":" + (n.port == null ? "" : n.port)) + "</td>" +
    "<td>" + esc(n.source === "v2rayn" ? "v2rayN" : n.source) + "</td>" +
    '<td class="delay-cell">' + nodeDelayCell(n.delay_ms) + "</td>" +
    '<td title="' + esc(n.last_test || "") + '">' + esc(nodeTime(n.last_test)) + "</td>" +
    '<td class="cur-cell">' + (isCur ? badge("当前", "badge-ok") : "") + "</td>" +
    '<td class="ops-cell">' +
      '<button type="button" class="mini-btn" data-lock="nodes" data-focus-key="node-use:' + esc(n.tag) +
      '" data-action="node-use" data-tag="' + esc(n.tag) + '">使用</button>' +
      '<button type="button" class="mini-btn mini-danger" data-lock="nodes" data-focus-key="node-del:' + esc(n.tag) +
      '" data-action="node-del" data-tag="' + esc(n.tag) + '">删除</button></td></tr>';
}
function renderNodesMeta(r) {
  const m = (r && r.meta) || {}, all = (r && r.nodes) || [];
  const got = all.filter(n => n.delay_ms != null && n.delay_ms !== "").length;
  const cur = (r && r.current) || "";
  const curRec = all.find(n => n.tag === cur) || null;
  const manual = (r && r.manual_tag) || "";
  const stale = (r && r.manual_tag_stale_reason) || "";
  let curTxt = "当前：—";
  if (cur && r && r.mode === "manual") {
    curTxt = "当前：" + (curRec ? (curRec.remark || cur) : cur);
    if (manual && cur !== manual) curTxt += "（手动选择：" + manual + "）";
  } else if (cur && r && r.mode === "auto") {
    if (curRec && curRec.enabled === false) {
      curTxt = "运行中：" + (curRec.remark || cur) + "（节点库已禁用，重建配置后生效）";
    } else if (!curRec) {
      curTxt = "运行中：" + cur + "（不在节点库，重建配置后生效）";
    } else {
      curTxt = "当前：自动（最快）·" + (curRec.remark || cur);
    }
  } else if (r && r.mode === "manual" && manual) {
    curTxt = "当前：—（已选手动：" + manual + "）";
  }
  if (stale) curTxt += " · 节点库手动选择已失效：" + stale;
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
    statusItem("文件大小", esc((g.size || 0) + " B"), "由 nodes.py 生成") +
    statusItem("clash_api", esc((r && r.clash_api) || "127.0.0.1:9090"), "测速与自动选择用");
}
async function renderNodes() {
  const t = document.getElementById("tbl-nodes");
  if (!t) return;
  NODES_OPEN = true;
  let r;
  try { r = await jget("/api/nodes"); } catch (e) { r = { ok: false, error: String(e) }; }
  if (!r || !r.ok) {
    const st = (r && r.status) || "";
    const label = st === "locked" ? "节点库正被占用（稍后重试）：" :
      st === "recovery_error" ? "节点库提交恢复失败：" :
      st === "read_error" ? "节点库读取失败：" : "节点池读取失败：";
    t.innerHTML = "<tbody><tr><td class='empty-row'>" +
      esc(label + ((r && r.error) || "未知错误")) + "</td></tr></tbody>";
    setText("nodes-meta", st === "locked" ? "节点库被占用，稍后重试" : "节点池不可用");
    return;
  }
  NODES = r;
  // 延迟升序、无延迟排最后
  const list = (r.nodes || []).slice().sort((a, b) => {
    const av = (a.delay_ms == null || a.delay_ms === "") ? Infinity : Number(a.delay_ms);
    const bv = (b.delay_ms == null || b.delay_ms === "") ? Infinity : Number(b.delay_ms);
    return av === bv ? 0 : (av < bv ? -1 : 1);
  });
  const fk = captureFocusKey(t);
  t.innerHTML = "<thead><tr><th>启用</th><th>备注</th><th>协议</th><th>服务器:端口</th>" +
    "<th>来源</th><th>延迟</th><th>最近测速</th><th>当前</th><th>操作</th></tr></thead><tbody>" +
    list.map(n => nodeRow(n, r.current)).join("") + "</tbody>";
  applyLocks();
  restoreFocusKey(t, fk);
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
/* 只更新按钮与状态：页面导航 / 周期刷新都不得启动内核 */
function applyNodeKernel(r) {
  NODES_KERNEL = (r && r.kernel) || null;
  updateNodePower(NODES_KERNEL);
}
async function togglePool() {
  const act = (document.getElementById("node-power") || {}).dataset.act || "start";
  const name = act === "stop" ? "停止节点池" : (act === "switch" ? "切换到节点池" : "启动节点池");
  const r = await runOp(name,
    act === "stop" ? "正在停节点池内核…" : "正在启动节点池内核（不重建配置，秒起）…",
    ["nodes", "kernel", "objects"], async function () {
      if (act === "stop") return await api("kernel.stop", {});
      if (act === "switch") return await api("kernel.apply", { preset: "pool" });
      return await api("kernel.start", { preset_id: "pool" });
    });
  if (!r || r.busy) return;
  if (!r.ok) {
    toast("操作失败：" + (r.error || "未知原因"));
  } else {
    toast(act === "stop" ? "节点池已停止"
      : "节点池已启动" + (r.pid ? "（pid=" + r.pid + "）" : ""));
  }
  await renderNodes(); await refreshState();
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
  const rows = t.querySelectorAll("tr[data-tag]");
  (r.nodes || []).forEach(n => {
    const tag = String(n.tag || "");
    let tr = null;
    for (let i = 0; i < rows.length; i++) {
      if (rows[i].getAttribute && rows[i].getAttribute("data-tag") === tag) { tr = rows[i]; break; }
    }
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
  if (!needPool(tag ? "切换节点" : "自动选择")) return;
  const r = await runOp(tag ? "切换到指定节点" : "切回自动选择", "正在通过 clash_api 切换出口…", ["nodes", "kernel", "objects"],
    async function () { return await api("pool.select", { tag: tag || "" }); });
  if (!r || r.busy) return;
  if (!r.ok) { toast(r.error || "切换失败"); return; }
  const rec = (((NODES || {}).nodes) || []).find(n => n.tag === tag);
  toast(r.mode === "auto" ? "已切回自动（最快）"
        : "已切到 " + ((rec && rec.remark) || tag) + "（当前出口：" + (r.now || tag) + "）");
  await renderNodes();
}
async function saveNode(tag, patch, el) {
  const r = await runOp("保存节点设置", "正在写入 nodes.json（只改启用/备注）…", ["nodes", "objects", "kernel"],
    async function () { return await api("nodes.patch", { tag: tag, patch: patch || {} }); });
  if (!r || r.busy) { await renderNodes(); return; }
  if (!r.ok) toast("保存失败：" + (r.error || ""));
  else {
    const nm = (r.node && r.node.remark) ? (r.node.remark + "（" + tag + "）") : tag;
    toast("已保存 " + nm + "（配置需重新生成才生效）");
  }
  await renderNodes();
}
async function delNode(tag) {
  if (COORD.active) { toast(coordBusyMsg()); return; }
  if (!confirm("确定删除节点 " + tag + " ？\n只会从 nodes.json 移除这条节点，不会启停内核；\n需要重新生成配置并重启节点池后才会生效。")) return;
  const r = await runOp("删除节点", "正在从 nodes.json 删除 " + tag + "…", ["nodes", "objects", "kernel"],
    async function () { return await api("nodes.delete", { tag: tag }); });
  if (!r || r.busy) return;
  toast(r.ok ? "已删除 " + tag + "（配置需重新生成才生效）" : "删除失败：" + (r.error || ""));
  await renderNodes();
}
function showAddNodeMsg(kind, text) {
  const err = document.getElementById("addnode-error");
  const st = document.getElementById("addnode-status");
  if (err) {
    if (kind === "error") { err.textContent = text || ""; err.hidden = false; } else { err.textContent = ""; err.hidden = true; }
  }
  if (st) {
    if (kind === "status" || kind === "ok") { st.textContent = text || ""; st.hidden = false; st.dataset.kind = kind; }
    else { st.textContent = ""; st.hidden = true; st.dataset.kind = ""; }
  }
}
function addNodeForm() {
  if (COORD.active) { toast(coordBusyMsg()); return; }
  const ta = document.getElementById("addnode-uri");
  if (ta) ta.value = "";
  showAddNodeMsg("", "");
  const ok = document.getElementById("addnode-ok");
  if (ok) { ok.disabled = false; ok.textContent = "解析并添加"; }
  showModal("addnode-backdrop", "#addnode-uri");
}
function closeAddNodeModal() {
  hideModal("addnode-backdrop");
}
async function submitAddNode() {
  const ta = document.getElementById("addnode-uri");
  const raw = ((ta && ta.value) || "").trim();
  showAddNodeMsg("", "");
  if (!raw) {
    showAddNodeMsg("error", "链接不能为空：请粘贴节点分享链接");
    if (ta && ta.focus) { try { ta.focus(); } catch (e) { } }
    return;
  }
  const m = /^([a-z0-9+.-]+):\/\//i.exec(raw);
  const supported = ["vmess", "vless", "trojan", "ss", "anytls"];
  if (!m || supported.indexOf(m[1].toLowerCase()) < 0) {
    showAddNodeMsg("error", "链接格式不对：仅支持 " + supported.map(x => x + "://").join("、") + " 开头的分享链接");
    if (ta && ta.focus) { try { ta.focus(); } catch (e) { } }
    return;
  }
  const okBtn = document.getElementById("addnode-ok");
  if (okBtn) { okBtn.disabled = true; okBtn.textContent = "解析中…"; }
  showAddNodeMsg("status", "正在解析分享链接并写入 nodes.json…");
  let r;
  try {
    r = await runOp("解析并添加节点", "正在解析分享链接、写入 nodes.json…", ["nodes", "objects", "kernel"],
      async function () { return await api("nodes.add", { node: { uri: raw } }); });
  } catch (e) {
    r = { ok: false, error: String(e) };
  }
  if (okBtn) { okBtn.disabled = false; okBtn.textContent = "解析并添加"; }
  if (r && r.busy) {
    showAddNodeMsg("error", "正在「" + (r.busy_with || "处理其他操作") + "」，请稍后再试");
    return;
  }
  if (!r || !r.ok) {
    showAddNodeMsg("error", "添加失败：" + ((r && r.error) || "未知原因"));
    return;
  }
  const node = r.node || {};
  const name = node.remark || r.tag || "新节点";
  showAddNodeMsg("ok", "已加入：" + name + "（tag " + (r.tag || "—") + " · 协议 " + (node.type || "—") +
    "）· 需在「配置操作」里重新生成配置并重启节点池后生效");
  if (ta) ta.value = "";
  toast("已加入节点：" + name + "（" + (r.tag || "") + "）");
  await renderNodes();
}
async function testNodes() {
  if (!needPool("全量测速")) return;
  const r = await runOp("全量测速", "正在经 clash_api 测速（8 并发，可能需要几分钟；有节点超时属正常）…",
    ["nodes", "kernel", "objects"], async function () { return await api("nodes.test", {}); });
  if (!r || r.busy) return;
  toast(r.ok ? "测速完成：可用 " + r.ok_count + " / " + r.tested + "，耗时 " + r.elapsed_s + "s"
             : "测速失败：" + (r.error || ""));
  await renderNodes();
}
async function updateSubs() {
  const r = await runOp("更新订阅", "正在联网拉取订阅并重建节点池（约 1 分钟）…", ["nodes", "kernel", "objects"],
    async function () { return await api("nodes.update", {}); });
  if (!r || r.busy) return;
  toast(r.ok ? "订阅已更新：共 " + r.total + " 条、启用 " + r.enabled + "，耗时 " + r.elapsed_s + "s"
             : "更新失败：" + (r.error || ""));
  await renderNodes();
}
async function buildOnly() {
  const r = await runOp("仅生成配置", "正在按现有 nodes.json 重建 pool.json（不启停内核）…", ["nodes", "kernel", "objects"],
    async function () { return await api("pool.build", {}); });
  if (!r || r.busy) return;
  toast(r.ok ? "已重建：outbounds " + r.outbounds + "（" + r.gen.before + " B → " + r.gen.after + " B）"
             : "重建失败：" + (r.error || ""));
  await renderNodes();
}
async function applyPool() {
  const running = poolRunningNow();
  if (COORD.active) { toast(coordBusyMsg()); return; }
  if (!confirm("这个按钮会做完整四步：\n" +
      "1) 重抓订阅；2) 重建 pool.json；3) 停掉正在运行的内核" +
      (running ? "（当前：" + ((NODES_KERNEL && NODES_KERNEL.preset) || "?") + "）" : "（当前没有内核在跑）") +
      "；4) 以节点池启动。\n\n期间会断网十几秒，并停止其它出口内核。继续？")) return;
  const r = await runOp("重建并应用到节点池", "正在重抓订阅 → 重建配置 → 停当前内核 → 起节点池…", ["nodes", "kernel", "objects"],
    async function (step) {
      step("重抓订阅并重建 pool.json…");
      return await api("pool.apply", { full: true });
    });
  if (!r || r.busy) return;
  toast(r.ok ? ("节点池已接管（" + (r.from || "未运行") + " → pool）：pid " + r.started +
    (r.stopped ? "，已停 " + r.stopped : "")) : "切换失败：" + (r.error || ""));
  await refreshState(); await renderNodes();
}

/* 视图切换：ui.js 负责切页并广播 viewchange；这里只做只读渲染与定时器的开关。
   切页永远不启动/停止内核，也不改代理对象。 */
function onViewChange(view) {
  if (view === "nodes") {
    renderNodes();
  } else {
    NODES_OPEN = false;
  }
  if (view === "logs") logAutoOn(); else logAutoOff();
}
/* 动态生成的按钮/行/节点统一走 data-* + 事件委托，不把对象 ID、节点 tag 等拼进内联 JS。 */
function delegatedAction(target) {
  let el = target;
  while (el && el !== document) {
    if (el.getAttribute && el.getAttribute("data-action")) return el;
    el = el.parentElement;
  }
  return null;
}
function handleDelegatedClick(ev) {
  const el = delegatedAction(ev && ev.target);
  if (!el || el.disabled) return;
  const act = el.getAttribute("data-action") || "";
  const id = el.getAttribute("data-id") || "";
  const tag = el.getAttribute("data-tag") || "";
  if (act === "select-kernel") return selectKernel(id);
  if (act === "toggle-object") return toggleObjectCard(id);
  if (act === "edit-object") return editObject(id);
  if (act === "delete-object") return deleteObject(id);
  if (act === "turn-off-proxy") return turnOffProxy();
  if (act === "tun-card") return tunCardFlow();
  if (act === "open-new-object") return openNewObject();
  if (act === "del-row") return delRow(el.getAttribute("data-group") || "", Number(el.getAttribute("data-index")) || 0);
  if (act === "show-step") return showStep(Number(el.getAttribute("data-index")) || 0);
  if (act === "upd-test") return updTest(el.getAttribute("data-template-id") || "",
                                         Number(el.getAttribute("data-slot")) || 0);
  if (act === "upd-prepare") return updPrepare(el.getAttribute("data-template-id") || "",
                                                Number(el.getAttribute("data-slot")) || 0,
                                                el.getAttribute("data-kernel-id") || "");
  if (act === "node-use") return useNode(tag);
  if (act === "node-del") return delNode(tag);
}
function handleDelegatedChange(ev) {
  const el = ev && ev.target;
  if (!el || !el.getAttribute || el.getAttribute("data-node-toggle") !== "1") return;
  saveNode(el.getAttribute("data-tag") || "", { enabled: !!el.checked }, el);
}
if (document.addEventListener) {
  document.addEventListener("click", handleDelegatedClick);
  document.addEventListener("change", handleDelegatedChange);
}
document.addEventListener("viewchange", function (e) { onViewChange((e.detail || {}).view); });
window.addEventListener("popstate", function () {
  const v = (location.hash || "").replace(/^#/, "") || "objects";
  onViewChange(v);
});

(async function init() {
  await loadCfg();
  await refreshState();
  await loadMatrix();
  onViewChange((location.hash || "").replace(/^#/, "") || "objects");
  setInterval(function () {
    if (document.hidden) return;      // 窗口在后台就不请求
    refreshState();
  }, 3000);
})();
