/* 用最小 DOM 桩在 Node 里跑 static/app.js，验证最终收尾的：
   - 统一操作协调（TUN/内核切换/关闭代理/节点操作互斥，对象多选队列合并）
   - applyObjects 失败与部分成功的清理/回滚
   - 服务不可达时不误报代理已关闭（状态保留 + 过期标记 + 防抖）
   - 弹窗焦点进入/恢复/Tab 循环/Escape 关闭
   - 添加节点弹窗校验与成功反馈
   这不是浏览器测试，样式与布局仍需真机验收。退出码 0 = 全部断言通过。 */
import fs from "node:fs";
import vm from "node:vm";
import path from "node:path";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname).replace(/^\/([A-Za-z]:)/, "$1"), "..");
const APP = fs.readFileSync(path.join(ROOT, "static", "app.js"), "utf8");

let doc;
const els = new Map();
function makeEl(id) {
  const attrs = {};
  const node = {
    id, tagName: "DIV", textContent: "", innerHTML: "", value: "",
    hidden: false, disabled: false, checked: false, inert: false,
    dataset: {}, style: {}, _focusables: null,
    classList: {
      _s: new Set(),
      add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      toggle(c, on) { if (on === undefined) { this._s.has(c) ? this._s.delete(c) : this._s.add(c); } else if (on) this._s.add(c); else this._s.delete(c); },
      contains(c) { return this._s.has(c); }
    },
    scrollTop: 0, scrollHeight: 0, clientHeight: 0,
    focus() { doc.activeElement = this; }, contains() { return false; },
    scrollIntoView() {},
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; },
    setAttribute(k, v) { attrs[k] = String(v); },
    removeAttribute(k) { delete attrs[k]; },
    querySelector(sel) {
      if (/^#[A-Za-z0-9_-]+$/.test(sel)) return el(sel.slice(1));
      if (sel === ".modal") return el(id + "-modal");
      return null;
    },
    querySelectorAll(sel) {
      if (this._focusables && sel.indexOf("button") >= 0) return this._focusables;
      return [];
    },
    addEventListener() {},
  };
  return node;
}
function el(id) {
  if (!els.has(id)) els.set(id, makeEl(id));
  return els.get(id);
}
doc = {
  activeElement: null,
  getElementById: (id) => el(id),
  querySelectorAll: (sel) => {
    if (sel === ".modal-backdrop.is-open") {
      return ["tun-backdrop", "obj-backdrop", "addnode-backdrop", "confirm-backdrop"]
        .map(el).filter((x) => x.classList.contains("is-open"));
    }
    return [];
  },
  addEventListener(type, fn) { (this._ls || (this._ls = {}))[type] = fn; },
  documentElement: { setAttribute() {} },
};
function pressKey(key, shiftKey) {
  const fn = (doc._ls || {}).keydown;
  if (!fn) return;
  const ev = { key, shiftKey: !!shiftKey, prevented: false, preventDefault() { this.prevented = true; } };
  fn(ev);
  return ev;
}

const ctx = {
  console,
  document: doc,
  window: { addEventListener: () => {}, getSelection: () => null, scrollTo: () => {}, innerWidth: 1440 },
  location: { hash: "", href: "http://127.0.0.1:8801/" },
  history: { pushState() {}, replaceState() {} },
  localStorage: { getItem: () => null, setItem() {} },
  setTimeout, clearTimeout, setInterval, clearInterval,
  URLSearchParams, CustomEvent, JSON, Math, Date, Number, String, Array, Object, Set, Map,
  isNaN, parseInt,
  confirm: () => true,
};
ctx.globalThis = ctx;

const calls = [];
let overrides = {};
let stateFail = false;
let stateFetchMode = null;   // null=normal, false=reject
let confirmOk = true;

function makeState() {
  return {
    service: "online", kernels_running: 1, pid: 111, port: 17890, unified_port: 17890,
    preset: "clash-meta", protocol: "mixed", config_sha256: "ab", started_at: "2026-12-14 16:00:00",
    system_proxy_modified: false, proxy_current: { enable: 0, server: "" }, proxy_original: {},
    service_bind: "127.0.0.1", service_port: 8801, kernels: [], sources: [], browser_pids: [],
    browser_running: false, probe: null, pipeline: null,
    tun: { available: true, state: "off", desired: false, warnings: [], rule_warnings: [], elevated: true },
    picks: {
      active_objects: [], kernel_running: true, selected_kernel: "clash-meta", port: 17890,
      current_kernel: "clash-meta", current_target_label: "仅内核",
      kernels: [
        { id: "clash-meta", label: "clash.meta", protocol: "mixed", running: true, usable: true,
          note: "go自带配置已就绪", config_file: "config.yaml", config_size: 10 },
        { id: "xray", label: "Xray", protocol: "http", running: false, usable: true,
          note: "go自带配置已就绪", config_file: "config.json", config_size: 10 },
      ],
      targets: [
        { id: "tun", kind: "tun", label: "TUN全局接管", running: false, tun_state: "off", exists: true,
          elevated: true, elevated_ok: true, compat: "", desc: "" },
        { id: "A", kind: "browser", label: "浏览器 A", running: false, path: "C:\\a.exe", profile: "" },
        { id: "B", kind: "browser", label: "浏览器 B", running: false, path: "C:\\b.exe", profile: "" },
      ],
    },
    proxy_diag: {
      checked_at: "2026-12-14 18:00:00",
      current: { enable: 0, server: "", autoconfig: "" },
      conclusion: "disabled", local: false, host: "", port: null, listening: null,
      can_disable: false, can_restore_repair: false, reason: "系统代理未启用", suggested_action: "",
    },
  };
}
let state = makeState();
const toastTexts = [];
let nodesDb = [{ tag: "t1", remark: "节点1", type: "vless", server: "1.2.3.4", port: 443,
                 enabled: true, source: "manual", delay_ms: null }];

async function delay(ms) { return new Promise((r) => setTimeout(r, ms)); }

const defaultHandlers = {
  "targets.set_active": async (params) => {
    const ids = (params && params.ids) || [];
    state.picks.active_objects = ids.slice();
    state.picks.current_target_label = ids.length ? ids.join(" · ") : "仅内核";
    return { ok: true, applied: true, status: ids.length ? "applied" : "off",
             active_objects: ids, kernel_running: true, warning: "" };
  },
  "kernel.start": async () => {
    state.picks.kernel_running = true; state.kernels_running = 1; state.pid = 222;
    return { ok: true, pid: 222 };
  },
  "kernel.stop": async () => {
    state.picks.kernel_running = false; state.kernels_running = 0; state.pid = null;
    state.picks.active_objects = [];
    return { ok: true };
  },
  "kernel.apply": async (params) => ({ ok: true, from: "clash-meta", to: params.preset, stopped: 111, started: 222 }),
  "pool.apply": async () => ({ ok: true, from: "clash-meta", to: "pool", stopped: 111, started: 222 }),
  "tun.enable": async (params) => {
    state.tun.state = params.on ? "running" : "off";
    const t = state.picks.targets.find((x) => x.id === "tun");
    if (t) t.running = !!params.on;
    return { ok: true, state: state.tun.state };
  },
  "tun.preflight": async () => ({ ok: true, checks: [], failed: [], warnings: [] }),
  "nodes.update": async () => ({ ok: true, total: 1, enabled: 1, elapsed_s: 0.1 }),
  "nodes.patch": async (params) => {
    const n = nodesDb.find((x) => x.tag === params.tag);
    if (n && params.patch && "enabled" in params.patch) n.enabled = !!params.patch.enabled;
    return { ok: true, tag: params.tag, node: n || { tag: params.tag } };
  },
  "nodes.delete": async (params) => { nodesDb = nodesDb.filter((x) => x.tag !== params.tag); return { ok: true, tag: params.tag, left: nodesDb.length }; },
  "pool.build": async () => ({ ok: true, outbounds: 1, gen: { before: 10, after: 10 } }),
  "nodes.add": async (params) => ({ ok: true, tag: "man-001", node: { remark: "新节点", type: "vless" } }),
  "proxy.disable_dead": async () => ({ ok: true, disabled: true, server: "127.0.0.1:8080" }),
  "proxy.restore_repair": async () => ({ ok: true, restored: true }),
};

ctx.fetch = async (url, opts) => {
  const body = opts && opts.body ? JSON.parse(opts.body) : null;
  const action = body && body.action;
  if (url === "/api/state") {
    calls.push({ url, action: "state" });
    if (stateFetchMode === false || stateFail) throw new Error("Failed to fetch");
    return { json: async () => ({ ok: true, state: JSON.parse(JSON.stringify(state)) }) };
  }
  if (url === "/api/config") return { json: async () => ({ ok: true, config: { kernels: [], sources: [], templates: [], proxy: {}, service: {}, snapshots: {} } }) };
  if (url === "/api/matrix") return { json: async () => ({ kernels: [] }) };
  if (url === "/api/nodes") {
    return { json: async () => ({ ok: true, meta: {}, gen: {}, clash_api: "127.0.0.1:9090",
      current: "", mode: null, kernel: { running: state.picks.kernel_running, preset: "clash-meta", pid: 111, pool: false },
      nodes: JSON.parse(JSON.stringify(nodesDb)) }) };
  }
  if (url === "/api/tun") return { json: async () => ({ tun: state.tun }) };
  if (url === "/api/logs") return { json: async () => ({ lines: [] }) };
  if (action) {
    calls.push({ action, params: body.params || {} });
    if (overrides[action]) return { json: async () => await overrides[action](body.params || {}) };
    const h = defaultHandlers[action];
    if (h) return { json: async () => await h(body.params || {}) };
    return { json: async () => ({ ok: false, error: "stub:" + action }) };
  }
  return { json: async () => ({ ok: false, error: "stub:" + url }) };
};

// confirm 需要在不同用例里可切换
ctx.confirm = () => confirmOk;

const source = APP + `
;globalThis.__h = {
  toggleObjectCard, turnOffProxy, queueObjects, pumpObjects,
  selectKernel, tunEnable, tunCardFlow, updateSubs, saveNode, delNode,
  buildOnly, applyPool, addNodeForm, submitAddNode, closeAddNodeModal,
  openNewObject, closeObjModal, refreshState, renderNodes, renderObjects,
  disableDeadProxy, restoreRepairedProxy, confirmModalOk, closeConfirmModal,
  showObjModal,
  PICKS: () => PICKS,
  LAST_STATE: () => LAST_STATE,
  SVC: () => ({ stale: SVC_STALE, fail: FAIL_COUNT, online: SVC_ONLINE, last: LAST_STATE }),
  OBJ: () => ({ want: OBJ_WANT, last: OBJ_LAST, inflight: OBJ_INFLIGHT }),
  COORD: () => coordInfo(),
  isLocked: (s) => lockHas(s),
  toastTexts: globalThis.__toasts,
  __reset: function () {
    OBJ_WANT = null; OBJ_LAST = null; OBJ_INFLIGHT = false;
    COORD.active = null; OP_BUSY = 0;
    Object.keys(LOCKS).forEach(function (k) { delete LOCKS[k]; });
    FAIL_COUNT = 0; STALE_SINCE = 0; SVC_STALE = false; STALE_TOASTED = false;
    SVC_ONLINE = false; LAST_STATE = null; LAST_OK_AT = "";
    opHide();
    hideModal("tun-backdrop"); hideModal("obj-backdrop");
    hideModal("addnode-backdrop"); hideModal("confirm-backdrop");
    if (document.activeElement !== null) document.activeElement = null;
  }
};
`;
const contexts = { ...ctx };
vm.createContext(contexts);
Object.assign(contexts, ctx);
contexts.globalThis = contexts;
const patched = source.replace('t.textContent = msg; t.style.display = "block";',
  't.textContent = msg; t.style.display = "block"; try { globalThis.__toasts.push(msg); } catch (e) {}');
contexts.__toasts = toastTexts;
vm.runInContext(patched, contexts, { filename: "app.js" });
await delay(30);

const h = contexts.__h;
const failures = [];
function ok(cond, msg) { if (!cond) failures.push(msg); }
function callsOf(action) { return calls.filter((c) => c.action === action); }
function reset() {
  calls.length = 0;
  overrides = {};
  stateFail = false;
  stateFetchMode = null;
  confirmOk = true;
  state = makeState();
  nodesDb = [{ tag: "t1", remark: "节点1", type: "vless", server: "1.2.3.4", port: 443,
               enabled: true, source: "manual", delay_ms: null }];
  toastTexts.length = 0;
  h.__reset();
}
async function settle(ms = 250, until = () => true) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    if (until()) return true;
    await delay(5);
  }
  return until();
}
function lastToast() { return toastTexts.length ? toastTexts[toastTexts.length - 1] : ""; }

// ---------- 1. TUN 启动过程中点击浏览器对象：被协调器拒绝，不并发改对象 ----------
reset();
overrides["tun.enable"] = async (p) => {
  await delay(80);
  state.tun.state = p.on ? "running" : "off";
  return { ok: true, state: state.tun.state };
};
{
  const p = h.tunEnable(true);
  await delay(10);
  ok(h.COORD() && h.COORD().name.indexOf("TUN") >= 0, "TUN 启动应占用协调器");
  h.toggleObjectCard("A");
  ok(callsOf("targets.set_active").length === 0, "TUN 启动中不得并发提交对象变更");
  ok(h.OBJ().want === null, "被拒绝的卡片点击不能留下 OBJ_WANT");
  ok(lastToast().indexOf("正在") >= 0, "被拒绝时要明确提示正在执行的 TUN 操作，实际：" + lastToast());
  await p;
  ok(h.COORD() === null, "TUN 操作结束应释放占用");
  ok(!h.isLocked("objects") && !h.isLocked("tun"), "操作结束应释放所有锁");
  ok(el("op-bar").hidden === true, "操作结束应隐藏进度条");
  // 完成后立即执行下一项操作
  h.toggleObjectCard("A");
  await settle(300, () => state.picks.active_objects.indexOf("A") >= 0 && !h.OBJ().inflight && !h.COORD());
  ok(state.picks.active_objects.indexOf("A") >= 0, "TUN 操作完成后应立即能选择浏览器对象");
}

// ---------- 2. TUN 关闭过程中点击关闭代理：被拒绝且不并发 ----------
reset();
state.tun.state = "running";
state.picks.targets.find((x) => x.id === "tun").running = true;
overrides["tun.enable"] = async (p) => { await delay(80); state.tun.state = p.on ? "running" : "off"; return { ok: true }; };
{
  const p = h.tunEnable(false);
  await delay(10);
  h.turnOffProxy();
  ok(callsOf("kernel.stop").length === 0, "TUN 关闭中点击关闭代理不得并发发 kernel.stop");
  ok(lastToast().indexOf("正在") >= 0, "关闭代理被拒要提示正在执行的 TUN 操作");
  await p;
  ok(h.COORD() === null, "TUN 关闭结束释放占用");
}

// ---------- 3. 内核切换过程中点击浏览器对象 ----------
reset();
overrides["kernel.apply"] = async (p) => { await delay(80); return { ok: true, from: "clash-meta", to: p.preset, stopped: 111, started: 222 }; };
{
  const p = h.selectKernel("xray");
  await delay(10);
  ok(h.COORD() && h.COORD().name.indexOf("切换出口内核") >= 0, "内核切换应占用协调器");
  h.toggleObjectCard("A");
  ok(callsOf("targets.set_active").length === 0, "内核切换中不得并发改对象");
  ok(lastToast().indexOf("正在") >= 0, "需要提示正在切换内核");
  await p;
  ok(h.COORD() === null, "切换结束释放占用");
  ok(el("op-bar").hidden === true, "切换结束进度条应隐藏");
}

// ---------- 4. 关闭代理过程中快速点击另一个对象：排队合并，关闭后应用 B ----------
reset();
state.picks.active_objects = ["A"];
state.picks.targets.find((x) => x.id === "A").running = true;
await h.refreshState();
overrides["kernel.stop"] = async () => {
  await delay(70);
  state.picks.kernel_running = false; state.kernels_running = 0; state.pid = null;
  return { ok: true };
};
{
  h.turnOffProxy();
  await delay(15);
  ok(h.COORD() && h.COORD().owner === "objects-queue", "关闭代理应由对象队列占用");
  h.toggleObjectCard("B");     // 关闭仍在进行：仍允许点，合并到最新意图
  await settle(500, () => state.picks.active_objects.indexOf("B") >= 0 && !h.OBJ().inflight && !h.COORD());
  ok(state.picks.active_objects.indexOf("B") >= 0, "关闭完成后应继续应用期间点击的 B，实际：" + JSON.stringify(state.picks.active_objects));
  const acts = callsOf("targets.set_active").map((c) => c.params.ids);
  ok(JSON.stringify(acts[0]) === "[]" && JSON.stringify(acts[acts.length - 1]) === '["B"]',
     "应先清空再应用 B，实际顺序：" + JSON.stringify(acts));
  ok(el("op-bar").hidden === true && h.COORD() === null, "连续操作后进度条与占用都应清空");
}

// ---------- 5. 节点订阅更新过程中修改启用状态：被阻断，不写 nodes.json ----------
reset();
await h.refreshState();
overrides["nodes.update"] = async () => { await delay(80); return { ok: true, total: 1, enabled: 1, elapsed_s: 0.1 }; };
{
  const p = h.updateSubs();
  await delay(10);
  await h.saveNode("t1", { enabled: false });
  ok(callsOf("nodes.patch").length === 0, "订阅更新中不得并发写节点启用状态");
  ok(lastToast().indexOf("正在") >= 0, "节点保存被拒应提示正在更新订阅");
  await p;
  ok(h.COORD() === null && el("op-bar").hidden === true, "订阅更新结束释放锁");
  await h.saveNode("t1", { enabled: false });
  ok(callsOf("nodes.patch").length === 1, "操作完成后应立即能保存节点状态");
}

// ---------- 6. 节点池重建过程中删除节点：被阻断 ----------
reset();
await h.refreshState();
overrides["pool.build"] = async () => { await delay(80); return { ok: true, outbounds: 1, gen: { before: 10, after: 10 } }; };
{
  const p = h.buildOnly();
  await delay(10);
  await h.delNode("t1");
  ok(callsOf("nodes.delete").length === 0, "重建配置中不得并发删除节点");
  ok(lastToast().indexOf("正在") >= 0, "删除被拒应提示正在执行的操作");
  await p;
  await h.delNode("t1");
  ok(callsOf("nodes.delete").length === 1, "重建结束后应能删除节点");
}

// ---------- 7. applyObjects：没有可用内核，进度条/按钮/意图全部恢复 ----------
reset();
state.picks.kernel_running = false;
state.picks.selected_kernel = "";
state.picks.kernels = [];
await h.refreshState();
{
  h.toggleObjectCard("A");
  await settle(300, () => !h.OBJ().inflight && !h.COORD());
  ok(callsOf("kernel.start").length === 0, "没有可用内核不应发 kernel.start");
  ok(callsOf("targets.set_active").length === 0, "没有可用内核不应发 targets.set_active");
  ok(toastTexts.some((t) => t.indexOf("没有可用内核") >= 0 && t.indexOf("回滚") >= 0), "要提示没有可用内核并回滚");
  ok(h.OBJ().want === null && h.OBJ().last === null && h.OBJ().inflight === false, "失败后不得残留 OBJ_WANT/OBJ_LAST/OBJ_INFLIGHT");
  ok(h.COORD() === null && !h.isLocked("objects") && !h.isLocked("kernel"), "失败后所有锁应释放");
  ok(el("op-bar").hidden === true, "失败后进度条必须隐藏");
}

// ---------- 8. applyObjects：内核启动失败 ----------
reset();
state.picks.kernel_running = false;
await h.refreshState();
overrides["kernel.start"] = async () => ({ ok: false, error: "boom" });
{
  h.toggleObjectCard("A");
  await settle(300, () => !h.OBJ().inflight && !h.COORD());
  ok(callsOf("targets.set_active").length === 0, "内核启动失败不应继续写对象选择");
  ok(toastTexts.some((t) => t.indexOf("内核启动失败") >= 0 && t.indexOf("回滚") >= 0), "要明确提示内核启动失败并回滚");
  ok(el("op-bar").hidden === true && h.COORD() === null && h.OBJ().want === null, "内核启动失败后应恢复进度条与锁");
}

// ---------- 9. 服务端返回部分成功：不能显示「已生效」 ----------
reset();
overrides["targets.set_active"] = async (p) => {
  state.picks.active_objects = p.ids.slice();
  return { ok: true, applied: false, status: "partial", active_objects: p.ids.slice(),
           status_text: "已记住选择，但代理尚未完全生效：未启动的浏览器对象：浏览器 A" };
};
{
  h.toggleObjectCard("A");
  await settle(300, () => !h.OBJ().inflight && !h.COORD());
  const t = toastTexts.join(" | ");
  ok(t.indexOf("已记住选择") >= 0, "部分成功要显示「已记住选择」");
  ok(toastTexts.every((x) => x.indexOf("已生效") < 0), "部分成功不得显示「已生效」，实际：" + JSON.stringify(toastTexts));
  ok(h.PICKS().active_objects.indexOf("A") >= 0, "部分成功时界面以服务端选择为准");
  ok(el("op-bar").hidden === true && h.COORD() === null, "部分成功后进度条与锁清空");
}

// ---------- 10. 应用过程中用户又产生新选择：合并为最新意图 ----------
reset();
await h.refreshState();
overrides["targets.set_active"] = async (p) => {
  await delay(60);
  state.picks.active_objects = p.ids.slice();
  return { ok: true, applied: true, status: "applied", active_objects: p.ids.slice() };
};
{
  h.toggleObjectCard("A");
  await delay(15);
  h.toggleObjectCard("B");
  await settle(500, () => state.picks.active_objects.length === 2 && !h.OBJ().inflight && !h.COORD());
  ok(JSON.stringify(state.picks.active_objects.slice().sort()) === '["A","B"]',
     "在飞期间的新选择应合并为 [A,B]，实际 " + JSON.stringify(state.picks.active_objects));
  ok(callsOf("targets.set_active").length === 2, "应串行提交两次（[A] 后 [A,B]）");
  ok(h.OBJ().want === null && h.OBJ().last === null, "落库后不残留本地意图");
}

// ---------- 11. 应用失败时用户又产生新选择：回滚并清空过期意图 ----------
reset();
await h.refreshState();
let failCall = 0;
overrides["targets.set_active"] = async (p) => {
  await delay(50);
  failCall++;
  if (failCall === 1) return { ok: false, error: "模拟应用失败" };
  state.picks.active_objects = p.ids.slice();
  return { ok: true, applied: true, status: "applied", active_objects: p.ids.slice() };
};
{
  h.toggleObjectCard("A");
  await delay(10);
  h.toggleObjectCard("B");
  await settle(400, () => !h.OBJ().inflight && !h.COORD());
  ok(callsOf("targets.set_active").length === 1, "失败后不应继续提交过期意图");
  ok(h.OBJ().want === null && h.OBJ().last === null, "失败后 OBJ_WANT/OBJ_LAST 必须清空");
  ok(toastTexts.some((t) => t.indexOf("回滚") >= 0), "失败要提示已回滚");
  ok(state.picks.active_objects.length === 0, "失败后服务端选择保持原样");
  ok(el("op-bar").hidden === true && h.COORD() === null, "失败后进度条与锁全部释放");
}

// ---------- 12. 服务不可达：保留最后状态、防抖、不误报代理已关闭 ----------
reset();
state.picks.active_objects = ["A"];
state.picks.targets.find((x) => x.id === "A").running = true;
state.tun.state = "running";
await h.refreshState();
ok(h.PICKS().active_objects.indexOf("A") >= 0, "初始成功状态应包含 A");
stateFetchMode = false;
toastTexts.length = 0;
await h.refreshState();     // 单次失败：防抖，不标记过期、不弹错
ok(h.SVC().stale === false, "单次失败不应立即标记过期");
ok(h.PICKS().active_objects.indexOf("A") >= 0, "单次失败不得清空活动对象");
ok(toastTexts.length === 0, "单次网络抖动不应弹错");
await h.refreshState();     // 第二次失败：标记状态暂时不可用
ok(h.SVC().stale === true, "连续失败应标记状态过期");
ok(h.PICKS().active_objects.indexOf("A") >= 0, "过期状态必须保留最后一次成功读取的 PICKS");
ok(h.PICKS().kernel_running === true, "不得因请求失败把内核标成关闭");
ok(h.LAST_STATE() && h.LAST_STATE().picks.active_objects.indexOf("A") >= 0, "LAST_STATE 应保留");
ok(el("svc").textContent.indexOf("状态暂时不可用") >= 0, "顶栏要显示状态暂时不可用");
ok(el("status-stale").hidden === false && el("status-stale").textContent.indexOf("不代表已关闭") >= 0,
   "过期横幅要明确说明不代表已关闭");
ok(el("objects-note").textContent.indexOf("状态暂时不可用") >= 0, "对象区说明要标记过期");
const staleToasts = toastTexts.length;
for (let i = 0; i < 4; i++) await h.refreshState();
ok(toastTexts.length === staleToasts, "连续失败不应每次都弹错误提示");
ok(h.PICKS().active_objects.indexOf("A") >= 0 && !/代理已关闭|系统代理已还原/.test(el("svc").textContent),
   "持续不可达也不得声称代理已关闭或系统代理已还原");
// 服务恢复
stateFetchMode = null;
state.picks.active_objects = ["B"];
await h.refreshState();
ok(h.SVC().stale === false && h.SVC().fail === 0, "恢复后应清除过期标记与失败计数");
ok(h.PICKS().active_objects.indexOf("B") >= 0, "恢复后应读取到最新真实状态 B");
ok(el("status-stale").hidden === true, "恢复后应隐藏过期横幅");
ok(toastTexts.some((t) => t.indexOf("已重新连接") >= 0), "恢复后应提示已重新连接");

// ---------- 13. 系统代理诊断：人工确认后才发请求、可恢复 ----------
reset();
state.proxy_diag = {
  checked_at: "2026-12-14 18:00:00",
  current: { enable: 1, server: "127.0.0.1:8080", autoconfig: "",
             has_enable: true, has_server: true, has_autoconfig: false },
  snapshot: { enable: 1, server: "127.0.0.1:8080", autoconfig: "",
              has_enable: true, has_server: true, has_autoconfig: false },
  conclusion: "unreachable", local: true, host: "127.0.0.1", port: 8080,
  listening: false, can_disable: true, can_restore_repair: true,
  reason: "本机代理 127.0.0.1:8080 端口当前没有监听", suggested_action: "可点关闭失效本地代理",
  repair: null,
};
await h.refreshState();
ok(el("proxy-fix-btn").style.display === "", "诊断确认无监听后应显示关闭按钮");
ok(el("proxy-restore-btn").style.display === "", "有可恢复记录时应显示恢复按钮");
ok(el("proxy-diag").innerHTML.indexOf("127.0.0.1:8080") >= 0, "诊断区应显示当前代理地址与端口");
h.disableDeadProxy();
ok(callsOf("proxy.disable_dead").length === 0, "点击关闭只应打开确认弹窗，不能直接改注册表");
ok(el("confirm-backdrop").classList.contains("is-open"), "应打开人工确认弹窗");
ok(el("confirm-lead").textContent.indexOf("ProxyServer") >= 0, "确认弹窗要说明保留并记录原值");
h.confirmModalOk();
await settle(250, () => callsOf("proxy.disable_dead").length === 1 && !h.COORD());
const dd = callsOf("proxy.disable_dead");
ok(dd.length === 1 && dd[0].params.confirm === true, "确认后才发 proxy.disable_dead 且带 confirm=true");
const snapSent = dd[0].params.snapshot || {};
ok(snapSent.server === "127.0.0.1:8080" && snapSent.enable === 1 && snapSent.has_server === true,
  "确认请求必须带上弹窗展示的代理快照（含存在性），供后端核对期间是否被改写");
ok(el("confirm-detail").textContent.indexOf("ProxyServer") >= 0, "确认弹窗要列出快照字段");
// 弹窗打开后后端状态又变了：确认时仍提交「用户看到的那一份」，由后端拒绝
state.proxy_diag = {
  checked_at: "2026-12-14 18:10:00",
  current: { enable: 1, server: "127.0.0.1:9099", autoconfig: "",
             has_enable: true, has_server: true, has_autoconfig: false },
  snapshot: { enable: 1, server: "127.0.0.1:9099", autoconfig: "",
              has_enable: true, has_server: true, has_autoconfig: false },
  conclusion: "unreachable", local: true, host: "127.0.0.1", port: 9099,
  listening: false, can_disable: true, can_restore_repair: true,
  reason: "本机代理 127.0.0.1:9099 端口当前没有监听", suggested_action: "可点关闭失效本地代理",
  repair: null,
};
await h.refreshState();
h.disableDeadProxy();
state.proxy_diag = {
  checked_at: "2026-12-14 18:11:00",
  current: { enable: 1, server: "127.0.0.1:8080", autoconfig: "",
             has_enable: true, has_server: true, has_autoconfig: false },
  snapshot: { enable: 1, server: "127.0.0.1:8080", autoconfig: "",
              has_enable: true, has_server: true, has_autoconfig: false },
  conclusion: "unreachable", local: true, host: "127.0.0.1", port: 8080,
  listening: false, can_disable: true, can_restore_repair: true,
  reason: "本机代理 127.0.0.1:8080 端口当前没有监听", suggested_action: "可点关闭失效本地代理",
  repair: null,
};
h.confirmModalOk();
await settle(250, () => callsOf("proxy.disable_dead").length === 2 && !h.COORD());
const dd2 = callsOf("proxy.disable_dead");
ok(dd2.length === 2 && dd2[1].params.snapshot && dd2[1].params.snapshot.server === "127.0.0.1:9099",
  "确认时提交的是弹窗打开那一刻的快照，不是刷新后的新状态（后端据此拒绝）");
ok(el("confirm-backdrop").classList.contains("is-open") === false, "确认后弹窗关闭");
h.restoreRepairedProxy();
ok(callsOf("proxy.restore_repair").length === 0, "恢复也要先确认");
h.confirmModalOk();
await settle(250, () => callsOf("proxy.restore_repair").length === 1 && !h.COORD());
ok(callsOf("proxy.restore_repair").length === 1, "确认后调用 proxy.restore_repair");

// ---------- 14. 添加节点弹窗：校验、解析状态、成功反馈、取消不发请求 ----------
reset();
await h.refreshState();
{
  h.addNodeForm();
  ok(el("addnode-backdrop").classList.contains("is-open"), "添加节点应打开弹窗而不是原生 prompt");
  ok(doc.activeElement === el("addnode-uri"), "打开弹窗应把焦点移入多行文本框");
  await h.submitAddNode();
  ok(callsOf("nodes.add").length === 0, "空输入不得发请求");
  ok(el("addnode-error").hidden === false && el("addnode-error").textContent.indexOf("不能为空") >= 0, "空输入要就地提示");
  el("addnode-uri").value = "http://not-a-node";
  await h.submitAddNode();
  ok(callsOf("nodes.add").length === 0, "不支持的协议不得发请求");
  ok(el("addnode-error").textContent.indexOf("仅支持") >= 0, "格式错误要就地提示支持的协议");
  el("addnode-uri").value = "vless://abc";
  overrides["nodes.add"] = async () => { await delay(40); return { ok: true, tag: "man-001", node: { remark: "新节点", type: "vless" } }; };
  const p = h.submitAddNode();
  await delay(10);
  ok(el("addnode-status").textContent.indexOf("正在解析") >= 0, "解析期间要显示操作状态");
  ok(el("addnode-ok").textContent.indexOf("解析中") >= 0, "解析期间按钮显示进行中");
  await p;
  ok(callsOf("nodes.add").length === 1, "合法链接只发一次请求");
  ok(el("addnode-status").textContent.indexOf("已加入") >= 0 &&
     el("addnode-status").textContent.indexOf("新节点") >= 0 &&
     el("addnode-status").textContent.indexOf("man-001") >= 0,
     "成功后要显示节点名称与结果，实际：" + el("addnode-status").textContent);
  ok(el("addnode-ok").disabled === false && el("addnode-uri").value === "", "成功后按钮与输入框恢复");
  h.closeAddNodeModal();
  ok(!el("addnode-backdrop").classList.contains("is-open"), "取消/关闭应关闭弹窗");
  calls.length = 0;
  h.addNodeForm();
  h.closeAddNodeModal();
  ok(callsOf("nodes.add").length === 0, "取消不得发请求");
}

// ---------- 15. 弹窗焦点与键盘：进入/恢复/Tab 循环/Escape ----------
reset();
await h.refreshState();
{
  const trigger = el("trigger-btn");
  doc.activeElement = trigger;
  h.showObjModal();
  ok(el("obj-backdrop").classList.contains("is-open"), "代理对象弹窗应打开");
  ok(doc.activeElement === el("obj-name"), "打开弹窗应把焦点移入第一个可填字段");
  ok(el("app-shell").inert === true, "弹窗打开时背景主壳应 inert，防止键盘误操作");
  const bd = el("obj-backdrop");
  const f1 = el("f1"), f2 = el("f2");
  bd._focusables = [f1, f2];
  doc.activeElement = f2;
  const ev1 = pressKey("Tab", false);
  ok(ev1 && ev1.prevented && doc.activeElement === f1, "Tab 在最后一个可聚焦元素时应回到第一个（焦点锁在弹窗内）");
  doc.activeElement = f1;
  const ev2 = pressKey("Tab", true);
  ok(ev2 && ev2.prevented && doc.activeElement === f2, "Shift+Tab 在第一个可聚焦元素时应回到最后一个");
  pressKey("Escape");
  ok(!el("obj-backdrop").classList.contains("is-open"), "Escape 应关闭可取消弹窗");
  ok(doc.activeElement === trigger, "关闭后应把焦点还给原来的触发按钮");
  ok(el("app-shell").inert === false, "弹窗关闭后应恢复背景交互");
}

// ---------- 16. 卡片渲染：aria-pressed、data-lock、动态控件可被锁 ----------
reset();
state.picks.active_objects = ["A"];
await h.refreshState();
{
  const html = el("objects-grid").innerHTML;
  ok(html.indexOf('aria-pressed="true"') >= 0 && html.indexOf('aria-pressed="false"') >= 0,
     "选择卡片要带 aria-pressed 选中状态");
  ok(html.indexOf('data-lock="objects"') >= 0, "动态生成的卡片按钮必须带 data-lock");
  ok(html.indexOf('data-lock-merge="1"') >= 0, "对象卡片要允许对象队列执行期间合并点击");
  ok(html.indexOf('data-lock="tun objects"') >= 0, "TUN 卡片应带 tun 作用域锁");
  ok(html.indexOf("data-focus-key=") >= 0, "动态卡片要带 focus-key，轮询重建时能还原焦点");
}

// ---------- 只允许在结尾汇总失败 ----------
if (failures.length) {
  console.error("FAIL\n - " + failures.join("\n - "));
  process.exit(1);
}
console.log("PASS: 协调互斥 / 队列合并 / 失败清理 / 部分成功 / 断连保留状态 / 代理修复确认 / 添加节点 / 弹窗焦点 都符合预期");
process.exit(0);
