/* 用最小 DOM 桩在 Node 里跑 app.js，验证「快速连点两张卡片」的串行提交。
   这不是浏览器测试，只针对选卡并发逻辑；样式与布局仍需真机验收。
   退出码 0 = 全部断言通过。 */
import fs from "node:fs";
import vm from "node:vm";
import path from "node:path";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname).replace(/^\/([A-Za-z]:)/, "$1"), "..");
const APP = fs.readFileSync(path.join(ROOT, "static", "app.js"), "utf8");

function makeEl(id) {
  const el = {
    id, tagName: "DIV", textContent: "", innerHTML: "", value: "",
    hidden: false, disabled: false, checked: false,
    dataset: {}, style: {},
    classList: {
      _s: new Set(),
      add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      toggle(c, on) { if (on === undefined) { this._s.has(c) ? this._s.delete(c) : this._s.add(c); } else if (on) this._s.add(c); else this._s.delete(c); },
      contains(c) { return this._s.has(c); }
    },
    scrollTop: 0, scrollHeight: 0, clientHeight: 0,
    focus() {}, contains() { return false; }, scrollIntoView() {},
    querySelector() { return null; }, querySelectorAll() { return []; },
    addEventListener() {}, removeAttribute() {}, setAttribute() {},
  };
  return el;
}

const els = new Map();
function el(id) {
  if (!els.has(id)) els.set(id, makeEl(id));
  return els.get(id);
}

const ctx = {
  console,
  document: {
    getElementById: (id) => el(id),   // 任何 id 都给一个惰性桩，缺了它就是页面本身的问题
    querySelectorAll: () => [],
    addEventListener: () => {},
    documentElement: { setAttribute() {} },
  },
  window: {
    addEventListener: () => {}, getSelection: () => null,
    scrollTo: () => {}, innerWidth: 1440,
  },
  location: { hash: "", href: "http://127.0.0.1:8801/" },
  history: { pushState() {}, replaceState() {} },
  localStorage: { getItem: () => null, setItem() {} },
  setTimeout, clearTimeout, setInterval, clearInterval,
  URLSearchParams, CustomEvent, JSON, Math, Date, Number, String, Array, Object, Set, Map,
  isNaN, parseInt,
};
ctx.globalThis = ctx;

const calls = [];
let failNextSetActive = null;
let stateVersion = 0;
const state = {
  service: "online", kernels_running: 1, pid: 111, port: 17890, unified_port: 17890,
  preset: "clash-meta", protocol: "mixed", config_sha256: "ab", started_at: "2026-12-14 16:00:00",
  system_proxy_modified: false, proxy_current: { enable: 0, server: "" }, proxy_original: {},
  service_bind: "127.0.0.1", service_port: 8801, kernels: [], sources: [], browser_pids: [],
  browser_running: false, probe: null, pipeline: null,
  tun: { available: true, state: "off", desired: false, warnings: [], rule_warnings: [], elevated: true },
  picks: {
    active_objects: [], kernel_running: true, selected_kernel: "clash-meta", port: 17890,
    current_kernel: "clash-meta", current_target_label: "仅内核",
    kernels: [{ id: "clash-meta", label: "clash.meta", protocol: "mixed", running: true, usable: true,
                note: "go自带配置已就绪", config_file: "config.yaml", config_size: 10 }],
    targets: [
      { id: "tun", kind: "tun", label: "TUN全局接管", running: false, tun_state: "off", exists: true,
        elevated: true, elevated_ok: true, compat: "", desc: "" },
      { id: "A", kind: "browser", label: "浏览器 A", running: false, path: "C:\\a.exe", profile: "" },
      { id: "B", kind: "browser", label: "浏览器 B", running: false, path: "C:\\b.exe", profile: "" },
    ],
  },
};

async function delay(ms) { return new Promise((r) => setTimeout(r, ms)); }

ctx.fetch = async (url, opts) => {
  const body = opts && opts.body ? JSON.parse(opts.body) : null;
  const action = body && body.action;
  calls.push(action || url);
  if (url === "/api/config") return { json: async () => ({ ok: true, config: { kernels: [], sources: [], templates: [], proxy: {}, service: {}, snapshots: {} } }) };
  if (url === "/api/state") {
    stateVersion++;
    return { json: async () => ({ ok: true, state: JSON.parse(JSON.stringify(state)) }) };
  }
  if (url === "/api/matrix") return { json: async () => ({ kernels: [] }) };
  if (action === "targets.set_active") {
    const ids = (body.params && body.params.ids) || [];
    await delay(15);
    if (failNextSetActive) {
      failNextSetActive = null;
      return { json: async () => ({ ok: false, error: "模拟失败" }) };
    }
    state.picks.active_objects = ids.slice();
    state.picks.current_target_label = ids.length ? ids.join(" · ") : "仅内核";
    return { json: async () => ({ ok: true, active_objects: ids }) };
  }
  if (action === "kernel.start") return { json: async () => ({ ok: true, pid: 222 }) };
  if (action === "kernel.stop") { state.picks.active_objects = []; return { json: async () => ({ ok: true }) }; }
  if (action === "tun.preflight") return { json: async () => ({ ok: true, checks: [], failed: [], warnings: [] }) };
  if (url === "/api/tun") return { json: async () => ({ tun: state.tun }) };
  if (url === "/api/logs") return { json: async () => ({ lines: [] }) };
  return { json: async () => ({ ok: false, error: "stub:" + (url || action) }) };
};

const source = APP + "\n;globalThis.__h = { toggleObjectCard, turnOffProxy, PICKS: () => PICKS, OBJ: () => ({ want: OBJ_WANT, inflight: OBJ_INFLIGHT }), renderObjects, toastTexts };";
const contexts = { ...ctx };
vm.createContext(contexts);
// 让脚本里的全局引用（setTimeout 等）能拿到桩
Object.assign(contexts, ctx);
contexts.globalThis = contexts;

const toastTexts = [];
contexts.toastTexts = toastTexts;

// 包一层 span capture：把 toast 写进数组
const patched = source.replace('t.textContent = msg; t.style.display = "block";',
  't.textContent = msg; t.style.display = "block"; try { globalThis.__toasts.push(msg); } catch (e) {}');
contexts.__toasts = toastTexts;

vm.runInContext(patched, contexts, { filename: "app.js" });
await delay(30);

const h = contexts.__h;
const failures = [];
function ok(cond, msg) { if (!cond) failures.push(msg); }

async function settle(ms = 120, until = () => false) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    if (until()) return true;
    await delay(5);
  }
  return until();
}

// 1) 快速连点 A、B：最终必须两个都在
calls.length = 0;
h.toggleObjectCard("A");
h.toggleObjectCard("B");
await settle(300, () => state.picks.active_objects.length === 2 && !h.OBJ().inflight);
ok(JSON.stringify(state.picks.active_objects.slice().sort()) === JSON.stringify(["A", "B"]),
   "连点 A、B 后服务端状态应为 [A,B]，实际 " + JSON.stringify(state.picks.active_objects));
const setActiveCalls = calls.filter((c) => c === "targets.set_active").length;
ok(setActiveCalls >= 2, "两次点击应产生串行请求（>=2 次），实际 " + setActiveCalls);
ok(calls.indexOf("kernel.start") < 0, "内核已在跑，不应再启动内核");

// 2) 快速连点取消两个：最终必须回到空
calls.length = 0;
h.toggleObjectCard("A");
h.toggleObjectCard("B");
await settle(400, () => state.picks.active_objects.length === 0 && !h.OBJ().inflight);
ok(state.picks.active_objects.length === 0,
   "连点取消后应为空，实际 " + JSON.stringify(state.picks.active_objects));

// 3) 失败回滚：拒绝后 UI 以服务端为准
state.picks.active_objects = ["A"];
failNextSetActive = true;
h.toggleObjectCard("B");
await settle(400, () => !h.OBJ().inflight && h.OBJ().want === null);
ok(JSON.stringify(state.picks.active_objects.slice().sort()) === JSON.stringify(["A"]),
   "失败后服务端应仍是 [A]，实际 " + JSON.stringify(state.picks.active_objects));
ok(h.PICKS().active_objects.length === 1, "失败后界面应以服务端状态([A])为准");
ok(toastTexts.some((t) => t.indexOf("回滚") >= 0), "失败要提示回滚，toasts=" + JSON.stringify(toastTexts.slice(-3)));

if (failures.length) {
  console.error("FAIL\n - " + failures.join("\n - "));
  process.exit(1);
}
console.log("PASS: 快速连选 / 快速连取消 / 失败回滚 三条都符合预期");
process.exit(0);
