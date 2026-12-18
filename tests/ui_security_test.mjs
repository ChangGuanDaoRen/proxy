/* 前端动态内容安全回归：恶意对象 ID / 节点信息不得拼进内联 JS 或破 HTML 属性。
   用最小 DOM 桩在 Node 里跑 static/app.js，不依赖浏览器。 */
import fs from "node:fs";
import vm from "node:vm";
import path from "node:path";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname).replace(/^\/([A-Za-z]:)/, "$1"), "..");
const APP = fs.readFileSync(path.join(ROOT, "static", "app.js"), "utf8");

function makeEl(id) {
  return {
    id, tagName: "DIV", textContent: "", innerHTML: "", value: "",
    hidden: false, disabled: false, checked: false,
    dataset: {}, style: {},
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
    focus() {}, contains() { return false; }, scrollIntoView() {},
    querySelector() { return null; }, querySelectorAll() { return []; },
    addEventListener() {}, removeAttribute() {}, setAttribute() {}, getAttribute() { return null; },
  };
}
const els = new Map();
function el(id) {
  if (!els.has(id)) els.set(id, makeEl(id));
  return els.get(id);
}
const listeners = {};
const ctx = {
  console,
  document: {
    getElementById: (id) => el(id),
    querySelectorAll: () => [],
    addEventListener: (name, fn) => { (listeners[name] = listeners[name] || []).push(fn); },
    documentElement: { setAttribute() {} },
    hidden: false,
  },
  window: { addEventListener() {}, getSelection() { return null; }, scrollTo() {}, innerWidth: 1440 },
  location: { hash: "", href: "http://127.0.0.1:8801/" },
  history: { pushState() {}, replaceState() {} },
  localStorage: { getItem() { return null; }, setItem() {} },
  setTimeout, clearTimeout, setInterval: () => 0, clearInterval,
  URLSearchParams, CustomEvent, JSON, Math, Date, Number, String, Array, Object, Set, Map,
  isNaN, parseInt,
};
ctx.globalThis = ctx;
ctx.fetch = async (url) => ({
  json: async () => {
    if (url === "/api/config") return { ok: true, config: { kernels: [], sources: [], templates: [], proxy: {}, service: {}, snapshots: {} } };
    if (url === "/api/state") return { ok: true, state: { service: "online", picks: { targets: [], kernels: [] } } };
    if (url === "/api/matrix") return { kernels: [] };
    return { ok: true };
  },
});

const contexts = { ...ctx };
vm.createContext(contexts);
Object.assign(contexts, ctx);
contexts.globalThis = contexts;
const source = APP + "\n;globalThis.__h = { renderObjects, nodeRow, renderKernelPicks, handleDelegatedClick, setPicks: (p) => { PICKS = p; }, getPicks: () => PICKS };";
vm.runInContext(source, contexts, { filename: "app.js" });

const h = contexts.__h;
const failures = [];
function ok(cond, msg) { if (!cond) failures.push(msg); }
const badId = `x');globalThis.__pwned=1;//\"<img src=x onerror=globalThis.__pwned=2>`;
const badName = `</span><img src=x onerror=globalThis.__pwned=3>'\"`;
const badTag = `t');globalThis.__pwned=4;//<svg onload=globalThis.__pwned=5>\"`;

h.setPicks({
  active_objects: [badId], kernel_running: true, selected_kernel: "clash-meta",
  current_kernel: "clash-meta", port: 17890,
  kernels: [{ id: badId, label: badName, protocol: "mixed", running: true, usable: true,
              note: "ok", config_file: "config.json", config_size: 10 }],
  targets: [
    { id: "tun", kind: "tun", label: badName, running: false, tun_state: "off", exists: true,
      elevated: true, compat: "", desc: "" },
    { id: badId, kind: "browser", label: badName, running: false, path: badName, profile: badName },
  ],
});
h.renderObjects();
const objHtml = el("objects-grid").innerHTML;
ok(!/\sonclick=/.test(objHtml), "对象卡片不得再生成 onclick 内联处理器");
ok(!/\sonchange=/.test(objHtml), "对象卡片不得生成 onchange 内联处理器");
ok(!objHtml.includes("<img"), "对象名称/ID 中的 HTML 标签必须被转义");
ok(!objHtml.includes("<svg"), "对象内容中的 svg 必须被转义");
ok(objHtml.includes("data-action=\"toggle-object\""), "对象卡片应使用 data-action 委托");
ok(objHtml.includes("data-id="), "对象卡片应携带 data-id");
ok(contexts.__pwned === undefined, "渲染对象卡片不得执行注入代码");

h.renderKernelPicks(h.getPicks());
const kernelHtml = el("kernel-picks-k").innerHTML;
ok(!/\sonclick=/.test(kernelHtml), "内核卡片不得再生成 onclick 内联处理器");
ok(!kernelHtml.includes("<img"), "内核名称/ID 必须转义");
ok(kernelHtml.includes("data-action=\"select-kernel\""), "内核卡片应使用 data-action 委托");
ok(contexts.__pwned === undefined, "渲染内核卡片不得执行注入代码");

const rowHtml = h.nodeRow({
  tag: badTag, remark: badName, type: "vless", server: badName, port: 443,
  source: "manual", enabled: true, delay_ms: 120, last_test: "2026-12-18 10:00:00",
}, badTag);
ok(!/\sonclick=/.test(rowHtml), "节点行不得生成 onclick 内联处理器");
ok(!/\sonchange=/.test(rowHtml), "节点行不得生成 onchange 内联处理器");
ok(!rowHtml.includes("<img") && !rowHtml.includes("<svg"), "节点备注/标签必须转义");
ok(rowHtml.includes("data-action=\"node-use\""), "节点行应使用 data-action 委托");
ok(rowHtml.includes("data-node-toggle=\"1\""), "节点启用复选框应走 change 委托");
ok(contexts.__pwned === undefined, "渲染节点行不得执行注入代码");

// 委托点击必须把原始 ID/tag 完整传回处理函数，而不是截断/改写
const seen = [];
const oldToggle = contexts.toggleObjectCard;
const oldUse = contexts.useNode;
contexts.toggleObjectCard = (id) => seen.push(["toggle", id]);
contexts.useNode = (tag) => seen.push(["use", tag]);
const fakeBtn = {
  disabled: false, parentElement: null,
  getAttribute: (k) => ({ "data-action": "toggle-object", "data-id": badId }[k] || ""),
};
h.handleDelegatedClick({ target: fakeBtn });
const fakeNodeBtn = {
  disabled: false, parentElement: null,
  getAttribute: (k) => ({ "data-action": "node-use", "data-tag": badTag }[k] || ""),
};
h.handleDelegatedClick({ target: fakeNodeBtn });
ok(seen[0] && seen[0][0] === "toggle" && seen[0][1] === badId, "委托点击必须原样传回对象 ID");
ok(seen[1] && seen[1][0] === "use" && seen[1][1] === badTag, "委托点击必须原样传回节点 tag");
contexts.toggleObjectCard = oldToggle;
contexts.useNode = oldUse;

if (failures.length) {
  console.error("FAIL\n - " + failures.join("\n - "));
  process.exit(1);
}
console.log("PASS: 对象/内核/节点动态内容安全与事件委托均符合预期");
process.exit(0);
