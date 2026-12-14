/* go 面板 —— 纯表现层脚本：导航 / 配色 / 明暗 / 服务状态同步。
   不触碰 app.js 的任何业务函数与全局状态，只读它渲染出来的 DOM。 */
(function () {
  "use strict";

  var KEY_UI = "go-panel-ui";
  var KEY_THEME = "go-panel-theme";
  var root = document.documentElement;

  function lsGet(k, d) { try { return localStorage.getItem(k) || d; } catch (e) { return d; } }
  function lsSet(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* 隐私模式忽略 */ } }
  function qp(k) { try { return new URLSearchParams(location.search).get(k); } catch (e) { return null; } }
  function clearQuery() {
    try {
      var u = new URL(location.href);
      u.searchParams.delete("ui"); u.searchParams.delete("theme");
      history.replaceState(null, "", u.pathname + u.search + u.hash);
    } catch (e) { /* 忽略 */ }
  }
  function $(id) { return document.getElementById(id); }
  function setText(id, v) { var el = $(id); if (el && el.textContent !== v) el.textContent = v; }

  /* ------------------------------------------------------------ 主题 */
  function applyPrefs() {
    var ui = (qp("ui") || lsGet(KEY_UI, "next")) === "classic" ? "classic" : "next";
    var th = (qp("theme") || lsGet(KEY_THEME, "light")) === "dark" ? "dark" : "light";
    root.setAttribute("data-ui", ui);
    root.setAttribute("data-theme", th);
    var use = document.querySelector("#theme-btn use");
    if (use) use.setAttribute("href", th === "dark" ? "#i-sun" : "#i-moon");
    var tb = $("theme-btn"), sb = $("skin-btn");
    if (tb) tb.title = th === "dark" ? "切换到浅色主题" : "切换到深色主题";
    if (sb) sb.title = ui === "next" ? "当前：北科大科技蓝 · 点此切暖米赤陶" : "当前：暖米赤陶 · 点此切北科大科技蓝";
  }

  /* ------------------------------------------------------------ 导航 */
  var VIEWS = ["objects", "kernels", "logs", "service", "nodes"];

  function viewFromHash() {
    var v = (location.hash || "").replace(/^#/, "");
    return VIEWS.indexOf(v) >= 0 ? v : "objects";
  }

  function showView(name, push) {
    var target = $("sec-" + name);
    if (!target) return;
    var views = document.querySelectorAll(".view");
    for (var i = 0; i < views.length; i++) {
      views[i].classList.toggle("active", views[i].id === "sec-" + name);
    }
    var item = null;
    var items = document.querySelectorAll(".nav-item");
    for (var j = 0; j < items.length; j++) {
      var on = items[j].getAttribute("data-view") === name;
      items[j].classList.toggle("active", on);
      if (on) { items[j].setAttribute("aria-current", "page"); item = items[j]; }
      else items[j].removeAttribute("aria-current");
    }
    if (item) {
      var txt = item.querySelector(".txt");
      setText("crumb-current", txt ? txt.textContent : "控制台");
    }
    if (push) { try { history.pushState({ view: name }, "", "#" + name); } catch (e) { /* 忽略 */ } }
    $("sidebar").classList.remove("open");
    /* 切页只广播事件：业务脚本自己决定要不要做只读刷新，切页本身不启停任何东西 */
    try {
      document.dispatchEvent(new CustomEvent("viewchange", { detail: { view: name } }));
    } catch (e) { /* 老浏览器忽略 */ }
    try { window.scrollTo({ top: 0, behavior: "smooth" }); } catch (e) { window.scrollTo(0, 0); }
  }

  /* ------------------------------------------------------------ 状态 -> 服务徽标 */
  var svcEl = $("svc");

  function syncSvc() {
    var t = svcEl ? (svcEl.textContent || "") : "";
    var online = t.indexOf("服务在线") >= 0;
    var offline = t.indexOf("未连接") >= 0 || t.indexOf("暂时不可用") >= 0;
    if (svcEl) {
      svcEl.classList.toggle("online", online);
      svcEl.classList.toggle("offline", offline);
    }
    var dot = $("side-dot");
    if (dot) { dot.classList.toggle("on", online); dot.classList.toggle("off", offline); }
    setText("side-status-text", online ? "服务在线" : (offline ? "状态暂时不可用（正在重连）" : "正在连接服务"));
  }

  /* ------------------------------------------------------------ 绑定 */
  applyPrefs();

  var nav = $("nav");
  if (nav) {
    nav.addEventListener("click", function (e) {
      var a = e.target.closest ? e.target.closest(".nav-item") : null;
      if (!a) return;
      e.preventDefault();
      showView(a.getAttribute("data-view"), true);
    });
  }

  var tb = $("theme-btn");
  if (tb) tb.addEventListener("click", function () {
    clearQuery();
    lsSet(KEY_THEME, root.getAttribute("data-theme") === "dark" ? "light" : "dark");
    applyPrefs();
  });

  var sb = $("skin-btn");
  if (sb) sb.addEventListener("click", function () {
    clearQuery();
    lsSet(KEY_UI, root.getAttribute("data-ui") === "classic" ? "next" : "classic");
    applyPrefs();
  });

  var mb = $("menu-btn");
  if (mb) mb.addEventListener("click", function () { $("sidebar").classList.toggle("open"); });

  var wrap = document.querySelector(".main-wrap");
  if (wrap) wrap.addEventListener("click", function (e) {
    if (window.innerWidth > 720) return;
    if (e.target.closest && e.target.closest("#menu-btn")) return;
    $("sidebar").classList.remove("open");
  });

  window.addEventListener("popstate", function () { showView(viewFromHash(), false); });

  if (window.MutationObserver) {
    if (svcEl) new MutationObserver(syncSvc).observe(svcEl, { childList: true, subtree: true, characterData: true });
  }

  showView(viewFromHash(), false);
  syncSvc();
})();
