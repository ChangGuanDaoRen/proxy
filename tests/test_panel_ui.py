"""面板前端不变量（无浏览器）：结构、可访问性、导航副作用与并发写法。

这些断言防的是“改文案不改行为”和“行为又退回旧样子”，不替代真机点击验收。
"""
from __future__ import annotations

import re
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PANEL = (ROOT / "panel.html").read_text(encoding="utf-8")
APP = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
CSS = (ROOT / "static" / "style.css").read_text(encoding="utf-8")
UI = (ROOT / "static" / "ui.js").read_text(encoding="utf-8")


class _Ids(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids: dict[str, dict] = {}
        self.nav: list[dict] = []
        self.buttons: list[dict] = []
        self._stack: list[dict] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if a.get("id"):
            self.ids[a["id"]] = {"tag": tag, **a}
        if "nav-item" in (a.get("class") or ""):
            self.nav.append({"tag": tag, **a})
        if tag == "button":
            self.buttons.append({"tag": tag, **a})

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)


def panel_ids() -> _Ids:
    p = _Ids()
    p.feed(PANEL)
    return p


def js_function(name: str) -> str:
    """粗取一个函数体（到下一个顶层 function/注释块为止），够做“不得包含”断言。"""
    m = re.search(r"(?:async\s+)?function\s+" + re.escape(name) + r"\s*\(", APP)
    if not m:
        return ""
    start = m.start()
    nxt = re.search(r"\n(?:async\s+)?function\s+\w+\s*\(", APP[m.end():])
    return APP[start:m.end() + (nxt.start() if nxt else len(APP))]


class TestStructure(unittest.TestCase):
    def test_tun_diagnostics_elements_exist(self):
        ids = panel_ids().ids
        for want in ("tun-diag", "tun-badge", "tun-status", "tun-note",
                     "tun-matrix", "tun-out", "tun-toggle", "tun-backdrop",
                     "tun-modal-checks", "tun-modal-ok"):
            self.assertIn(want, ids, want)

    def test_three_maintenance_entries_present(self):
        diag = PANEL[PANEL.index('id="tun-diag"'):PANEL.index('id="tun-backdrop"')]
        for label in ("预检", "兼容性矩阵", "清理残留"):
            self.assertIn(label, diag, label)
        for fn in ("tunPreflight(", "tunAdapters(", "tunRecover("):
            self.assertIn(fn, diag, fn)

    def test_op_bar_and_tech_details_exist(self):
        ids = panel_ids().ids
        for want in ("op-bar", "op-name", "op-detail", "op-time",
                     "status-extra", "status-tech", "pipeline-chain"):
            self.assertIn(want, ids, want)

    def test_logs_page_renamed_and_says_auto_refresh(self):
        self.assertIn("运行日志", PANEL)
        logs = PANEL[PANEL.index('id="sec-logs"'):]
        self.assertIn("自动刷新", logs)
        self.assertNotIn("实时日志", PANEL)

    def test_nav_icons_have_accessible_names(self):
        nav = panel_ids().nav
        self.assertGreaterEqual(len(nav), 5)
        for item in nav:
            self.assertTrue(item.get("title"), item)
            self.assertTrue(item.get("aria-label"), item)

    def test_node_actions_are_locked_during_long_ops(self):
        nodes = PANEL[PANEL.index('id="sec-nodes"'):PANEL.index('id="sec-objects"')]
        for fn in ("togglePool()", "updateSubs()", "testNodes()", "useNode('')",
                   "buildOnly()", "applyPool()", "addNodeForm()"):
            self.assertRegex(nodes, r'data-lock="nodes"[^>]*onclick="' + re.escape(fn) +
                             r'"|onclick="' + re.escape(fn) + r'"[^>]*data-lock="nodes"',
                             fn)

    def test_node_page_has_four_groups(self):
        nodes = PANEL[PANEL.index('id="sec-nodes"'):PANEL.index('id="sec-objects"')]
        for group in ("运行控制", "节点维护", "节点选择", "配置操作"):
            self.assertIn(group, nodes, group)


class TestNoSideEffects(unittest.TestCase):
    def test_page_navigation_never_starts_the_pool(self):
        self.assertNotIn("autoStartPool", APP)
        self.assertNotIn("autoStartPool", PANEL)
        body = js_function("renderNodes")
        self.assertTrue(body)
        self.assertNotIn("kernel.start", body)
        self.assertNotIn("pool.apply", body)

    def test_render_nodes_only_reads(self):
        for name in ("renderNodes", "refreshNodesLight", "applyNodeKernel"):
            body = js_function(name)
            self.assertTrue(body, name)
            for verb in ("api(\"kernel.start\"", "api(\"pool.apply\"", "kernel.stop"):
                self.assertNotIn(verb, body, name + " 不应调用 " + verb)

    def test_pool_ops_require_running_pool(self):
        for name in ("testNodes", "useNode"):
            body = js_function(name)
            self.assertIn("needPool(", body, name)

    def test_viewchange_is_emitted_and_consumed(self):
        self.assertIn('CustomEvent("viewchange"', UI)
        self.assertIn('addEventListener("viewchange"', APP)


class TestObjectSelection(unittest.TestCase):
    def test_selection_uses_pending_state_not_stale_picks(self):
        body = js_function("toggleObjectCard")
        self.assertIn("objWantSet()", body)
        self.assertNotIn("PICKS.active_objects", body)   # 不能再拿上一轮轮询结果当基集合

    def test_serialized_pump_exists(self):
        self.assertIn("OBJ_INFLIGHT", APP)
        pump = js_function("pumpObjects")
        self.assertIn("while (OBJ_WANT)", pump)
        apply_body = js_function("applyObjects")
        self.assertIn("refreshState()", apply_body)      # 成功后以服务端为准

    def test_failure_reports_and_rolls_back(self):
        body = js_function("applyObjects")
        self.assertIn("回滚", body)
        self.assertIn("opHide()", body)

    def test_last_object_turns_proxy_off(self):
        pump = js_function("pumpObjects")
        self.assertIn("doTurnOff()", pump)


class TestTunFlow(unittest.TestCase):
    def test_card_click_goes_through_confirm(self):
        card = APP[APP.index("function tunCardFlow"):]
        self.assertIn("tun.preflight", card)
        self.assertIn("openTunModal", card)
        self.assertIn("canDo: !!(pre && pre.ok)", card)

    def test_enable_not_sent_when_preflight_fails(self):
        # 只有 modal 里 mode=enable 才发 tun.enable；canDo=false 时按钮被隐藏
        self.assertIn("ok.style.display = opts.canDo === false", APP)
        self.assertIn('mode === "enable"', APP)

    def test_close_also_confirms(self):
        self.assertIn('mode: "disable"', APP)

    def test_disabled_kernels_are_really_disabled(self):
        self.assertIn('disabled aria-disabled="true"', APP)
        self.assertIn("disabled: k.usable === false", APP)


class TestVisual(unittest.TestCase):
    def test_focus_visible_styles_exist(self):
        self.assertIn(":focus-visible", CSS)

    def test_narrow_nav_keeps_accessible_text(self):
        block = CSS[CSS.index("@media (max-width: 960px)"):]
        self.assertIn("clip-path: inset(50%)", block)
        self.assertNotIn(".nav-item .txt, .side-foot { display: none; }", CSS)

    def test_op_bar_is_sticky_not_toast(self):
        self.assertIn(".op-bar", CSS)
        self.assertIn("position: sticky", CSS[CSS.index(".op-bar {"):CSS.index(".op-bar {") + 400])

    def test_pick_cards_are_buttons(self):
        self.assertIn('button.pick-card', CSS)
        # 生成对象卡片时必须是 button，而不是 div+onclick
        self.assertIn("objCellButton(", APP)
        self.assertNotIn('<div class="pick-card', APP)


class TestTerminology(unittest.TestCase):
    def test_no_legacy_kernel_wording(self):
        self.assertNotIn("原有内核", PANEL)
        self.assertNotIn("原有内核", APP)

    def test_off_state_is_not_failure_wording(self):
        self.assertIn("已关闭", APP)
        self.assertIn("关闭代理", APP)

class TestFinalPanelStructure(unittest.TestCase):
    def test_panel_ids_are_unique(self):
        ids = re.findall(r'\bid="([^"]+)"', PANEL)
        dup = sorted({x for x in ids if ids.count(x) > 1})
        self.assertEqual(dup, [], f"panel.html 存在重复 id: {dup}")

    def test_modals_have_dialog_semantics(self):
        for mid in ("tun-backdrop", "obj-backdrop", "addnode-backdrop", "confirm-backdrop"):
            start = PANEL.index('id="' + mid + '"')
            block = PANEL[start:start + 700]
            self.assertIn('class="modal"', block, mid)
            self.assertIn('role="dialog"', block, mid)
            self.assertIn('aria-modal="true"', block, mid)
            self.assertIn('aria-labelledby="', block, mid)
            self.assertIn('tabindex="-1"', block, mid)

    def test_modals_are_outside_app_shell_for_inert_background(self):
        shell_end = PANEL.index("<!-- TUN 启用 / 关闭确认")
        self.assertLess(PANEL.index('id="app-shell"'), shell_end)
        for mid in ("tun-backdrop", "obj-backdrop", "addnode-backdrop", "confirm-backdrop"):
            self.assertGreater(PANEL.index('id="' + mid + '"'), shell_end, mid)

    def test_proxy_diag_card_and_actions_exist(self):
        ids = panel_ids().ids
        for want in ("proxy-diag", "proxy-diag-note", "proxy-fix-btn", "proxy-restore-btn",
                     "status-stale"):
            self.assertIn(want, ids, want)
        self.assertIn("关闭失效本地代理", PANEL)
        self.assertIn("恢复修改前的系统代理", PANEL)
        self.assertIn("只读检测，不会自动修改", PANEL)

    def test_add_node_modal_replaces_prompt(self):
        self.assertNotIn("prompt(", APP)
        ids = panel_ids().ids
        for want in ("addnode-backdrop", "addnode-uri", "addnode-error", "addnode-status", "addnode-ok"):
            self.assertIn(want, ids, want)
        block = PANEL[PANEL.index('id="addnode-backdrop"'):PANEL.index('id="confirm-backdrop"')]
        self.assertIn("<textarea", block)
        for proto in ("vmess://", "vless://", "trojan://", "ss://"):
            self.assertIn(proto, block, proto)
        body = js_function("submitAddNode")
        self.assertIn("showAddNodeMsg", body)
        self.assertIn("解析中", body)
        self.assertIn("已加入", body)

    def test_dynamic_controls_carry_lock_and_aria_state(self):
        node_row = js_function("nodeRow")
        for token in ('data-lock="nodes"', 'data-node-toggle="1"',
                      'data-action="node-use"', 'data-action="node-del"', 'data-tag='):
            self.assertIn(token, node_row, token)
        self.assertNotIn("onclick=", node_row)
        self.assertNotIn("onchange=", node_row)
        # 动态事件统一走 data-* + 事件委托
        self.assertIn('act === "node-use"', APP)
        self.assertIn('act === "node-del"', APP)
        self.assertIn('handleDelegatedChange', APP)
        self.assertIn('aria-pressed="', APP)
        self.assertIn('data-lock="objects"', APP)
        self.assertIn('data-lock-merge="1"', APP)
        self.assertIn("data-focus-key", APP)
        # 节点保存/删除必须走统一协调器
        self.assertIn('runOp("保存节点设置"', APP)
        self.assertIn('runOp("删除节点"', APP)

    def test_get_state_fail_does_not_clear_state(self):
        self.assertNotIn("renderOffline", APP)
        self.assertIn("onStateFailure", APP)
        body = js_function("onStateFailure")
        self.assertIn("状态暂时不可用", body)
        self.assertNotIn("active_objects = []", body)
        self.assertNotIn("系统代理已还原", body)
        self.assertNotIn("服务未连接 · 代理已关闭", body)

    def test_docs_permissions_are_consistent(self):
        docs = (ROOT / "README.md").read_text(encoding="utf-8")
        tun_doc = (ROOT / "docs" / "TUN.md").read_text(encoding="utf-8")
        self.assertNotIn("普通权限下的面板只能跑系统代理与PAC", docs)
        self.assertIn("启动面板-普通权限.cmd", docs)
        self.assertIn("不请求 UAC", docs)
        self.assertIn("启动面板-普通权限.cmd", tun_doc)
        self.assertIn("不请求UAC", tun_doc)
        self.assertIn("TUN必须具有管理员权限", tun_doc)


if __name__ == "__main__":
    unittest.main()
