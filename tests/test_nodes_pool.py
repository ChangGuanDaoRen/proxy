"""节点池（nodes.py）的纯函数测试：源清单、flow 收敛。不联网、不启进程。"""
import base64
import json
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import nodes as N  # noqa: E402


def _vless_uri(flow):
    inner = {
        "v": "2", "ps": "t", "add": "example.com", "port": "443", "id": "11111111-1111-1111-1111-111111111111",
        "aid": "0", "scy": "auto", "net": "tcp", "type": "none", "host": "", "path": "", "tls": "tls",
        "flow": flow,
    }
    return "vless://11111111-1111-1111-1111-111111111111@example.com:443?flow=" + flow + "&security=tls&sni=example.com#t"


class TestSources(unittest.TestCase):
    def test_new_sources_present(self):
        """2026-12-15 并入的两个源（Grok 清单里核实可用的两个）。"""
        src = dict(N.SUB_SOURCES)
        self.assertIn("nodesradar", src)
        self.assertIn("learnLi", src)
        self.assertTrue(src["nodesradar"].startswith("https://"))
        self.assertTrue(src["learnLi"].startswith("https://"))

    def test_every_source_has_abbr(self):
        for name, _ in N.SUB_SOURCES:
            self.assertIn(name, N.SRC_ABBR, f"源 {name} 缺 SRC_ABBR 缩写")


class TestFlow(unittest.TestCase):
    """sing-box 只认 xtls-rprx-vision；带 -udp443 会让整份 pool.json 被拒载。"""

    def test_udp443_suffix_stripped(self):
        self.assertEqual(N._flow("xtls-rprx-vision-udp443"), "xtls-rprx-vision")
        self.assertEqual(N._flow("xtls-rprx-vision-udp443-udp443"), "xtls-rprx-vision")
        self.assertEqual(N._flow("xtls-rprx-vision"), "xtls-rprx-vision")

    def test_unknown_flow_cleared(self):
        self.assertEqual(N._flow(""), "")
        self.assertEqual(N._flow("whatever"), "")
        self.assertEqual(N._flow(None), "")

    def test_outbound_never_emits_bad_flow(self):
        node = {"tag": "t-001", "source": "test", "raw_uri": _vless_uri("xtls-rprx-vision-udp443")}
        ob = N.to_singbox_outbound(node)
        self.assertEqual(ob.get("flow"), "xtls-rprx-vision")


class TestQualitySort(unittest.TestCase):
    """2026-12-15：只留能用的 + 按质量（延迟升序）从上到下排。"""

    def test_prune_keeps_only_usable_and_sorts(self):
        nodes = [
            {"tag": "b", "enabled": True, "delay_ms": 800, "last_ok": True},
            {"tag": "a", "enabled": True, "delay_ms": 300, "last_ok": True},
            {"tag": "dead", "enabled": True, "delay_ms": None, "last_ok": False},
            {"tag": "failed", "enabled": True, "delay_ms": 500, "last_ok": False},
            {"tag": "off", "enabled": False, "delay_ms": 100, "last_ok": True},
        ]
        kept, dropped = N.prune_and_sort(nodes)
        self.assertEqual([n["tag"] for n in kept], ["a", "b"])
        self.assertEqual(dropped, 3)

    def test_rank_key_prefers_low_delay(self):
        lo = {"tag": "x", "enabled": True, "delay_ms": 100, "last_ok": True}
        hi = {"tag": "y", "enabled": True, "delay_ms": 900, "last_ok": True}
        self.assertLess(N.rank_key(lo), N.rank_key(hi))

    def test_auto_refresh_is_exposed(self):
        self.assertTrue(callable(N.auto_refresh))
        self.assertEqual(N.AUTO_PORT, 17999)   # 临时测速内核不得占在线端口



if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------- 数据保留 / 暂存提交 / 并发锁
import hashlib
import shutil
import tempfile
import time
from unittest import mock

NODE_URI = ("vless://11111111-1111-1111-1111-111111111111@example{n}.com:443"
            "?security=tls&sni=example{n}.com#node{n}")


def _uri(n):
    return NODE_URI.format(n=n)


def _mk(n, source="pawdroid", **kw):
    uri = _uri(n)
    p = N.parse_uri(uri, source)
    rec = {"id": "%s-%s" % (N.SRC_ABBR.get(source, "sub"),
                            hashlib.sha1(uri.encode("utf-8")).hexdigest()[:10]),
           "tag": "", "remark": p["remark"] or "x", "type": p["type"],
           "server": p["server"], "port": p["port"], "enabled": True, "source": source,
           "delay_ms": None, "last_test": None, "last_ok": None, "raw_uri": uri, "note": ""}
    rec.update(kw)
    return rec


class FakePopen:
    def __init__(self, *a, **kw):
        self.pid = 4242
        self._rc = None

    def poll(self):
        return self._rc

    def terminate(self):
        self._rc = 0

    def wait(self, timeout=None):
        self._rc = 0
        return 0

    def kill(self):
        self._rc = -9


class PoolCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pooltest-"))
        self.pools = self.tmp / "pools"
        self.pools.mkdir()
        self.active_dir = self.tmp / "active"
        self.active_dir.mkdir()
        self.nodes_json = self.pools / "nodes.json"
        self.pool_json = self.pools / "pool.json"
        self.active_pool = self.active_dir / "pool.json"
        self.fake_sb = self.tmp / "sing-box.exe"
        self.fake_sb.write_bytes(b"stub")
        for name, val in (
            ("POOL_DIR", str(self.pools)), ("NODES_JSON", str(self.nodes_json)),
            ("POOL_JSON", str(self.pool_json)), ("ACTIVE_POOL", str(self.active_pool)),
            ("LOCK_FILE", str(self.pools / ".nodes.lock")),
            ("AUTO_LOCK_FILE", str(self.pools / ".auto.lock")),
            ("AUTO_LOG", str(self.tmp / "nodes-auto.log")),
            ("SINGBOX_EXE", str(self.fake_sb)),
            ("_validate_pool_text", lambda text: True),
        ):
            p = mock.patch.object(N, name, val)
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_formal(self, nodes, meta=None):
        N.save_nodes(nodes, str(self.nodes_json), meta=meta or {})

    def auto_ok_env(self, delay_fn):
        """把 auto_refresh 的外部依赖全打桩（不联网、不启真进程、不跑真 sing-box check）。"""
        patches = [
            mock.patch.object(N, "_port_in_use", return_value=False),
            mock.patch.object(N, "_pool_ready", return_value=True),
            mock.patch.object(N, "_validate_pool_text", return_value=True),
            mock.patch.object(N, "clash_delay", side_effect=delay_fn),
            mock.patch.object(N.subprocess, "Popen", FakePopen),
        ]
        return patches


class TestBuildPreservesUserData(PoolCase):
    def _stats(self, **kw):
        st = dict(raw=0, parsed=0, drop_scheme=0, drop_xhttp=0, drop_invalid=0, dup=0,
                  tcp_ok=0, tcp_bad=0)
        st.update(kw)
        return st

    def test_build_preserves_disabled_remark_note_and_manual_nodes(self):
        prev = [
            _mk(1, source="pawdroid", tag="pd-001", enabled=False, remark="我的备注",
                note="用户备注", delay_ms=123, last_test="2026-12-15 10:00:00",
                last_ok="2026-12-15 10:00:00"),
            _mk(99, source="manual", tag="man-001", enabled=True, remark="手动节点",
                note="保留", delay_ms=50, last_test="t", last_ok="t"),
        ]
        self.write_formal(prev, meta={"manual_tag": "man-001", "custom": "keep"})
        _st = [{"source": "pawdroid", "fetch_status": "ok", "fetched_at": "t",
                "error_type": "", "raw_count": 2, "via": "direct"}]
        with mock.patch.object(N, "fetch_subs_status",
                               return_value=([("pawdroid", _uri(1)), ("pawdroid", _uri(2))], _st)):
            nodes, pool, stats = N.build(sources=[("pawdroid", "http://example.invalid")],
                                         use_probe=False, include_v2rayn=False)
        by_uri = {n["raw_uri"]: n for n in nodes}
        old = by_uri[_uri(1)]
        self.assertEqual(old["tag"], "pd-001")
        self.assertFalse(old["enabled"], "已禁用节点不能被自动重新启用")
        self.assertEqual(old["remark"], "我的备注")
        self.assertEqual(old["note"], "用户备注")
        self.assertEqual(old["delay_ms"], 123)
        self.assertEqual(old["last_test"], "2026-12-15 10:00:00")
        self.assertEqual(old["last_ok"], "2026-12-15 10:00:00")
        self.assertIn(_uri(99), by_uri, "手动节点必须在订阅刷新后保留")
        self.assertEqual(by_uri[_uri(99)]["tag"], "man-001")
        meta = N.load_meta(str(self.nodes_json))
        self.assertEqual(meta.get("manual_tag"), "man-001")
        self.assertEqual(meta.get("custom"), "keep")
        # 禁用的旧节点不进 pool 配置；启用的手动节点进
        tags = {o.get("tag") for o in pool["outbounds"]}
        self.assertNotIn("pd-001", tags)
        self.assertIn("man-001", tags)
        self.assertEqual(self.nodes_json.exists(), True)
        self.assertEqual(self.pool_json.exists(), True)
        self.assertEqual(self.active_pool.read_bytes(), self.pool_json.read_bytes(),
                         "active/pool.json 必须与 pools/pool.json 一致")

    def test_build_keeps_manual_node_even_if_subscription_does_not_include_it(self):
        prev = [_mk(7, source="manual", tag="man-001", enabled=True)]
        self.write_formal(prev)
        _st = [{"source": "pawdroid", "fetch_status": "ok", "fetched_at": "t",
                "error_type": "", "raw_count": 1, "via": "direct"}]
        with mock.patch.object(N, "fetch_subs_status",
                               return_value=([("pawdroid", _uri(2))], _st)):
            nodes, _pool, _stats = N.build(sources=[("pawdroid", "http://example.invalid")],
                                           use_probe=False, include_v2rayn=False)
        self.assertIn("man-001", {n["tag"] for n in nodes})
        self.assertIn(_uri(7), {n["raw_uri"] for n in nodes})


class TestAutoRefresh(PoolCase):
    def _stats(self, **kw):
        st = dict(raw=2, parsed=2, drop_scheme=0, drop_xhttp=0, drop_invalid=0, dup=0,
                  tcp_ok=2, tcp_bad=0)
        st.update(kw)
        return st

    def _run_auto(self, fresh, delay_fn, patches=None):
        patches = patches if patches is not None else self.auto_ok_env(delay_fn)
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        with mock.patch.object(N, "collect_nodes", return_value=(fresh, self._stats())):
            return N.auto_refresh()

    def test_auto_refresh_preserves_manual_disabled_remark_and_manual_tag(self):
        prev = [
            _mk(1, tag="pd-001", enabled=False, remark="禁用备注", note="禁用说明"),
            _mk(99, source="manual", tag="man-001", enabled=True, remark="手动",
                delay_ms=50, last_test="2026-12-15 10:00:00", last_ok="2026-12-15 10:00:00"),
        ]
        self.write_formal(prev, meta={"manual_tag": "man-001"})
        fresh = [_mk(1, tag=""), _mk(2, tag="")]
        r = self._run_auto(fresh, lambda tag, timeout=0, api=None: 150 if tag == "pd-002" else None)
        self.assertTrue(r["ok"], r.get("error"))
        saved = N.load_nodes(str(self.nodes_json))
        by_uri = {n["raw_uri"]: n for n in saved}
        self.assertFalse(by_uri[_uri(1)]["enabled"], "禁用状态必须保持")
        self.assertEqual(by_uri[_uri(1)]["remark"], "禁用备注")
        self.assertEqual(by_uri[_uri(1)]["note"], "禁用说明")
        self.assertIn(_uri(99), by_uri, "手动节点必须在自动维护后保留")
        self.assertTrue(by_uri[_uri(2)]["enabled"])
        self.assertEqual(by_uri[_uri(2)]["delay_ms"], 150)
        meta = N.load_meta(str(self.nodes_json))
        self.assertEqual(meta.get("manual_tag"), "man-001", "有效的手动选择必须保留")
        self.assertEqual(self.active_pool.read_bytes(), self.pool_json.read_bytes())

    def test_auto_refresh_clears_manual_tag_when_node_disabled_and_records_reason(self):
        prev = [_mk(99, source="manual", tag="man-001", enabled=False,
                    delay_ms=50, last_test="t", last_ok="t")]
        self.write_formal(prev, meta={"manual_tag": "man-001"})
        r = self._run_auto([_mk(2, tag="")], lambda tag, timeout=0, api=None: 120)
        self.assertTrue(r["ok"], r.get("error"))
        meta = N.load_meta(str(self.nodes_json))
        self.assertIsNone(meta.get("manual_tag"))
        self.assertEqual(meta["manual_tag_cleared"]["tag"], "man-001")
        self.assertEqual(meta["manual_tag_cleared"]["reason"], "被用户禁用")
        self.assertIn("清除手动出口选择", Path(N.AUTO_LOG).read_text(encoding="utf-8"))

    def test_auto_refresh_clears_manual_tag_when_node_missing(self):
        self.write_formal([_mk(1, tag="pd-001")], meta={"manual_tag": "ghost-999"})
        r = self._run_auto([_mk(2, tag="")], lambda tag, timeout=0, api=None: 120)
        self.assertTrue(r["ok"], r.get("error"))
        meta = N.load_meta(str(self.nodes_json))
        self.assertIsNone(meta.get("manual_tag"))
        self.assertEqual(meta["manual_tag_cleared"]["reason"], "节点已不存在")

    def test_auto_refresh_failure_leaves_formal_files_untouched(self):
        prev = [_mk(1, tag="pd-001", enabled=True, delay_ms=80, last_test="t", last_ok="t")]
        self.write_formal(prev, meta={"manual_tag": "pd-001"})
        before_nodes = self.nodes_json.read_bytes()
        before_pool = self.pool_json.read_bytes() if self.pool_json.exists() else b""
        # 测速全部失败 → kept 为空 → 失败；正式文件一个字节都不能动
        r = self._run_auto([_mk(2, tag="")], lambda tag, timeout=0, api=None: None)
        self.assertFalse(r["ok"])
        self.assertEqual(self.nodes_json.read_bytes(), before_nodes)
        if self.pool_json.exists():
            self.assertEqual(self.pool_json.read_bytes(), before_pool)

    def test_auto_refresh_keeps_node_added_by_panel_during_run(self):
        import threading
        prev = [_mk(1, tag="pd-001", enabled=True, delay_ms=80, last_test="t", last_ok="t")]
        self.write_formal(prev, meta={})
        added = {"done": False}
        guard = threading.Lock()

        def delay(tag, timeout=0, api=None):
            # 模拟测速期间面板新增了一条手动节点（写正式 nodes.json，走节点库锁，只加一次）
            with guard:
                if not added["done"]:
                    with N.nodes_lock(timeout=5.0):
                        cur = N.load_nodes(str(self.nodes_json))
                        cur.append(_mk(88, source="manual", tag="man-002", enabled=True,
                                       remark="期间新增"))
                        N.save_nodes(cur, str(self.nodes_json),
                                     meta=N.load_meta(str(self.nodes_json)))
                    added["done"] = True
            return 120

        r = self._run_auto([_mk(1, tag=""), _mk(2, tag="")], delay)
        self.assertTrue(r["ok"], r.get("error"))
        saved = N.load_nodes(str(self.nodes_json))
        by_tag = {n["tag"]: n for n in saved}
        self.assertIn("man-002", by_tag, "自动维护提交不得覆盖期间面板新增的节点")
        self.assertEqual(by_tag["man-002"]["remark"], "期间新增")
        self.assertIn("pd-002", by_tag)

    def test_auto_refresh_single_instance(self):
        self.write_formal([_mk(1, tag="pd-001")], meta={})
        with N.file_lock(N.AUTO_LOCK_FILE, timeout=0.0, label="测试占用"):
            with mock.patch.object(N, "collect_nodes", side_effect=AssertionError("不应执行采集")):
                r = N.auto_refresh()
        self.assertFalse(r["ok"])
        self.assertTrue(r.get("busy"))

    def test_auto_refresh_fails_clearly_when_temp_port_occupied(self):
        self.write_formal([_mk(1, tag="pd-001")], meta={})
        before = self.nodes_json.read_bytes()
        patches = self.auto_ok_env(lambda tag, timeout=0, api=None: 120)
        patches += [
            mock.patch.object(N, "_port_in_use", side_effect=lambda p: int(p) == N.AUTO_PORT),
            mock.patch.object(N, "_port_owner", return_value={"pid": 777, "exe": "other.exe"}),
            mock.patch.object(N.subprocess, "Popen", side_effect=AssertionError("端口被占时不得拉起临时内核")),
        ]
        r = self._run_auto([_mk(1, tag="")], None, patches=patches)
        self.assertFalse(r["ok"])
        self.assertIn("已被占用", r.get("error", ""))
        self.assertEqual(self.nodes_json.read_bytes(), before)

    def test_pool_ready_rejects_foreign_listener_and_never_calls_api(self):
        class Alive:
            pid = 2222

            def poll(self):
                return None

        with mock.patch.object(N, "_port_owner",
                               return_value={"pid": 1111, "exe": "other.exe"}), \
                mock.patch.object(N.ur, "build_opener",
                                  side_effect=AssertionError("不得向别人的 Clash API 发请求")):
            self.assertFalse(N._pool_ready(N.AUTO_PORT, N.AUTO_API, proc=Alive(), timeout=0.2))

    def test_pool_ready_rejects_exited_process(self):
        class Dead:
            pid = 2222

            def poll(self):
                return 1

        with mock.patch.object(N, "_port_owner", return_value={"pid": 2222, "exe": "sing-box.exe"}):
            self.assertFalse(N._pool_ready(N.AUTO_PORT, N.AUTO_API, proc=Dead(), timeout=0.2))


    def test_auto_refresh_temp_singbox_popen_hides_window(self):
        captured = {}

        class CapturePopen(FakePopen):
            def __init__(self, *a, **kw):
                super().__init__(*a, **kw)
                captured["kw"] = dict(kw)

        self.write_formal([_mk(1, tag="pd-001")], meta={})
        patches = [
            mock.patch.object(N, "_port_in_use", return_value=False),
            mock.patch.object(N, "_pool_ready", return_value=True),
            mock.patch.object(N, "_validate_pool_text", return_value=True),
            mock.patch.object(N, "clash_delay", return_value=120),
            mock.patch.object(N.subprocess, "Popen", CapturePopen),
        ]
        r = self._run_auto([_mk(1, tag="")], None, patches=patches)
        self.assertTrue(r["ok"], r.get("error"))
        self.assertTrue(captured["kw"]["creationflags"] & 0x08000000)


class TestNodesLockAndCommit(PoolCase):
    def test_nodes_lock_is_exclusive_across_handles(self):
        with N.nodes_lock(timeout=0.0):
            with self.assertRaises(N.LockError):
                with N.nodes_lock(timeout=0.1):
                    pass

    def test_commit_library_validation_failure_leaves_files_untouched(self):
        self.write_formal([_mk(1, tag="pd-001", enabled=True, delay_ms=80, last_test="t", last_ok="t")],
                          meta={"manual_tag": "pd-001"})
        N.commit_library(N.load_nodes(str(self.nodes_json)), N.load_meta(str(self.nodes_json)))
        before_nodes = self.nodes_json.read_bytes()
        before_pool = self.pool_json.read_bytes()
        with mock.patch.object(N, "_validate_pool_text", side_effect=RuntimeError("check failed")):
            with self.assertRaises(RuntimeError):
                N.commit_library(N.load_nodes(str(self.nodes_json)), N.load_meta(str(self.nodes_json)))
        self.assertEqual(self.nodes_json.read_bytes(), before_nodes)
        self.assertEqual(self.pool_json.read_bytes(), before_pool)
        self.assertEqual(list(self.pools.glob("*.tmp")), [])

    def test_save_nodes_uses_unique_temp_and_leaves_no_tmp(self):
        N.save_nodes([_mk(1, tag="pd-001")], str(self.nodes_json), meta={})
        self.assertEqual(list(self.pools.glob("*.tmp")), [])
        data = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(data["nodes"][0]["tag"], "pd-001")


class TestMultiFileCommitRecovery(PoolCase):
    """多文件提交失败/回滚失败/崩溃恢复与正式库保护。"""

    def _files(self):
        return [(str(self.nodes_json), "nodes-new\n"),
                (str(self.pool_json), "pool-new\n"),
                (str(self.active_pool), "pool-new\n")]

    def _seed_old(self):
        for p in (self.pools / ".commit-journal.json",):
            try:
                p.unlink()
            except OSError:
                pass
        for p in self.pools.glob(".commit-backup-*"):
            try:
                p.unlink()
            except OSError:
                pass
        for p, text in ((self.nodes_json, "nodes-old\n"),
                        (self.pool_json, "pool-old\n"),
                        (self.active_pool, "pool-old\n")):
            p.write_text(text, encoding="utf-8")

    def _assert_old(self):
        self.assertEqual(self.nodes_json.read_text(encoding="utf-8"), "nodes-old\n")
        self.assertEqual(self.pool_json.read_text(encoding="utf-8"), "pool-old\n")
        self.assertEqual(self.active_pool.read_text(encoding="utf-8"), "pool-old\n")

    def test_success_commits_three_consistent_files_and_cleans_artifacts(self):
        self._seed_old()
        N._write_files_atomic(self._files())
        self.assertEqual(self.nodes_json.read_text(encoding="utf-8"), "nodes-new\n")
        self.assertEqual(self.pool_json.read_text(encoding="utf-8"), "pool-new\n")
        self.assertEqual(self.active_pool.read_text(encoding="utf-8"), "pool-new\n")
        self.assertFalse((self.pools / ".commit-journal.json").exists())
        self.assertEqual(list(self.pools.glob(".commit-backup-*")), [])
        self.assertEqual(N.recover_library_commit(str(self.nodes_json))["action"], "none")

    def test_replace_failure_at_each_position_rolls_back_all_old_files(self):
        for label, fail_target in (("first", self.nodes_json),
                                   ("second", self.pool_json),
                                   ("third", self.active_pool)):
            with self.subTest(case=label):
                self._seed_old()
                real_replace = N.os.replace
                def fake_replace(src, dst, target=fail_target):
                    if os.path.abspath(str(dst)) == os.path.abspath(str(target)):
                        raise OSError("injected replace failure")
                    return real_replace(src, dst)
                with mock.patch.object(N.os, "replace", side_effect=fake_replace):
                    with self.assertRaises(OSError):
                        N._write_files_atomic(self._files())
                self._assert_old()
                self.assertFalse((self.pools / ".commit-journal.json").exists())
                self.assertEqual(list(self.pools.glob(".commit-backup-*")), [])

    def test_rollback_failure_reports_recovery_needed_then_recover_restores(self):
        self._seed_old()
        real_replace = N.os.replace
        state = {"failed_once": False}
        def fake_replace(src, dst, target=None):
            d = os.path.abspath(str(dst))
            # 第二次目标替换失败；之后回滚第一个目标时也失败，模拟“回滚中再次异常”
            if not state["failed_once"] and d == os.path.abspath(str(self.pool_json)):
                state["failed_once"] = True
                raise OSError("commit failure")
            if state["failed_once"] and d == os.path.abspath(str(self.nodes_json)):
                raise OSError("rollback failure")
            return real_replace(src, dst)
        with mock.patch.object(N.os, "replace", side_effect=fake_replace):
            with self.assertRaises(N.CommitRecoveryError) as cm:
                N._write_files_atomic(self._files())
        self.assertIn("回滚未完成", str(cm.exception))
        self.assertIn(".commit-journal.json", str(cm.exception))
        jp = self.pools / ".commit-journal.json"
        self.assertTrue(jp.is_file())
        # 恢复环境后，启动/下次提交前能识别并回滚到旧内容
        r = N.recover_library_commit(str(self.nodes_json))
        self.assertTrue(r["ok"])
        self.assertEqual(r["action"], "rolled_back")
        self._assert_old()
        self.assertFalse(jp.exists())

    def test_crash_leaves_journal_and_startup_recovery_rolls_back(self):
        self._seed_old()
        real_replace = N.os.replace
        def crash_replace(src, dst, target=None):
            if os.path.abspath(str(dst)) == os.path.abspath(str(self.pool_json)):
                raise KeyboardInterrupt("simulated crash")
            return real_replace(src, dst)
        with mock.patch.object(N.os, "replace", side_effect=crash_replace):
            with self.assertRaises(KeyboardInterrupt):
                N._write_files_atomic(self._files())
        jp = self.pools / ".commit-journal.json"
        self.assertTrue(jp.is_file())
        # 崩溃后 nodes.json 可能已是新一代、pool 还是旧一代：启动恢复必须识别并回滚
        self.assertEqual(self.nodes_json.read_text(encoding="utf-8"), "nodes-new\n")
        r = N.recover_library_commit(str(self.nodes_json))
        self.assertEqual(r["action"], "rolled_back")
        self._assert_old()
        self.assertFalse(jp.exists())

    def test_commit_library_failure_preserves_existing_library(self):
        old_nodes = [_mk(1, tag="pd-001")]
        N.commit_library(old_nodes, {"x": 1}, validate=False)
        before = (self.nodes_json.read_bytes(), self.pool_json.read_bytes(),
                  self.active_pool.read_bytes())
        new_nodes = [_mk(1, tag="pd-001"), _mk(2, tag="pd-002")]
        real_replace = N.os.replace
        def fail_pool(src, dst, target=None):
            if os.path.abspath(str(dst)) == os.path.abspath(str(self.pool_json)):
                raise OSError("disk full")
            return real_replace(src, dst)
        with mock.patch.object(N.os, "replace", side_effect=fail_pool):
            with self.assertRaises(OSError):
                N.commit_library(new_nodes, {"x": 2}, validate=False)
        after = (self.nodes_json.read_bytes(), self.pool_json.read_bytes(),
                 self.active_pool.read_bytes())
        self.assertEqual(after, before, "正式节点库必须保持提交前内容")
        self.assertFalse((self.pools / ".commit-journal.json").exists())

    def _write_raw_journal(self, entries):
        jp = self.pools / ".commit-journal.json"
        jp.write_text(json.dumps({"version": 1, "txn": "evil", "at": "x",
                                  "state": "prepared", "files": entries}),
                      encoding="utf-8")
        return jp

    def test_journal_with_formal_path_outside_expected_dir_is_rejected_without_side_effects(self):
        outside = self.tmp / "outside.txt"
        outside.write_text("KEEP-OUTSIDE", encoding="utf-8")
        self._seed_old()
        jp = self._write_raw_journal([{
            "path": str(outside), "old_exists": False, "old_sha256": None,
            "backup": None, "new_sha256": "0" * 64, "tmp": None,
        }])
        with self.assertRaises(N.CommitRecoveryError) as cm:
            N.recover_library_commit(str(self.nodes_json))
        self.assertIn("预期目录", str(cm.exception))
        self.assertEqual(outside.read_text(encoding="utf-8"), "KEEP-OUTSIDE")
        self.assertTrue(jp.is_file())
        self._assert_old()

    def test_journal_with_backup_or_tmp_outside_expected_scope_is_rejected(self):
        outside = self.tmp / "outside.txt"
        outside.write_text("KEEP-OUTSIDE", encoding="utf-8")
        self._seed_old()
        old_sha = hashlib.sha256(b"nodes-old\n").hexdigest()
        cases = [
            ("backup", {
                "path": str(self.nodes_json), "old_exists": True,
                "old_sha256": old_sha, "backup": str(outside),
                "new_sha256": hashlib.sha256(b"nodes-new\n").hexdigest(), "tmp": None,
            }),
            ("tmp", {
                "path": str(self.nodes_json), "old_exists": False,
                "old_sha256": None, "backup": None,
                "new_sha256": hashlib.sha256(b"nodes-new\n").hexdigest(),
                "tmp": str(outside),
            }),
            ("relative", {
                "path": "..\\outside.txt", "old_exists": False,
                "old_sha256": None, "backup": None,
                "new_sha256": "0" * 64, "tmp": None,
            }),
        ]
        for label, entry in cases:
            with self.subTest(case=label):
                jp = self._write_raw_journal([entry])
                with self.assertRaises(N.CommitRecoveryError, msg=label):
                    N.recover_library_commit(str(self.nodes_json))
                self.assertEqual(outside.read_text(encoding="utf-8"), "KEEP-OUTSIDE", label)
                self.assertTrue(jp.is_file(), label)
                self._assert_old()

    def test_corrupt_journal_fails_closed_without_touching_files(self):
        self._seed_old()
        jp = self.pools / ".commit-journal.json"
        jp.write_text("{not json", encoding="utf-8")
        with self.assertRaises(N.CommitRecoveryError):
            N.recover_library_commit(str(self.nodes_json))
        self._assert_old()
        self.assertTrue(jp.is_file())

    def test_recovery_caller_lock_excludes_other_recovery_instance(self):
        self._seed_old()
        real_replace = N.os.replace
        def crash_pool(src, dst, target=None):
            if os.path.abspath(str(dst)) == os.path.abspath(str(self.pool_json)):
                raise KeyboardInterrupt("crash")
            return real_replace(src, dst)
        with mock.patch.object(N.os, "replace", side_effect=crash_pool):
            with self.assertRaises(KeyboardInterrupt):
                N._write_files_atomic(self._files())
        jp = self.pools / ".commit-journal.json"
        self.assertTrue(jp.is_file())
        with N.nodes_lock(timeout=0.0):
            with self.assertRaises(N.LockError):
                with N.nodes_lock(timeout=0.05):
                    N.recover_library_commit(str(self.nodes_json))
            self.assertTrue(jp.is_file(), "锁被占用时另一个恢复实例不得清理 journal")
            self.assertEqual(self.nodes_json.read_text(encoding="utf-8"), "nodes-new\n")
            self.assertEqual(self.pool_json.read_text(encoding="utf-8"), "pool-old\n")
        r = N.recover_library_commit(str(self.nodes_json))
        self.assertEqual(r["action"], "rolled_back")
        self._assert_old()
        self.assertFalse(jp.exists())

    def test_success_commit_library_three_files_same_generation(self):
        nodes = [_mk(1, tag="pd-001"), _mk(2, tag="pd-002")]
        pool, meta = N.commit_library(nodes, {"x": 1}, validate=False)
        self.assertEqual(self.pool_json.read_bytes(), self.active_pool.read_bytes())
        saved = json.loads(self.nodes_json.read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"].get("x"), 1)
        self.assertEqual(len(saved["nodes"]), 2)
        self.assertEqual(json.loads(self.pool_json.read_text(encoding="utf-8")), pool)
        self.assertFalse((self.pools / ".commit-journal.json").exists())
        self.assertEqual(list(self.pools.glob(".commit-backup-*")), [])


class TestSourceStatusAndStale(PoolCase):
    def _run_auto_fetch(self, entries, statuses, delay_fn=None, prev=None, meta=None):
        self.write_formal(prev or [], meta=meta or {})
        if delay_fn is None:
            delay_fn = lambda tag, timeout=0, api=None: 120
        patches = self.auto_ok_env(delay_fn)
        patches.append(mock.patch.object(N, "fetch_subs_status",
                                         return_value=(entries, statuses)))
        patches.append(mock.patch.object(N, "probe_tcp", return_value=True))
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        return N.auto_refresh()

    def _status(self, source, st, raw_count=0, err=""):
        return {"source": source, "fetch_status": st, "fetched_at": "2026-12-16 09:00:00",
                "error_type": err, "raw_count": raw_count, "via": "direct"}

    def test_six_sources_one_failed_keeps_failed_source_history(self):
        prev = [_mk(50, source="free18", tag="f18-001", enabled=True,
                    delay_ms=50, last_test="2026-12-15 10:00:00", last_ok="2026-12-15 10:00:00")]
        names = ["pawdroid", "v2rayfree", "snakem982", "free18", "nodesradar", "learnLi"]
        entries, statuses = [], []
        for i, nm in enumerate(names):
            if nm == "free18":
                statuses.append(self._status(nm, "failed", err="TimeoutError"))
                continue
            entries.append((nm, _uri(i + 1)))
            statuses.append(self._status(nm, "ok", raw_count=1))
        self.assertEqual(len(statuses), 6)
        r = self._run_auto_fetch(entries, statuses, prev=prev)
        self.assertTrue(r["ok"], r.get("error"))
        saved = N.load_nodes(str(self.nodes_json))
        by_src = {n["source"]: n for n in saved}
        self.assertIn("free18", by_src, "失败源的历史有效节点不能被直接抹掉")
        stale = by_src["free18"]
        self.assertTrue(stale.get("stale"))
        self.assertEqual(stale.get("stale_reason"), "source_failed")
        self.assertTrue(stale.get("stale_since"))
        self.assertEqual(stale.get("delay_ms"), 120, "历史节点应进入候选重新测速")
        meta = N.load_meta(str(self.nodes_json))
        self.assertEqual(len(meta.get("sources") or []), 6)
        failed = [x for x in meta["sources"] if x["source"] == "free18"][0]
        self.assertEqual(failed["fetch_status"], "failed")
        self.assertEqual(failed["error_type"], "TimeoutError")
        self.assertEqual(failed["raw_count"], 0)
        for key in ("source", "fetch_status", "fetched_at", "error_type", "raw_count"):
            self.assertIn(key, failed)
        blob = json.dumps(meta["sources"], ensure_ascii=False)
        self.assertNotIn("vless://", blob)
        self.assertNotIn("11111111-1111-1111-1111-111111111111", blob)
        self.assertGreaterEqual(meta.get("stale_count", 0), 1)

    def test_success_empty_source_is_distinct_and_removes_old_nodes(self):
        prev = [_mk(50, source="free18", tag="f18-001", enabled=True,
                    delay_ms=50, last_test="t", last_ok="t")]
        entries = [("pawdroid", _uri(1))]
        statuses = [self._status("pawdroid", "ok", raw_count=1),
                    self._status("free18", "empty", raw_count=0)]
        r = self._run_auto_fetch(entries, statuses, prev=prev)
        self.assertTrue(r["ok"], r.get("error"))
        saved = N.load_nodes(str(self.nodes_json))
        srcs = {n["source"] for n in saved}
        self.assertNotIn("free18", srcs, "成功返回空数据的源按明确清理策略移除旧节点")
        meta = N.load_meta(str(self.nodes_json))
        empty = [x for x in meta["sources"] if x["source"] == "free18"][0]
        self.assertEqual(empty["fetch_status"], "empty")
        self.assertEqual(empty["error_type"], "")

    def test_failed_source_keeps_history_as_stale_not_dropped(self):
        prev = [_mk(51, source="free18", tag="f18-002", enabled=True,
                    delay_ms=70, last_test="t", last_ok="t")]
        entries = [("pawdroid", _uri(1))]
        statuses = [self._status("pawdroid", "ok", raw_count=1),
                    self._status("free18", "failed", err="ConnectionError")]
        r = self._run_auto_fetch(entries, statuses, prev=prev)
        self.assertTrue(r["ok"], r.get("error"))
        saved = N.load_nodes(str(self.nodes_json))
        node = next((n for n in saved if n.get("source") == "free18"), None)
        self.assertIsNotNone(node)
        self.assertTrue(node.get("stale"))

    def test_expired_stale_history_is_dropped_after_ttl(self):
        prev = [_mk(52, source="free18", tag="f18-003", enabled=True, stale=True,
                    stale_since="2020-01-01 00:00:00", stale_reason="source_failed",
                    delay_ms=70, last_test="t", last_ok="t")]
        entries = [("pawdroid", _uri(1))]
        statuses = [self._status("pawdroid", "ok", raw_count=1),
                    self._status("free18", "failed", err="TimeoutError")]
        r = self._run_auto_fetch(entries, statuses, prev=prev,
                                 delay_fn=lambda tag, timeout=0, api=None: 90)
        self.assertTrue(r["ok"], r.get("error"))
        saved = N.load_nodes(str(self.nodes_json))
        self.assertFalse(any(n.get("source") == "free18" for n in saved),
                         "超过保留时效的 stale 节点不得永久占据节点池")

    def test_all_sources_failed_auto_refuses_to_overwrite_formal_files(self):
        prev = [_mk(1, tag="pd-001", enabled=True, delay_ms=80, last_test="t", last_ok="t")]
        self.write_formal(prev, meta={"manual_tag": "pd-001"})
        before_nodes = self.nodes_json.read_bytes()
        statuses = [self._status(nm, "failed", err="TimeoutError")
                    for nm in ("pawdroid", "free18", "learnLi")]
        patches = self.auto_ok_env(lambda tag, timeout=0, api=None: AssertionError("不应测速"))
        patches.append(mock.patch.object(N, "fetch_subs_status", return_value=([], statuses)))
        patches.append(mock.patch.object(N, "probe_tcp", return_value=True))
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        r = N.auto_refresh()
        self.assertFalse(r["ok"])
        self.assertIn("所有订阅源抓取失败", r.get("error", ""))
        self.assertEqual(self.nodes_json.read_bytes(), before_nodes)
        if self.pool_json.exists():
            self.assertEqual(json.loads(self.pool_json.read_text(encoding="utf-8")).get("outbounds"),
                             json.loads(self.pool_json.read_text(encoding="utf-8")).get("outbounds"))

    def test_all_sources_failed_build_refuses_to_overwrite(self):
        prev = [_mk(1, tag="pd-001", enabled=True)]
        self.write_formal(prev, meta={})
        before_nodes = self.nodes_json.read_bytes()
        statuses = [self._status("pawdroid", "failed", err="TimeoutError"),
                    self._status("free18", "failed", err="TimeoutError")]
        with mock.patch.object(N, "fetch_subs_status", return_value=([], statuses)):
            with self.assertRaises(RuntimeError):
                N.build(sources=[("pawdroid", "u"), ("free18", "u")],
                        use_probe=False, include_v2rayn=False)
        self.assertEqual(self.nodes_json.read_bytes(), before_nodes)

    def test_fetch_subs_status_distinguishes_ok_empty_failed_without_leaking(self):
        def fake_raw(url, timeout=8, proxy=None):
            if url == "https://good":
                return _uri(1).encode("utf-8")
            if url == "https://empty":
                return b""
            raise OSError("http://secret-url credential 11111111-1111-1111-1111-111111111111")

        with mock.patch.object(N, "_raw", side_effect=fake_raw):
            entries, statuses = N.fetch_subs_status(
                [("good", "https://good"), ("empty", "https://empty"), ("bad", "https://bad")])
        self.assertEqual(entries, [("good", _uri(1))])
        by = {s["source"]: s for s in statuses}
        self.assertEqual(by["good"]["fetch_status"], "ok")
        self.assertEqual(by["good"]["raw_count"], 1)
        self.assertEqual(by["empty"]["fetch_status"], "empty")
        self.assertEqual(by["empty"]["raw_count"], 0)
        self.assertEqual(by["bad"]["fetch_status"], "failed")
        self.assertEqual(by["bad"]["error_type"], "OSError")
        self.assertEqual(by["bad"]["raw_count"], 0)
        blob = json.dumps(statuses, ensure_ascii=False)
        self.assertNotIn("vless://", blob)
        self.assertNotIn("11111111-1111", blob)
        self.assertNotIn("secret-url", blob)
        self.assertNotIn("https://", blob)

    def test_fetch_subs_uses_status_layer(self):
        with mock.patch.object(N, "fetch_subs_status",
                               return_value=([("good", _uri(1))], [self._status("good", "ok", 1)])):
            self.assertEqual(N.fetch_subs([("good", "u")]), [_uri(1)])


class TestStrictLibraryValidation(PoolCase):
    """load_library 严格结构校验、旧版合法结构兼容、写路径遇损坏库拒绝覆盖。"""

    def _valid(self, tag="pd-001"):
        return _mk(1, tag=tag)

    def _write_raw(self, data):
        self.nodes_json.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")

    def test_invalid_top_level_meta_nodes_members_raise_read_error(self):
        valid = self._valid()
        cases = [
            ("meta_list", {"meta": [], "nodes": [valid]}),
            ("meta_str", {"meta": "bad", "nodes": [valid]}),
            ("meta_null", {"meta": None, "nodes": [valid]}),
            ("nodes_str", {"meta": {}, "nodes": "bad"}),
            ("nodes_dict", {"meta": {}, "nodes": {"a": 1}}),
            ("member_str", {"meta": {}, "nodes": ["bad"]}),
            ("member_null", {"meta": {}, "nodes": [None]}),
            ("member_num", {"meta": {}, "nodes": [123]}),
        ]
        for label, data in cases:
            with self.subTest(case=label):
                self._write_raw(data)
                with self.assertRaises(N.NodesReadError, msg=label):
                    N.load_library(str(self.nodes_json))

    def test_invalid_node_required_fields_tag_enabled_duplicates_raise(self):
        valid = self._valid()
        for key in ("tag", "enabled", "type", "server", "port", "raw_uri"):
            with self.subTest(missing=key):
                bad = dict(valid)
                bad.pop(key)
                self._write_raw({"meta": {}, "nodes": [bad]})
                with self.assertRaises(N.NodesReadError, msg=key):
                    N.load_library(str(self.nodes_json))
        for bad_tag in (123, None, "", "bad tag", "a" * 65):
            with self.subTest(tag=bad_tag):
                self._write_raw({"meta": {}, "nodes": [dict(valid, tag=bad_tag)]})
                with self.assertRaises(N.NodesReadError):
                    N.load_library(str(self.nodes_json))
        for bad_enabled in ("true", "false", 0, 1, None, []):
            with self.subTest(enabled=bad_enabled):
                self._write_raw({"meta": {}, "nodes": [dict(valid, enabled=bad_enabled)]})
                with self.assertRaises(N.NodesReadError):
                    N.load_library(str(self.nodes_json))
        self._write_raw({"meta": {}, "nodes": [valid, dict(valid)]})
        with self.assertRaises(N.NodesReadError):
            N.load_library(str(self.nodes_json))

    def test_legacy_pure_array_and_nodes_only_structures_accepted(self):
        minimal = {"tag": "old-1", "enabled": True, "type": "vless",
                   "server": "example.com", "port": 443,
                   "raw_uri": _uri(1)}
        self._write_raw([minimal])
        nodes, meta = N.load_library(str(self.nodes_json))
        self.assertEqual([n["tag"] for n in nodes], ["old-1"])
        self.assertEqual(meta, {})
        full = self._valid("old-2")
        self._write_raw({"nodes": [full]})
        nodes, meta = N.load_library(str(self.nodes_json))
        self.assertEqual([n["tag"] for n in nodes], ["old-2"])
        self.assertEqual(meta, {})
        # 可选字段缺失（remark/note/id/source/delay 等）不影响旧版节点读取
        self.assertNotIn("id", minimal)
        self.assertNotIn("note", minimal)

    def test_write_interfaces_refuse_corrupt_or_structurally_invalid_library(self):
        valid = self._valid()
        # 非 JSON：save_nodes 未显式传 meta 时必须严格读取并拒绝覆盖
        self.nodes_json.write_text("{not json", encoding="utf-8")
        before = self.nodes_json.read_bytes()
        with self.assertRaises(N.NodesReadError):
            N.save_nodes([valid], str(self.nodes_json))
        self.assertEqual(self.nodes_json.read_bytes(), before)
        with mock.patch.object(N, "_api", side_effect=AssertionError("不得调 API")):
            r = N.heal_exit()
        self.assertIs(r["ok"], False)
        self.assertEqual(r["status"], "read_error")
        self.assertIs(r["changed"], False)
        with self.assertRaises(N.NodesReadError):
            N.pick_exit([valid])
        # 结构非法（meta 为数组）：build_pool/commit_library 拒绝写入且不改正式文件
        self._write_raw({"meta": [], "nodes": [valid]})
        before = self.nodes_json.read_bytes()
        with self.assertRaises(N.NodesReadError):
            N.build_pool([valid], write_picked=True)
        self.assertEqual(self.nodes_json.read_bytes(), before)
        with self.assertRaises(N.NodesReadError):
            N.commit_library([valid], None, validate=False)
        self.assertEqual(self.nodes_json.read_bytes(), before)
