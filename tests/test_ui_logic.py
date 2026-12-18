"""跑 Node 里的选卡并发用例（tests/ui_objects_test.mjs）。

没有 node 时跳过，不假装通过：它验证的是「快速连点两张卡片不互相覆盖」，
纯 Python 断言不到这段 JS 逻辑。
"""
from __future__ import annotations

import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "tests" / "ui_objects_test.mjs"
COORD_SCRIPT = ROOT / "tests" / "ui_coord_test.mjs"
SECURITY_SCRIPT = ROOT / "tests" / "ui_security_test.mjs"


@unittest.skipUnless(shutil.which("node"), "需要 node 才能跑前端逻辑用例")
class TestObjectSelectionLogic(unittest.TestCase):
    def test_rapid_clicks_keep_both_objects(self):
        r = subprocess.run(["node", str(SCRIPT)], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=120, cwd=str(ROOT),
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-2000:])
        self.assertIn("PASS", r.stdout)

    def test_coordination_failures_and_stale_state(self):
        r = subprocess.run(["node", str(COORD_SCRIPT)], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=120, cwd=str(ROOT),
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-3000:])
        self.assertIn("PASS", r.stdout)

    def test_dynamic_content_uses_data_attrs_and_delegation(self):
        r = subprocess.run(["node", str(SECURITY_SCRIPT)], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=120, cwd=str(ROOT),
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-3000:])
        self.assertIn("PASS", r.stdout)


if __name__ == "__main__":
    unittest.main()
