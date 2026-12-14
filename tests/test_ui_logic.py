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


@unittest.skipUnless(shutil.which("node"), "需要 node 才能跑前端逻辑用例")
class TestObjectSelectionLogic(unittest.TestCase):
    def test_rapid_clicks_keep_both_objects(self):
        r = subprocess.run(["node", str(SCRIPT)], capture_output=True, text=True,
                           timeout=120, cwd=str(ROOT))
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-2000:])
        self.assertIn("PASS", r.stdout)


if __name__ == "__main__":
    unittest.main()
