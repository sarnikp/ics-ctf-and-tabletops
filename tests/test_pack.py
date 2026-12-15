"""CI checks: artifacts are reproducible and every solver recovers an accepted flag."""
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import ctf  # noqa: E402

FLAG_RE = re.compile(r"ICSCTF\{[^}]+\}")


class TestPack(unittest.TestCase):
    def test_artifacts_reproducible(self):
        r = subprocess.run([sys.executable, str(ROOT / "generators/build_challenges.py"), "--check"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_solvers_find_accepted_flags(self):
        db = ctf.load()
        for ch in db["challenges"]:
            num = ch["id"][:2]
            with self.subTest(challenge=ch["id"]):
                out = subprocess.run([sys.executable, str(ROOT / f"solutions/solvers/solve_{num}.py")],
                                     capture_output=True, text=True, check=True).stdout
                flags = FLAG_RE.findall(out)
                self.assertTrue(flags, out)
                self.assertTrue(ctf.is_correct(db, num, flags[-1]), flags[-1])

    def test_wrong_flag_rejected(self):
        self.assertFalse(ctf.is_correct(ctf.load(), "01", "ICSCTF{nope}"))

    def test_every_challenge_has_readme_and_writeup(self):
        for ch in ctf.load()["challenges"]:
            self.assertTrue((ROOT / "challenges" / ch["id"] / "README.md").exists(), ch["id"])
            self.assertTrue((ROOT / "solutions" / f"{ch['id']}.md").exists(), ch["id"])


if __name__ == "__main__":
    unittest.main()
