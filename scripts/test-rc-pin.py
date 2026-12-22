"""Check source-pair selection against real temporary Git objects, without running a VM."""
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).with_name("resolve-rc-pin.py")
A, B = "1" * 40, "2" * 40


class PairPin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("commit", "--allow-empty", "-qm", "fixture")
        self.sha = self.git("rev-parse", "HEAD")
        self.pin = self.root / "release" / "vmicro.sha"
        self.pin.parent.mkdir()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], text=True).strip()

    def save(self):
        self.git("add", "release")
        self.git("commit", "-qm", "pin")
        self.sha = self.git("rev-parse", "HEAD")

    def read(self, event="push", requested="", crate=None):
        return subprocess.run([sys.executable, "-I", str(SCRIPT), str(self.root),
                               crate or self.sha, event, requested],
                              text=True, capture_output=True, check=False)

    def test_automatic_build_requires_a_committed_pin(self):
        self.assertNotEqual(self.read().returncode, 0)
        self.pin.write_text(A + "\n")
        self.assertNotEqual(self.read().returncode, 0)
        self.save()
        self.pin.write_text(B + "\n")
        for event in ["pull_request", "push"]:
            self.assertEqual(self.read(event).stdout.strip(), A)
        self.assertNotEqual(self.read("push", B).returncode, 0)

    def test_manual_builds_require_full_and_matching_revisions(self):
        self.assertEqual(self.read("workflow_dispatch", A).stdout.strip(), A)
        self.assertNotEqual(self.read("workflow_dispatch", "main").returncode, 0)
        self.pin.write_text(B + "\n")
        self.save()
        self.assertNotEqual(self.read("workflow_dispatch", A).returncode, 0)
        self.assertEqual(self.read("workflow_dispatch", B).stdout.strip(), B)
        self.assertNotEqual(self.read(crate=A).returncode, 0)
        self.assertNotEqual(self.read(crate="main").returncode, 0)

    def test_malformed_pin_is_not_overridden(self):
        self.pin.write_text("main\n" + A + "\n")
        self.save()
        self.assertNotEqual(self.read().returncode, 0)
        self.assertNotEqual(self.read("workflow_dispatch", A).returncode, 0)

    def test_symlink_pin_is_refused(self):
        self.pin.symlink_to(A)
        self.save()
        self.assertNotEqual(self.read().returncode, 0)


if __name__ == "__main__":
    unittest.main()
