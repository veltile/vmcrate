#!/usr/bin/env python3
"""Local CLI tests for release assembly preflight; no build, signing or network."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
IMAGE = b"fixture image"
HELPER = b"fixture helper"
HEAD = "c" * 40
ZIP = "d" * 64


def sha(data):
    return hashlib.sha256(data).hexdigest()


class ReleasePreflight(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name).resolve()
        self.crate = self.root / "vmcrate"
        self.runtime = self.root / "vmicro"
        for repo in (self.crate, self.runtime):
            (repo / "scripts").mkdir(parents=True)
            self.git(repo, "init", "-q")
            self.git(repo, "remote", "add", "origin", f"https://github.com/veltile/{repo.name}.git")
        self.script = self.crate / "scripts" / "prepare-native-release.py"
        shutil.copyfile(HERE / self.script.name, self.script)
        self.metadata = {
            "schema_version": 1, "source": "authenticated-github-api", "repository": "veltile/vmicro",
            "repository_id": 1494298072, "workflow": ".github/workflows/kernel.yml",
            "run_id": 1, "run_attempt": 1, "head": HEAD, "artifact_id": 2,
            "artifact_name": "kernel-arm64", "archive_sha256": ZIP, "image_sha256": sha(IMAGE),
            "archive_size": 10,
        }
        self.install_kernel_verifier()
        (self.runtime / "scripts" / "check-vz-helper.sh").write_text("test -f \"$1\"\n")
        manifest = self.runtime / "guest" / "micro" / "manifest.arm64"
        manifest.parent.mkdir(parents=True)
        manifest.write_text(f"SHA256_KERNEL={sha(IMAGE)}\n")
        (self.crate / ".gitignore").write_text("ignored-build/\n")
        self.crate_ref = self.commit(self.crate)
        self.runtime_ref = self.commit(self.runtime)
        self.image = self.root / "Image"
        self.image.write_bytes(IMAGE)
        self.helper = self.root / "helper"
        self.helper.write_bytes(HELPER)
        self.helper.chmod(0o700)
        self.archive = self.root / "archive"

    def install_kernel_verifier(self):
        (self.crate / "scripts" / "verify-kernel-source.py").write_text(
            "import sys\n"
            f"assert sys.argv[2:] == {['1', '1', HEAD, '2', 'kernel-arm64', ZIP, sha(IMAGE)]!r}\n"
            f"print({json.dumps(self.metadata)!r})\n"
        )

    def git(self, repo, *args):
        return subprocess.check_output(
            ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "-c", "commit.gpgSign=false", "-c", "core.hooksPath=/dev/null",
             "-C", str(repo), *args], text=True, timeout=15,
        ).strip()

    def commit(self, repo):
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-qm", "fixture")
        return self.git(repo, "rev-parse", "HEAD")

    def invoke(self, crate=None, runtime=None, helper=None):
        return subprocess.run([
            sys.executable, "-I", "-B", str(self.script),
            crate or self.crate_ref, runtime or self.runtime_ref, str(self.archive), "1", "1",
            HEAD, "2", "kernel-arm64", ZIP, str(self.image), sha(IMAGE),
            str(helper or self.helper), sha(HELPER),
        ], capture_output=True, text=True, timeout=20)

    def refused(self, result, reason):
        self.assertEqual(2, result.returncode, result.stderr)
        self.assertFalse(result.stdout)
        self.assertIn(reason, result.stderr)

    def test_clean_exact_sources_verified_without_build(self):
        result = self.invoke()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual({
            "schema_version": 1, "status": "inputs_verified_not_built",
            "vmcrate_commit": self.crate_ref, "vmicro_commit": self.runtime_ref,
            "kernel": self.metadata, "helper_sha256": sha(HELPER),
        }, json.loads(result.stdout))

    def test_wrong_commit_or_origin(self):
        self.refused(self.invoke(crate="a" * 40), "vmcrate HEAD")
        self.refused(self.invoke(runtime="a" * 40), "vmicro HEAD")
        self.git(self.runtime, "remote", "set-url", "origin", "https://github.com/wrong/vmicro.git")
        self.refused(self.invoke(), "expected upstream")

    def test_ignored_build_input_or_hidden_index_change(self):
        ignored = self.crate / "ignored-build"
        ignored.mkdir()
        marker = ignored / "candidate"
        marker.write_text("fixture")
        self.refused(self.invoke(), "ignored files")
        marker.unlink()
        ignored.rmdir()
        self.git(self.crate, "update-index", "--assume-unchanged", ".gitignore")
        self.refused(self.invoke(), "assumed-unchanged")

    def test_mismatched_assets_and_symlink(self):
        self.helper.write_bytes(b"wrong")
        self.refused(self.invoke(), "helper binary digest")
        self.helper.write_bytes(HELPER)
        alias = self.root / "helper-link"
        alias.symlink_to(self.helper)
        self.refused(self.invoke(helper=alias), "native release preflight refused")
        self.image.write_bytes(b"wrong")
        self.refused(self.invoke(), "staged Image digest")

    def test_exact_kernel_receipt_mismatch_refused(self):
        self.metadata["artifact_id"] = 3
        self.install_kernel_verifier()
        self.crate_ref = self.commit(self.crate)
        self.refused(self.invoke(), "kernel verifier receipt")


if __name__ == "__main__":
    unittest.main(verbosity=2)
