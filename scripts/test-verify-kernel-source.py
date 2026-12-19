#!/usr/bin/env python3
"""Exercise the kernel provenance entry point without contacting GitHub."""
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().with_name("verify-kernel-source.py")
HEAD = "a" * 40
CONFIG = b"kernel config fixture\n"
IMAGE = b"kernel Image fixture\n"
REPO_ID = 1494298072


def sha(data):
    return hashlib.sha256(data).hexdigest()


class KernelSource(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.archive = self.root / "archive.zip"
        fixture = self.root / "gh"
        fixture.write_text(
            f"#!{sys.executable}\n"
            "import pathlib, sys\n"
            "if sys.argv[1:6] != ['api', '--hostname', 'github.com', '--method', 'GET']:\n"
            "    raise SystemExit(90)\n"
            "names = {'repos/bewray/vmicro/actions/runs/1/attempts/1':'attempt',\n"
            "         'repos/bewray/vmicro/actions/runs/1':'run',\n"
            "         'repos/bewray/vmicro/actions/artifacts/2':'artifact'}\n"
            "with (pathlib.Path(__file__).parent / names[sys.argv[6]]).open('rb') as stream:\n"
            "    sys.stdout.buffer.write(stream.read())\n"
        )
        fixture.chmod(0o700)
        self.repository = {"full_name": "bewray/vmicro", "id": REPO_ID}
        self.run = {
            "id": 1, "run_attempt": 1, "path": ".github/workflows/kernel.yml",
            "head_sha": HEAD, "status": "completed", "conclusion": "success",
            "repository": self.repository, "head_repository": self.repository,
        }
        self.artifact = {
            "id": 2, "name": "kernel-arm64", "expired": False,
            "workflow_run": {"id": 1, "head_sha": HEAD, "repository_id": REPO_ID,
                             "head_repository_id": REPO_ID},
        }
        self.members = [
            (".config", CONFIG, stat.S_IFREG),
            ("Image", IMAGE, stat.S_IFREG),
            ("SHA256SUMS", f"{sha(IMAGE)}  Image\n{sha(CONFIG)}  .config\n".encode(), stat.S_IFREG),
        ]

    def prepare(self, live_run=None, zip64=False, descriptor=False):
        class NonSeekable(io.BytesIO):
            def seek(self, *_args):
                raise OSError("test stream does not seek")
        output = NonSeekable() if descriptor else self.archive
        with zipfile.ZipFile(output, "w") as archive:
            for name, data, mode in self.members:
                entry = zipfile.ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = (mode | 0o644) << 16
                if zip64:
                    with archive.open(entry, "w", force_zip64=True) as stream:
                        stream.write(data)
                else:
                    archive.writestr(entry, data)
        if descriptor:
            self.archive.write_bytes(output.getvalue())
        data = self.archive.read_bytes()
        self.archive_hash = sha(data)
        self.artifact.update(size_in_bytes=len(data), digest="sha256:" + self.archive_hash)
        for name, obj in (("run", live_run or self.run), ("attempt", self.run),
                          ("artifact", self.artifact)):
            (self.root / name).write_text(json.dumps(obj))

    def invoke(self, attempt="1", image=sha(IMAGE), archive=None):
        return subprocess.run(
            [sys.executable, "-I", str(SCRIPT), str(self.archive), "1", attempt,
             HEAD, "2", "kernel-arm64", archive or self.archive_hash, image],
            env={**os.environ, "PATH": f"{self.root}:{os.environ.get('PATH', '')}"},
            capture_output=True, text=True, timeout=10,
        )

    def refused(self, result, fragment):
        self.assertEqual(2, result.returncode, result.stderr)
        self.assertEqual("", result.stdout)
        self.assertIn(fragment, result.stderr)

    def test_releases_verified_metadata_without_extraction(self):
        self.prepare()
        before = sorted(self.root.iterdir())
        result = self.invoke()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(before, sorted(self.root.iterdir()))
        self.assertEqual({
            "schema_version": 1, "source": "authenticated-github-api",
            "repository": "bewray/vmicro", "repository_id": REPO_ID,
            "workflow": ".github/workflows/kernel.yml", "run_id": 1,
            "run_attempt": 1, "head": HEAD, "artifact_id": 2,
            "artifact_name": "kernel-arm64", "archive_sha256": self.archive_hash,
            "archive_size": self.archive.stat().st_size, "image_sha256": sha(IMAGE),
        }, json.loads(result.stdout))

    def test_library_zip64_local_format_is_unsupported(self):
        self.prepare(zip64=True)
        with zipfile.ZipFile(self.archive) as archive:
            self.assertEqual(IMAGE, archive.read("Image"))
        self.refused(self.invoke(), "ZIP64")

    def test_library_zip64_directory_format_is_unsupported(self):
        # A low library threshold emits a valid, tiny ZIP64 archive.
        with mock.patch.object(zipfile, "ZIP64_LIMIT", 16):
            self.prepare()
        self.assertEqual(b"PK\x06\x07", self.archive.read_bytes()[-42:-38])
        with zipfile.ZipFile(self.archive) as archive:
            self.assertEqual(IMAGE, archive.read("Image"))
        self.refused(self.invoke(), "ZIP64 footer or locator")

    def test_ordinary_library_data_descriptor_is_supported(self):
        self.prepare(descriptor=True)
        with zipfile.ZipFile(self.archive) as archive:
            self.assertTrue(all(entry.flag_bits & 8 for entry in archive.infolist()))
        result = self.invoke()
        self.assertEqual(0, result.returncode, result.stderr)

    def test_archive_path_symlink_is_refused(self):
        self.prepare()
        archived = self.archive.with_name("actual.zip")
        self.archive.rename(archived)
        self.archive.symlink_to(archived)
        self.refused(self.invoke(), "kernel source verification refused")

    def test_wrong_workflow_repository_attempt_and_status(self):
        for changes in ({"path": ".github/workflows/not-kernel.yml"},
                        {"repository": {**self.repository, "id": 123}},
                        {"head_repository": {**self.repository, "full_name": "fork/vmicro"}},
                        {"run_attempt": 2}, {"conclusion": "failure"}):
            initial = self.run.copy()
            self.run.update(changes)
            self.prepare()
            self.refused(self.invoke(), "does not match")
            self.run = initial
        self.prepare()
        self.refused(self.invoke(attempt="2"), "only first-attempt")

    def test_rerun_is_refused_even_after_original_attempt_passed(self):
        self.prepare(live_run={**self.run, "run_attempt": 2})
        self.refused(self.invoke(), "does not match successful kernel workflow pins")

    def test_foreign_expired_or_unpinned_artifact(self):
        for changes, message in (
            ({"expired": True}, "freshness"),
            ({"id": 7}, "ID"),
            ({"workflow_run": {**self.artifact["workflow_run"], "id": 9}}, "upstream run"),
        ):
            initial = self.artifact.copy()
            self.artifact.update(changes)
            self.prepare()
            self.refused(self.invoke(), message)
            self.artifact = initial

    def test_checks_archive_and_uncompressed_image_independently(self):
        self.prepare()
        self.refused(self.invoke(image="b" * 64), "uncompressed Image")
        data = self.archive.read_bytes()
        self.archive.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        self.refused(self.invoke(), "archive bytes")

    def test_rejects_extra_member_traversal_symlink_and_internal_digest(self):
        members = self.members[:]
        for changed, message in (
            (members + [("extra", b"data", stat.S_IFREG)], "directory layout"),
            ([("../Image", IMAGE, stat.S_IFREG), *members[::2]], "exactly Image"),
            ([("Image", IMAGE, stat.S_IFLNK), *members[::2]], "unsupported archive member"),
            ([*members[:2], ("SHA256SUMS", b"not checksums", stat.S_IFREG)], "internal"),
        ):
            self.members = changed
            self.prepare()
            self.refused(self.invoke(), message)

    def test_rejects_duplicate_or_oversized_api_response(self):
        self.prepare()
        (self.root / "attempt").write_text('{"id":1,"id":1}')
        self.refused(self.invoke(), "duplicate GitHub response field")
        (self.root / "attempt").write_bytes(b"x" * (128 * 1024 + 1))
        self.refused(self.invoke(), "size bound")


if __name__ == "__main__":
    unittest.main(verbosity=2)
