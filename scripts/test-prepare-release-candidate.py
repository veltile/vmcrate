#!/usr/bin/env python3
"""No-provider candidate assembly and provenance admission regressions."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
import zipfile

SPEC = importlib.util.spec_from_file_location(
    "candidate", Path(__file__).with_name("prepare-release-candidate.py"))
C = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(C)


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.head = "a" * 40
        self.image = {"run": 22, "artifact": 33, "artifact_name": "micro-guest-images",
                      "archive_size": 44, "archive_sha256": "b" * 64}
        self.meta = {"run": {"workflow_runs": [{"id": 22, "workflow_id": C.WORKFLOW_ID,
                      "name": "guest-image", "status": "completed", "conclusion": "success"}]},
                     "artifacts": {"artifacts": [{"id": 33, "name": "micro-guest-images",
                         "size_in_bytes": 44, "expired": False, "digest": "sha256:" + "b" * 64,
                         "workflow_run": {"id": 22, "repository_id": C.REPO_ID,
                                          "head_repository_id": C.REPO_ID, "head_sha": self.head,
                                          "head_branch": "qualification/example"}}]}}

    def test_exact_producer_is_qualification_only(self):
        self.assertEqual(C.metadata(self.meta, self.image, self.head), "qualification/example")

    def test_old_artifact_from_other_head_refused(self):
        with self.assertRaisesRegex(ValueError, "provenance mismatch"):
            C.metadata(self.meta, self.image, "c" * 40)

    def test_wrong_repository_refused(self):
        self.meta["artifacts"]["artifacts"][0]["workflow_run"]["head_repository_id"] = 999
        with self.assertRaises(ValueError):
            C.metadata(self.meta, self.image, self.head)

    def test_expired_and_duplicate_artifact_refused(self):
        entry = self.meta["artifacts"]["artifacts"][0]
        entry["expired"] = True
        with self.assertRaises(ValueError):
            C.metadata(self.meta, self.image, self.head)
        entry["expired"] = False
        self.meta["artifacts"]["artifacts"].append(entry.copy())
        with self.assertRaises(ValueError):
            C.metadata(self.meta, self.image, self.head)

    def test_unsuccessful_producer_refused(self):
        self.meta["run"]["workflow_runs"][0]["conclusion"] = "failure"
        with self.assertRaises(ValueError):
            C.metadata(self.meta, self.image, self.head)

    def test_archive_traversal_or_extra_entry_refused_before_write(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            archive = root / "input.zip"
            guest = root / "guest"
            guest.mkdir()
            with zipfile.ZipFile(archive, "w") as z:
                for name in C.FILES | {"../extra"}:
                    z.writestr(name, "dummy")
            image = {"archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                     "archive_size": archive.stat().st_size}
            with self.assertRaisesRegex(ValueError, "ZIP members"):
                C.image_contents(archive, image, guest)
            self.assertEqual(list(guest.iterdir()), [])

    def test_manifest_duplicate_refused(self):
        fields = "\n".join(f"{k}=x" for k in sorted(C.ROOTFS_FIELDS))
        with self.assertRaises(ValueError):
            C.manifest_fields((fields + "\nARCH=arm64\n").encode())

    def test_wrong_arch_and_dynamic_elf_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "binary"
            header = bytearray(64)
            header[:6] = b"\x7fELF\x02\x01"
            header[18:20] = b"\xb7\x00"
            struct.pack_into("<Q", header, 32, 64)
            struct.pack_into("<HH", header, 54, 56, 1)
            path.write_bytes(header + struct.pack("<I", 2) + bytes(52))
            with self.assertRaisesRegex(ValueError, "PT_DYNAMIC"):
                C.binary_format(path, C.LINUX)
            with self.assertRaisesRegex(ValueError, "Mach-O"):
                C.binary_format(path, C.MAC)
            header[18:20] = b"\x3e\0"
            path.write_bytes(header + bytes(56))
            with self.assertRaises(ValueError):
                C.binary_format(path, C.LINUX)

    def test_no_overwrite_when_destination_appears(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            src, dst = root / "source", root / "destination"
            src.mkdir()
            dst.mkdir()
            (dst / "marker").write_text("untouched")
            with self.assertRaises(OSError):
                C.publish_new(src, dst)
            self.assertEqual((dst / "marker").read_text(), "untouched")
            self.assertTrue(src.is_dir())

    def test_wrong_review_digest_refused_without_output(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            review = root / "review.json"
            review.write_text("{}")
            args = []
            for name in ("vmcrate", "vmicro", "binaries", "archive", "metadata", "image-proof", "out"):
                args.extend(("--" + name, str(root / name)))
            args.extend(("--review", str(review), "--review-sha256", "f" * 64))
            result = subprocess.run(["python3", "-I", "-B", str(C.HERE / "prepare-release-candidate.py"),
                                     *args], capture_output=True, check=False, timeout=30)
            self.assertEqual(result.returncode, 2)
            self.assertFalse((root / "out").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
