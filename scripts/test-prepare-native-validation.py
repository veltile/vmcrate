#!/usr/bin/env python3
"""Offline tests of validation packaging, never a provider or product guest."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

S = Path(__file__).resolve().with_name("prepare-native-validation.py")
spec = importlib.util.spec_from_file_location("packaging", S)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Validation(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.p = Path(self.temp.name).resolve()

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.p), *args], check=True,
                              capture_output=True).stdout.decode().strip()

    def test_exact_source_export_and_zero_length_blob(self):
        self.git("init")
        (self.p / "dir").mkdir()
        (self.p / "dir/a").write_bytes(b"a")
        (self.p / "empty").touch()
        self.git("add", ".")
        tree = self.git("write-tree")
        (self.p / "dir/a").write_bytes(b"working tree different")
        out = self.p / "out"
        entries = m.export(self.p, tree, out)
        self.assertEqual((out / "dir/a").read_bytes(), b"a")
        self.assertEqual((out / "empty").read_bytes(), b"")
        (out / "dir/a").write_bytes(b"bad")
        with self.assertRaises(ValueError):
            m.check_snapshot(out, entries)

    def test_tree_refuses_symlink(self):
        self.git("init")
        (self.p / "regular").write_text("payload")
        (self.p / "symlink").symlink_to("regular")
        self.git("add", ".")
        with self.assertRaises(ValueError):
            m.manifest_entries(self.p, self.git("write-tree"))

    def test_tree_refuses_extra_directory_and_file(self):
        self.git("init")
        (self.p / "regular").write_text("payload")
        self.git("add", ".")
        out = self.p / "out"
        entries = m.export(self.p, self.git("write-tree"), out)
        (out / "extra").mkdir()
        with self.assertRaises(ValueError):
            m.check_snapshot(out, entries)
        (out / "extra").rmdir()
        (out / "unknown").write_text("unexpected")
        with self.assertRaises(ValueError):
            m.check_snapshot(out, entries)

    def test_exclusive_directory_publish_does_not_replace(self):
        stage, dest = self.p / "stage", self.p / "dest"
        stage.mkdir()
        dest.mkdir()
        (dest / "retained").write_text("untouched")
        with self.assertRaises(OSError):
            m.publish_new(stage, dest)
        self.assertEqual((dest / "retained").read_text(), "untouched")
        self.assertTrue(stage.is_dir())

    def test_duplicate_metadata_refused(self):
        path = self.p / "metadata"
        path.write_text('{"mode":"validation-only","mode":"release"}')
        with self.assertRaises(ValueError):
            m.load_json(path)

    def test_static_elf_rejects_wrong_machine_interp_needed(self):
        path = self.p / "bin"
        def elf(machine, program=1, extra=b""):
            header = b"\x7fELF\x02\x01\x01" + b"\0" * 9
            header += struct.pack("<HHIQQQIHHHHHH", 2, machine, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
            first = struct.pack("<IIQQQQQQ", 1, 5, 176, 0, 0, 1, 1, 1)
            second = struct.pack("<IIQQQQQQ", program, 0, 177, 0, 0, len(extra), len(extra), 1)
            path.write_bytes(header + first + second + b"x" + extra)
            path.chmod(0o700)
        elf(62)
        with self.assertRaises(ValueError):
            m.static_arm64(path)
        elf(183, 3)
        with self.assertRaises(ValueError):
            m.static_arm64(path)
        elf(183, 2, struct.pack("<QQQQ", 1, 0, 0, 0))
        with self.assertRaises(ValueError):
            m.static_arm64(path)
        # Minimal metadata shape only; the production path uses actual rustc.
        elf(183)
        m.static_arm64(path)

    def test_rootfs_image_digest_exact_length_and_bytes(self):
        a, b = self.p / "kernel", self.p / "root"
        a.write_bytes(b"one")
        b.write_bytes(b"two")
        first = m.image_digest(a, b)
        b.write_bytes(b"too")
        self.assertNotEqual(first, m.image_digest(a, b))

    def test_fixture_requires_reviewed_contract(self):
        path = self.p / "scripts"
        path.mkdir()
        script = path / "build-native-beta.sh"
        script.write_bytes(m.FIXTURE_BEGIN + b'old fixture\nRUST\n')
        with self.assertRaises(ValueError):
            m.fixture_source(self.p)
        source = b'e2e-contract-v1 e2e-exit e2e-log\n'
        script.write_bytes(m.FIXTURE_BEGIN + source + b'RUST\n')
        self.assertEqual(m.fixture_source(self.p), source)

    def test_guest_receipt_exact_pins_and_artifact_tampering(self):
        from types import SimpleNamespace
        kit = self.p / "kit"
        kit.mkdir()
        engine = self.p / "engine"
        engine.mkdir()
        (engine / "Cargo.lock").write_text("lock")
        fixture = b"fixture\n"
        args = SimpleNamespace(vmcrate_tree="a" * 40, vmicro_tree="b" * 40)
        # Real valid static binaries are covered by the end-to-end synthetic
        # CLI run. Here test the receipt rejection before any ELF read.
        (kit / "vmagent").write_bytes(b"agent")
        (kit / "fixture").write_bytes(b"fixture")
        m.write_json(kit / "guest-input.json", {
            "schema": m.SCHEMA, "mode": "validation-only", "vmcrate_tree": args.vmcrate_tree,
            "vmicro_tree": args.vmicro_tree, "target": m.TARGET, "rustc": "rustc", "cargo": "cargo",
            "vmicro_cargo_lock_sha256": m.digest(engine / "Cargo.lock"),
            "fixture_source_sha256": m.hashlib.sha256(fixture).hexdigest(),
            "artifacts": {"vmagent": m.digest(kit/"vmagent"), "fixture": m.digest(kit/"fixture")},
            "rootfs": "not-built", "provider": "not-run",
        })
        receipt = m.digest(kit / "guest-input.json")
        (kit / "fixture").write_bytes(b"replaced")
        with self.assertRaisesRegex(ValueError, "exact sources and artifacts"):
            m.verify_guest(kit, receipt, args, engine, fixture, ("rustc", "cargo"))

    def test_mac_assembly_non_darwin_refuses_before_output(self):
        if m.platform.system() == "Darwin":
            self.skipTest("non-Darwin refusal only")
        with self.assertRaises(ValueError):
            m.pressure()


if __name__ == "__main__":
    unittest.main(verbosity=2)
