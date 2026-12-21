#!/usr/bin/env python3
"""Offline host packer admission tests; no native tools are called."""
import os
from pathlib import Path
import runpy
import stat
import tarfile
import tempfile
import unittest

pkg = runpy.run_path(str(Path(__file__).with_name("package-macos-host.py")))
NATIVE = bytes.fromhex("cffaedfe0c0000010000000002000000") + bytes(32)

class HostPackageTest(unittest.TestCase):
    def fixture(self):
        return {name: b"fixture" for name in pkg["EXPECTED"]}

    def test_native_profile_and_leaks(self):
        pkg["check_native"](NATIVE + b"/tmp/vmicrodefaultabsentloaded", "fixture")
        for bad in (b"\x7fELF", bytes(8) + NATIVE[8:], NATIVE + b"/Users/user/test",
                    NATIVE + b"/private/tmp/another", NATIVE + b"/tmp/veltile-build/file",
                    NATIVE + b"/var/folders/random"):
            with self.assertRaises(ValueError):
                pkg["check_native"](bad, "fixture")

    def test_never_read_special_or_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "real").write_bytes(b"pinned")
            (root / "link").symlink_to(root / "real")
            os.mkfifo(root / "fifo")
            self.assertEqual(pkg["hold_bytes"](root / "real"), b"pinned")
            with self.assertRaises(OSError):
                pkg["hold_bytes"](root / "link")
            with self.assertRaises(ValueError):
                pkg["hold_bytes"](root / "fifo")

    def test_inventory_and_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp) / "fresh.tar.xz"
            payload = self.fixture()
            pkg["pack"](t, payload)
            self.assertEqual(stat.S_IMODE(t.stat().st_mode), 0o600)
            with tarfile.open(t) as f:
                self.assertEqual({m.name for m in f}, {pkg["OUT_ROOT"] + "/" + k for k in payload})
            before = t.read_bytes()
            with self.assertRaises(ValueError):
                pkg["pack"](t, payload)
            self.assertEqual(t.read_bytes(), before)

    def test_extra_or_omitted_member_refused_before_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "bad.tar.xz"
            for extra in ("demo/rootfs.ext4", "image/vmlinux", "../vmcrate", "bin/vmagent"):
                payload = self.fixture()
                payload[extra] = b"unwanted"
                with self.assertRaises(ValueError):
                    pkg["pack"](target, payload)
            payload = self.fixture()
            del payload["bin/vz-micro"]
            with self.assertRaises(ValueError):
                pkg["pack"](target, payload)
            self.assertFalse(target.exists())

if __name__ == "__main__":
    unittest.main()
