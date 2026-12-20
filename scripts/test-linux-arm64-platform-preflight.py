#!/usr/bin/env python3
import hashlib
import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import call, patch
from types import SimpleNamespace
import stat

spec = importlib.util.spec_from_file_location(
    "gate", Path(__file__).with_name("linux-arm64-platform-preflight.py")
)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class PreflightTests(unittest.TestCase):
    def test_wrong_platform_stops_before_device_access(self):
        with patch.object(gate.platform, "system", return_value="Darwin"), patch.object(
            gate.os, "open"
        ) as device:
            with self.assertRaises(gate.MissingCapability):
                gate.check_kvm()
            device.assert_not_called()

    def test_empty_kvm_object_is_optional_and_closed_in_order(self):
        with patch.object(gate.platform, "system", return_value="Linux"), patch.object(
            gate.platform, "machine", return_value="aarch64"
        ), patch.object(gate.os, "geteuid", return_value=0), patch.object(
            gate.os, "open", return_value=80
        ), patch.object(gate.os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFCHR)), patch.object(
            gate.os, "close"
        ) as close, patch("fcntl.ioctl", side_effect=[12, 81, 12, OSError("fixture")]) as ioctl:
            self.assertEqual(gate.check_kvm(True), 12)
            self.assertEqual(close.call_args_list, [call(81), call(80)])
            self.assertEqual(ioctl.call_args_list, [
                call(80, gate.KVM_GET_API_VERSION), call(80, gate.KVM_CREATE_VM, 0)
            ])
            close.reset_mock()
            ioctl.reset_mock()
            self.assertEqual(gate.check_kvm(), 12)
            ioctl.assert_called_once_with(80, gate.KVM_GET_API_VERSION)
            close.assert_called_once_with(80)

    def test_artifact_hash_and_type_are_checked(self):
        with TemporaryDirectory() as item:
            root = Path(item)
            artifact = root / "artifact"
            artifact.write_bytes(b"fixture")
            artifact.chmod(0o700)
            expected = hashlib.sha256(b"fixture").hexdigest()
            self.assertEqual(gate.verify_file(artifact, expected), expected)
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                gate.verify_file(artifact, "0" * 64)
            link = root / "link"
            link.symlink_to(artifact)
            with self.assertRaises(OSError):
                gate.verify_file(link, expected)


if __name__ == "__main__":
    unittest.main()
