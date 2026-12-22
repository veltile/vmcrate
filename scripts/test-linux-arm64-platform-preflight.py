#!/usr/bin/env python3
from contextlib import redirect_stderr, redirect_stdout
import errno
import hashlib
import importlib.util
from io import StringIO
import json
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch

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

    def run_mocked_preflight(self, *, ioctl_effect, open_effect=None, close_effect=None,
                             probe_empty=False, euid=0):
        args = ["preflight"]
        for name in gate.CANDIDATE_FILES:
            args.extend([f"--{name}", f"/fixture/{name}", f"--{name}-sha256", "a" * 64])
        if probe_empty:
            args.append("--probe-empty-kvm-vm")
        out, err = StringIO(), StringIO()
        with (
            patch.object(gate.sys, "argv", args),
            patch.object(gate, "verify_file", return_value="a" * 64),
            patch.object(gate.platform, "system", return_value="Linux"),
            patch.object(gate.platform, "machine", return_value="aarch64"),
            patch.object(gate.os, "geteuid", return_value=euid),
            patch.object(gate.os, "open", return_value=80, side_effect=open_effect) as device,
            patch.object(gate.os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFCHR)),
            patch.object(gate.os, "close", side_effect=close_effect) as close,
            patch("fcntl.ioctl", side_effect=ioctl_effect) as ioctl,
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            status = gate.main()
        return status, out.getvalue(), err.getvalue(), device, close, ioctl

    def test_only_expected_open_errors_skip(self):
        for code, expected in [(errno.ENOENT, 77), (errno.EACCES, 77),
                               (errno.ENODEV, 77), (errno.EIO, 2)]:
            with self.subTest(errno=code):
                status, out, err, device, close, ioctl = self.run_mocked_preflight(
                    open_effect=OSError(code, "open fixture"), ioctl_effect=[]
                )
                self.assertEqual(status, expected)
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("SKIP:" if expected == 77 else "REFUSED: KVM probe:"))
                device.assert_called_once()
                close.assert_not_called()
                ioctl.assert_not_called()

    def test_abi_mismatch_skips_but_ioctl_errors_refuse_and_close(self):
        for result, expected in [(11, 77), (OSError(errno.ENODEV, "ioctl fixture"), 2)]:
            with self.subTest(result=result):
                status, out, err, _, close, ioctl = self.run_mocked_preflight(
                    ioctl_effect=[result]
                )
                self.assertEqual(status, expected)
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("SKIP:" if expected == 77 else "REFUSED: KVM probe:"))
                ioctl.assert_called_once_with(80, gate.KVM_GET_API_VERSION)
                close.assert_called_once_with(80)

    def test_nonroot_skips_without_device_access(self):
        status, out, err, device, close, ioctl = self.run_mocked_preflight(
            euid=1000, ioctl_effect=[]
        )
        self.assertEqual(status, 77)
        self.assertEqual(out, "")
        self.assertIn("root profile", err)
        device.assert_not_called()
        close.assert_not_called()
        ioctl.assert_not_called()

    def test_create_and_close_errors_never_emit_receipt(self):
        failure = OSError(errno.EIO, "fixture")
        for ioctl_effect, close_effect, closed in [
            ([12, failure], None, [call(80)]),
            ([12, 81], [failure, None], [call(81), call(80)]),
            ([12, 81], [None, failure], [call(81), call(80)]),
        ]:
            with self.subTest(ioctl_effect=ioctl_effect, close_effect=close_effect):
                status, out, err, _, close, ioctl = self.run_mocked_preflight(
                    ioctl_effect=ioctl_effect, close_effect=close_effect, probe_empty=True
                )
                self.assertEqual(status, 2)
                self.assertEqual(out, "")
                self.assertIn("REFUSED: KVM probe:", err)
                self.assertEqual(ioctl.call_args_list, [
                    call(80, gate.KVM_GET_API_VERSION), call(80, gate.KVM_CREATE_VM, 0)
                ])
                self.assertEqual(close.call_args_list, closed)

    def test_success_receipt_does_not_claim_live_execution(self):
        status, out, err, _, close, ioctl = self.run_mocked_preflight(
            ioctl_effect=[12, 81], probe_empty=True
        )
        self.assertEqual(status, 0)
        self.assertEqual(err, "")
        receipt = json.loads(out)
        self.assertEqual(receipt["result"], "preflight_only")
        self.assertEqual(receipt["execution_level"], "unverified")
        self.assertTrue(receipt["empty_kvm_vm_created_and_closed"])
        self.assertEqual(close.call_args_list, [call(81), call(80)])
        self.assertEqual(ioctl.call_count, 2)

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
