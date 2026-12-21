#!/usr/bin/env python3
"""Offline CLI checks for the macOS native release gate (no VM or signing)."""
import hashlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = "a" * 40
RUNTIME = "b" * 40
RUN = "12345"
KERNEL = b"synthetic kernel bytes\n"
DIGEST = hashlib.sha256(KERNEL).hexdigest()
EMPTY = hashlib.sha256(b"").hexdigest()
HELPER = b"synthetic helper bytes\n"
HELPER_DIGEST = hashlib.sha256(HELPER).hexdigest()
FILES = (
    ".veltile-native-beta", "README.md", "vmcrate", "vmicro.sha256",
    "bin/vmcrate", "bin/vmicro", "bin/vz-micro", "demo/veltile.yaml",
    "demo/image/vmlinux", "demo/image/rootfs.ext4", "demo/root/vmagent",
    "demo/root/fixture", "BUILD-MANIFEST.txt",
)
MAC_ONLY = unittest.skipUnless(sys.platform == "darwin", "macOS VZ layout verifier")


class ReleasePins(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.bundle = root / "bundle"
        self.repo = root / "vmcrate" / "scripts"
        self.repo.mkdir(parents=True)
        for name in ("verify-native-release.py", "verify-native-bundle.sh"):
            shutil.copyfile(HERE / name, self.repo / name)
        vmicro = root / "vmicro"
        (vmicro / "scripts").mkdir(parents=True)
        verifier = self.signature_checker = vmicro / "scripts" / "check-vz-helper.sh"
        verifier.write_text("#!/bin/sh\nexit 0\n")
        verifier.chmod(0o700)
        (vmicro / "guest" / "micro").mkdir(parents=True)
        (vmicro / "guest" / "micro" / "manifest.arm64").write_text(f"SHA256_KERNEL={DIGEST}\n")

        for name in FILES:
            path = self.bundle / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"fixture")
            path.chmod(0o700)
        (self.bundle / "demo/image/vmlinux").write_bytes(KERNEL)
        (self.bundle / "bin/vz-micro").write_bytes(HELPER)
        runtime_digest = hashlib.sha256(b"fixture").hexdigest()
        (self.bundle / "vmicro.sha256").write_text(f"{runtime_digest}  bin/vmicro\n")
        self.manifest = {
            "source_state": "clean",
            "vmcrate_source_ref": REPO,
            "vmcrate_version": "test",
            "vmcrate_source_snapshot": f"head={REPO};commit_ish=clean-tree;dirty_tree_status_sha256={EMPTY}",
            "vmicro_source_ref": RUNTIME,
            "vmicro_version": "test",
            "vmicro_source_snapshot": f"head={RUNTIME};commit_ish=clean-tree;dirty_tree_status_sha256={EMPTY}",
            "kernel_source_run": RUN,
            "kernel_sha256": DIGEST,
            "kernel_pinned_sha256": DIGEST,
            "kernel_pin_verdict": "MATCH",
            "helper_sha256": HELPER_DIGEST,
            "helper_input_sha256": HELPER_DIGEST,
            "helper_signature_check": "passed",
            "vmcrate_profile": "release",
            "vmicro_profile": "release",
            "vz_micro_profile": "release",
            "vmagent_profile": "release",
            "vmagent_sha256": runtime_digest,
            "image_digest": "sha256:" + DIGEST,
            "toolchain_version": "rustc fixture",
            "toolchain_cargo": "cargo fixture",
            "reproducibility": "fixture",
        }

    def inventory(self, suffix=""):
        manifest = "".join(f"{key}={value}\n" for key, value in self.manifest.items())
        (self.bundle / "BUILD-MANIFEST.txt").write_text(manifest + suffix)
        sums = "".join(
            f"{hashlib.sha256((self.bundle / name).read_bytes()).hexdigest()}  {name}\n"
            for name in sorted(FILES)
        )
        (self.bundle / "SHA256SUMS").write_text(sums)
        return hashlib.sha256(sums.encode()).hexdigest()

    def invoke(self, sums, crate=REPO, runtime=RUNTIME, run=RUN, kernel=DIGEST,
               helper=HELPER_DIGEST):
        helper_arg = [] if helper is None else ["--helper-sha256", helper]
        return subprocess.run(
            [sys.executable, "-I", str(self.repo / "verify-native-release.py"),
             str(self.bundle), crate, runtime, run, kernel, sums, *helper_arg],
            capture_output=True, text=True, timeout=15,
        )

    def refused(self, result, message):
        self.assertEqual(2, result.returncode, result.stderr)
        self.assertIn(message, result.stderr)
        self.assertNotIn("NATIVE_RELEASE_PINS_VERIFIED", result.stdout)

    @MAC_ONLY
    def test_good_complete_bundle_and_separate_diagnostic(self):
        result = self.invoke(self.inventory())
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("NATIVE_RELEASE_PINS_VERIFIED", result.stdout)
        self.manifest["kernel_source_run"] = "absent"
        self.refused(self.invoke(self.inventory()), "kernel_source_run")
        old = subprocess.run(
            ["/bin/bash", str(self.repo / "verify-native-bundle.sh"), str(self.bundle)],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(0, old.returncode, old.stderr)
        self.assertIn("NATIVE_BETA_VERIFY_OK", old.stdout)

    @MAC_ONLY
    def test_standalone_rejects_extra_files_and_never_dispatches_live_flags(self):
        self.inventory()
        (self.bundle / "extra").write_bytes(b"fixture")
        diag = str(self.repo / "verify-native-bundle.sh")
        for args, reason in (([str(self.bundle)], "unexpected entries"),
                             (["--bundle", str(self.bundle)], "usage:"),
                             (["--verify-only", str(self.bundle)], "usage:")):
            with self.subTest(args=args):
                result = subprocess.run(
                    ["/bin/bash", diag, *args], capture_output=True, text=True, timeout=15,
                )
                self.refused(result, reason)

    def test_duplicate_missing_and_unknown_fields(self):
        self.refused(self.invoke(self.inventory("kernel_source_run=12345\n")), "repeats")
        self.refused(self.invoke(self.inventory("sneaky_key=1\n")), "unknown or malformed")
        del self.manifest["kernel_source_run"]
        self.refused(self.invoke(self.inventory()), "missing: kernel_source_run")

    def test_clean_state_and_source_snapshot(self):
        self.manifest["source_state"] = "dirty"
        self.refused(self.invoke(self.inventory()), "source_state")
        self.manifest["source_state"] = "clean"
        self.manifest["vmicro_source_snapshot"] = "head=" + REPO
        self.refused(self.invoke(self.inventory()), "vmicro_source_snapshot")

    def test_rejects_unrelated_pin_inputs(self):
        sums = self.inventory()
        for kwargs, reason in (
            ({"crate": "a" * 39}, "invalid vmcrate commit pin"),
            ({"runtime": "c" * 40}, "vmicro_source_ref"),
            ({"run": "absent"}, "invalid kernel CI run pin"),
            ({"run": "12346"}, "kernel_source_run"),
            ({"kernel": "1" * 64}, "kernel_sha256"),
        ):
            with self.subTest(reason=reason):
                self.refused(self.invoke(sums, **kwargs), reason)

    def test_rehashed_manifest_cannot_replace_independent_inventory(self):
        trusted = self.inventory()
        self.manifest["toolchain_version"] = "rustc other"
        self.inventory()
        self.refused(self.invoke(trusted), "independently pinned inventory")

    def test_kernel_bytes_even_if_inventory_is_pinned(self):
        (self.bundle / "demo/image/vmlinux").write_bytes(b"changed bytes")
        self.refused(self.invoke(self.inventory()), "packaged kernel bytes")

    def test_strict_helper_pin_is_required_and_validated(self):
        sums = self.inventory()
        self.refused(self.invoke(sums, helper=None), "--helper-sha256")
        self.refused(self.invoke(sums, helper="a" * 63), "invalid helper SHA-256 pin")

    def test_rehashed_helper_and_manifest_cannot_replace_approved_helper(self):
        replacement = b"unapproved earlier helper bytes"
        (self.bundle / "bin/vz-micro").write_bytes(replacement)
        replacement_digest = hashlib.sha256(replacement).hexdigest()
        self.manifest["helper_sha256"] = self.manifest["helper_input_sha256"] = replacement_digest
        self.refused(self.invoke(self.inventory()), "mismatch: helper_sha256")

    def test_both_helper_manifest_fields_independently_match_pin(self):
        self.manifest["helper_input_sha256"] = "d" * 64
        self.refused(self.invoke(self.inventory()), "mismatch: helper_input_sha256")

    def test_claimed_pinned_helper_must_match_packaged_bytes(self):
        (self.bundle / "bin/vz-micro").write_bytes(b"wrong bytes")
        self.refused(self.invoke(self.inventory()), "packaged helper bytes")

    @MAC_ONLY
    def test_matching_pins_do_not_override_signature_refusal(self):
        self.signature_checker.write_text("#!/bin/sh\necho 'fixture signature refusal' >&2\nexit 1\n")
        self.refused(self.invoke(self.inventory()), "fixture signature refusal")

    @MAC_ONLY
    def test_signature_checker_mutation_cannot_pass_strict_gate(self):
        self.signature_checker.write_text(
            '#!/bin/sh\nprintf "changed fixture helper" > "$1"\n')
        self.refused(self.invoke(self.inventory()), "helper bytes changed during verification")

    @MAC_ONLY
    def test_pinned_inventory_still_checks_every_file(self):
        sums = self.inventory()
        (self.bundle / "demo/root/vmagent").write_bytes(b"changed agent")
        self.refused(self.invoke(sums), "native release verification refused")


if __name__ == "__main__":
    unittest.main(verbosity=2)
