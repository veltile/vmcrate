#!/usr/bin/env python3
"""Synthetic release-evidence contract tests. These are not live qualification."""
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().with_name("verify-release-qualification.py")
TARGET = "aarch64-unknown-linux-musl"
PROFILE = "linux-firecracker"
CASES = ("cold-install", "guest-exec-stats-logs", "resume-persistence",
         "owned-stop-destroy", "tui", "isolation", "offline-regressions", "compile-target")

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def dump(path, data):
    path.write_text(json.dumps(data, sort_keys=True) + "\n")

def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], check=True,
                          capture_output=True, text=True).stdout.strip()

class QualificationTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.app = self.root / "vmcrate"
        self.engine = self.root / "vmicro"
        self.artifacts = self.root / "artifacts"
        self.bundle = self.artifacts / TARGET
        self.evidence = self.root / "evidence"
        self.approval = self.root / "independent-review.json"
        self.artifacts.mkdir()
        self.bundle.mkdir()
        self.evidence.mkdir()
        kernel = b"synthetic kernel"
        self.pair = {}
        for repo in ("vmcrate", "vmicro"):
            source = self.root / repo
            source.mkdir()
            git(source, "init")
            git(source, "remote", "add", "origin", "https://github.com/veltile/" + repo + ".git")
            (source / "Cargo.toml").write_text('[package]\nversion = "0.1.9"\n')
            (source / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.100.1"\n')
            if repo == "vmicro":
                protocol = source / "crates/micro-rpc/src"
                protocol.mkdir(parents=True)
                (protocol / "lib.rs").write_text("pub const PROTOCOL_VERSION: u8 = 2;\n")
                guest = source / "guest/micro"
                guest.mkdir(parents=True)
                (guest / "manifest.arm64").write_text("SHA256_KERNEL=" + hashlib.sha256(kernel).hexdigest() + "\n")
            git(source, "add", "-A")
            git(source, "-c", "user.name=Test", "-c", "user.email=fixture@example.invalid",
                "commit", "-m", "fixture")
            self.pair[repo] = {"commit": git(source, "rev-parse", "HEAD"),
                              "tree": git(source, "rev-parse", "HEAD^{tree}"), "version": "0.1.9"}
        self.pair.update({"rpc_protocol": 2, "rustc": "rustc 1.100.1 (fixture)",
                          "cargo": "cargo 1.100.1 (fixture)"})
        dump(self.bundle / "BUILD-MANIFEST.json", {"schema": 1, "kind": "linux-native",
             "target": TARGET, "pair": self.pair})
        self.write_bundle("README.md", b"Synthetic only")
        self.write_bundle("vmcrate", b"Synthetic wrapper", executable=True)
        elf = b"\x7fELF\x02\x01" + b"\0" * 12 + b"\xb7\x00"
        for name in ("bin/vmcrate", "bin/vmicro", "guest/vmagent", "vendor/firecracker", "vendor/jailer"):
            self.write_bundle(name, elf, executable=True)
        self.write_bundle("guest/vmlinux", kernel)
        self.write_bundle("guest/rootfs.ext4", b"synthetic image")
        self.write_bundle("vmicro.sha256", (sha(self.bundle / "bin/vmicro") + "  bin/vmicro\n").encode())
        self.inventory()
        self.review = {"schema": 1, "mode": "preview", "profiles": [PROFILE], "pair": self.pair,
                       "bundles": {TARGET: {"inventory_sha256": sha(self.bundle / "SHA256SUMS"),
                                           "native_mac_pins": None}}, "reviewed_cases": []}
        for case in CASES:
            proof = self.evidence / (case + ".json")
            log = self.evidence / (case + ".log")
            log.write_text("SYNTHETIC fixture for: " + case + "\n")
            kind = {"offline-regressions": "fixture", "compile-target": "cross"}.get(case, "nested-kvm")
            dump(proof, {"schema": 1, "pair": self.pair, "target": TARGET, "profile": PROFILE,
                         "case": case, "kind": kind, "verdict": "PASS",
                         "inventory_sha256": sha(self.bundle / "SHA256SUMS"), "log_sha256": sha(log)})
            self.review["reviewed_cases"].append({"profile": PROFILE, "case": case, "receipt": proof.name,
                                                  "receipt_sha256": sha(proof), "log": log.name,
                                                  "log_sha256": sha(log), "review_source": "independently-reviewed-bytes"})

    def write_bundle(self, name, data, *, executable=False):
        path = self.bundle / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        if executable:
            path.chmod(0o755)

    def inventory(self):
        files = [path for path in self.bundle.rglob("*") if path.is_file() and path.name != "SHA256SUMS"]
        (self.bundle / "SHA256SUMS").write_text("".join(sha(path) + "  " + path.relative_to(self.bundle).as_posix() + "\n"
                                                       for path in sorted(files)))

    def reseal_bundle(self):
        self.inventory()
        self.review["bundles"][TARGET]["inventory_sha256"] = sha(self.bundle / "SHA256SUMS")
        for row in self.review["reviewed_cases"]:
            proof = self.evidence / row["receipt"]
            body = json.loads(proof.read_text())
            body["inventory_sha256"] = sha(self.bundle / "SHA256SUMS")
            dump(proof, body)
            row["receipt_sha256"] = sha(proof)

    def mutate_proof(self, **changes):
        row = self.review["reviewed_cases"][0]
        path = self.evidence / row["receipt"]
        data = json.loads(path.read_text())
        data.update(changes)
        dump(path, data)
        row["receipt_sha256"] = sha(path)

    def run_gate(self, *, pin=None, mode="preview", profile=PROFILE):
        dump(self.approval, self.review)
        cmd = [sys.executable, "-I", "-B", str(SCRIPT), "--mode", mode, "--profile", profile,
               "--approval", str(self.approval), "--approval-sha256", pin or sha(self.approval),
               "--artifacts", str(self.artifacts), "--evidence", str(self.evidence),
               "--vmcrate", str(self.app), "--vmicro", str(self.engine)]
        return subprocess.run(cmd, capture_output=True, text=True)

    def refuse(self, **options):
        result = self.run_gate(**options)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertNotIn("REVIEWED_EVIDENCE_STRUCTURE_VERIFIED", result.stdout)

    def test_synthetic_exact_preview_structure(self):
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "REVIEWED_EVIDENCE_STRUCTURE_VERIFIED")

    def test_no_self_asserted_approval(self):
        self.refuse(pin="0" * 64)

    def test_stale_source_tree(self):
        self.review["pair"]["vmicro"]["tree"] = "a" * 40
        self.refuse()

    def test_dirty_source(self):
        (self.app / "Cargo.toml").write_text("changed")
        self.refuse()

    def test_missing_case(self):
        self.review["reviewed_cases"].pop()
        self.refuse()

    def test_duplicate_case(self):
        self.review["reviewed_cases"].append(copy.deepcopy(self.review["reviewed_cases"][0]))
        self.refuse()

    def test_wrong_artifact_pin(self):
        self.mutate_proof(inventory_sha256="8" * 64)
        self.refuse()

    def test_wrong_target_and_unrun(self):
        for changes in ({"target": "x86_64-pc-windows-msvc"}, {"verdict": "NOT_RUN"}, {"kind": "fixture"}):
            self.mutate_proof(**changes)
            self.refuse()

    def test_nested_cannot_pass_production_even_when_review_resealed(self):
        self.review["mode"] = "production"
        self.refuse(mode="production")

    def test_wrong_profile_is_explicitly_refused(self):
        self.review["profiles"] = ["windows-hyperv"]
        self.refuse(profile="windows-hyperv")

    def test_unreviewed_raw_log(self):
        path = self.evidence / self.review["reviewed_cases"][0]["log"]
        path.write_text("changed")
        self.refuse()

    def test_extra_bundle_file(self):
        self.write_bundle("surprise", b"unreviewed")
        self.refuse()

    def test_duplicate_checksum_row(self):
        p = self.bundle / "SHA256SUMS"
        p.write_text(p.read_text() + p.read_text().splitlines()[0] + "\n")
        self.review["bundles"][TARGET]["inventory_sha256"] = sha(p)
        self.refuse()

    def test_wrong_architecture_even_if_independently_resealed(self):
        self.write_bundle("bin/vmcrate", b"not an aarch64 binary", executable=True)
        self.reseal_bundle()
        self.refuse()

    def test_symlink_path(self):
        path = self.bundle / "README.md"
        path.unlink()
        path.symlink_to(self.bundle / "vmcrate")
        self.refuse()

    def test_absent_full_linux_inputs(self):
        (self.bundle / "vendor/jailer").unlink()
        self.reseal_bundle()
        self.refuse()

    def test_runtime_wrapper_pin_does_not_match(self):
        self.write_bundle("vmicro.sha256", b"incorrect")
        self.reseal_bundle()
        self.refuse()

if __name__ == "__main__":
    unittest.main(verbosity=2)
