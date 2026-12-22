#!/usr/bin/env python3
"""Verify an inactive macOS release bundle against independently trusted pins."""
import argparse
import hashlib
import re
import stat
import subprocess
import sys
from pathlib import Path

MAX_METADATA = 64 * 1024
HEX_REF = r"[0-9a-f]{40}"
HEX_SHA = r"[0-9a-f]{64}"
RUN_ID = r"[1-9][0-9]{0,19}"
MANIFEST_KEYS = frozenset("""
source_state vmcrate_source_ref vmcrate_version vmcrate_source_snapshot
vmicro_source_ref vmicro_version vmicro_source_snapshot kernel_source_run
kernel_sha256 kernel_pinned_sha256 kernel_pin_verdict helper_sha256
helper_input_sha256 helper_signature_check vmcrate_profile vmicro_profile
vz_micro_profile vmagent_profile vmagent_sha256 image_digest toolchain_version
toolchain_cargo reproducibility
""".split())


def validate_format(value, pattern, label):
    if not re.fullmatch(pattern, value):
        raise ValueError(f"invalid {label}")
    return value


def regular_single_link(path):
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise ValueError(f"{path.name} is not a single-link regular file")


def read_small(path):
    regular_single_link(path)
    with path.open("rb") as stream:
        data = stream.read(MAX_METADATA + 1)
    if len(data) > MAX_METADATA:
        raise ValueError(f"{path.name} exceeds metadata limit")
    return data


def file_sha256(path):
    regular_single_link(path)
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def parse_manifest(raw):
    if not raw.endswith(b"\n") or not re.fullmatch(rb"[\x20-\x7e\n]+", raw):
        raise ValueError("BUILD-MANIFEST.txt is not canonical ASCII text")
    data = {}
    for line in raw.decode("ascii")[:-1].split("\n"):
        key, separator, value = line.partition("=")
        if not separator or key not in MANIFEST_KEYS or not value.strip():
            raise ValueError("BUILD-MANIFEST.txt has an unknown or malformed field")
        if key in data:
            raise ValueError(f"BUILD-MANIFEST.txt repeats {key}")
        data[key] = value
    if missing := MANIFEST_KEYS - data.keys():
        raise ValueError("BUILD-MANIFEST.txt missing: " + ", ".join(sorted(missing)))
    return data


def verify(args):
    bundle = args.bundle
    if not bundle.is_absolute() or not stat.S_ISDIR(bundle.lstat().st_mode):
        raise ValueError("bundle must be an absolute path to a real directory")
    crate = validate_format(args.vmcrate_commit, HEX_REF, "vmcrate commit pin")
    runtime = validate_format(args.vmicro_commit, HEX_REF, "vmicro commit pin")
    run = validate_format(args.kernel_run, RUN_ID, "kernel CI run pin")
    kernel = validate_format(args.kernel_sha256, HEX_SHA, "kernel SHA-256 pin")
    helper = validate_format(args.helper_sha256, HEX_SHA, "helper SHA-256 pin")
    inventory = validate_format(args.sums_sha256, HEX_SHA, "SHA256SUMS pin")
    manifest = parse_manifest(read_small(bundle / "BUILD-MANIFEST.txt"))
    empty_digest = hashlib.sha256(b"").hexdigest()
    expected = {
        "source_state": "clean",
        "vmcrate_source_ref": crate,
        "vmicro_source_ref": runtime,
        "kernel_source_run": run,
        "kernel_sha256": kernel,
        "kernel_pinned_sha256": kernel,
        "kernel_pin_verdict": "MATCH",
        "helper_signature_check": "passed",
        "helper_sha256": helper,
        "helper_input_sha256": helper,
        "vmcrate_profile": "release",
        "vmicro_profile": "release",
        "vz_micro_profile": "release",
        "vmagent_profile": "release",
    }
    for prefix, ref in (("vmcrate", crate), ("vmicro", runtime)):
        expected[f"{prefix}_source_snapshot"] = (
            f"head={ref};commit_ish=clean-tree;dirty_tree_status_sha256={empty_digest}"
        )
    for field, value in expected.items():
        if manifest[field] != value:
            raise ValueError(f"BUILD-MANIFEST.txt mismatch: {field}")
    validate_format(manifest["vmagent_sha256"], HEX_SHA, "vmagent_sha256")
    validate_format(manifest["image_digest"], "sha256:" + HEX_SHA, "image_digest")
    if hashlib.sha256(read_small(bundle / "SHA256SUMS")).hexdigest() != inventory:
        raise ValueError("SHA256SUMS does not match independently pinned inventory")
    for folder in (bundle / "bin", bundle / "demo", bundle / "demo" / "image"):
        if not stat.S_ISDIR(folder.lstat().st_mode):
            raise ValueError(f"{folder.name} is not a real directory")
    if file_sha256(bundle / "demo" / "image" / "vmlinux") != kernel:
        raise ValueError("packaged kernel bytes do not match the independent kernel pin")

    helper_path = bundle / "bin" / "vz-micro"
    if file_sha256(helper_path) != helper:
        raise ValueError("packaged helper bytes do not match the independent helper pin")

    # Reuse the existing exact layout, per-file checksums, checked-out runtime
    # pin and virtualization helper signature checks. This mode never boots.
    verifier = Path(__file__).resolve().with_name("verify-native-bundle.sh")
    subprocess.run(
        ["/bin/bash", str(verifier), str(bundle)], check=True,
    )
    if file_sha256(helper_path) != helper:
        raise ValueError("packaged helper bytes changed during verification")
    print("NATIVE_RELEASE_PINS_VERIFIED")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("vmcrate_commit")
    parser.add_argument("vmicro_commit")
    parser.add_argument("kernel_run")
    parser.add_argument("kernel_sha256")
    parser.add_argument("sums_sha256")
    parser.add_argument("--helper-sha256", required=True,
                        help="independently approved SHA-256 of the signed VZ helper")
    args = parser.parse_args()
    try:
        verify(args)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"native release verification refused: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
