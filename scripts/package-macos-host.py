#!/usr/bin/env python3
"""Locally package a verified macOS ARM64 host pair; no build, launch or upload."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import subprocess
import tarfile

BASE = "f60f1f750e498074b00faa8b7f7f49c6025c89c0"
ENGINE = "a99e7efd56fec3fe0ae9aa305907c24944248ac5"
ENGINE_SHA = "426dec288a54a541ab5953ec0d0f9de3580c0d418b12784036feccfa4fc09f47"
HELPER_SHA = "74ab8e8f99f1199023b6db3a2756b16ab776d3cc7a93a85f79d5e0aa1ddfcde2"
PRIVATE = re.compile(rb"(?:/Users/|/home/|/(?:private/)?var/folders/|/private/tmp/|/tmp/(?:veltile-[^\x00/]+|tmp\.[^\x00/]+))")
TOOLS = ("vmcrate", "vmicro", "vz-micro")
LICENSES = ("LICENSE-APACHE", "LICENSE-MIT")
OUT_ROOT = "veltile-macos-arm64-host-only"
EXPECTED = {
    "vmcrate", "vmicro.sha256", "README.md", "DISTRIBUTION-HOLD.md",
    "PROVENANCE.json", "SHA256SUMS",
    *(f"bin/{name}" for name in TOOLS),
    *(f"licenses/{license_file}.{project}" for license_file in LICENSES
      for project in ("vmcrate", "vmicro")),
}

def sha(data):
    return hashlib.sha256(data).hexdigest()

def check_native(data, name):
    # Fixed single-slice little-endian 64-bit Mach-O; an ARM64 executable.
    if len(data) < 32 or data[:8] != bytes.fromhex("cffaedfe0c000001") or data[12:16] != bytes.fromhex("02000000"):
        raise ValueError(f"{name}: expected ARM64 Mach-O executable")
    if PRIVATE.search(data):
        raise ValueError(f"{name}: local build-path pattern detected; not packaged")

def hold_bytes(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > 128 * 1024 * 1024:
            raise ValueError("package binary must be a bounded regular file")
        data = f.read(128 * 1024 * 1024 + 1)
        if len(data) != st.st_size:
            raise ValueError("binary size changed during capture")
        return data

def check_helper(path):
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", path], check=True, timeout=15)
    raw = subprocess.run(["/usr/bin/codesign", "-d", "--entitlements", "-", "--xml", path],
                         check=True, capture_output=True, timeout=15).stdout
    if plistlib.loads(raw) != {"com.apple.security.virtualization": True}:
        raise ValueError("unexpected VZ helper entitlements")

def license_bytes(repo, rev):
    return {name: subprocess.run(["git", "-C", repo, "show", f"{rev}:{name}"],
                                 check=True, capture_output=True, timeout=15).stdout for name in LICENSES}

LAUNCHER = b"""#!/bin/bash
set -euo pipefail
root=$(cd -P -- "$(dirname -- "$0")" && pwd)
(cd -- "$root" && /usr/bin/shasum -a 256 --strict -c SHA256SUMS >/dev/null)
read -r VMCRATE_MICRO_SHA256 _ < "$root/vmicro.sha256"
export VMCRATE_MICRO_SHA256
export VMCRATE_MICRO_BIN="$root/bin/vmicro"
export VMICRO_VZ_HELPER="$root/bin/vz-micro"
exec "$root/bin/vmcrate" "$@"
"""
README = b"""# Veltile ARM64 macOS host-only candidate

This is a private staging candidate, not a production distribution. It contains
vmcrate, vmicro and a strict-verified ad-hoc signed Apple Virtualization helper.
It does not contain an image, kernel, rootfs, guest agent, BusyBox or demo. No
external dependency tool acquires or runs any guest automatically.

Obtain and verify the archive SHA-256 via the maintainer before extracting it to
a fresh directory. Inside the extraction, run:

    shasum -a 256 --strict -c SHA256SUMS
    codesign --verify --strict bin/vz-micro
    ./vmcrate --version
    ./vmcrate project validate "$MANIFEST"
    ./vmcrate project plan -f "$MANIFEST"

Use the top-level wrapper and a short, private, fresh VMCRATE_STATE_DIR. Supply
your own trusted Linux ARM64 kernel and compatible rootfs/guest agent, separately
acquired and licensed, and a manifest pointing at a directory containing
vmlinux and rootfs.ext4 with the exact combined imageDigest. Image validation
and policy remain required. Validate and Plan do not test guest boot or
agent interoperability. No compatibility, notarization or ready demo claim.
UTM is preview (single stopped import only); no production live UTM lifecycle.
Review the notice gaps below before any public redistribution.
"""
GAPS = b"""# Distribution HOLD

Local package includes verified first-party MIT and Apache license texts.
Still required: complete linked Rust and native runtime dependency attribution,
third-party license and NOTICE materials, and live acceptance of these exact
archive members with an independently specified compatible image. This archive
does not distribute an image or its third-party inputs. This is not compliance
clearance, a notarized release, or evidence of exact-artifact runtime PASS.
"""

def pack(out, archive):
    if out.exists() or out.is_symlink():
        raise ValueError("refusing to overwrite output")
    if set(archive) != EXPECTED:
        raise ValueError("fixed host-only inventory mismatch")
    sizes = {k: len(v) for k, v in archive.items()}
    if any(n <= 0 for n in sizes.values()):
        raise ValueError("empty payload")
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as owner:
        with tarfile.open(fileobj=owner, mode="w:xz", format=tarfile.USTAR_FORMAT) as tf:
            for name, data in sorted(archive.items()):
                item = tarfile.TarInfo(f"{OUT_ROOT}/{name}")
                item.mode = 0o700 if name == "vmcrate" or name.startswith("bin/") else 0o600
                item.size = sizes[name]
                tf.addfile(item, io.BytesIO(data))
        owner.flush()
        os.fsync(owner.fileno())

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("vmcrate", "vmicro", "helper", "vmcrate-repo", "vmicro-repo", "out"):
        p.add_argument("--" + arg, type=Path, required=True)
    p.add_argument("--vmcrate-sha256", required=True, help="SHA from independently controlled exact build")
    a = p.parse_args()
    if os.uname().sysname != "Darwin" or os.uname().machine != "arm64":
        p.error("requires ARM64 macOS")
    if not re.fullmatch("[0-9a-f]{64}", a.vmcrate_sha256):
        p.error("invalid expected vmcrate SHA-256")
    a_payload = {}
    for path, name, digest in zip((a.vmcrate, a.vmicro, a.helper), TOOLS,
                                  (a.vmcrate_sha256, ENGINE_SHA, HELPER_SHA)):
        data = hold_bytes(path)
        if sha(data) != digest:
            raise ValueError(f"{name}: pinned binary digest mismatch")
        check_native(data, name)
        a_payload["bin/" + name] = data
    check_helper(a.helper)
    if hold_bytes(a.helper) != a_payload["bin/vz-micro"]:
        raise ValueError("helper changed during signature checks")
    for repo, rev, name in ((a.vmcrate_repo, BASE, "vmcrate"), (a.vmicro_repo, ENGINE, "vmicro")):
        for file, data in license_bytes(repo, rev).items():
            a_payload[f"licenses/{file}.{name}"] = data
    provenance = {
        "vmcrate_commit": BASE, "vmicro_commit": ENGINE,
        "vmcrate_sha256": a.vmcrate_sha256, "vmicro_sha256": ENGINE_SHA,
        "vz_helper_sha256": HELPER_SHA, "target": "aarch64-apple-darwin",
        "vmcrate_origin": "operator-pinned local build; exact source must be attested separately",
        "vmicro_and_helper_origin": "reused previously verified exact remapped private package bytes",
        "support": "host-only staging; no guest image; no exact archive live acceptance",
        "notice_status": "first-party licenses only; third-party review HOLD",
    }
    a_payload.update({"vmcrate":LAUNCHER, "vmicro.sha256":f"{ENGINE_SHA}  bin/vmicro\n".encode(),
                      "README.md":README, "DISTRIBUTION-HOLD.md":GAPS,
                      "PROVENANCE.json":(json.dumps(provenance, indent=2, sort_keys=True)+"\n").encode()})
    a_payload["SHA256SUMS"] = "".join(f"{sha(data)}  {k}\n" for k,data in sorted(a_payload.items())).encode()
    pack(a.out, a_payload)
    print(sha(a.out.read_bytes()), a.out.name)

if __name__ == "__main__":
    main()
