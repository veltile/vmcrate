#!/usr/bin/env python3
"""Linux ARM64/Firecracker preflight before the disposable live E2E recipe.

This script never boots a guest or changes device permissions. Optional
--probe-empty-kvm-vm allocates and closes an empty kernel VM object with no
memory or vCPUs. Exit 0 means
preflight only, 2 means invalid/inconsistent evidence, 77 means missing capability.
"""
import argparse
import errno
import hashlib
import json
import os
import platform
import re
import stat
import sys
from pathlib import Path

# linux/kvm.h: _IO(KVMIO, 0x00) and _IO(KVMIO, 0x01), Linux arm64.
KVM_GET_API_VERSION = 0xAE00
KVM_CREATE_VM = 0xAE01
CANDIDATE_FILES = ("vmcrate", "vmicro", "firecracker", "jailer")


class MissingCapability(Exception):
    pass


def check_kvm(probe_empty_vm=False):
    if platform.system() != "Linux" or platform.machine() != "aarch64":
        raise MissingCapability("required host: Linux aarch64")
    if os.geteuid() != 0:
        raise MissingCapability("only the existing Firecracker/jailer root profile is covered")
    import fcntl

    try:
        fd = os.open("/dev/kvm", os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        # Only an absent or inaccessible device is an expected skip at open.
        # The same errno after opening it does not establish a missing capability.
        if error.errno in (errno.ENOENT, errno.ENODEV, errno.ENXIO, errno.EACCES, errno.EPERM):
            raise MissingCapability(str(error)) from error
        raise
    try:
        node = os.fstat(fd)
        if not stat.S_ISCHR(node.st_mode):
            raise MissingCapability("/dev/kvm is not a character device")
        version = fcntl.ioctl(fd, KVM_GET_API_VERSION)
        if version != 12:
            raise MissingCapability(f"KVM API 12 required (reported {version})")
        if probe_empty_vm:
            vm_fd = fcntl.ioctl(fd, KVM_CREATE_VM, 0)
            os.close(vm_fd)
    finally:
        os.close(fd)
    return version


def verify_file(path, expected):
    if re.fullmatch(r"[0-9a-f]{64}", expected) is None:
        raise ValueError("an explicit lowercase SHA-256 is required for each artifact")
    if not path.is_absolute():
        raise ValueError("artifact paths must be absolute")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode) or not os.access(path, os.X_OK):
            raise ValueError("artifact must be a regular executable file")
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
        actual = digest.hexdigest()
    if actual != expected:
        raise ValueError("artifact hash mismatch")
    return actual


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in CANDIDATE_FILES:
        parser.add_argument("--" + name, type=Path, required=True)
        parser.add_argument("--" + name + "-sha256", required=True)
    parser.add_argument(
        "--probe-empty-kvm-vm",
        action="store_true",
        help="also allocate and immediately close an empty KVM object; never boots a guest",
    )
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "aarch64":
        print("SKIP: required host: Linux aarch64", file=sys.stderr)
        return 77
    artifacts = {}
    for name in CANDIDATE_FILES:
        try:
            artifacts[name] = verify_file(getattr(args, name), getattr(args, name + "_sha256"))
        except (OSError, ValueError) as error:
            print(f"REFUSED: {name}: {error}", file=sys.stderr)
            return 2
    try:
        kvm_api = check_kvm(args.probe_empty_kvm_vm)
    except MissingCapability as error:
        print(f"SKIP: {error}", file=sys.stderr)
        return 77
    except OSError as error:
        print(f"REFUSED: KVM probe: {error}", file=sys.stderr)
        return 2
    print(json.dumps({
        "schema_version": 1,
        "result": "preflight_only",
        "profile": "linux/arm64 micro/micro",
        "execution_level": "unverified",
        "kernel_release": platform.release(),
        "caller": "root",
        "kvm_api": kvm_api,
        "empty_kvm_vm_created_and_closed": args.probe_empty_kvm_vm,
        "artifacts_sha256": artifacts,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
