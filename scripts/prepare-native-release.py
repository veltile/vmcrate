#!/usr/bin/env python3
"""Read-only assembly preflight for a macOS native release candidate."""
import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

MAX_IMAGE = 128 * 1024 * 1024
MAX_HELPER = 128 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(value, pattern, label):
    require(re.fullmatch(pattern, value), f"invalid {label}")
    return value


def git(root, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1", GIT_TERMINAL_PROMPT="0",
               GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")
    return subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false",
         "-C", str(root), *args],
        env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=True,
    ).stdout


def verify_checkout(root, repository, expected):
    require(root == root.resolve(strict=True) and root.is_dir(), f"{repository} must be a real path")
    require(git(root, "rev-parse", "--show-toplevel").rstrip(b"\n") == os.fsencode(root),
            f"{repository} is not the exact checkout root")
    origin = f"https://github.com/veltile/{repository}.git".encode()
    require(git(root, "config", "--local", "--get-all", "remote.origin.url").splitlines() == [origin],
            f"{repository} does not name the expected upstream HTTPS origin")
    require(git(root, "rev-parse", "--verify", "HEAD^{commit}").strip() == expected.encode(),
            f"{repository} HEAD does not match the independent source pin")
    require(not git(root, "status", "--porcelain=v1", "--untracked-files=all",
                    "--ignored=matching", "--ignore-submodules=none", "-z"),
            f"{repository} checkout contains dirty, untracked or ignored files")
    entries = git(root, "ls-files", "-v", "-z").split(b"\0")
    require(all(not entry or entry[:2] == b"H " for entry in entries),
            f"{repository} has skipped, assumed-unchanged or unresolved index entries")
    staged = git(root, "ls-files", "--stage", "-z").split(b"\0")
    require(all(not entry or entry.split(b" ", 1)[0] in (b"100644", b"100755")
                for entry in staged), f"{repository} has symbolic or indirect tracked entries")


def file_digest(path, upper, executable=False):
    require(path.is_absolute(), "input file path must be absolute")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and 0 < before.st_size <= upper and (not executable or before.st_mode & 0o100),
                f"{path.name} is not a bounded regular input")
        checksum = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            data = stream.read(min(remaining, 1024 * 1024))
            require(data, f"{path.name} truncated during verification")
            remaining -= len(data)
            checksum.update(data)
        after = os.fstat(stream.fileno())
        require(not stream.read(1) and (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                == (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                f"{path.name} changed during verification")
        return checksum.hexdigest()


def preflight(args):
    crate = Path(__file__).resolve().parent.parent
    runtime = crate.with_name("vmicro")
    verify_checkout(crate, "vmcrate", pin(args.vmcrate_commit, r"[0-9a-f]{40}", "vmcrate commit"))
    verify_checkout(runtime, "vmicro", pin(args.vmicro_commit, r"[0-9a-f]{40}", "vmicro commit"))
    expected_image = pin(args.image_sha256, r"[0-9a-f]{64}", "Image digest")
    expected_helper = pin(args.helper_sha256, r"[0-9a-f]{64}", "helper digest")
    require(file_digest(args.image, MAX_IMAGE) == expected_image, "staged Image digest mismatch")
    require(file_digest(args.helper, MAX_HELPER, executable=True) == expected_helper,
            "helper binary digest mismatch")
    manifest = (runtime / "guest" / "micro" / "manifest.arm64").read_text(encoding="utf-8")
    runtime_pins = re.findall(r"^SHA256_KERNEL=(?:sha256:)?([0-9a-f]{64})$", manifest, re.M)
    require(len(re.findall(r"^SHA256_KERNEL=", manifest, re.M)) == 1
            and runtime_pins == [expected_image], "vmicro arm64 kernel pin mismatch")

    # This is signature verification only. It does not launch or sign the helper.
    subprocess.run(["/bin/bash", str(runtime / "scripts" / "check-vz-helper.sh"), str(args.helper)],
                   stdin=subprocess.DEVNULL, stdout=sys.stderr, timeout=30, check=True)
    result = subprocess.run([
        sys.executable, "-I", "-B", str(crate / "scripts" / "verify-kernel-source.py"),
        str(args.archive), args.kernel_run, args.kernel_attempt, args.kernel_head,
        args.artifact_id, args.artifact_name, args.archive_sha256, args.image_sha256,
    ], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=180, check=True)
    verified = json.loads(result.stdout)
    require(isinstance(verified, dict), "invalid kernel verifier receipt")
    expected = {
        "schema_version": 1, "repository": "veltile/vmicro", "repository_id": 1494298072,
        "workflow": ".github/workflows/kernel.yml", "source": "authenticated-github-api",
        "run_id": int(args.kernel_run), "run_attempt": int(args.kernel_attempt),
        "head": args.kernel_head, "artifact_id": int(args.artifact_id),
        "artifact_name": args.artifact_name, "archive_sha256": args.archive_sha256,
        "image_sha256": expected_image,
    }
    require(set(verified) == {*expected, "archive_size"}
            and all(type(verified[k]) is type(v) and verified[k] == v for k, v in expected.items())
            and type(verified["archive_size"]) is int and 0 < verified["archive_size"] <= 64 << 20,
            "kernel verifier receipt does not match requested source")
    return {
        "schema_version": 1, "status": "inputs_verified_not_built",
        "vmcrate_commit": args.vmcrate_commit, "vmicro_commit": args.vmicro_commit,
        "kernel": verified, "helper_sha256": expected_helper,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vmcrate_commit")
    parser.add_argument("vmicro_commit")
    parser.add_argument("archive", type=Path)
    parser.add_argument("kernel_run")
    parser.add_argument("kernel_attempt")
    parser.add_argument("kernel_head")
    parser.add_argument("artifact_id")
    parser.add_argument("artifact_name")
    parser.add_argument("archive_sha256")
    parser.add_argument("image", type=Path)
    parser.add_argument("image_sha256")
    parser.add_argument("helper", type=Path)
    parser.add_argument("helper_sha256")
    try:
        print(json.dumps(preflight(parser.parse_args()), sort_keys=True))
    except (ValueError, OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        print(f"native release preflight refused: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
