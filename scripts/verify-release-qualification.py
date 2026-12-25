#!/usr/bin/env python3
"""Read-only structural qualification of independently reviewed release evidence.

An out-of-band approval SHA is a trust input, not an attestation service.
Passing this gate is scoped to the explicitly requested profiles and mode.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import platform
import re
import stat
import subprocess
import sys
from pathlib import Path

HEX = r"[0-9a-f]{64}"
REF = r"[0-9a-f]{40}"
NAME = r"[a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._-]+)*"
MAX_META = 2 << 20
MAX_FILE = 4 << 30

MAC = "aarch64-apple-darwin"
LINUX = "aarch64-unknown-linux-musl"
PROFILES = {
    "macos-vz": (MAC, ("cold-install", "guest-exec-stats-logs", "resume-persistence",
                      "owned-stop-destroy", "tui", "isolation")),
    "macos-tart": (MAC, ("cold-install", "guest-exec-stats-logs", "resume-persistence",
                        "owned-stop-destroy", "tui", "isolation")),
    "macos-utm": (MAC, ("cold-install", "prepare-boot-attestation", "owned-start-stop",
                       "registry-delete-recovery", "tui", "isolation")),
    "linux-firecracker": (LINUX, ("cold-install", "guest-exec-stats-logs", "resume-persistence",
                                "owned-stop-destroy", "tui", "isolation")),
}
MAC_FILES = frozenset("""
.veltile-native-beta BUILD-MANIFEST.txt README.md vmcrate vmicro.sha256
bin/vmcrate bin/vmicro bin/vz-micro demo/veltile.yaml demo/image/vmlinux
demo/image/rootfs.ext4 demo/root/vmagent demo/root/fixture
""".split())
# A full product Linux bundle contract, not the two-binary RC archive.
LINUX_FILES = frozenset("""
BUILD-MANIFEST.json README.md vmcrate vmicro.sha256 bin/vmcrate bin/vmicro
guest/vmlinux guest/rootfs.ext4 guest/vmagent vendor/firecracker vendor/jailer
""".split())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fields(value, expected, label):
    require(isinstance(value, dict) and set(value) == set(expected.split()), f"invalid {label} fields")
    return value


def pin(value, pattern=HEX, label="pin"):
    require(isinstance(value, str) and re.fullmatch(pattern, value), f"invalid {label}")
    require(value != "0" * len(value), f"null {label}")
    return value


def rel(value):
    pin(value, NAME, "relative filename")
    require(all(part not in (".", "..") for part in value.split("/")), "unsafe relative filename")
    return value


def exact_root(path):
    require(path.is_absolute() and path.resolve(strict=True) == path
            and stat.S_ISDIR(path.lstat().st_mode), "not an exact absolute directory")
    return path


def json_bytes(data):
    def no_duplicate(items):
        result = {}
        for key, value in items:
            require(key not in result, f"duplicate JSON key: {key}")
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=no_duplicate)


def file_read(path, limit, *, contents=False):
    require(path.resolve(strict=True) == path, "symlinked file or parent")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and 0 < before.st_size <= limit, "untrusted regular-file inventory")
        digest = hashlib.sha256()
        body = bytearray()
        size = 0
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            require(size <= before.st_size, "file grew while reading")
            digest.update(chunk)
            if contents:
                body.extend(chunk)
        after = os.fstat(stream.fileno())
        current = path.lstat()
        signature = lambda item: (item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
        require(size == before.st_size and signature(before) == signature(after) == signature(current),
                "file changed during verification")
    return digest.hexdigest(), bytes(body)


def read_pinned(path, expected, limit=MAX_META):
    pin(expected)
    actual, body = file_read(path, limit, contents=True)
    require(actual == expected, f"independent digest mismatch: {path.name}")
    return body


def exact_files(root, names):
    exact_root(root)
    expected = set(names)
    expected_dirs = {str(parent) for name in expected for parent in Path(name).parents
                     if str(parent) != "."}
    files, dirs = set(), set()
    for directory, children, leaves in os.walk(root, followlinks=False):
        for child in children:
            path = Path(directory) / child
            require(stat.S_ISDIR(path.lstat().st_mode), "symlinked bundle directory")
            dirs.add(path.relative_to(root).as_posix())
        for child in leaves:
            path = Path(directory) / child
            meta = path.lstat()
            require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1, "unsafe bundle entry")
            files.add(path.relative_to(root).as_posix())
    require(files == expected and dirs == expected_dirs, "artifact inventory has missing or extra entries")


def verify_inventory(root, names, digest):
    exact_files(root, set(names) | {"SHA256SUMS"})
    lines = read_pinned(root / "SHA256SUMS", digest).decode("ascii").splitlines()
    found = {}
    for line in lines:
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(match is not None, "malformed checksum row")
        checksum, name = match.groups()
        require(rel(name) in names and name not in found, "unknown or duplicate inventory entry")
        found[name] = checksum
    require(set(found) == set(names), "incomplete file checksum inventory")
    for name, expected in found.items():
        require(file_read(root / name, MAX_FILE)[0] == expected, f"artifact byte mismatch: {name}")
    return found


def read_local_checkout(path, repo, expected):
    # Reuse audited exact-upstream/clean verification without importing untrusted
    # helper bytes from candidate folders. This file is the qualification tool.
    source = Path(__file__).resolve().with_name("prepare-native-release.py")
    spec = importlib.util.spec_from_file_location("source_preflight", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    fields(expected, "commit tree version", repo)
    commit = pin(expected["commit"], REF, "source commit")
    tree = pin(expected["tree"], REF, "source tree")
    module.verify_checkout(exact_root(path), repo, commit)
    require(module.git(path, "rev-parse", "HEAD^{tree}").strip() == tree.encode(), "source tree mismatch")
    pin(expected["version"], r"[0-9A-Za-z.+_-]+", "source version")
    version = re.findall(r'^version = "([^"]+)"$', (path / "Cargo.toml").read_text(), re.M)
    require(version and version[0] == expected["version"], "source version mismatch")


def verify_pair(args, pair):
    fields(pair, "vmcrate vmicro rpc_protocol rustc cargo", "source pair")
    require(isinstance(pair["rustc"], str) and isinstance(pair["cargo"], str),
            "invalid toolchain metadata")
    read_local_checkout(args.vmcrate, "vmcrate", pair["vmcrate"])
    read_local_checkout(args.vmicro, "vmicro", pair["vmicro"])
    require(args.vmcrate.parent == args.vmicro.parent, "the verified sources must be siblings")
    protocol = [match for path in (args.vmicro / "crates/micro-rpc/src").glob("*.rs")
                for match in re.findall(r"^pub const PROTOCOL_VERSION: u8 = ([0-9]+);$", path.read_text(), re.M)]
    require(type(pair["rpc_protocol"]) is int and protocol == [str(pair["rpc_protocol"])],
            "RPC protocol mismatch")
    for checkout in (args.vmcrate, args.vmicro):
        text = (checkout / "rust-toolchain.toml").read_text()
        channel = re.findall(r'^channel = "([0-9.]+)"$', text, re.M)
        require(len(channel) == 1 and pair["rustc"].startswith("rustc " + channel[0] + " ")
                and pair["cargo"].startswith("cargo " + channel[0] + " "), "toolchain pin mismatch")


def verify_linux_manifest(bundle, pair, engine, inventory):
    data = json_bytes(file_read(bundle / "BUILD-MANIFEST.json", MAX_META, contents=True)[1])
    fields(data, "schema kind target pair", "Linux bundle manifest")
    require(type(data["schema"]) is int and data == {
        "schema": 1, "kind": "linux-native", "target": LINUX, "pair": pair},
            "Linux manifest is not the full native product or has wrong pins")
    pin_text = f"{inventory['bin/vmicro']}  bin/vmicro\n".encode()
    require(file_read(bundle / "vmicro.sha256", MAX_META, contents=True)[1] == pin_text,
            "Linux launcher pin does not match actual runtime")
    kernel_manifest = (engine / "guest/micro/manifest.arm64").read_text()
    kernel = re.findall(r"^SHA256_KERNEL=(?:sha256:)?([0-9a-f]{64})$", kernel_manifest, re.M)
    require(kernel == [inventory["guest/vmlinux"]], "Linux kernel does not match exact runtime source pin")
    for name in ("vmcrate", "bin/vmcrate", "bin/vmicro", "guest/vmagent", "vendor/firecracker", "vendor/jailer"):
        require(os.stat(bundle / name).st_mode & stat.S_IXUSR, "bundle executable bit is missing")
        if name == "vmcrate":
            continue
        with (bundle / name).open("rb") as stream:
            head = stream.read(20)
        require(head[:6] == b"\x7fELF\x02\x01" and head[18:20] == b"\xb7\x00",
                "Linux product contains a non-ELF64 AArch64 executable")


def verify_mac_bundle(bundle, pair, details, args):
    fields(details, "kernel_run kernel_sha256 helper_sha256", "native macOS pins")
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "native macOS bundle verifier must run on macOS ARM64")
    require(args.vmicro.name == "vmicro", "native verifier requires exact sibling vmicro")
    subprocess.run([
        sys.executable, "-I", "-B", str(args.vmcrate / "scripts/verify-native-release.py"),
        str(bundle), pair["vmcrate"]["commit"], pair["vmicro"]["commit"],
        pin(details["kernel_run"], r"[1-9][0-9]{0,19}"),
        pin(details["kernel_sha256"]), args.native_inventory,
        "--helper-sha256", pin(details["helper_sha256"]),
    ], check=True, stdin=subprocess.DEVNULL, timeout=180)
    # The existing Mac verifier pins refs and contents. Also check exact
    # version and toolchain text from the independently reviewed pair.
    info = dict(line.split("=", 1) for line in (bundle / "BUILD-MANIFEST.txt").read_text().splitlines())
    require(info["vmcrate_version"] == pair["vmcrate"]["version"]
            and info["vmicro_version"] == pair["vmicro"]["version"]
            and info["toolchain_version"] == pair["rustc"]
            and info["toolchain_cargo"] == pair["cargo"], "native macOS manifest version mismatch")


def required_rows(profiles, mode):
    require(mode in ("preview", "production"), "invalid qualification mode")
    require(len(profiles) == len(set(profiles)) and profiles, "duplicate or empty profiles")
    required = {}
    for profile in profiles:
        require(profile in PROFILES, "profile is not currently admitted for qualification")
        target, live_cases = PROFILES[profile]
        live_kind = "nested-kvm" if target == LINUX and mode == "preview" else "native"
        for case in live_cases:
            required[(profile, case)] = (target, live_kind)
        required[(profile, "offline-regressions")] = (target, "fixture")
        required[(profile, "compile-target")] = (target, "cross")
    return required


def verify_evidence(root, approved, required, bundles, pair):
    require(isinstance(approved, list), "evidence approval must be a sequence")
    used, files = set(), set()
    for row in approved:
        fields(row, "profile case receipt receipt_sha256 log log_sha256 review_source", "reviewed row")
        key = (row["profile"], row["case"])
        require(key in required and key not in used, "unapproved or duplicate evidence case")
        used.add(key)
        target, kind = required[key]
        require(row["review_source"] == "independently-reviewed-bytes", "missing trusted review marker")
        receipt_name, log_name = rel(row["receipt"]), rel(row["log"])
        require(receipt_name != log_name and not {receipt_name, log_name} & files, "reused evidence path")
        files.update((receipt_name, log_name))
        require(file_read(root / log_name, MAX_FILE)[0] == pin(row["log_sha256"]), "reviewed log digest mismatch")
        receipt = json_bytes(read_pinned(root / receipt_name, row["receipt_sha256"]))
        fields(receipt, "schema pair target profile case kind verdict inventory_sha256 log_sha256", "evidence receipt")
        expected = {"schema": 1, "pair": pair, "target": target, "profile": key[0],
                    "case": key[1], "kind": kind, "verdict": "PASS",
                    "inventory_sha256": bundles[target], "log_sha256": row["log_sha256"]}
        require(type(receipt["schema"]) is int and receipt == expected, "evidence does not match reviewed exact source/artifact/host/case")
    require(used == set(required), "required evidence cases missing")
    exact_files(root, files)


def verify(args):
    approval_path = args.approval
    exact_root(args.artifacts)
    exact_root(args.evidence)
    require(not approval_path.is_relative_to(args.artifacts)
            and not approval_path.is_relative_to(args.evidence)
            and not args.artifacts.is_relative_to(args.evidence)
            and not args.evidence.is_relative_to(args.artifacts),
            "review approval must come from outside disjoint candidate inputs")
    reviewed = json_bytes(read_pinned(approval_path, args.approval_sha256))
    fields(reviewed, "schema mode profiles pair bundles reviewed_cases", "independent approval")
    require(type(reviewed["schema"]) is int and reviewed["schema"] == 1 and reviewed["mode"] == args.mode
            and reviewed["profiles"] == args.profile, "approved release scope differs")
    required = required_rows(args.profile, args.mode)
    verify_pair(args, reviewed["pair"])
    wanted = {host for host, _ in required.values()}
    require(isinstance(reviewed["bundles"], dict) and set(reviewed["bundles"]) == wanted,
            "artifact targets do not match scope")
    require({path.name for path in args.artifacts.iterdir()} == wanted, "unexpected artifact target")
    inventories = {}
    for target, details in reviewed["bundles"].items():
        fields(details, "inventory_sha256 native_mac_pins", "target artifact pins")
        bundle = args.artifacts / target
        inventory = pin(details["inventory_sha256"])
        contents = verify_inventory(bundle, MAC_FILES if target == MAC else LINUX_FILES, inventory)
        if target == MAC:
            args.native_inventory = inventory
            verify_mac_bundle(bundle, reviewed["pair"], details["native_mac_pins"], args)
        else:
            require(details["native_mac_pins"] is None, "unexpected Mac pins on Linux")
            verify_linux_manifest(bundle, reviewed["pair"], args.vmicro, contents)
        verify_inventory(bundle, MAC_FILES if target == MAC else LINUX_FILES, inventory)
        inventories[target] = inventory
    verify_evidence(args.evidence, reviewed["reviewed_cases"], required, inventories, reviewed["pair"])
    return {"schema": 1, "status": "REVIEWED_EVIDENCE_STRUCTURE_VERIFIED",
            "mode": args.mode, "profiles": args.profile, "approval_sha256": args.approval_sha256,
            "pair": reviewed["pair"], "inventories": inventories,
            "trust": "out-of-band independent digest; no cryptographic origin attestation by verifier"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("preview", "production"), required=True)
    parser.add_argument("--profile", action="append", required=True)
    parser.add_argument("--approval", type=Path, required=True)
    parser.add_argument("--approval-sha256", required=True)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--vmcrate", type=Path, required=True)
    parser.add_argument("--vmicro", type=Path, required=True)
    try:
        print(json.dumps(verify(parser.parse_args()), sort_keys=True))
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError) as error:
        print(f"release qualification refused: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
