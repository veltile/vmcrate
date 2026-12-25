#!/usr/bin/env python3
"""Build private, validation-only native acceptance inputs. Never start a VM.

Source inputs are exact Git tree objects, not claims of published commits.
All builds use freshly verified exported trees and offline locked Cargo.
"""
import argparse
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib

SCHEMA = "veltile.dev/native-validation-guest/v1"
TARGET = "aarch64-unknown-linux-musl"
FIXTURE_BEGIN = b'cat > "$tmp/fixture.rs" <<\'RUST\'\n'
GUEST_FILES = {"vmagent", "fixture", "guest-input.json"}
BUNDLE_FILES = {
    ".veltile-native-beta", "BUILD-MANIFEST.txt", "README.md", "vmcrate",
    "vmicro.sha256", "bin/vmcrate", "bin/vmicro", "bin/vz-micro",
    "demo/veltile.yaml", "demo/image/vmlinux", "demo/image/rootfs.ext4",
    "demo/root/vmagent", "demo/root/fixture",
}
BUNDLE_DIRS = {"bin", "demo", "demo/image", "demo/root"}
MAX_FILE = 128 << 20


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(text, length, name):
    require(type(text) is str and re.fullmatch(r"[0-9a-f]{" + str(length) + "}", text)
            and text != "0" * length, f"invalid {name}")
    return text


def regular(path, executable=False, allow_empty=False):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and (0 if allow_empty else 1) <= st.st_size <= MAX_FILE
            and (not executable or st.st_mode & 0o100), f"invalid file: {path}")
    return st


def digest(path):
    initial = regular(path)
    h = hashlib.sha256()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        held = os.fstat(stream.fileno())
        require((held.st_dev, held.st_ino, held.st_size) ==
                (initial.st_dev, initial.st_ino, initial.st_size), f"replaced: {path}")
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            h.update(chunk)
        final = os.fstat(stream.fileno())
        require((held.st_size, held.st_mtime_ns, held.st_ctime_ns) ==
                (final.st_size, final.st_mtime_ns, final.st_ctime_ns), f"changed: {path}")
    return h.hexdigest()


def git(repo, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1",
               GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")
    return subprocess.run(["git", "-C", str(repo), *args], check=True, env=env,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=30).stdout


def manifest_entries(repo, tree):
    pin(tree, 40, "source tree")
    require(git(repo, "cat-file", "-t", tree).strip() == b"tree", "not a Git tree object")
    entries = {}
    for record in git(repo, "ls-tree", "-rz", tree).split(b"\0"):
        if not record:
            continue
        metadata, raw_path = record.split(b"\t", 1)
        mode, kind, blob = metadata.decode("ascii").split(" ")
        path = raw_path.decode("utf-8")
        parts = path.split("/")
        require(mode in {"100644", "100755"} and kind == "blob", f"unsupported tree entry: {path}")
        require(all(p not in {"", ".", "..", ".git"} for p in parts)
                and not any(ord(c) < 32 for c in path) and path not in entries,
                "noncanonical source path")
        entries[path] = (mode, pin(blob, 40, "blob"))
    require(entries, "empty source tree")
    return entries


def check_snapshot(root, entries):
    actual = set()
    expected_dirs = {parent.as_posix() for name in entries for parent in Path(name).parents if parent != Path(".")}
    actual_dirs = set()
    for path in root.rglob("*"):
        st = path.lstat()
        rel = path.relative_to(root).as_posix()
        if stat.S_ISDIR(st.st_mode):
            require(rel in expected_dirs, f"unexpected exported directory: {rel}")
            actual_dirs.add(rel)
            continue
        regular(path, allow_empty=True)
        require(rel in entries, f"unexpected exported entry: {rel}")
        mode, blob = entries[rel]
        require(bool(st.st_mode & 0o111) == (mode == "100755"), f"mode mismatch: {rel}")
        data = path.read_bytes()
        computed = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
        require(computed == blob and path.stat().st_size == len(data), f"blob mismatch: {rel}")
        actual.add(rel)
    require(actual == set(entries) and actual_dirs == expected_dirs, "source inventory mismatch")


def export(repo, tree, root):
    entries = manifest_entries(repo, tree)
    root.mkdir(mode=0o700)
    # Git archive can apply export-ignore or export-subst. Verify actual
    # paths, modes and Git blob bytes afterwards; no omitted/altered entry.
    archive = git(repo, "archive", "--format=tar", tree)
    require(len(archive) <= 64 << 20, "source archive exceeds budget")
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        names = set()
        for item in tar.getmembers():
            require(item.name not in names and (item.isfile() or item.isdir())
                    and not item.name.startswith("/")
                    and all(p not in {"", ".", "..", ".git"} for p in item.name.split("/")),
                    "unsafe source archive entry")
            names.add(item.name)
            require(item.size <= MAX_FILE and (item.isdir() or item.name in entries),
                    "unexpected source archive member")
        tar.extractall(root, filter="data")
    check_snapshot(root, entries)
    return entries


def fixture_source(app):
    data = (app / "scripts/build-native-beta.sh").read_bytes()
    require(data.count(FIXTURE_BEGIN) == 1, "fixture heredoc missing or ambiguous")
    source, tail = data.split(FIXTURE_BEGIN, 1)[1].split(b"\nRUST\n", 1)
    del tail
    require(0 < len(source) < 128 << 10 and b'e2e-contract-v1' in source
            and b'e2e-exit' in source and b'e2e-log' in source,
            "exact nonce fixture producer not installed")
    return source + b"\n"


def capture(argv, cwd=None, env=None):
    return subprocess.run([str(x) for x in argv], cwd=cwd, env=env, check=True,
                          stdout=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=60).stdout


def run(argv, cwd=None, env=None, timeout=1800):
    subprocess.run([str(x) for x in argv], cwd=cwd, env=env, check=True,
                   stdin=subprocess.DEVNULL, timeout=timeout)


def toolchain(root):
    channel = tomllib.loads((root / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    version = capture(["rustc", "--version"], cwd=root).decode().strip()
    require(version.split()[1] == channel, "rustc not the exact source-pinned toolchain")
    cargo = capture(["cargo", "--version"], cwd=root).decode().strip()
    return version, cargo


def build_env():
    # Do not let caller-supplied compiler wrappers, target flags or
    # injected Cargo config choose different executable bytes.
    env = {k: v for k, v in os.environ.items()
           if k in {"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL",
                    "RUSTUP_HOME", "CARGO_HOME", "TMPDIR", "TEMP", "TMP"}}
    env.update(CARGO_BUILD_JOBS="1", CARGO_NET_OFFLINE="true", CARGO_INCREMENTAL="0")
    return env


def static_arm64(path):
    regular(path, executable=True)
    with path.open("rb") as stream:
        header = stream.read(64)
        require(len(header) == 64 and header[:6] == b"\x7fELF\x02\x01",
                "not little-endian ELF64")
        fields = struct.unpack_from("<HHIQQQIHHHHHH", header, 16)
        kind, machine, phoff, phsize, phnum = fields[0], fields[1], fields[4], fields[8], fields[9]
        require(kind in (2, 3) and machine == 183 and phsize == 56
                and 0 < phnum <= 128 and phoff + phnum * phsize <= path.stat().st_size,
                "not bounded AArch64 executable ELF")
        stream.seek(phoff)
        programs = [struct.unpack("<IIQQQQQQ", stream.read(56)) for _ in range(phnum)]
        require(any(p[0] == 1 and p[1] & 1 and p[5] > 0 and p[2] + p[5] <= path.stat().st_size for p in programs), "ELF missing executable load segment")
        require(not any(entry[0] == 3 for entry in programs), "ELF has PT_INTERP")
        for p in programs:
            if p[0] == 2:  # PT_DYNAMIC: static PIE may have relocations, never DT_NEEDED.
                offset, size = p[2], p[5]
                require(size % 16 == 0 and size <= 1 << 20 and offset + size <= path.stat().st_size,
                        "invalid ELF dynamic segment")
                stream.seek(offset)
                tags = [struct.unpack("<QQ", stream.read(16))[0] for _ in range(size // 16)]
                require(0 in tags and 1 not in tags[:tags.index(0)], "ELF requires dynamic library")


def write_json(path, data):
    path.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def load_json(path):
    def unique(pairs):
        result = {}
        for k, v in pairs:
            require(k not in result, "duplicate JSON key")
            result[k] = v
        return result
    require(regular(path).st_size <= 64 << 10, "metadata too large")
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def publish_new(stage, destination):
    """
    Exclusive publication of a complete private directory. No replacement
    and no cross-filesystem copy; stage and destination have same parent.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    if platform.system() == "Darwin":
        rename = libc.renamex_np
        rename.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
        rc = rename(os.fsencode(stage), os.fsencode(destination), 4)
    elif platform.system() == "Linux":
        rename = libc.renameat2
        rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        rc = rename(-100, os.fsencode(stage), -100, os.fsencode(destination), 1)
    else:
        raise ValueError("exclusive publication unavailable")
    if rc:
        raise OSError(ctypes.get_errno(), "exclusive publication failed", destination)


def private_destination(path):
    require(path.is_absolute() and path.parent.resolve(strict=True) == path.parent,
            "destination requires exact real absolute parent")
    parent = path.parent.stat()
    require(parent.st_uid == os.geteuid() and not parent.st_mode & 0o022,
            "destination parent must be owner controlled")
    require(not os.path.lexists(path), "destination exists")


def source_pair(args, work):
    app, engine = work / "vmcrate", work / "vmicro"
    app_entries = export(args.vmcrate_repo, args.vmcrate_tree, app)
    engine_entries = export(args.vmicro_repo, args.vmicro_tree, engine)
    fixture = fixture_source(app)
    require(hashlib.sha256(fixture).hexdigest() == pin(args.fixture_source_sha256, 64, "fixture source digest"),
            "fixture source differs from independently reviewed pin")
    rustc, cargo = toolchain(engine)
    require(toolchain(app) == (rustc, cargo), "source toolchains disagree")
    return app, engine, app_entries, engine_entries, fixture, rustc, cargo


def guest(args):
    private_destination(args.out)
    with tempfile.TemporaryDirectory(prefix=".validation-build-", dir=args.out.parent) as temp:
        work = Path(temp)
        app, engine, app_entries, engine_entries, fixture, rustc, cargo = source_pair(args, work)
        target = work / "target"
        output = work / "guest"
        output.mkdir(mode=0o700)
        env = build_env()
        sysroot = Path(capture(["rustc", "--print", "sysroot"], cwd=engine, env=env).decode().strip())
        candidates = list(sysroot.glob("lib/rustlib/*/bin/rust-lld"))
        require(len(candidates) == 1 and candidates[0].is_file(), "exact rust-lld not found")
        lld = candidates[0]
        env.update(CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=str(lld),
                   CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C linker-flavor=ld.lld")
        run(["cargo", "build", "--offline", "--locked", "--release", "--target", TARGET,
             "--target-dir", target, "-p", "guest-agent", "--bin", "vmagent"], cwd=engine, env=env)
        shutil.copyfile(target / TARGET / "release/vmagent", output / "vmagent")
        (output / "vmagent").chmod(0o700)
        fixture_path = work / "fixture.rs"
        fixture_path.write_bytes(fixture)
        run(["rustc", "--edition=2024", "-C", "opt-level=2", "-C", f"linker={lld}",
             "-C", "linker-flavor=ld.lld", "--target", TARGET, fixture_path,
             "-o", output / "fixture"], cwd=engine, env=env)
        (output / "fixture").chmod(0o700)
        for name in ("vmagent", "fixture"):
            static_arm64(output / name)
        check_snapshot(app, app_entries)
        check_snapshot(engine, engine_entries)
        receipt = {
            "schema": SCHEMA, "mode": "validation-only", "vmcrate_tree": args.vmcrate_tree,
            "vmicro_tree": args.vmicro_tree, "target": TARGET, "rustc": rustc, "cargo": cargo,
            "vmicro_cargo_lock_sha256": digest(engine / "Cargo.lock"),
            "fixture_source_sha256": hashlib.sha256(fixture).hexdigest(),
            "artifacts": {name: digest(output / name) for name in ("vmagent", "fixture")},
            "rootfs": "not-built", "provider": "not-run",
        }
        write_json(output / "guest-input.json", receipt)
        receipt_hash = digest(output / "guest-input.json")
        publish_new(output, args.out)
        print(json.dumps(receipt, sort_keys=True))
        print("guest_input_sha256=" + receipt_hash)


def verify_guest(kit, receipt_pin, args, engine, fixture, versions):
    require(kit.resolve(strict=True) == kit and stat.S_ISDIR(kit.lstat().st_mode),
            "invalid guest kit directory")
    require({p.name for p in kit.iterdir()} == GUEST_FILES, "guest kit inventory mismatch")
    require(digest(kit / "guest-input.json") == pin(receipt_pin, 64, "guest receipt"), "guest receipt mismatch")
    data = load_json(kit / "guest-input.json")
    expected = {
        "schema": SCHEMA, "mode": "validation-only", "vmcrate_tree": args.vmcrate_tree,
        "vmicro_tree": args.vmicro_tree, "target": TARGET, "rustc": versions[0],
        "cargo": versions[1], "vmicro_cargo_lock_sha256": digest(engine / "Cargo.lock"),
        "fixture_source_sha256": hashlib.sha256(fixture).hexdigest(), "rootfs": "not-built",
        "provider": "not-run",
        "artifacts": {name: digest(kit / name) for name in ("vmagent", "fixture")},
    }
    require(data == expected, "guest input does not bind exact sources and artifacts")
    for name in ("vmagent", "fixture"):
        static_arm64(kit / name)
    return data


def verify_guest_command(args):
    with tempfile.TemporaryDirectory(prefix="validation-verify-") as temp:
        _, engine, _, _, fixture, rustc, cargo = source_pair(args, Path(temp))
        data = verify_guest(args.guest_kit, args.guest_input_sha256, args, engine, fixture, (rustc, cargo))
        print(json.dumps({"status": "guest_inputs_verified_not_run", "input": data}, sort_keys=True))


def pressure():
    require(platform.system() == "Darwin" and platform.machine() == "arm64"
            and os.getuid() == os.geteuid() != 0, "Apple Silicon owner execution only")
    require(capture(["/usr/sbin/sysctl", "-n", "kern.memorystatus_vm_pressure_level"]).strip() == b"1",
            "Mac memory pressure not NORMAL")


def macho_arm64(path):
    regular(path, executable=True)
    with path.open("rb") as stream:
        header = stream.read(32)
    require(len(header) == 32 and struct.unpack_from("<II", header) ==
            (0xfeedfacf, 0x0100000c)
            and struct.unpack_from("<I", header, 12)[0] == 2,
            "not thin arm64 Mach-O executable")


def e2fs_tool(name):
    value = shutil.which(name)
    if value is None:
        path = Path("/opt/homebrew/opt/e2fsprogs/sbin") / name
        if path.is_file() and os.access(path, os.X_OK):
            value = str(path)
    require(value is not None, f"{name} required; no automatic install")
    return value


def rootfs(root, image, work):
    mkfs, fsck, debug = (e2fs_tool(name) for name in ("mke2fs", "e2fsck", "debugfs"))
    with image.open("xb") as file:
        file.truncate(48 << 20)
    stage = work / "rootfs-stage"
    stage.mkdir(mode=0o755)
    (stage / "workspace").mkdir(mode=0o755)
    for name in ("vmagent", "fixture"):
        shutil.copyfile(root / name, stage / name)
        (stage / name).chmod(0o755)
    run([mkfs, "-q", "-F", "-t", "ext4", "-E", "root_owner=0:0", "-d", stage, image], timeout=120)
    run([fsck, "-f", "-n", image], timeout=120)
    for name in ("vmagent", "fixture"):
        out = work / ("extracted-" + name)
        run([debug, "-R", f"dump /{name} {out.name}", image], cwd=work, timeout=30)
        require(digest(out) == digest(root / name), f"rootfs {name} bytes differ")
        out.unlink()


def image_digest(kernel, root):
    h = hashlib.sha256(b"vmicro-image-v1")
    for path in (kernel, root):
        h.update(struct.pack("<Q", regular(path).st_size))
        with path.open("rb") as file:
            for data in iter(lambda: file.read(1 << 20), b""):
                h.update(data)
    return "sha256:" + h.hexdigest()


def assemble(args):
    # No provider call, no signature check until real Mac permission.
    pressure()
    private_destination(args.out)
    with tempfile.TemporaryDirectory(prefix=".native-validation-", dir=args.out.parent) as temp:
        work = Path(temp)
        app, engine, app_entries, engine_entries, fixture, rustc, cargo = source_pair(args, work)
        data = verify_guest(args.guest_kit, args.guest_input_sha256, args, engine, fixture, (rustc, cargo))
        kernel = pin(args.kernel_sha256, 64, "kernel digest")
        require(digest(args.kernel) == kernel, "kernel bytes differ from independent pin")
        with args.kernel.open("rb") as f:
            f.seek(56)
            require(f.read(4) == b"ARM\x64", "kernel is not ARM64 Linux Image")
        pins = re.findall(r"^SHA256_KERNEL=(?:sha256:)?([0-9a-f]{64})$",
                          (engine / "guest/micro/manifest.arm64").read_text(), re.M)
        require(pins == [kernel], "kernel does not match exact engine tree")
        require(re.fullmatch(r"[1-9][0-9]{0,19}", args.kernel_source_run) is not None,
                "kernel source run must be independently supplied")
        # Tool availability checked before compiling.
        for name in ("mke2fs", "e2fsck", "debugfs"):
            e2fs_tool(name)
        bundle = work / "bundle"
        for name in ("bin", "demo/image", "demo/root"):
            (bundle / name).mkdir(parents=True, mode=0o700)
        env = build_env()
        target_app, target_engine = work / "app-target", work / "engine-target"
        for source, target, name, package in ((app, target_app, "vmcrate", []),
                (engine, target_engine, "vmicro", ["-p", "vmicro"])):
            pressure()
            run(["cargo", "build", "--offline", "--locked", "--release", "--target-dir",
                 target, *package, "--bin", name], cwd=source, env=env)
            shutil.copyfile(target / "release" / name, bundle / "bin" / name)
            (bundle / "bin" / name).chmod(0o700)
            macho_arm64(bundle / "bin" / name)

        pressure()
        swift_build = work / "swift-build"
        swift_package = engine / "helpers/vz-micro"
        run(["swift", "build", "-c", "release", "--jobs", "1", "--package-path", swift_package,
             "--scratch-path", swift_build])
        swift_bin = Path(capture(["swift", "build", "-c", "release", "--show-bin-path",
                                  "--package-path", swift_package, "--scratch-path", swift_build]).decode().strip())
        require(swift_bin.resolve(strict=True).is_relative_to(swift_build.resolve(strict=True)), "unexpected Swift output")
        unsigned = work / "helper-unsigned"
        shutil.copyfile(swift_bin / "vz-micro", unsigned)
        unsigned.chmod(0o700)
        run(["/usr/bin/strip", "-x", unsigned])
        signed = bundle / "bin/vz-micro"
        run(["/bin/bash", engine / "scripts/prepare-vz-helper.sh", unsigned, signed], timeout=180)
        macho_arm64(signed)
        run(["/bin/bash", engine / "scripts/check-vz-helper.sh", signed], timeout=30)
        ent = plistlib.loads(capture(["/usr/bin/codesign", "-d", "--entitlements", ":-", "--", signed]))
        require(ent.get("com.apple.security.virtualization") is True
                and ent.get("com.apple.security.get-task-allow") is not True, "invalid helper entitlement")
        signature = subprocess.run(["/usr/bin/codesign", "-d", "--verbose=4", "--", str(signed)],
                                   check=True, capture_output=True, timeout=30).stderr.decode()
        def signature_value(key):
            fields = re.findall(r"^" + re.escape(key) + r"=(.+)$", signature, re.M)
            require(len(fields) == 1, f"missing/ambiguous signature field {key}")
            return fields[0]
        helper_cdhash = pin(signature_value("CDHash"), 40, "helper CDHash")
        helper_team = signature_value("TeamIdentifier")
        helper_identifier = signature_value("Identifier")
        require(helper_team == "not set" or re.fullmatch(r"[A-Z0-9]{10}", helper_team),
                "invalid helper team")
        helper_sha = digest(signed)
        shutil.copyfile(args.kernel, bundle / "demo/image/vmlinux")
        require(digest(bundle / "demo/image/vmlinux") == kernel, "kernel copy changed")
        for name in ("vmagent", "fixture"):
            path = bundle / "demo/root" / name
            shutil.copyfile(args.guest_kit / name, path)
            path.chmod(0o755)
            require(digest(path) == data["artifacts"][name], "guest binary copy changed")
        root = bundle / "demo/image/rootfs.ext4"
        rootfs(bundle / "demo/root", root, work)
        combined = image_digest(bundle / "demo/image/vmlinux", root)

        (bundle / ".veltile-native-beta").write_text(
            "mode=validation-only\n" + time.strftime("build_timestamp=%Y-%m-%dT%H:%M:%SZ\n", time.gmtime()) +
            f"builder_script_sha256={digest(Path(__file__).resolve())}\n")
        (bundle / "demo/veltile.yaml").write_text(f"""apiVersion: veltile.dev/v1alpha1
kind: Project
machines:
  - name: smoke
    mode: micro
    driver: micro
    image: ./image
    imageDigest: {combined}
    resources: {{cpu: 2, memory_mib: 3072}}
    readiness: agent
    policy:
      network: {{mode: deny}}
      exec: {{mode: allow}}
""")
        (bundle / "README.md").write_text(
            "Private validation-only inputs. No provider run or release qualification.\n"
            "Use the separately reviewed native acceptance harness and independent approval pins.\n")
        engine_sha = digest(bundle / "bin/vmicro")
        (bundle / "vmicro.sha256").write_text(f"{engine_sha}  bin/vmicro\n")
        (bundle / "vmcrate").write_text("""#!/bin/bash
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd -P)
: "${VMCRATE_STATE_DIR:?explicit isolated state directory required}"
export VMCRATE_MICRO_BIN="$root/bin/vmicro"
export VMICRO_VZ_HELPER="$root/bin/vz-micro"
read -r VMCRATE_MICRO_SHA256 _ < "$root/vmicro.sha256"
export VMCRATE_MICRO_SHA256
exec "$root/bin/vmcrate" "$@"
""")
        (bundle / "vmcrate").chmod(0o700)
        manifest = {
            "source_state": "validation-only", "vmcrate_source_ref": "absent",
            "vmicro_source_ref": "absent", "vmcrate_tree": args.vmcrate_tree,
            "vmicro_tree": args.vmicro_tree,
            "vmcrate_source_snapshot": f"git-tree={args.vmcrate_tree};commit_ish=absent",
            "vmicro_source_snapshot": f"git-tree={args.vmicro_tree};commit_ish=absent",
            "vmcrate_version": tomllib.loads((app / "Cargo.toml").read_text())["package"]["version"],
            "vmicro_version": tomllib.loads((engine / "Cargo.toml").read_text())["workspace"]["package"]["version"],
            "kernel_source_run": args.kernel_source_run, "kernel_sha256": kernel,
            "kernel_pinned_sha256": kernel, "kernel_pin_verdict": "MATCH",
            "helper_sha256": helper_sha, "helper_input_sha256": helper_sha,
            "helper_signature_check": "passed", "vmcrate_profile": "release", "vmicro_profile": "release",
            "vz_micro_profile": "release", "vmagent_profile": "release",
            "vmagent_sha256": data["artifacts"]["vmagent"], "image_digest": combined,
            "toolchain_version": rustc, "toolchain_cargo": cargo,
            "guest_kit_sha256": args.guest_input_sha256,
            "reproducibility": "validation-only; ext4 metadata and signature not normalized",
        }
        (bundle / "BUILD-MANIFEST.txt").write_text("".join(f"{k}={v}\n" for k, v in manifest.items()))
        entries = {name: digest(bundle / name) for name in sorted(BUNDLE_FILES)}
        (bundle / "SHA256SUMS").write_text("".join(f"{value}  {name}\n" for name, value in entries.items()))
        check_snapshot(app, app_entries)
        check_snapshot(engine, engine_entries)
        # Reuse product verifier, never release verifier; it checks helper again
        # and exact layout independently. Strict release manifest rejects this mode.
        run(["/bin/bash", app / "scripts/verify-native-bundle.sh", bundle], timeout=120)
        require(entries == {name: digest(bundle / name) for name in BUNDLE_FILES}, "artifact changed after bundle validation")
        receipt = {
            "status": "validation_inputs_verified_not_run", "vmcrate_tree": args.vmcrate_tree,
            "vmicro_tree": args.vmicro_tree, "checksums_sha256": digest(bundle / "SHA256SUMS"),
            "build_manifest_sha256": digest(bundle / "BUILD-MANIFEST.txt"),
            "kernel_sha256": kernel, "fixture_sha256": data["artifacts"]["fixture"],
            "vmagent_sha256": data["artifacts"]["vmagent"], "rootfs_sha256": entries["demo/image/rootfs.ext4"],
            "helper_sha256": helper_sha, "helper_cdhash": helper_cdhash,
            "helper_team": helper_team, "helper_identifier": helper_identifier, "image_digest": combined,
            "guest_input_sha256": args.guest_input_sha256, "release_qualified": False,
        }
        for p in bundle.rglob("*"):
            p.chmod(p.stat().st_mode & 0o700)
        publish_new(bundle, args.out)
        print(json.dumps(receipt, sort_keys=True, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    common = argparse.ArgumentParser(add_help=False)
    for name in ("vmcrate", "vmicro"):
        common.add_argument("--" + name + "-repo", type=Path, required=True)
        common.add_argument("--" + name + "-tree", required=True)
    common.add_argument("--fixture-source-sha256", required=True)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("guest", parents=[common], help="build offline static ARM64 guest input kit")
    p.add_argument("--out", type=Path, required=True)
    p.set_defaults(handler=guest)
    def with_kit(p):
        p.add_argument("--guest-kit", type=Path, required=True)
        p.add_argument("--guest-input-sha256", required=True)
    p = sub.add_parser("verify-guest", parents=[common])
    with_kit(p)
    p.set_defaults(handler=verify_guest_command)
    p = sub.add_parser("assemble-mac", parents=[common], help="build and verify inactive bundle on NORMAL Apple Silicon")
    with_kit(p)
    p.add_argument("--kernel", type=Path, required=True)
    p.add_argument("--kernel-sha256", required=True)
    p.add_argument("--kernel-source-run", required=True)
    p.add_argument("--out", type=Path, required=True)
    p.set_defaults(handler=assemble)
    args = parser.parse_args()
    try:
        args.handler(args)
    except (ValueError, OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, KeyError,
            TypeError, IndexError, tarfile.TarError, struct.error) as err:
        print(f"validation input refused: {err}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
