#!/usr/bin/env python3
"""Stage the pinned offline nested Firecracker lab; never call UTM or KVM."""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import plistlib
import re
import stat
import sys
import uuid

IMAGE = "53a3e6a71ed2d5f8d8b76b0d293524ee3c22828d9afdbe0651fabb9e221b0b8f"
BASE = "1ad404d9b6c312acc6ea6f89759839bee2070e37cebeb12dcffd358f09e32e13"
CANDIDATE = "ebfc3e7e0b20ee01ea514bbfe69e8009c14656ebcee7ef7f520831c92ff199cd"
ASSEMBLED = "9593b5fe8aae978e41cce2259fbc316eed13f4ade21f7e74ca8671b0879d25ee"
FIXTURES = Path(__file__).resolve().parent / "fixtures/linux-arm64-utm-lab"
EXPECTED_BOOT_DIRS = {
    b"dev": 0o700, b"dev/pts": 0o700, b"proc": 0o700, b"sys": 0o700,
    b"tmp": 0o1777, b"root": 0o700, b"run": 0o700, b"run/lock": 0o700,
    b"var": 0o700, b"var/cache": 0o700, b"var/cache/apk": 0o700,
    b"var/lib": 0o700, b"var/tmp": 0o700,
}
MAX_ARCHIVE = 256 * 1024 * 1024
MAX_FILE = 64 * 1024 * 1024
MAX_ENTRIES = 2048
HEADER = 110
Entry = tuple[int, bytes, int, tuple[int, int]]


class Invalid(ValueError):
    """A pinned input or a stage invariant was not satisfied."""


def require(condition, message):
    if not condition:
        raise Invalid(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def check_path(path, mode):
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "use an existing absolute canonical path")
    current = path.stat()
    require(mode(current.st_mode), "unexpected input file type")
    return current


def read_regular(path, limit=MAX_FILE, pin=None):
    before = check_path(path, stat.S_ISREG)
    require(before.st_size <= limit, "oversized input")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as handle:
        after_open = os.fstat(handle.fileno())
        require((before.st_dev, before.st_ino) == (after_open.st_dev, after_open.st_ino),
                "input replaced during open")
        raw = handle.read(limit + 1)
        after_read = os.fstat(handle.fileno())
    require(len(raw) == before.st_size and
            (before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
            (after_read.st_size, after_read.st_mtime_ns, after_read.st_ctime_ns),
            "input changed during read")
    require(pin is None or digest(raw) == pin, "input digest mismatch")
    return raw


def valid_member(name):
    return name == b"." or all(
        part not in (b"", b".", b"..")
        for part in name.split(b"/")
    ) and b"\0" not in name


def parse_newc(raw):
    require(len(raw) <= MAX_ARCHIVE, "oversized CPIO")
    entries = {}
    i = 0
    while True:
        header = raw[i:i + HEADER]
        require(len(header) == HEADER and header[:6] == b"070701"
                and re.fullmatch(rb"[0-9A-Fa-f]{104}", header[6:]),
                "invalid newc header")
        fields = [int(header[n:n+8], 16) for n in range(6, HEADER, 8)]
        _, mode, uid, gid, nlink, _, size, _, _, major, minor, namelen, checksum = fields
        i += HEADER
        require(2 <= namelen <= 512 and i + namelen <= len(raw),
                "invalid newc name length")
        encoded = raw[i:i + namelen]
        require(encoded[-1:] == b"\0", "unterminated newc name")
        name = encoded[:-1]
        i = (i + namelen + 3) & ~3
        require(size <= MAX_FILE and i + size <= len(raw), "invalid newc payload size")
        body = raw[i:i+size]
        i = (i + size + 3) & ~3
        if name == b"TRAILER!!!":
            require(not body and not any(raw[i:]), "invalid newc trailer")
            return entries
        require(valid_member(name) and name not in entries and len(entries) < MAX_ENTRIES,
                "duplicate, invalid or excess newc entry")
        require(uid == gid == checksum == 0 and nlink in (1, 2),
                "unexpected newc ownership or links")
        require(stat.S_IFMT(mode) in (stat.S_IFREG, stat.S_IFDIR, stat.S_IFLNK, stat.S_IFCHR),
                "unexpected newc file type")
        require(not (stat.S_ISDIR(mode) or stat.S_ISCHR(mode)) or not body,
                "unexpected newc content")
        require((major, minor) == (0, 0) or name == b"dev/console",
                "unexpected newc device")
        require(not stat.S_ISCHR(mode) or name == b"dev/console",
                "unexpected newc device")
        entries[name] = mode, body, nlink, (major, minor)


def emit_newc(entries):
    def entry(ino, name, item):
        mode, body, nlink, (major, minor) = item
        fields = ino, mode, 0, 0, nlink, 0, len(body), 0, 0, major, minor, len(name)+1, 0
        header = b"070701" + b"".join(b"%08X" % x for x in fields) + name + b"\0"
        return header + bytes((-len(header)) % 4) + body + bytes((-len(body)) % 4)

    ordered = sorted(entries, key=lambda name: (name.count(b"/"), name))
    parts = [entry(i, name, entries[name]) for i, name in enumerate(ordered, 1)]
    parts.append(entry(len(parts)+1, b"TRAILER!!!", (0, b"", 1, (0, 0))))
    body = b"".join(parts)
    return body + bytes((-len(body)) % 512)


def check_boot_tree(tree, final):
    require(tree.get(b"dev/console") == (0o20600, b"", 1, (5, 1)),
            "missing or invalid /dev/console")
    require(stat.S_ISDIR(tree.get(b".", (0,))[0]), "missing root directory")
    for name, mode in EXPECTED_BOOT_DIRS.items():
        if not final and name == b"dev/pts":
            continue  # The base did not carry this empty directory.
        row = tree.get(name)
        require(row is not None and stat.S_ISDIR(row[0]),
                f"missing or non-directory mountpoint {name.decode()}")
        if final:
            require(row[0] == stat.S_IFDIR | mode,
                    f"bad mode on required mountpoint {name.decode()}")
    for name in tree:
        if b"/" in name:
            require(stat.S_ISDIR(tree.get(name.rsplit(b"/", 1)[0], (0,))[0]),
                    "newc member parent is missing or is not a real directory")
    require(b"s" not in tree and b"f3c/inner-effects-may-exist" not in tree,
            "refusing an archive with existing lab run state")


def product_inputs(folder):
    check_path(folder, stat.S_ISDIR)
    sums = read_regular(folder/"SHA256SUMS", 4096, CANDIDATE)
    pins = {}
    for line in sums.splitlines():
        m = re.fullmatch(rb"([a-f0-9]{64})  ([A-Za-z0-9._/-]+)", line)
        require(m is not None, "malformed pinned candidate inventory")
        sha, name = m.groups()
        require(valid_member(name) and name not in pins, "duplicate candidate member")
        pins[name] = sha.decode()
    seen = {os.fsencode(str(p.relative_to(folder))) for p in folder.rglob("*") if
            not stat.S_ISDIR(p.lstat().st_mode)}
    require(seen == set(pins) | {b"SHA256SUMS"}, "candidate layout drift")
    require(len(pins) == 18, "wrong candidate inventory size")
    files = {name: read_regular(folder/os.fsdecode(name), MAX_FILE, sha)
             for name, sha in pins.items()}
    files[b"SHA256SUMS"] = sums
    return files


def assemble(base, files):
    tree = parse_newc(base)
    check_boot_tree(tree, False)
    require(b"f3c" not in tree, "base already contains test overlay")
    tree[b"f3c"] = 0o40700, b"", 2, (0, 0)
    tree[b"f3c/candidate"] = 0o40700, b"", 2, (0, 0)
    for name, raw in files.items():
        parts = name.split(b"/")
        for n in range(1, len(parts)):
            tree[b"f3c/candidate/"+b"/".join(parts[:n])] = 0o40700, b"", 2, (0, 0)
        if name in (b"bin/vmcrate", b"bin/vmicro"):
            bits = 0o500
        elif name in (b"README.md", b"SHA256SUMS", b"veltile.yaml"):
            bits = 0o600
        else:
            bits = 0o400
        tree[b"f3c/candidate/"+name] = stat.S_IFREG | bits, raw, 1, (0, 0)
    tree[b"init"] = 0o100700, (FIXTURES/"init").read_bytes(), 1, (0, 0)
    tree[b"f3c/check.sh"] = 0o100500, (FIXTURES/"check.sh").read_bytes(), 1, (0, 0)
    for name, mode in EXPECTED_BOOT_DIRS.items():
        tree[name] = stat.S_IFDIR | mode, b"", 2, (0, 0)
    check_boot_tree(tree, True)
    archive = emit_newc(tree)
    require(parse_newc(archive) == tree, "assembled CPIO changed during serialization")
    return archive


def config(ident):
    return {
        "Backend": "Apple",
        "ConfigurationVersion": 4,
        "Information": {"Name": f"Veltile f3c62e UTM v2 {ident[:8]}",
                        "IconCustom": False, "UUID": ident},
        "System": {"Architecture": "aarch64", "CPUCount": 4, "MemorySize": 3072,
                   "Boot": {"OperatingSystem": "Linux", "UEFIBoot": False,
                            "SecureBoot": False, "LinuxKernelPath": "Image",
                            "LinuxInitialRamdiskPath": "outer.cpio",
                            "LinuxCommandLine": "console=hvc0 quiet veltile.nested_lab=f3c62e-v2"}},
        "Virtualization": {"Audio": False, "AudioInput": False, "Balloon": False,
                           "Entropy": True, "Keyboard": False, "Pointer": False,
                           "Rosetta": False, "ClipboardSharing": False},
        "SharedDirectory": [], "Display": [], "Drive": [], "Network": [],
        "Serial": [{"Mode":"Ptty"}],
    }


def stage(base, image, candidate, output):
    require(output.suffix == ".utm", "output must end in .utm")
    check_path(output.parent, stat.S_ISDIR)
    require(not output.exists() and not output.is_symlink(), "output already exists")
    raw = read_regular(base, MAX_ARCHIVE, BASE)
    kernel = read_regular(image, MAX_FILE, IMAGE)
    archive = assemble(raw, product_inputs(candidate))
    require(digest(archive) == ASSEMBLED,
            "archive differs from the live-tested pinned assembly")
    ident = str(uuid.uuid4()).upper()
    old = os.umask(0o077)
    try:
        output.mkdir(mode=0o700)
        data = output/"Data"
        data.mkdir(mode=0o700)
        for target, contents in ((data/"Image", kernel), (data/"outer.cpio", archive),
                                 (output/"config.plist", plistlib.dumps(config(ident)))):
            with target.open("xb") as handle:
                handle.write(contents)
            target.chmod(0o400)
    finally:
        os.umask(old)
    return ident


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for flag in ("base-cpio", "kernel", "candidate", "output"):
        p.add_argument("--"+flag, required=True, type=Path)
    args=p.parse_args(argv)
    try:
        ident=stage(args.base_cpio,args.kernel,args.candidate,args.output)
    except (Invalid, OSError) as err:
        p.exit(2, f"HOLD: {err}\n")
    print(f"PREPARED_NOT_IMPORTED {ident} {ASSEMBLED}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
