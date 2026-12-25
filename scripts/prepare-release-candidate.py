#!/usr/bin/env python3
"""Assemble reviewed, target-separated candidate bytes. Never publish or boot.

The approval digest is an independently supplied trust input. This does not
attest that a build occurred or turn a qualification image into production.
"""
import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("qualification", HERE / "verify-release-qualification.py")
Q = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(Q)
MAC, LINUX = Q.MAC, Q.LINUX
FILES = frozenset(
    f"out-{arch}/{name}" for arch in ("arm64", "x86_64")
    for name in ("manifest", "vmlinux", "rootfs.ext4")
)
ROOTFS_SIZE = 512 << 20
ZIP_LIMIT = 128 << 20
ROOTFS_FIELDS = {"ARCH", "KERNEL", "ROOTFS", "CMDLINE", "SHA256_KERNEL", "SHA256_ROOTFS"}
REPO_ID = 1494298072
WORKFLOW_ID = 451468169
TOOL_NAMES = {"firecracker", "jailer", "mkfs"}
REVIEW_SCHEMA = "veltile.dev/release-candidate-review/v1"


def payload_json(path, digest):
    return Q.json_bytes(Q.read_pinned(path, digest))


def metadata(meta, image, engine_commit):
    runs = meta["run"]["workflow_runs"]
    artifacts = meta["artifacts"]["artifacts"]
    run = [r for r in runs if r.get("id") == image["run"]]
    Q.require(len(run) == 1 and run[0].get("workflow_id") == WORKFLOW_ID
              and run[0].get("name") == "guest-image"
              and run[0].get("status") == "completed"
              and run[0].get("conclusion") == "success", "official image run not successful")
    chosen = [a for a in artifacts if a.get("id") == image["artifact"]]
    Q.require(len(chosen) == 1, "missing or duplicate official artifact")
    entry = chosen[0]
    wr = entry.get("workflow_run", {})
    Q.require(entry.get("name") == image["artifact_name"]
              and image["artifact_name"] in ("micro-guest-images", "micro-guest-images-qualification",
                                            "micro-guest-images-protected-candidate")
              and entry.get("expired") is False and entry.get("size_in_bytes") == image["archive_size"]
              and entry.get("digest") == "sha256:" + image["archive_sha256"]
              and wr.get("id") == image["run"] and wr.get("repository_id") == REPO_ID
              and wr.get("head_repository_id") == REPO_ID and wr.get("head_sha") == engine_commit,
              "official artifact provenance mismatch")
    # Qualification producer cannot grant protected release authority.
    Q.require(isinstance(wr.get("head_branch"), str), "missing producer branch")
    return wr["head_branch"]


def manifest_fields(raw):
    text = raw.decode("ascii")
    pairs = [line.split("=", 1) for line in text.splitlines()]
    Q.require(all(len(p) == 2 for p in pairs), "malformed official manifest")
    result = dict(pairs)
    Q.require(len(result) == len(pairs) and set(result) == ROOTFS_FIELDS,
              "unknown or duplicate official manifest fields")
    return result


def member(z, name, destination, size, digest=None):
    info = z.getinfo(name)
    Q.require(0 < info.file_size == size, "official member size mismatch")
    h = hashlib.sha256()
    count = 0
    with z.open(info) as source, destination.open("xb") as target:
        while block := source.read(1 << 20):
            count += len(block)
            Q.require(count <= size, "official member expansion exceeded bound")
            h.update(block)
            if block == bytes(len(block)):
                target.seek(len(block), os.SEEK_CUR)
            else:
                target.write(block)
        target.truncate(count)
        target.flush()
        os.fsync(target.fileno())
    actual = h.hexdigest()
    Q.require(count == size and (digest is None or actual == digest)
              and Q.file_read(destination, ROOTFS_SIZE)[0] == actual, "official member bytes changed")
    return actual


def image_contents(archive, image, guest):
    Q.require(Q.file_read(archive, ZIP_LIMIT)[0] == image["archive_sha256"]
              and archive.stat().st_size == image["archive_size"], "official ZIP mismatch")
    with zipfile.ZipFile(archive) as z:
        entries = z.infolist()
        Q.require(len(entries) == len(FILES) and set(z.namelist()) == FILES,
                  "unknown, duplicate or missing ZIP members")
        for info in entries:
            mode = info.external_attr >> 16
            Q.require(not info.is_dir() and stat.S_IFMT(mode) in (0, stat.S_IFREG)
                      and not (info.flag_bits & 1), "non-regular/encrypted ZIP member")
        prefix = "out-arm64/"
        for name, bound in (("manifest", 8192), ("vmlinux", 128 << 20), ("rootfs.ext4", ROOTFS_SIZE)):
            Q.require(0 < z.getinfo(prefix + name).file_size <= bound, "member too large")
        raw = z.read(prefix + "manifest")
        Q.require(hashlib.sha256(raw).hexdigest() == image["manifest_sha256"], "official manifest mismatch")
        mf = manifest_fields(raw)
        Q.require(mf["ARCH"] == "arm64"
                  and mf["SHA256_KERNEL"] == image["kernel_sha256"]
                  and mf["SHA256_ROOTFS"] == image["rootfs_sha256"], "manifest/image mismatch")
        (guest / "manifest.official").write_bytes(raw)
        member(z, prefix + "vmlinux", guest / "vmlinux", z.getinfo(prefix + "vmlinux").file_size,
               image["kernel_sha256"])
        member(z, prefix + "rootfs.ext4", guest / "rootfs.ext4", ROOTFS_SIZE, image["rootfs_sha256"])
    Q.require(Q.file_read(archive, ZIP_LIMIT)[0] == image["archive_sha256"], "ZIP changed during extraction")
    h = hashlib.sha256(b"vmicro-image-v1")
    for name in ("vmlinux", "rootfs.ext4"):
        path = guest / name
        h.update(struct.pack("<Q", path.stat().st_size))
        with path.open("rb") as stream:
            while data := stream.read(1 << 20):
                h.update(data)
    Q.require("sha256:" + h.hexdigest() == image["image_digest"], "bundle digest mismatch")


def copy_pinned(source, target, digest, executable=False):
    Q.require(Q.file_read(source, Q.MAX_FILE)[0] == Q.pin(digest), "input bytes do not match review")
    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        with target.open("xb") as out:
            shutil.copyfileobj(src, out, 1 << 20)
            os.fchmod(out.fileno(), 0o700 if executable else 0o600)
    Q.require(Q.file_read(source, Q.MAX_FILE)[0] == digest
              and Q.file_read(target, Q.MAX_FILE)[0] == digest, "input changed during copy")


def binary_format(path, target):
    with path.open("rb") as stream:
        header = stream.read(64)
        if target == MAC:
            Q.require(header[:8] == b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01",
                      "not a thin arm64 Mach-O")
            return
        Q.require(header[:6] == b"\x7fELF\x02\x01" and header[18:20] == b"\xb7\x00",
                  "not a little-endian ELF64 AArch64 executable")
        phoff = struct.unpack_from("<Q", header, 32)[0]
        entsize, count = struct.unpack_from("<HH", header, 54)
        Q.require(entsize == 56 and 0 < count < 256 and phoff + count * entsize <= path.stat().st_size,
                  "malformed ELF program headers")
        stream.seek(phoff)
        for _ in range(count):
            entry = stream.read(entsize)
            Q.require(len(entry) == entsize and struct.unpack_from("<I", entry)[0] not in (2, 3),
                      "Linux candidate must have neither PT_DYNAMIC nor PT_INTERP")


def write_json(path, data):
    path.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="ascii")


def publish_new(stage, destination):
    # No ordinary mv/rename: a late existing directory must not be replaced.
    libc = ctypes.CDLL(None, use_errno=True)
    src, dst = os.fsencode(stage), os.fsencode(destination)
    if platform.system() == "Darwin":
        rename = libc.renamex_np
        rename.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
        result = rename(src, dst, 4)  # RENAME_EXCL
    elif platform.system() == "Linux":
        rename = libc.renameat2
        rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        result = rename(-100, src, -100, dst, 1)  # RENAME_NOREPLACE
    else:
        raise ValueError("exclusive package publication unsupported on this host")
    if result:
        raise OSError(ctypes.get_errno(), "exclusive package publication refused")


def prepare(args):
    review = payload_json(args.review, args.review_sha256)
    Q.fields(review, "schema pair target binaries image external_tools evidence", "review")
    Q.require(review["schema"] == REVIEW_SCHEMA and review["target"] in (MAC, LINUX),
              "invalid candidate review scope")
    target = review["target"]
    Q.verify_pair(args, review["pair"])
    Q.require(args.out.name == target and args.out.is_absolute()
              and args.out.parent.resolve(strict=True) == args.out.parent
              and args.out.parent.stat().st_uid == os.geteuid()
              and not args.out.parent.stat().st_mode & 0o022
              and not os.path.lexists(args.out), "candidate requires new target directory in private parent")
    binary_names = {"vmcrate", "vmicro"} | ({"vz-micro"} if target == MAC else set())
    Q.require(set(review["binaries"]) == binary_names, "unexpected binary inventory")
    evidence = Q.fields(review["evidence"], "scope archive_sha256", "reviewed evidence")
    Q.pin(evidence["archive_sha256"])
    Q.require(evidence["scope"] == ("native-mac-arm64" if target == MAC else "nested-kvm-arm64"),
              "evidence scope mismatch")
    tools = review["external_tools"]
    Q.require(set(tools) == (TOOL_NAMES if target == LINUX else set()), "external tool pin inventory")
    for value in tools.values():
        Q.pin(value)
    image = Q.fields(review["image"],
                     "run artifact artifact_name archive_sha256 archive_size metadata_sha256 proof_sha256 manifest_sha256 kernel_sha256 rootfs_sha256 vmagent_sha256 image_digest",
                     "official image")
    for key in ("archive_sha256", "metadata_sha256", "proof_sha256", "manifest_sha256", "kernel_sha256",
                "rootfs_sha256", "vmagent_sha256"):
        Q.pin(image[key])
    Q.pin(image["image_digest"], "sha256:" + Q.HEX, "image digest")
    Q.require(type(image["archive_size"]) is int and 0 < image["archive_size"] <= ZIP_LIMIT
              and type(image["run"]) is int and image["run"] > 0
              and type(image["artifact"]) is int and image["artifact"] > 0, "invalid artifact ID/size")
    branch = metadata(payload_json(args.metadata, image["metadata_sha256"]), image,
                      review["pair"]["vmicro"]["commit"])
    # The independently sealed image inspection includes read-only fsck and
    # vmagent extraction; match the selected raw artifact's exact members.
    proof = payload_json(args.image_proof, image["proof_sha256"])
    arm = proof["arm64"]
    Q.require(arm.get("rootfs_size") == ROOTFS_SIZE and all(
        arm.get(key) == image[key] for key in ("manifest_sha256", "kernel_sha256",
                                               "rootfs_sha256", "vmagent_sha256", "image_digest")),
              "official inspection proof mismatch")
    manifest = (args.vmicro / "guest/micro/manifest.arm64").read_text()
    Q.require(re.findall(r"^SHA256_KERNEL=(?:sha256:)?([0-9a-f]{64})$", manifest, re.M)
              == [image["kernel_sha256"]], "official kernel not pinned in engine")
    with tempfile.TemporaryDirectory(prefix=".candidate-", dir=args.out.parent) as scratch:
        stage = Path(scratch) / target
        for directory in ("bin", "guest", "licenses"):
            (stage / directory).mkdir(parents=True, mode=0o700)
        for name, digest in review["binaries"].items():
            copy_pinned(args.binaries / name, stage / "bin" / name, digest, executable=True)
            binary_format(stage / "bin" / name, target)
        check = "not-applicable" if target == LINUX else "not-run-on-this-host"
        if target == MAC and platform.system() == "Darwin" and platform.machine() == "arm64":
            subprocess.run(["/bin/bash", str(args.vmicro / "scripts/check-vz-helper.sh"),
                            str(stage / "bin/vz-micro")], check=True, timeout=30)
            check = "native-ad-hoc-helper-check-passed-not-notarized"
        image_contents(args.archive, image, stage / "guest")
        copy_pinned(args.review, stage / "REVIEW.json", args.review_sha256)
        copy_pinned(args.metadata, stage / "OFFICIAL-ARTIFACT.json", image["metadata_sha256"])
        copy_pinned(args.image_proof, stage / "OFFICIAL-IMAGE-PROOF.json", image["proof_sha256"])
        for repo, source in (("vmcrate", args.vmcrate), ("vmicro", args.vmicro)):
            for path in sorted(source.glob("LICENSE*")):
                if path.is_file():
                    copy_pinned(path, stage / "licenses" / (repo + "-" + path.name),
                                Q.file_read(path, Q.MAX_META)[0])
        (stage / "vmicro.sha256").write_text(review["binaries"]["vmicro"] + "  bin/vmicro\n")
        wrapper = "#!/bin/bash\nset -euo pipefail\nroot=$(cd \"$(dirname \"$0\")\" && pwd -P)\n"
        wrapper += 'export VMCRATE_MICRO_BIN="$root/bin/vmicro"\n'
        wrapper += "export VMCRATE_MICRO_SHA256=" + review["binaries"]["vmicro"] + "\n"
        if target == MAC:
            wrapper += 'export VMICRO_VZ_HELPER="$root/bin/vz-micro"\n'
        else:
            wrapper += "export VMICRO_FC_SHA256=" + tools["firecracker"] + "\n"
            wrapper += "export VMICRO_FC_JAILER_SHA256=" + tools["jailer"] + "\n"
            wrapper += "export VMICRO_FC_MKFS_SHA256=" + tools["mkfs"] + "\n"
            wrapper += "export VMICRO_FC_VERSION=1.19.0\n"
        wrapper += 'exec "$root/bin/vmcrate" "$@"\n'
        (stage / "vmcrate").write_text(wrapper)
        (stage / "vmcrate").chmod(0o700)
        (stage / "README.md").write_text(
            "# Veltile qualification candidate\n\nThis is an artifact-only candidate; not a release or distribution approval. "
            "The immutable official guest image is under guest/. Run no workloads until the target "
            "requirements and separate release gate are reviewed. The launcher pins vmicro. "
            "Linux requires independently installed pinned Firecracker, jailer and mkfs.ext4; "
            "their payloads are not redistributed here. Ad hoc macOS helper verification is not notarization.\n")
        manifest = {"schema": "veltile.dev/release-candidate-bundle/v1", "kind": "qualification-only",
                    "target": target, "pair": review["pair"], "review_sha256": args.review_sha256,
                    "official_image": image, "producer_branch": branch, "binaries": review["binaries"],
                    "external_tools": tools, "evidence": evidence, "helper_check": check,
                    "distribution_ready": False, "production_qualification": "NOT_RUN"}
        write_json(stage / "BUILD-MANIFEST.json", manifest)
        names = {p.relative_to(stage).as_posix() for p in stage.rglob("*") if p.is_file()}
        lines = [Q.file_read(stage / name, Q.MAX_FILE)[0] + "  " + name + "\n" for name in sorted(names)]
        (stage / "SHA256SUMS").write_text("".join(lines), encoding="ascii")
        sums = Q.file_read(stage / "SHA256SUMS", Q.MAX_META)[0]
        Q.verify_inventory(stage, names, sums)
        Q.verify_pair(args, review["pair"])
        publish_new(stage, args.out)
    Q.verify_inventory(args.out, names, sums)
    return {"status": "CANDIDATE_BYTES_VERIFIED_NOT_RELEASED", "target": target,
            "inventory_sha256": sums, "distribution_ready": False, "helper_check": check}


def verify_existing(args):
    """Independent, non-mutating recheck against external inventory/review pins."""
    review = payload_json(args.review, args.review_sha256)
    Q.fields(review, "schema pair target binaries image external_tools evidence", "review")
    target = review["target"]
    Q.require(review["schema"] == REVIEW_SCHEMA and target in (MAC, LINUX) and args.out.name == target,
              "wrong candidate review target")
    Q.verify_pair(args, review["pair"])
    names = {"BUILD-MANIFEST.json", "README.md", "REVIEW.json", "OFFICIAL-ARTIFACT.json",
             "OFFICIAL-IMAGE-PROOF.json", "vmcrate", "vmicro.sha256",
             "bin/vmcrate", "bin/vmicro", "guest/vmlinux", "guest/rootfs.ext4", "guest/manifest.official"}
    if target == MAC:
        names.add("bin/vz-micro")
    for repo, source in (("vmcrate", args.vmcrate), ("vmicro", args.vmicro)):
        for path in sorted(source.glob("LICENSE*")):
            if path.is_file():
                names.add("licenses/" + repo + "-" + path.name)
    inventory = Q.verify_inventory(args.out, names, args.verify_existing)
    manifest = Q.json_bytes(Q.file_read(args.out / "BUILD-MANIFEST.json", Q.MAX_META, contents=True)[1])
    image = review["image"]
    branch = metadata(payload_json(args.metadata, image["metadata_sha256"]), image,
                      review["pair"]["vmicro"]["commit"])
    checks = {"not-applicable"} if target == LINUX else {
        "not-run-on-this-host", "native-ad-hoc-helper-check-passed-not-notarized"}
    recorded_check = manifest.get("helper_check")
    Q.require(recorded_check in checks and manifest == {
        "schema": "veltile.dev/release-candidate-bundle/v1", "kind": "qualification-only",
        "target": target, "pair": review["pair"], "review_sha256": args.review_sha256,
        "official_image": image, "producer_branch": branch, "binaries": review["binaries"],
        "external_tools": review["external_tools"], "evidence": review["evidence"],
        "helper_check": recorded_check, "distribution_ready": False,
        "production_qualification": "NOT_RUN"}, "candidate manifest differs from approved scope")
    for name, digest in review["binaries"].items():
        Q.require(inventory.get("bin/" + name) == digest, "candidate binary mismatch")
        binary_format(args.out / "bin" / name, target)
    for name, digest in (("guest/vmlinux", image["kernel_sha256"]),
                         ("guest/rootfs.ext4", image["rootfs_sha256"]),
                         ("guest/manifest.official", image["manifest_sha256"]),
                         ("REVIEW.json", args.review_sha256),
                         ("OFFICIAL-ARTIFACT.json", image["metadata_sha256"]),
                         ("OFFICIAL-IMAGE-PROOF.json", image["proof_sha256"])):
        Q.require(inventory[name] == digest, "candidate provenance member mismatch")
    Q.require((args.out / "vmicro.sha256").read_text() == review["binaries"]["vmicro"] + "  bin/vmicro\n",
              "launcher engine pin mismatch")
    if target == MAC and platform.system() == "Darwin" and platform.machine() == "arm64":
        subprocess.run(["/bin/bash", str(args.vmicro / "scripts/check-vz-helper.sh"),
                        str(args.out / "bin/vz-micro")], check=True, timeout=30)
    Q.verify_inventory(args.out, names, args.verify_existing)
    return {"status": "CANDIDATE_INVENTORY_REVERIFIED_NOT_RELEASED", "target": target,
            "inventory_sha256": args.verify_existing, "distribution_ready": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("vmcrate", "vmicro", "binaries", "archive", "metadata", "image-proof", "review", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--review-sha256", required=True)
    parser.add_argument("--verify-existing", help="independently pinned SHA256SUMS digest; read-only mode")
    try:
        args = parser.parse_args()
        print(json.dumps(verify_existing(args) if args.verify_existing else prepare(args), sort_keys=True))
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        print(f"candidate assembly refused: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
