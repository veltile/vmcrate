#!/usr/bin/env python3
"""Package an exact ARM64 host payload; never build, start a VM or publish."""
import argparse
import gzip
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile


TARGETS = {"macos-arm64": ("vmcrate", "vmicro", "vz-micro"),
           "linux-arm64": ("vmcrate", "vmicro")}
MAX_BINARY = 64 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def git(repo, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    return subprocess.check_output(["git", "-C", str(repo), *args], env=env)


def package_version(repo, commit, section, package):
    source = git(repo, "show", commit + ":Cargo.toml").decode()
    groups = re.findall(r"(?ms)^\[" + re.escape(section) + r"\][ \t]*\n([^\[]*)", source)
    require(len(groups) == 1, "missing or duplicate package section")
    versions = re.findall(r'^version = "([0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[1-9][0-9]*)?)"$',
                          groups[0], re.M)
    require(len(versions) == 1, "invalid package version")
    lock = git(repo, "show", commit + ":Cargo.lock").decode()
    locked = re.findall(r'^\[\[package\]\]\nname = "' + re.escape(package) +
                        r'"\nversion = "([^"]+)"$', lock, re.M)
    require(locked == versions, "package and lock versions differ")
    return versions[0]


def binary(path, expected):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(str(path), flags), "rb") as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_BINARY,
                "expected a bounded regular binary: " + path.name)
        data = f.read(info.st_size + 1)
    require(len(data) == info.st_size and digest(data) == expected,
            "input digest mismatch: " + path.name)
    return data


def unique_keys(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate build evidence key")
    return result


def package(repos, commits, target, bindir, record, output):
    require(target in TARGETS, "not an ARM64 host target")
    for name, commit in commits.items():
        require(re.fullmatch("[0-9a-f]{40}", commit) and
                git(repos[name], "rev-parse", "--verify", commit + "^{commit}").decode().strip() == commit,
                "require exact source commits")
    require(git(repos["vmcrate"], "show", commits["vmcrate"] + ":release/vmicro.sha") ==
            (commits["vmicro"] + "\n").encode(), "engine differs from committed pair")
    versions = {name: package_version(repo, commits[name], "package" if name == "vmcrate"
                                      else "workspace.package", name) for name, repo in repos.items()}
    facts = json.loads(record.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
    names = set(TARGETS[target])
    require(isinstance(facts, dict) and set(facts) == {"source", "target", "host_artifacts"}
            and facts["source"] == commits and facts["target"] == target
            and isinstance(facts["host_artifacts"], dict) and set(facts["host_artifacts"]) == names
            and all(isinstance(h, str) and re.fullmatch("[0-9a-f]{64}", h)
                    for h in facts["host_artifacts"].values()), "invalid independent build record")
    require(not bindir.is_symlink() and {p.name for p in bindir.iterdir()} == names,
            "binary directory differs from platform allowlist")
    rows = {"bin/" + name: binary(bindir / name, facts["host_artifacts"][name]) for name in names}
    for name, repo in repos.items():
        for license_name in ("LICENSE-MIT", "LICENSE-APACHE"):
            rows["licenses/" + name + "-" + license_name] = git(repo, "show", commits[name] + ":" + license_name)
    rows["README.md"] = git(repos["vmcrate"], "show", commits["vmcrate"] + ":docs/host-only-install.md")
    facts["package_versions"] = versions
    facts["source_trees"] = {k: git(repos[k], "rev-parse", v + "^{tree}").decode().strip()
                             for k, v in commits.items()}
    rows["PROVENANCE.json"] = (json.dumps(facts, indent=2, sort_keys=True) + "\n").encode()
    rows["SHA256SUMS"] = "".join(digest(rows[k]) + "  " + k + "\n" for k in sorted(rows)).encode()
    root = "veltile-" + target + "-" + versions["vmcrate"]
    suffix = ".tar.gz" if target == "linux-arm64" else ".tar.xz"
    final = output / (root + "-host-only" + suffix)
    stamp = int(git(repos["vmcrate"], "show", "-s", "--format=%ct", commits["vmcrate"]))
    with tempfile.NamedTemporaryFile(dir=output, prefix=".host-only.") as temp:
        compressed = (gzip.GzipFile(filename="", mode="wb", fileobj=temp, mtime=0)
                      if target == "linux-arm64" else lzma.LZMAFile(temp, "w", preset=2))
        with compressed as stream, tarfile.open(fileobj=stream, mode="w|", format=tarfile.USTAR_FORMAT) as tar:
            for name, data in sorted(rows.items()):
                member = tarfile.TarInfo(root + "/" + name)
                member.size = len(data)
                member.mtime = stamp
                member.mode = 0o755 if name.startswith("bin/") else 0o644
                member.uid = member.gid = 0
                member.uname = member.gname = ""
                tar.addfile(member, io.BytesIO(data))
        temp.flush()
        os.fsync(temp.fileno())
        os.link(temp.name, final)  # atomic publication within output; never replace an archive
    return final


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("vmcrate", "vmicro"):
        parser.add_argument("--" + name, required=True, type=Path)
        parser.add_argument("--" + name + "-sha", required=True)
    parser.add_argument("--target", choices=TARGETS, required=True)
    for name in ("bin-dir", "build-record", "out"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    try:
        print(package({"vmcrate": args.vmcrate, "vmicro": args.vmicro},
                      {"vmcrate": args.vmcrate_sha, "vmicro": args.vmicro_sha},
                      args.target, args.bin_dir, args.build_record, args.out))
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(2, "host-only package refused: " + str(error) + "\n")


if __name__ == "__main__":
    main()
