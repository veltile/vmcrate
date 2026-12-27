#!/usr/bin/env python3
"""Evaluate raw probe records without claiming any broker or VM outcome."""
import argparse
import hashlib
import json
import os
import pathlib
import re
import runpy
import stat
import sys

P = pathlib.Path
SRC = runpy.run_path(str(P(__file__).with_name("probe.py")))
EXPECTED = SRC["PINS"]


def sealed(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as src:
        a = os.fstat(src.fileno())
        if not stat.S_ISREG(a.st_mode) or a.st_nlink != 1 or not 0 < a.st_size < 128 * 1024:
            raise ValueError("RAW_RECEIPT_SHAPE")
        data = src.read(128 * 1024)
        b = os.fstat(src.fileno())
        if len(data) != a.st_size or (a.st_mtime_ns, a.st_ctime_ns) != (b.st_mtime_ns, b.st_ctime_ns):
            raise ValueError("RAW_RECEIPT_RACE")
    ret = json.loads(data)
    if canonical(ret) + b"\n" != data:
        raise ValueError("RAW_RECEIPT_CANONICAL")
    return ret, hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def assess(host, transport, commit, run_id):
    c = {"commit": commit, "run_id": run_id, "branch": SRC["BRANCH"], "attempt": 1}
    if (host["schema"] != "veltile.dev/hosted-arm64-negative-preflight/v1"
            or transport["schema"] != "veltile.dev/hosted-arm64-artifact-transport/v1"
            or host["context"] != c or transport["context"] != c
            or host["code"] != "HOST_READ_ONLY" or host["cgroup_controls"] != "NOT_WRITTEN"
            or any(host[k] != "NOT_RUN" for k in ("broker", "provider", "vm", "clone3"))
            or transport["archive_bodies"] != "NOT_READ" or transport["redirects"] != "NOT_FOLLOWED"):
        raise ValueError("MISMATCHED_RECEIPT_SCOPE")
    blockers = []
    for key in ("uid_gid_zero", "procfs", "initial_uid_map", "cgroup2_domain_root_rw",
                "uids_and_groups_absent", "no_provider_on_path", "dev_kvm_absent_no_open"):
        if host[key] is not True:
            blockers.append(key)
    if host["architecture"] != "aarch64" or not isinstance(host["kernel"], str) or not 1 <= len(host["kernel"]) <= 256:
        blockers.append("native_arm64")
    for field, keys in (
        ("namespaces_match_pid1", {"user", "pid", "mnt", "cgroup"}),
        ("pidfds", {"self_pidfs", "same_stream_peer_pidfs", "peer_cloexec", "peer_credentials"}),
        ("scopes_absent", set(SRC["SCOPES"])),
    ):
        if set(host[field]) != keys or any(v is not True for v in host[field].values()):
            blockers.append(field)
    if set(host["required_caps"]) != SRC["CAPS"]:
        blockers.append("required_caps")
    if set(host["path_facts"]) != set(SRC["PATHS"]):
        raise ValueError("PATH_ROSTER")
    for name, fact in host["path_facts"].items():
        if (not all(fact.get(k) is True for k in ("present", "root_owned", "admin_mode", "birth"))
                or not isinstance(fact.get("mount_id"), int) or fact["mount_id"] < 1):
            blockers.append(f"path_custody:{name}")
    if host["path_facts"]["/var/lib"].get("fstype") != "ef53":
        blockers.append("var_lib_not_ext_family")
    controllers = SRC["CONTROLLERS"]
    if not controllers <= set(host["root_controllers"]):
        blockers.append("root_controllers_missing")
    if not controllers <= set(host["root_subtree_control"]):
        blockers.append("root_controllers_not_enabled_read_only")
    if not isinstance(host["root_cpuset"], str) or not re.fullmatch(r"[0-9,-]{1,256}", host["root_cpuset"]):
        blockers.append("missing_root_cpuset")
    rows = transport["probe"]
    if len(rows) != len(EXPECTED):
        raise ValueError("ARTIFACT_ROSTER")
    for row, pin in zip(rows, EXPECTED):
        repo, art, name, size, sha, run, repo_id, branch, commit_ = pin
        expected = {"id": art, "name": name, "size_in_bytes": size, "digest": "sha256:" + sha,
                    "expired": False, "workflow_run": {
                        "id": run, "repository_id": repo_id, "head_repository_id": repo_id,
                        "head_branch": branch, "head_sha": commit_}}
        if row["repository"] != repo or row["artifact_id"] != art or row["expected"] != expected:
            raise ValueError("ARTIFACT_PIN")
        if row["metadata_status"] != 200 or row["actual"] != expected:
            blockers.append(f"metadata:{art}")
        # GitHub archive authorization returns 302 before any payload transfer.
        if row["archive_initial_status"] != 302:
            blockers.append(f"archive:{art}")
    return sorted(blockers)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("host", type=P)
    p.add_argument("transport", type=P)
    p.add_argument("commit")
    p.add_argument("run_id", type=int)
    a = p.parse_args()
    if not re.fullmatch(r"[a-f0-9]{40}", a.commit) or a.run_id < 1:
        raise ValueError("CI_IDENTITY")
    host, host_sha = sealed(a.host)
    transport, transport_sha = sealed(a.transport)
    blockers = assess(host, transport, a.commit, a.run_id)
    result = {
        "schema": "veltile.dev/hosted-arm64-feasibility-result/v1",
        "verdict": "BLOCKED" if blockers else "PREFLIGHT_ONLY",
        "blockers": blockers, "host_sha256": host_sha, "transport_sha256": transport_sha,
        "commit": a.commit, "run_id": a.run_id, "root_broker": "NOT_RUN",
        "provider": "NOT_RUN", "vm": "NOT_RUN", "arm64_payloads": "NOT_DOWNLOADED",
        "clone_into_cgroup": "NOT_RUN", "rootfs_and_provider_runtime": "NOT_QUALIFIED",
    }
    print(canonical(result).decode())
    return 1 if blockers else 0


if __name__ == "__main__":
    sys.exit(main())
