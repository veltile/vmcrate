#!/usr/bin/env python3
"""Read-only hosted ARM64 feasibility. It never starts a broker, provider or VM."""
import argparse
import ctypes
import fcntl
import http.client
import json
import os
import pathlib
import platform
import pwd
import grp
import re
import shutil
import socket
import stat
import struct

P = pathlib.Path
BRANCH = "refs/heads/ci/qualification-arm64-negative-feasibility-r1"
REPO = "veltile/vmcrate"
CAPS = {0, 1, 6, 7, 18, 19, 21, 24, 27}
CONTROLLERS = {"cpu", "cpuset", "memory", "pids"}
PATHS = ("/", "/etc", "/home", "/run", "/usr/libexec", "/var/lib")
SCOPES = (
    "/etc/veltile-compute", "/var/lib/veltile", "/run/veltile", "/usr/libexec/veltile",
    "/run/veltile-qualification-v3", "/sys/fs/cgroup/veltile",
    "/home/veltile-qa-12001", "/home/veltile-qa-12002", "/home/veltile-qa-12003",
)
PINS = (
    (REPO, 17942278812, "application-arm64-v3-final-r1-static", 3194226,
     "05b87a08afbb9d256aa5807e77e426b1b914436923a1b0743df82ad66d276841",
     52025778336, 1488274921, "ci/qualification-app-arm64-v3-final-r1",
     "739935ef87e57ff8b1c3030c194c6134c3cca056"),
    ("veltile/vmicro", 17942491366, "engine-arm64-runtime-static-r3", 2362732,
     "bb1ee4c582f062b4f7d2d6bf8500b6695dda2df0ab9482dffe1526e8cb6873ff",
     52025113776, 1494298072, "ci/qualification-linux-arm64-runtime-r3",
     "74da626cbb6698e86775605384fe66f9c0a6512a"),
    ("veltile/vmicro", 17939856155, "engine-arm64-image-r1", 21465824,
     "37d791961fe03f40e679dbfc94428324dec3e5aab62af1edc93d396212613461",
     52018846133, 1494298072, "ci/qualification-linux-arm64-final-r1",
     "252f51465d803eb7ae3618e471268e1e70f61ab6"),
)


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def read_text(path, cap=128 * 1024):
    with open(path, "rb") as src:
        text = src.read(cap + 1)
    require(len(text) <= cap, "PROBE_INPUT_BOUND")
    return text.decode("utf-8")


def context():
    keys = ("GITHUB_ACTIONS", "GITHUB_REPOSITORY", "GITHUB_EVENT_NAME", "GITHUB_REF",
            "GITHUB_RUN_ATTEMPT", "RUNNER_ENVIRONMENT")
    expected = ("true", REPO, "push", BRANCH, "1", "github-hosted")
    require(tuple(os.environ.get(k) for k in keys) == expected, "WRONG_HOSTED_CONTEXT")
    commit = os.environ["GITHUB_SHA"]
    run_id = os.environ["GITHUB_RUN_ID"]
    require(re.fullmatch(r"[a-f0-9]{40}", commit) and re.fullmatch(r"[0-9]{1,20}", run_id),
            "INVALID_RUN_ID")
    require(platform.system() == "Linux" and platform.machine() == "aarch64", "NOT_NATIVE_ARM64")
    return {"commit": commit, "run_id": int(run_id), "attempt": 1, "branch": BRANCH}


def fd_fstype(fd):
    buf = ctypes.create_string_buffer(256)
    statfs = ctypes.CDLL(None, use_errno=True).fstatfs
    statfs.argtypes = [ctypes.c_int, ctypes.c_void_p]
    if statfs(fd, buf) != 0:
        raise OSError(ctypes.get_errno(), "fstatfs")
    return struct.unpack_from("=q", buf)[0]


def path_fact(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return {"present": False}
    try:
        st = os.fstat(fd)
        buf = ctypes.create_string_buffer(256)
        statx = ctypes.CDLL(None, use_errno=True).statx
        statx.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p]
        rc = statx(fd, b"", 0x1000, 0x1800, buf)  # AT_EMPTY_PATH; MNT_ID + BTIME
        mount = struct.unpack_from("=Q", buf, 144)[0]
        sec, ns = struct.unpack_from("=qI", buf, 80)
        return {"present": True, "root_owned": st.st_uid == st.st_gid == 0,
                "admin_mode": not st.st_mode & 0o7022 and st.st_mode & 0o700 == 0o700,
                "fstype": f"{fd_fstype(fd):x}",
                "mount_id": mount if rc == 0 and struct.unpack_from("=I", buf)[0] & 0x1000 else 0,
                "birth": rc == 0 and bool(struct.unpack_from("=I", buf)[0] & 0x0800)
                         and sec > 0 and ns < 1_000_000_000}
    finally:
        os.close(fd)


def probe_pidfds():
    result = {"self_pidfs": False, "same_stream_peer_pidfs": False,
              "peer_cloexec": False, "peer_credentials": False}
    pid = os.getpid()
    try:
        pidfd = os.pidfd_open(pid, 0)
    except (AttributeError, OSError):
        return result
    try:
        result["self_pidfs"] = fd_fstype(pidfd) == 0x50494446 and (
            f"Pid:\t{pid}" in read_text(f"/proc/self/fdinfo/{pidfd}").splitlines())
    finally:
        os.close(pidfd)
    left, right = socket.socketpair()
    with left, right:
        try:
            peerfd = struct.unpack("=i", left.getsockopt(socket.SOL_SOCKET, 77, 4))[0]
        except OSError:
            return result
        if peerfd < 0:
            return result
        try:
            result["same_stream_peer_pidfs"] = fd_fstype(peerfd) == 0x50494446 and (
                f"Pid:\t{pid}" in read_text(f"/proc/self/fdinfo/{peerfd}").splitlines())
            result["peer_cloexec"] = bool(fcntl.fcntl(peerfd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC)
            result["peer_credentials"] = struct.unpack("=3i", left.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, 12)) == (pid, 0, 0)
        finally:
            os.close(peerfd)
    return result


def account_absent():
    for uid in (12001, 12002, 12003):
        name = f"veltile-qa-{uid}"
        for lookup, argument in ((pwd.getpwuid, uid), (pwd.getpwnam, name),
                                 (grp.getgrgid, uid), (grp.getgrnam, name)):
            try:
                lookup(argument)
            except KeyError:
                continue
            return False
    return True


def host():
    require(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0, "NOT_UID_GID_ZERO")
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    require("GH_TOKEN" not in os.environ and "GITHUB_TOKEN" not in os.environ, "TOKEN_IN_ROOT_PROBE")
    status = dict(line.split(":", 1) for line in read_text("/proc/self/status").splitlines())
    caps = int(status["CapEff"].strip(), 16)
    cgroup = "/sys/fs/cgroup"
    mounts = [row.split() for row in read_text("/proc/self/mountinfo").splitlines()]
    matches = [m for m in mounts if m[4] == cgroup and m[m.index("-") + 1] == "cgroup2"]
    domain_root = len(matches) == 1 and matches[0][3] == "/" and "rw" in matches[0][5].split(",")
    def controllers(name):
        try:
            return sorted(set(read_text(cgroup + "/" + name).split()))
        except FileNotFoundError:
            return []
    try:
        cpuset = read_text(cgroup + "/cpuset.cpus.effective").strip()
    except FileNotFoundError:
        cpuset = ""
    facts = {
        "schema": "veltile.dev/hosted-arm64-negative-preflight/v1",
        "context": context(), "architecture": platform.machine(), "kernel": platform.release(),
        "uid_gid_zero": True,
        "path_facts": {name: path_fact(name) for name in PATHS},
        "procfs": path_fact("/proc")["fstype"] == "9fa0",
        "initial_uid_map": read_text("/proc/self/uid_map").split() == ["0", "0", "4294967295"],
        "namespaces_match_pid1": {n: os.readlink(f"/proc/self/ns/{n}") ==
                                    os.readlink(f"/proc/1/ns/{n}")
                                  for n in ("user", "pid", "mnt", "cgroup")},
        "required_caps": sorted(n for n in CAPS if caps & (1 << n)),
        "pidfds": probe_pidfds(),
        "cgroup2_domain_root_rw": domain_root,
        "root_controllers": controllers("cgroup.controllers"),
        "root_subtree_control": controllers("cgroup.subtree_control"),
        "root_cpuset": cpuset,
        "scopes_absent": {s: not os.path.lexists(s) for s in SCOPES},
        "uids_and_groups_absent": account_absent(),
        "no_provider_on_path": all(shutil.which(x) is None for x in ("firecracker", "jailer", "tart", "utmctl")),
        "dev_kvm_absent_no_open": not os.path.lexists("/dev/kvm"),
        "broker": "NOT_RUN", "provider": "NOT_RUN", "vm": "NOT_RUN", "clone3": "NOT_RUN",
        "cgroup_controls": "NOT_WRITTEN", "code": "HOST_READ_ONLY",
    }
    print(json.dumps(facts, sort_keys=True, separators=(",", ":")))


def request(url_path, token, expect_json):
    connection = http.client.HTTPSConnection("api.github.com", timeout=15)
    try:
        # Do not follow or record the short-lived signed credentials in Location.
        connection.request("GET", url_path, headers={
            "Accept": "application/vnd.github+json",
            "Authorization": "Bearer " + token,
            "User-Agent": "veltile-arm64-feasibility",
            "X-GitHub-Api-Version": "2022-11-28",
        })
        with connection.getresponse() as response:
            status = response.status
            if expect_json and status == 200:
                body = response.read(65537)
                require(len(body) <= 65536, "API_METADATA_BOUND")
                return status, json.loads(body)
            return status, None
    finally:
        connection.close()


def transport():
    require(os.getuid() != 0, "TRANSPORT_MUST_BE_UNPRIVILEGED")
    ctx = context()
    token = os.environ.pop("GH_TOKEN", "")
    require(re.fullmatch(r"[A-Za-z0-9_]{10,256}", token) is not None, "TOKEN_MISSING")
    proofs = []
    for repo, art, name, n, hash_, run, repo_id, branch, commit in PINS:
        path = f"/repos/{repo}/actions/artifacts/{art}"
        expected = {"id": art, "name": name, "size_in_bytes": n,
                    "digest": "sha256:" + hash_, "expired": False,
                    "workflow_run": {"id": run, "repository_id": repo_id,
                                     "head_repository_id": repo_id, "head_branch": branch,
                                     "head_sha": commit}}
        try:
            metadata, body = request(path, token, True)
            # Keep only non-secret exact fields; never store server error body.
            actual = {k: body.get(k) for k in expected} if isinstance(body, dict) else None
        except (OSError, http.client.HTTPException, ValueError):
            metadata, actual = None, None
        try:
            archive, _ = request(path + "/zip", token, False)
        except (OSError, http.client.HTTPException):
            archive = None
        proofs.append({"repository": repo, "artifact_id": art, "expected": expected,
                       "actual": actual, "metadata_status": metadata,
                       "archive_initial_status": archive})
    print(json.dumps({"schema": "veltile.dev/hosted-arm64-artifact-transport/v1", "context": ctx,
                      "archive_bodies": "NOT_READ", "redirects": "NOT_FOLLOWED",
                      "probe": proofs}, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("lane", choices=("host-read-only", "transport-headers"))
    args = parser.parse_args()
    (host if args.lane == "host-read-only" else transport)()
