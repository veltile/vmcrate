"""Resolve a checked-out source pair to full Git commit IDs; never resolve a branch."""
import re
import subprocess
import sys

HASH = re.compile(r"[0-9a-f]{40}", re.ASCII)
PIN = "release/vmicro.sha"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def resolve(repository, crate_sha, event, requested):
    require(HASH.fullmatch(crate_sha), "vmcrate requires a full lowercase commit ID")
    require(event in ("push", "pull_request", "workflow_dispatch"), "unknown build event")
    manual = event == "workflow_dispatch"
    require(bool(HASH.fullmatch(requested)) if manual else not requested,
            "manual builds require an exact vmicro commit; automatic builds use the recorded pin")

    def git(*args):
        return subprocess.check_output(["git", "-C", repository, *args])

    require(git("rev-parse", "--verify", "HEAD").decode().strip() == crate_sha,
            "vmcrate checkout does not match requested revision")
    entry = git("ls-tree", crate_sha, "--", PIN)
    if not entry:
        require(manual, "source pair missing release/vmicro.sha")
        return requested
    require(entry.startswith(b"100644 blob "), "vmicro pin must be a committed plain file")
    raw = git("show", crate_sha + ":" + PIN).decode("ascii")
    require(re.fullmatch(r"[0-9a-f]{40}\n", raw, re.ASCII), "invalid release/vmicro.sha")
    recorded = raw[:-1]
    require(not manual or requested == recorded, "manual vmicro revision differs from the source pin")
    return recorded


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit("usage: resolve-rc-pin.py VMCRATE_REPO VMCRATE_SHA EVENT REQUESTED_VMICRO_SHA")
    try:
        print(resolve(*sys.argv[1:]))
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
