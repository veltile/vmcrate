#!/bin/bash
# Live native-project smoke. Uses only new local scratch VM state.
set -euo pipefail
bundle=
verify_only=0
if [[ ${1:-} == --verify-only ]]; then
    [[ $# == 2 ]] || { echo "usage: $0 --verify-only /absolute/path/to/native-beta" >&2; exit 2; }
    bundle=$(cd "$2" && pwd -P)
    verify_only=1
elif [[ ${1:-} == --bundle ]]; then
    [[ $# == 2 ]] || { echo "usage: $0 --bundle /absolute/path/to/native-beta" >&2; exit 2; }
    bundle=$(cd "$2" && pwd -P)
else
    [[ $# == 2 ]] || { echo "usage: $0 /absolute/path/Linux-ARM64-Image /absolute/path/signed-vz-helper" >&2; exit 2; }
fi
root=$(cd "$(dirname "$0")/.." && pwd -P)
verify_bundle() {
    local key value helper_check kernel_pin kernel_actual
    [[ -f "$bundle/.veltile-native-beta" ]] || { echo 'bundle marker missing' >&2; exit 2; }
    [[ -f "$bundle/BUILD-MANIFEST.txt" && -f "$bundle/SHA256SUMS" ]] || { echo 'bundle manifest or SHA256SUMS missing' >&2; exit 2; }
    (
        cd "$bundle"
        # Match the release archive's exact file layout before hashing or
        # invoking the helper verifier. This is a read of an inactive bundle.
        dirs=(bin demo demo/image demo/root)
        files=(.veltile-native-beta BUILD-MANIFEST.txt README.md vmcrate vmicro.sha256
               bin/vmcrate bin/vmicro bin/vz-micro demo/veltile.yaml demo/image/vmlinux
               demo/image/rootfs.ext4 demo/root/vmagent demo/root/fixture)
        for dir in "${dirs[@]}"; do
            [[ -d "$dir" && ! -L "$dir" ]] || { echo "Invalid bundle directory: $dir" >&2; exit 2; }
        done
        for file in SHA256SUMS "${files[@]}"; do
            [[ -f "$file" && ! -L "$file" && "$(stat -f '%l' "$file")" == 1 ]] ||
                { echo "SHA256SUMS entries do not match bundle files: invalid $file" >&2; exit 2; }
        done
        expected_layout=$(printf './%s\n' SHA256SUMS "${dirs[@]}" "${files[@]}" | LC_ALL=C sort)
        actual_layout=$(find . ! -name . -print | LC_ALL=C sort)
        [[ "$actual_layout" == "$expected_layout" ]] || { echo 'unexpected entries in bundle' >&2; exit 2; }
        for file in vmcrate bin/vmcrate bin/vmicro bin/vz-micro demo/root/vmagent demo/root/fixture; do
            [[ -x "$file" ]] || { echo "Missing bundle execute permission: $file" >&2; exit 2; }
        done
        expected_files=$(printf '%s\n' "${files[@]}" | LC_ALL=C sort)
        listed_files=$(awk '{print $2}' SHA256SUMS | LC_ALL=C sort)
        [[ "$listed_files" == "$expected_files" ]] || { echo 'SHA256SUMS entries do not match bundle files' >&2; exit 2; }
        shasum -a 256 -c --strict SHA256SUMS
        runner_hash=$(shasum -a 256 bin/vmicro | awk '{print $1}')
        cmp -s vmicro.sha256 <(printf '%s  bin/vmicro\n' "$runner_hash") ||
            { echo 'vmicro.sha256 does not match the bundled runtime' >&2; exit 2; }
    )
    for key in toolchain_version vmcrate_source_ref vmicro_source_ref kernel_source_run kernel_pin_verdict; do
        value=$(sed -n "s/^${key}=//p" "$bundle/BUILD-MANIFEST.txt" | head -1)
        [[ -n "$value" ]] || { echo "required BUILD-MANIFEST key missing or empty: $key" >&2; exit 2; }
    done
    grep -q '^helper_signature_check=passed$' "$bundle/BUILD-MANIFEST.txt" || { echo 'helper signature verification was not recorded as passed' >&2; exit 2; }
    helper_check="$root/../vmicro/scripts/check-vz-helper.sh"
    [[ -x "$helper_check" ]] || { echo "required helper verifier missing: $helper_check" >&2; exit 2; }
    "$helper_check" "$bundle/bin/vz-micro"
    kernel_pin=$(awk -F= '/^SHA256_KERNEL=/{print $2; exit}' "$root/../vmicro/guest/micro/manifest.arm64")
    kernel_pin=${kernel_pin#sha256:}
    [[ -n "$kernel_pin" ]] || { echo 'kernel pin missing' >&2; exit 2; }
    kernel_actual=$(shasum -a 256 "$bundle/demo/image/vmlinux" | awk '{print $1}')
    [[ "$kernel_actual" == "$kernel_pin" ]] || { echo "kernel digest mismatch: actual $kernel_actual, pinned $kernel_pin" >&2; exit 2; }
    grep -q "^kernel_sha256=$kernel_pin$" "$bundle/BUILD-MANIFEST.txt" || { echo 'manifest kernel digest does not match pin' >&2; exit 2; }
    echo "NATIVE_BETA_VERIFY_OK $bundle"
}
if ((verify_only)); then
    verify_bundle
    exit 0
fi
[[ "$(uname -sm)" == "Darwin arm64" ]] || { echo 'live VZ smoke requires Apple Silicon macOS' >&2; exit 2; }
if [[ -n "$bundle" ]]; then
    verify_bundle
    runner="$bundle/bin"
    bin="$bundle/vmcrate"
    kernel="$bundle/demo/image/vmlinux"
    export VMICRO_VZ_HELPER="$bundle/bin/vz-micro"
    export VMCRATE_MICRO_BIN="$bundle/bin/vmicro"
    export VMCRATE_MICRO_SHA256="sha256:$(shasum -a 256 "$bundle/bin/vmicro" | awk '{print $1}')"
    demo="$bundle/demo"
    bundle_digest=$(sed -n 's/^[[:space:]]*imageDigest:[[:space:]]*//p' "$demo/veltile.yaml" | head -1)
    [[ "$bundle_digest" == sha256:* ]] || { echo 'bundle manifest missing imageDigest' >&2; exit 2; }
else
    runner=$(cd "$root/../vmicro" && pwd -P)
    kernel=$1
    export VMICRO_VZ_HELPER=$2
    export VMCRATE_MICRO_BIN="$runner/target/debug/vmicro"
    bin="$root/target/debug/vmcrate"
fi
if [[ -z "$bundle" ]]; then
    expected=$(awk -F= '/^SHA256_KERNEL=/{print $2}' "$runner/guest/micro/manifest.arm64")
    actual=$(shasum -a 256 "$kernel" | awk '{print $1}')
    if [[ "$actual" != "$expected" && ${VELTILE_ALLOW_UNPINNED_KERNEL:-0} != 1 ]]; then
        echo "refusing unpinned kernel: actual $actual, expected $expected (set VELTILE_ALLOW_UNPINNED_KERNEL=1 to override)" >&2; exit 2
    fi
    [[ "$actual" == "$expected" ]] || echo "WARNING: unpinned kernel override: actual $actual, expected $expected" >&2
fi
if [[ -z "$bundle" ]]; then
lld=$(find "$(rustc --print sysroot)/lib/rustlib" -name rust-lld -type f -print -quit)
test -x "$lld"
mkfs=$(command -v mke2fs || true)
if [[ -z "$mkfs" && -x /opt/homebrew/opt/e2fsprogs/sbin/mke2fs ]]; then
    mkfs=/opt/homebrew/opt/e2fsprogs/sbin/mke2fs
fi
[[ -n "$mkfs" ]] || { echo "mke2fs is required" >&2; exit 2; }
    (cd "$root" && cargo build --offline --locked)
    (cd "$runner" && cargo build --offline --locked && \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$lld" \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C linker-flavor=ld.lld" \
    cargo build --offline --locked -p guest-agent --bin vmagent --release --target aarch64-unknown-linux-musl)
    export VMCRATE_MICRO_SHA256="sha256:$(shasum -a 256 "$VMCRATE_MICRO_BIN" | awk '{print $1}')"
fi
tmp=$(mktemp -d /tmp/vt.XXXXXX)
printf 'Scratch project: %s\n' "$tmp"
export VMCRATE_STATE_DIR="$tmp/state"
cd "$tmp"
mkdir root image
cp "$kernel" image/vmlinux
if [[ -n "$bundle" ]]; then cp "$demo/image/rootfs.ext4" image/rootfs.ext4; else
cp "$runner/target/aarch64-unknown-linux-musl/release/vmagent" root/
cat > fixture.rs <<'RUST'
fn main() {
    let args: Vec<_> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("write") => {
            assert_eq!(args.get(2).map(String::as_str), Some("two words"));
            std::fs::write("/beta-state", "retained").unwrap();
            println!("EXEC_OK");
        }
        Some("read") => {
            assert_eq!(std::fs::read_to_string("/beta-state").unwrap(), "retained");
            println!("DATA_RETAINED");
        }
        Some("exit") => std::process::exit(37),
        _ => std::process::exit(2),
    }
}
RUST
rustc -C linker="$lld" -C linker-flavor=ld.lld --target aarch64-unknown-linux-musl fixture.rs -o root/fixture
    truncate -s 48M image/rootfs.ext4
    "$mkfs" -q -F -t ext4 -d root image/rootfs.ext4
fi
digest=$(python3 -I -B - <<'PY'
from hashlib import sha256
from pathlib import Path
from struct import pack
hasher = sha256(b"vmicro-image-v1")
for path in map(Path, ("image/vmlinux", "image/rootfs.ext4")):
    hasher.update(pack("<Q", path.stat().st_size))
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(chunk)
print("sha256:" + hasher.hexdigest())
PY
)
if [[ -n "$bundle" ]]; then
    [[ "$digest" == "$bundle_digest" ]] || { echo "demo digest mismatch" >&2; exit 2; }
    cp "$demo/veltile.yaml" veltile.yaml
else cat > veltile.yaml <<YAML
apiVersion: veltile.dev/v1alpha1
kind: Project
machines:
  - name: smoke
    mode: micro
    driver: micro
    image: ./image
    imageDigest: $digest
    resources: {cpu: 2, memory_mib: 512}
    readiness: agent
    policy:
      network: {mode: deny}
      exec: {mode: allow}
  - name: second
    mode: micro
    driver: micro
    image: ./image
    imageDigest: $digest
    resources: {cpu: 1, memory_mib: 384}

YAML
fi
on_exit() {
    local code=$?
    if [[ $code != 0 ]]; then
        "$bin" project status || true
        "$bin" project logs smoke | tail -25 || true
        "$bin" project stop --force || true
    fi
    return "$code"
}
trap on_exit EXIT
"$bin" project plan
test ! -e "$VMCRATE_STATE_DIR"
"$bin" project apply
"$bin" project status | tee status.txt
grep -q "^second.*running" status.txt
grep -q "^smoke.*running" status.txt
deny_log=$(mktemp)
if "$bin" project exec second -- /fixture read >"$deny_log" 2>&1; then
    cat "$deny_log" >&2
    rm -f "$deny_log"
    echo "guest exec unexpectedly allowed without a policy grant" >&2
    exit 1
fi
if ! grep -Fq "exec denied by project policy for 'second'" "$deny_log"; then
    cat "$deny_log" >&2
    rm -f "$deny_log"
    echo "exec failed without the expected policy denial" >&2
    exit 1
fi
rm -f "$deny_log"
# Exercise the shared Project route without toggling into global inventory.
# The dashboard only reads: its metrics lane fetches the same read-only
# guest sample the PYSTATS block below validates through the CLI.
python3 -I -B - "$bin" <<'PYPTY'
import errno
import fcntl
import os
from pathlib import Path
import pty
import re
import select
import struct
import subprocess
import sys
import termios
import time

manifest = Path("veltile.yaml").resolve(strict=True)
state_root = Path(os.environ["VMCRATE_STATE_DIR"])

def project_registries():
    records = {}
    for path in state_root.glob("p/*/project.json"):
        metadata = path.stat()
        records[path] = (metadata.st_ino, metadata.st_mtime_ns, path.read_bytes())
    return records

# The project registry must remain unchanged. Live provider logs and virtual
# disks are intentionally not tracked here: the running guests can change them.
before = project_registries()
assert len(before) == 1, "expected just the isolated smoke project registry"

master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
process = subprocess.Popen(
    [sys.argv[1], "project", "tui", "-f", str(manifest), "--refresh", "60"],
    stdin=slave, stdout=slave, stderr=slave,
    env={**os.environ, "TERM": "xterm-256color"},
)
os.close(slave)
buffer = bytearray()
deadline = time.monotonic() + 15

def expect(pattern, start=0):
    while True:
        match = re.search(pattern, buffer[start:])
        if match is not None:
            return match
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssertionError(f"not displayed: {pattern!r}; output={buffer[-2000:]!r}")
        if select.select([master], [], [], min(0.2, remaining))[0]:
            try:
                chunk = os.read(master, 8192)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                chunk = b""
            if not chunk:
                raise AssertionError(f"TUI exited before showing {pattern!r}: {buffer[-2000:]!r}")
            buffer.extend(chunk)
            assert len(buffer) <= 128 * 1024, "unexpectedly large project TUI output"

# crossterm addresses each table line directly; keep the settled viewport
# header and both rows in one match. Preview/queued, stale and timeout
# rows are not running observations, even when the registry lists both names.
cursor_row = rb"\x1b\[[0-9]+;1H"

def completed_table(selection):
    pattern = rb"Rows 1-2/2 \| viewport only" + cursor_row
    pattern += rb"  MACHINE +RUNTIME +BINDING +PROBE"
    for name in (b"second", b"smoke"):
        marker = b"> " if name == selection else b"  "
        pattern += cursor_row + marker + name
        pattern += rb" +running +(?P<" + name + rb"_binding>unknown|verified) +read"
    return pattern

try:
    expect(re.escape(b"vmcrate Projects | Tab Machines | q quit"))
    expect(re.escape(os.fsencode(manifest)))
    expect(completed_table(b"second") + rb"(?=\x1b|$)")
    after_key = len(buffer)
    os.write(master, b"j")
    selected = expect(completed_table(b"smoke") + rb"(?=\x1b|$)", after_key)

    # The metrics toggle renders the metrics lane's stored outcome: an
    # unverified run names the reason on the render path (no provider
    # call); a verified run fetched the same guest sample `project stats`
    # reads — validated through the CLI right after this block. A missing
    # or failed fetch still names its typed reason; it is never misreported
    # as a collected guest sample.
    if selected.group("smoke_binding") == b"verified":
        # Live kernel values: pin the renderer's line shape, not the numbers.
        metrics = (rb"Guest metrics: (cpu \d+/\d+ ticks \| )?"
                   rb"up \d+\.\d{3}s \| mem \d+(/\d+)?B")
        shown = "guest sample of the verified run"
    else:
        metrics = re.escape(b"Guest metrics unavailable: exact current run is not verified")
        shown = "unavailable: exact current run is not verified"
    after_key = len(buffer)
    os.write(master, b"m")
    expect(
        completed_table(b"smoke") + cursor_row
        + metrics + rb"(?=\x1b|$)",
        after_key,
    )
    os.write(master, b"q")
    assert process.wait(timeout=8) == 0, "project TUI did not exit cleanly"
finally:
    if process.poll() is None:
        process.kill()
        process.wait()
    os.close(master)
assert project_registries() == before, "project TUI changed the smoke registry"
print(f"TUI_PROJECT_VIEW_OK (metrics line: {shown})")
PYPTY
"$bin" project exec smoke -- /fixture write 'two words'
code=0; "$bin" project exec smoke -- /fixture exit || code=$?; test "$code" = 37
"$bin" project stats smoke | tee stats.json
python3 -I -B - stats.json smoke <<'PYSTATS'
import json
import sys

path, machine = sys.argv[1:]

def require(condition, message):
    if not condition:
        raise SystemExit(f"invalid project stats for {machine}: {message}")

with open(path, encoding="utf-8") as stream:
    result = json.load(stream)
require(type(result) is dict, "expected a JSON object")
require(result.get("schema") == "veltile.dev/stats/v1", "unexpected stats schema")
require(result.get("machine_id") == machine, "unexpected machine_id")
guest = result.get("guest")
require(type(guest) is dict and guest.get("status") == "ok", "guest.status must be ok")
sampled_at = guest.get("sampled_at_ms")
age = guest.get("age_ms")
require(type(sampled_at) is int and sampled_at > 0, "missing guest.sampled_at_ms")
require(type(age) is int and age >= 0, "missing guest.age_ms")
observation = guest.get("observation")
require(type(observation) is dict and observation.get("status") == "ok",
        "guest.observation.status must be ok")
sample = observation.get("sample")
require(type(sample) is dict, "guest.observation.sample must be present")
for field in ("mem_total_bytes", "uptime_ms"):
    value = sample.get(field)
    require(type(value) is int and value > 0, f"guest sample {field} must be positive")
require(result.get("host") == {
    "sampled_at_ms": None, "age_ms": None, "status": "unsupported", "sample": None,
}, "host metrics must be explicitly unsupported in this profile")
print(f"CLI_GUEST_METRICS_OK {machine}")
PYSTATS
"$bin" project apply | grep unchanged
"$bin" project stop
"$bin" project status
"$bin" project apply
"$bin" project exec smoke -- /fixture read
"$bin" project stop
"$bin" project destroy | grep 'would delete'
find "$VMCRATE_STATE_DIR" -name overlay.img | grep overlay
"$bin" project destroy --confirm
test -z "$(find "$VMCRATE_STATE_DIR" -name overlay.img)"
"$bin" project status
"$bin" project apply
"$bin" project status
"$bin" project logs smoke > smoke.log
"$bin" project stop
"$bin" project destroy --confirm
test -z "$(find "$VMCRATE_STATE_DIR" -name overlay.img)"
echo PROJECT_VZ_LIVE_OK
