#!/usr/bin/env bash
set -euo pipefail

usage() { echo "usage: $0 [--vmcrate PATH] [--vmicro PATH] [--helper PATH [--helper-sha256 HEX] | --build-helper] [--kernel PATH] [--kernel-source-run ID] [--out ABS_PATH] [--require-clean]"; }
repo=$(cd "$(dirname "$0")/.." && pwd -P)
vmcrate=$repo
vmicro=$(cd "$repo/../vmicro" && pwd -P)
out=$repo/dist/native-beta
helper=
helper_pin=
helper_pin_requested=0
kernel=
explicit_pin=
build_helper=0
require_clean=0
kernel_source_run=absent
while (($#)); do
 case "$1" in
  --vmcrate) vmcrate=$2; shift 2;; --vmicro) vmicro=$2; shift 2;;
  --helper) helper=$2; shift 2;; --build-helper) build_helper=1; shift;;
  --helper-sha256)
    [[ $# -ge 2 && $helper_pin_requested == 0 && "$2" =~ ^[0-9a-f]{64}$ ]] ||
      { echo '--helper-sha256 requires one lowercase 64-digit SHA-256' >&2; exit 2; }
    helper_pin=$2; helper_pin_requested=1; shift 2;;
  --kernel) kernel=$2; shift 2;; --kernel-sha256) explicit_pin=$2; shift 2;; --kernel-source-run) kernel_source_run=$2; shift 2;;
  --out) out=$2; shift 2;; --force) echo '--force was removed; choose a new --out path' >&2; exit 2;; --require-clean) require_clean=1; shift;; -h|--help) usage; exit 0;;
  *) usage >&2; exit 2;;
 esac
done
[[ "$kernel_source_run" == absent || "$kernel_source_run" =~ ^[0-9]+$ ]] || { echo '--kernel-source-run must be numeric or absent' >&2; exit 2; }
if ((helper_pin_requested)); then
  ((require_clean && !build_helper)) && [[ -n "$helper" && "$helper" == /* && -f "$helper" && ! -L "$helper" && -x "$helper" ]] ||
    { echo '--helper-sha256 requires --require-clean and a separately prepared regular executable --helper (no final symlink)' >&2; exit 2; }
  [[ "$(shasum -a 256 "$helper" | awk '{print $1}')" == "$helper_pin" ]] ||
    { echo 'provided helper differs from --helper-sha256' >&2; exit 2; }
fi
vmcrate=$(cd "$vmcrate" && pwd -P); vmicro=$(cd "$vmicro" && pwd -P)
vmcrate_dirty=0; vmicro_dirty=0
[[ -z "$(cd "$vmcrate" && git status --porcelain)" ]] || vmcrate_dirty=1
[[ -z "$(cd "$vmicro" && git status --porcelain)" ]] || vmicro_dirty=1
source_state=clean
if ((vmcrate_dirty || vmicro_dirty)); then
  source_state=dirty
  echo 'WARNING: building from a dirty source tree; this snapshot does not capture untracked file contents.' >&2
  ((require_clean == 0)) || { echo 'refusing dirty source tree (--require-clean)' >&2; exit 2; }
fi
[[ "$out" == /* ]] || { echo '--out must be absolute' >&2; exit 2; }
if [[ -e "$out" || -L "$out" ]]; then
  echo "refusing to overwrite existing output: $out; choose a new --out path" >&2
  exit 2
fi
[[ -n "$kernel" && "$kernel" == /* && -f "$kernel" ]] || { echo '--kernel must name an absolute Image file' >&2; exit 2; }
[[ -x "$kernel" ]] && { echo 'kernel must be a readable Image, not executable requirement' >&2; }
if ((build_helper)); then
  [[ -z "$helper" ]] || { echo 'choose --helper or --build-helper' >&2; exit 2; }
else
  [[ -n "$helper" && "$helper" == /* && -x "$helper" ]] || { echo 'provide --helper absolute executable or --build-helper' >&2; exit 2; }
fi
mkdir -p "$(dirname "$out")"
tmp=$(mktemp -d "$(dirname "$out")/.native-beta.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
chmod 700 "$tmp"
pin=${explicit_pin:-$(awk -F= '/^SHA256_KERNEL=/{print $2; exit}' "$vmicro/guest/micro/manifest.arm64")}
pin=${pin#sha256:}; actual_kernel=$(shasum -a 256 "$kernel" | awk '{print $1}')
override=0
if [[ "$actual_kernel" != "$pin" ]]; then
 if [[ ${VELTILE_ALLOW_UNPINNED_KERNEL:-0} == 1 ]]; then override=1; echo "WARNING: VELTILE_ALLOW_UNPINNED_KERNEL=1; kernel $actual_kernel differs from pin $pin" >&2
 else echo "refusing kernel digest $actual_kernel; pinned digest is $pin" >&2; exit 2; fi
fi
if ((build_helper)); then
  (cd "$vmicro" && swift build -c release --package-path helpers/vz-micro)
  helper_bin="$vmicro/helpers/vz-micro/.build/release/vz-micro"
  [[ -x "$helper_bin" ]] || { echo "Release helper missing: $helper_bin" >&2; exit 2; }
  # The signing helper requires an existing owner-controlled parent and
  # publishes only to a new name. Reuse the private bundle staging directory.
  helper="$tmp/.signed-vz-helper"
  "$vmicro/scripts/prepare-vz-helper.sh" "$helper_bin" "$helper"
  [[ -f "$helper" && ! -L "$helper" && -x "$helper" ]] || { echo 'Prepared helper missing or invalid' >&2; exit 2; }
fi
helper_input_hash=$(shasum -a 256 "$helper" | awk '{print $1}')
mkdir -p "$tmp/bin" "$tmp/demo/image" "$tmp/demo/root"
cp "$helper" "$tmp/bin/vz-micro"
copied_helper_hash=$(shasum -a 256 "$tmp/bin/vz-micro" | awk '{print $1}')
[[ "$helper_input_hash" == "$copied_helper_hash" && "$copied_helper_hash" == "${helper_pin:-$helper_input_hash}" ]] ||
  { echo 'staged helper differs from accepted helper digest; refusing bundle' >&2; exit 2; }
check="$vmicro/scripts/check-vz-helper.sh"; verdict=unavailable
[[ -x "$check" ]] || { echo "required helper verifier missing: $check" >&2; exit 2; }
"$check" "$tmp/bin/vz-micro" && verdict=passed || { echo 'helper signature/entitlement verification failed' >&2; exit 2; }
if ((build_helper)); then rm "$helper"; fi
lld=$(find "$(rustc --print sysroot)/lib/rustlib" -name rust-lld -type f -print -quit)
[[ -x "$lld" ]] || { echo rust-lld-required >&2; exit 2; }
(cd "$vmcrate" && cargo build --offline --locked --release)
(cd "$vmicro" && cargo build --offline --locked --release && CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$lld" CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS='-C linker-flavor=ld.lld' cargo build --offline --locked -p guest-agent --bin vmagent --release --target aarch64-unknown-linux-musl)
cp "$vmcrate/target/release/vmcrate" "$tmp/bin/vmcrate"
cp "$vmicro/target/release/vmicro" "$tmp/bin/vmicro"
cp "$kernel" "$tmp/demo/image/vmlinux"
copied_kernel_hash=$(shasum -a 256 "$tmp/demo/image/vmlinux" | awk '{print $1}')
[[ "$actual_kernel" == "$copied_kernel_hash" ]] || { echo 'kernel changed while copying; refusing bundle' >&2; exit 2; }
build_timestamp=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
builder_sha=$(shasum -a 256 "$repo/scripts/build-native-beta.sh" | awk '{print $1}')
printf 'build_timestamp=%s\nbuilder_script_sha256=%s\n' "$build_timestamp" "$builder_sha" > "$tmp/.veltile-native-beta"
cp "$vmicro/target/aarch64-unknown-linux-musl/release/vmagent" "$tmp/demo/root/vmagent"
cat > "$tmp/fixture.rs" <<'RUST'
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
fn nonce(args: &[String]) -> &str {
    let s = &args[2];
    assert_eq!(args.len(), 3);
    assert!(s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    s
}
// The Firecracker fixture uses the separate writable workspace disk. The
// existing Mac VZ fixture uses the writable root overlay and remains distinct.
const LINUX_STATE: &str = "/workspace/veltile-e2e-state";

fn has_mount_mode(options: &str, expected: &str) -> bool {
    let other = if expected == "ro" { "rw" } else { "ro" };
    let flags: Vec<_> = options.split(',').collect();
    flags.contains(&expected) && !flags.contains(&other)
}

fn expected_mount(mountinfo: &str, target: &str, mode: &str) -> Option<(u64, u64)> {
    let mut rows = mountinfo.lines().filter_map(|line| {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        (fields.get(4) == Some(&target)).then_some(fields)
    });
    let fields = rows.next()?;
    if rows.next().is_some() { return None; }
    let separator = fields.iter().position(|field| *field == "-")?;
    // Require a whole ext4 filesystem at the exact mountpoint, not a
    // bind-mounted subdirectory, a tmpfs fallback, or inherited mount flags.
    if !(separator >= 6
        && fields.len() == separator + 4
        && fields[3] == "/"
        && fields[separator + 1] == "ext4"
        && has_mount_mode(fields[5], mode)
        && has_mount_mode(fields[separator + 3], mode)) {
        return None;
    }
    let (major, minor) = fields[2].split_once(':')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

type DeviceNumber = (u64, u64);

fn linux_storage_mounts(mountinfo: &str) -> Option<(DeviceNumber, DeviceNumber)> {
    let root = expected_mount(mountinfo, "/", "ro")?;
    let workspace = expected_mount(mountinfo, "/workspace", "rw")?;
    (root != workspace).then_some((root, workspace))
}

// Linux dev_t's major/minor layout, also used for block rdev.
fn linux_device_number(device: u64) -> DeviceNumber {
    (((device & 0x0000_0000_000f_ff00) >> 8) | ((device & 0xffff_f000_0000_0000) >> 32),
     (device & 0xff) | ((device & 0x0000_0fff_fff0_0000) >> 12))
}

fn assert_linux_storage_layout() {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap();
    let (root_mount, workspace_mount) = linux_storage_mounts(&mountinfo)
        .expect("expected separate read-only root and writable ext4 workspace mounts");
    let root = fs::metadata("/").unwrap();
    let workspace = fs::symlink_metadata("/workspace").unwrap();
    let root_disk = fs::symlink_metadata("/dev/vda").unwrap();
    let workspace_disk = fs::symlink_metadata("/dev/vdb").unwrap();
    assert!(workspace.is_dir() && root_disk.file_type().is_block_device()
        && workspace_disk.file_type().is_block_device(), "expected exact virtio block disks");
    assert_ne!(root.dev(), workspace.dev(), "workspace is not a separate filesystem");
    assert_eq!(root.dev(), root_disk.rdev(), "root uses the wrong disk");
    assert_eq!(workspace.dev(), workspace_disk.rdev(), "workspace uses the wrong disk");
    assert_eq!(root_mount, linux_device_number(root.dev()), "mountinfo root device mismatch");
    assert_eq!(workspace_mount, linux_device_number(workspace.dev()), "mountinfo workspace device mismatch");
}

#[cfg(test)]
mod linux_storage_tests {
    use super::*;

    const VALID: &str = "1 0 254:0 / / ro,relatime - ext4 /dev/root ro\n2 1 254:16 / /workspace rw,relatime - ext4 /dev/vdb rw\n";

    #[test]
    fn exact_root_and_workspace_mounts_are_accepted() {
        assert_eq!(linux_storage_mounts(VALID), Some(((254, 0), (254, 16))));
        assert_eq!(linux_device_number(0xfe10), (254, 16));
        assert_eq!(linux_device_number(0x10_feff), (254, 511));
        assert_eq!(linux_device_number(0x0001_2678_9ab3_45cd), (0x12345, 0x6789abcd));
    }

    #[test]
    fn writable_root_and_read_only_workspace_are_rejected() {
        assert!(linux_storage_mounts(&VALID.replace("ro", "rw")).is_none());
        assert!(linux_storage_mounts(&VALID.replace("rw", "ro")).is_none());
    }

    #[test]
    fn missing_duplicate_or_fallback_workspace_is_rejected() {
        assert!(linux_storage_mounts(VALID.lines().next().unwrap()).is_none());
        assert!(linux_storage_mounts(&(VALID.to_string() + VALID.lines().nth(1).unwrap())).is_none());
        assert!(linux_storage_mounts(&VALID.replace("ext4 /dev/vdb", "tmpfs tmpfs")).is_none());
        assert!(linux_storage_mounts(&VALID.replace("254:16", "254:0")).is_none());
    }

    #[test]
    fn subdirectory_bind_and_malformed_options_are_rejected() {
        assert!(linux_storage_mounts(&VALID.replace("/ /workspace", "/subdir /workspace")).is_none());
        assert!(linux_storage_mounts(&VALID.replace("rw,relatime", "rw,ro,relatime")).is_none());
        assert!(linux_storage_mounts(&VALID.replace("- ext4 /dev/vdb", "ext4 /dev/vdb")).is_none());
    }
}

fn main() {
    let a: Vec<_> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("write") => {
            assert_eq!(a.get(2).map(String::as_str), Some("two words"));
            fs::write("/beta-state", "retained").unwrap();
            println!("EXEC_OK");
        }
        Some("read") => {
            assert_eq!(fs::read_to_string("/beta-state").unwrap(), "retained");
            println!("DATA_RETAINED");
        }
        Some("exit") => std::process::exit(37),
        Some("e2e-write") => {
            let n = nonce(&a);
            let mut f = OpenOptions::new().create_new(true).write(true).open("/veltile-e2e-state").unwrap();
            writeln!(f, "{n}").unwrap();
            f.sync_all().unwrap();
            println!("WRITE {n}");
        }
        Some("e2e-read") => {
            let n = nonce(&a);
            assert_eq!(fs::read_to_string("/veltile-e2e-state").unwrap(), format!("{n}\n"));
            println!("READ {n}");
        }
        Some("e2e-linux-storage") => {
            let n = nonce(&a);
            assert_linux_storage_layout();
            let root_path = format!("/veltile-e2e-root-refusal-{n}");
            let refused = OpenOptions::new().create_new(true).write(true).open(root_path)
                .expect_err("the isolated root must refuse new files");
            assert_eq!(refused.raw_os_error(), Some(30), "expected Linux EROFS on the root");
            println!("STORAGE {n} root=ro workspace=rw distinct=yes root-write=EROFS");
        }
        Some("e2e-linux-write") => {
            let n = nonce(&a);
            assert_linux_storage_layout();
            let mut f = OpenOptions::new().create_new(true).write(true).open(LINUX_STATE).unwrap();
            writeln!(f, "{n}").unwrap();
            f.sync_all().unwrap();
            fs::File::open("/workspace").unwrap().sync_all().unwrap();
            println!("WRITE {n}");
        }
        Some("e2e-linux-read") => {
            let n = nonce(&a);
            assert_linux_storage_layout();
            assert_eq!(fs::read_to_string(LINUX_STATE).unwrap(), format!("{n}\n"));
            println!("READ {n}");
        }
        Some("e2e-exit") => {
            let n = nonce(&a);
            let mut out = io::stdout().lock();
            write!(out, "OUT {n}\n").unwrap();
            out.write_all(&[0, 255]).unwrap();
            out.flush().unwrap();
            let mut err = io::stderr().lock();
            writeln!(err, "ERR {n}").unwrap();
            err.flush().unwrap();
            std::process::exit(37);
        }
        Some("e2e-log") => {
            let n = nonce(&a);
            let mut console = OpenOptions::new().write(true).open("/dev/hvc0").unwrap();
            writeln!(console, "VELTILE_E2E_LOG {n}").unwrap();
            console.flush().unwrap();
            println!("LOG {n}");
        }
        Some("e2e-contract-v1") => println!("VELTILE_E2E_FIXTURE_V1"),
        _ => std::process::exit(2),
    }
}
RUST
rustc -C linker="$lld" -C linker-flavor=ld.lld --target aarch64-unknown-linux-musl "$tmp/fixture.rs" -o "$tmp/demo/root/fixture"
# The generated source is build-only, not an accepted release entry.
rm "$tmp/fixture.rs"
truncate -s 48M "$tmp/demo/image/rootfs.ext4"
mkfs=$(command -v mke2fs || true)
if [[ -z "$mkfs" && -x /opt/homebrew/opt/e2fsprogs/sbin/mke2fs ]]; then mkfs=/opt/homebrew/opt/e2fsprogs/sbin/mke2fs; fi
[[ -n "$mkfs" ]] || { echo mke2fs-required >&2; exit 2; }
"$mkfs" -q -F -t ext4 -d "$tmp/demo/root" "$tmp/demo/image/rootfs.ext4"
digest=$(python3 -I -B - "$tmp/demo/image" <<'PY'
from hashlib import sha256
from pathlib import Path
from struct import pack
import sys
h=sha256(b"vmicro-image-v1")
for p in (Path(sys.argv[1])/"vmlinux",Path(sys.argv[1])/"rootfs.ext4"):
 h.update(pack("<Q",p.stat().st_size))
 with p.open("rb") as f:
  for b in iter(lambda:f.read(1048576),b""): h.update(b)
print("sha256:"+h.hexdigest())
PY
)
cat > "$tmp/demo/veltile.yaml" <<EOF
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
EOF
cat > "$tmp/README.md" <<'BUNDLE_README'
# Veltile for Apple Silicon

This local validation bundle pins vmicro and retains all files together.
Verify SHA256SUMS, then validate and plan the demo before any provider effect.

```sh
shasum -a 256 -c SHA256SUMS
./vmcrate project validate demo/veltile.yaml
./vmcrate project plan -f demo/veltile.yaml
```

Keep the manifest at its original absolute path. Apply is a separate provider
operation; Stop preserves disks and unknown ownership must remain unresolved.
This bundle is not a production release.
BUNDLE_README
vmicro_hash=$(shasum -a 256 "$tmp/bin/vmicro" | awk '{print $1}')
printf '%s  bin/vmicro\n' "$vmicro_hash" > "$tmp/vmicro.sha256"
cat > "$tmp/vmcrate" <<'WRAPPER'
#!/bin/bash
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd -P)
export VMCRATE_MICRO_BIN="$root/bin/vmicro"
export VMICRO_VZ_HELPER="$root/bin/vz-micro"
read -r VMCRATE_MICRO_SHA256 _ < "$root/vmicro.sha256"
export VMCRATE_MICRO_SHA256
export VMCRATE_STATE_DIR="${VMCRATE_STATE_DIR:-$HOME/.veltile-beta}"
exec "$root/bin/vmcrate" "$@"
WRAPPER
chmod 700 "$tmp/vmcrate"
snapshot() {
  local d=$1 head stash status_hash
  head=$(cd "$d" && git rev-parse HEAD)
  stash=$(cd "$d" && git stash create)
  status_hash=$(cd "$d" && git status --porcelain | shasum -a 256 | awk '{print $1}')
  if [[ -z "$stash" ]]; then stash=clean-tree; fi
  printf 'head=%s\ncommit_ish=%s\ndirty_tree_status_sha256=%s' "$head" "$stash" "$status_hash"
}
version() { sed -n 's/^version = "\([^"]*\)"/\1/p' "$1/Cargo.toml" | head -1; }
source_ref() {
  local d=$1 name=$2
  if ((require_clean)) && [[ -z "$(cd "$d" && git status --porcelain)" ]]; then
    (cd "$d" && git rev-parse HEAD)
  else
    echo absent
    echo "WARNING: $name source ref unavailable without a clean --require-clean checkout" >&2
  fi
}
helper_hash=$(shasum -a 256 "$tmp/bin/vz-micro" | awk '{print $1}')
agent_hash=$(shasum -a 256 "$tmp/demo/root/vmagent" | awk '{print $1}')
cat > "$tmp/BUILD-MANIFEST.txt" <<EOF
source_state=$source_state
vmcrate_source_ref=$(source_ref "$vmcrate" vmcrate)
vmcrate_version=$(version "$vmcrate")
vmcrate_source_snapshot=$(snapshot "$vmcrate" | tr '\n' ';')
vmicro_source_ref=$(source_ref "$vmicro" vmicro)
vmicro_version=$(version "$vmicro")
vmicro_source_snapshot=$(snapshot "$vmicro" | tr '\n' ';')
kernel_source_run=$kernel_source_run
kernel_sha256=$actual_kernel
kernel_pinned_sha256=$pin
kernel_pin_verdict=$([[ $override == 1 ]] && echo OVERRIDDEN || echo MATCH)
helper_sha256=$helper_hash
helper_input_sha256=$helper_input_hash
helper_signature_check=$verdict
vmcrate_profile=release
vmicro_profile=release
vz_micro_profile=release
vmagent_profile=release
vmagent_sha256=$agent_hash
image_digest=$digest
toolchain_version=$(rustc --version)
toolchain_cargo=$(cargo --version)
reproducibility=Not bit-reproducible: bundle marker records build time; ext4 metadata is not normalized
EOF
[[ -f "$tmp/bin/vz-micro" && ! -L "$tmp/bin/vz-micro" && -x "$tmp/bin/vz-micro" &&
   "$helper_hash" == "$copied_helper_hash" &&
   "$(shasum -a 256 "$tmp/bin/vz-micro" | awk '{print $1}')" == "$copied_helper_hash" ]] ||
  { echo 'helper changed after verification; refusing bundle' >&2; exit 2; }
(cd "$tmp" && find .veltile-native-beta bin demo vmcrate vmicro.sha256 README.md BUILD-MANIFEST.txt -type f -print0 | sort -z | xargs -0 shasum -a 256 > SHA256SUMS)
(cd "$tmp" && shasum -a 256 -c SHA256SUMS && test "$(awk '{print $1}' vmicro.sha256)" = "$(shasum -a 256 bin/vmicro | awk '{print $1}')")
printf '%-25s %s\n' artifact sha256
while read -r hash file; do printf '%-25s %s\n' "$file" "$hash"; done < "$tmp/SHA256SUMS"
if [[ -e "$out" || -L "$out" ]]; then
  echo "output appeared during build; refusing to replace it: $out" >&2
  exit 2
fi
# Set permissions while the artifact is still private. Publish by an
# exclusive same-filesystem rename: ordinary mv may nest the stage inside a
# destination that appeared after preflight.
chmod -R go-rwx "$tmp"
python3 -I -B - "$tmp" "$out" <<'PYRENAME'
import ctypes
import os
import sys

source = os.fsencode(sys.argv[1])
destination = os.fsencode(sys.argv[2])
libc = ctypes.CDLL(None, use_errno=True)
renamex_np = getattr(libc, "renamex_np", None)
if renamex_np is None:
    raise SystemExit("exclusive atomic publish unavailable; refusing output publication")
renamex_np.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
renamex_np.restype = ctypes.c_int
# Darwin RENAME_EXCL: fail if destination already exists.
if renamex_np(source, destination, 0x00000004) != 0:
    error = ctypes.get_errno()
    raise OSError(error, os.strerror(error), sys.argv[2])
PYRENAME
trap - EXIT
echo "NATIVE_BETA_BUILD_OK $out"
