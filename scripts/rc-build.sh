#!/usr/bin/env bash
# rc-build.sh — build the release artefact pair (vmcrate + vmicro)
# from clean, pinned SHAs in detached temporary worktrees.
#
# For each repository the script creates a detached temporary worktree at the
# requested SHA, verifies the checkout, builds it with
# `cargo build --release --locked`, copies the binary out and removes exactly
# that temporary worktree again. It then publishes — never overwriting —
#
#   <out>/veltile-rc-<vmcrate-sha-short>/
#     vmcrate
#     vmicro
#     vmcrate-<version>-<host-target>.tar.gz
#     SHA256SUMS
#     BUILD-MANIFEST.json
#
# Refusals (exit 2, clear message): missing repository, sha that does not
# resolve, dirty checkout, build failure, existing output directory, unreadable
# RPC protocol version. Nothing is stripped; SOURCE_DATE_EPOCH is set to the
# vmcrate commit time as a reproducibility aid.
#
# The VZ helper is deliberately NOT part of the artefact: it is a separate
# SwiftPM product of the vmicro repository that must be ad hoc signed before
# vmicro's own check script accepts it (see README.md#development).
set -euo pipefail
export LC_ALL=C TZ=UTC COPYFILE_DISABLE=1 GIT_NO_REPLACE_OBJECTS=1
umask 022
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY \
  GIT_ALTERNATE_OBJECT_DIRECTORIES || true

usage() { echo "usage: $0 --vmcrate <repo> --vmcrate-sha <sha> --vmicro <repo> --vmicro-sha <sha> --out <dir>"; }
refuse() { printf 'rc-build: %s\n' "$1" >&2; exit 2; }

vmcrate_repo= vmcrate_sha= vmicro_repo= vmicro_sha= out_arg=
while (($#)); do
  case "$1" in
    --vmcrate) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; vmcrate_repo=$2; shift 2;;
    --vmcrate-sha) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; vmcrate_sha=$2; shift 2;;
    --vmicro) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; vmicro_repo=$2; shift 2;;
    --vmicro-sha) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; vmicro_sha=$2; shift 2;;
    --out) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; out_arg=$2; shift 2;;
    -h|--help) usage; exit 0;;
    *) usage >&2; exit 2;;
  esac
done
[[ -n "$vmcrate_repo" && -n "$vmcrate_sha" && -n "$vmicro_repo" && -n "$vmicro_sha" && -n "$out_arg" ]] ||
  { usage >&2; exit 2; }

# --- resolve repositories ------------------------------------------------------
[[ -d "$vmcrate_repo" ]] || refuse "vmcrate repository not found: $vmcrate_repo"
[[ -d "$vmicro_repo" ]] || refuse "vmicro repository not found: $vmicro_repo"
git -C "$vmcrate_repo" rev-parse --git-dir >/dev/null 2>&1 ||
  refuse "vmcrate repository is not a git repository: $vmcrate_repo"
git -C "$vmicro_repo" rev-parse --git-dir >/dev/null 2>&1 ||
  refuse "vmicro repository is not a git repository: $vmicro_repo"
vmcrate_repo=$(cd "$vmcrate_repo" && pwd -P)
vmicro_repo=$(cd "$vmicro_repo" && pwd -P)

# --- resolve SHAs (full 40-hex; equality is re-checked inside each worktree) ----
[[ "$vmcrate_sha" =~ ^[0-9a-f]{40}$ ]] ||
  refuse "vmcrate sha must be a full lowercase 40-character commit id: $vmcrate_sha"
[[ "$vmicro_sha" =~ ^[0-9a-f]{40}$ ]] ||
  refuse "vmicro sha must be a full lowercase 40-character commit id: $vmicro_sha"
resolved=$(git -C "$vmcrate_repo" rev-parse --verify --quiet "$vmcrate_sha^{commit}" || true)
[[ "$resolved" == "$vmcrate_sha" ]] ||
  refuse "vmcrate sha does not resolve to a commit in $vmcrate_repo: $vmcrate_sha"
resolved=$(git -C "$vmicro_repo" rev-parse --verify --quiet "$vmicro_sha^{commit}" || true)
[[ "$resolved" == "$vmicro_sha" ]] ||
  refuse "vmicro sha does not resolve to a commit in $vmicro_repo: $vmicro_sha"

# --- output directory (never overwrite) -----------------------------------------
if [[ -e "$out_arg" && ! -d "$out_arg" ]] || [[ -L "$out_arg" ]]; then
  refuse "--out must name a creatable directory path, not an existing non-directory: $out_arg"
fi
mkdir -p "$out_arg"
out=$(cd "$out_arg" && pwd -P)
short=${vmcrate_sha:0:12}
final="$out/veltile-rc-$short"
[[ ! -e "$final" && ! -L "$final" ]] ||
  refuse "refusing to overwrite existing output directory: $final (choose a new --out path)"

stage=$(mktemp -d "$out/.rc-build.XXXXXX")
chmod 700 "$stage"
pkg=$stage/pkg
wt_crate=$stage/wt-vmcrate
wt_micro=$stage/wt-vmicro
mkdir -p "$pkg"

cleanup() {
  local rc=$?
  trap - EXIT
  # Remove exactly the temporary worktrees this run created. A failure here is
  # reported loudly so a human can reconcile; the stage dir is always removed.
  if [[ -d "$wt_crate" ]]; then
    git -C "$vmcrate_repo" worktree remove "$wt_crate" >/dev/null 2>&1 ||
      echo "rc-build: WARNING manual cleanup needed: git -C $vmcrate_repo worktree remove '$wt_crate'" >&2
  fi
  if [[ -d "$wt_micro" ]]; then
    git -C "$vmicro_repo" worktree remove "$wt_micro" >/dev/null 2>&1 ||
      echo "rc-build: WARNING manual cleanup needed: git -C $vmicro_repo worktree remove '$wt_micro'" >&2
  fi
  rm -rf "$stage"
  exit "$rc"
}
trap cleanup EXIT

# Detach a private worktree at the pinned SHA and verify the checkout.
prepare_repo() { # <repo> <sha> <wt> <label>
  local repo=$1 sha=$2 wt=$3 label=$4 head
  if ! git -C "$repo" worktree add --detach "$wt" "$sha" >&2; then
    refuse "$label: git worktree add --detach failed for $sha"
  fi
  head=$(git -C "$wt" rev-parse HEAD)
  [[ "$head" == "$sha" ]] ||
    refuse "$label: worktree HEAD $head does not equal the requested sha $sha"
  [[ -z "$(git -C "$wt" status --porcelain)" ]] ||
    refuse "$label: worktree checkout at $sha is dirty; refusing to build"
}

# Build a prepared worktree with cargo; never strips.
build_repo() { # <wt> <bin-name> <label>
  local wt=$1 bin=$2 label=$3
  if ! (cd "$wt" && SOURCE_DATE_EPOCH=$epoch cargo build --release --locked); then
    refuse "$label: cargo build --release --locked failed"
  fi
  [[ -x "$wt/target/release/$bin" ]] ||
    refuse "$label: build did not produce target/release/$bin"
  [[ -z "$(git -C "$wt" status --porcelain)" ]] ||
    refuse "$label: build changed the pinned source checkout"
}

# --- vmcrate --------------------------------------------------------------------
prepare_repo "$vmcrate_repo" "$vmcrate_sha" "$wt_crate" vmcrate
# SOURCE_DATE_EPOCH reproducibility aid: the vmcrate commit time, read from the
# verified worktree while it exists.
epoch=$(git -C "$wt_crate" show -s --format=%ct HEAD)
vmcrate_tree=$(git -C "$wt_crate" rev-parse "HEAD^{tree}")
build_repo "$wt_crate" vmcrate vmcrate
vmcrate_version=$(awk -F'"' '/^version = "/{print $2; exit}' "$wt_crate/Cargo.toml")
[[ "$vmcrate_version" =~ ^[0-9A-Za-z.+_-]+$ ]] ||
  refuse "vmcrate: cannot read the crate version from Cargo.toml"
# Toolchain identity is resolved inside the worktree so rust-toolchain.toml
# applies; the two pinned toolchains must agree or the pair is not defined.
rustc_vv=$(cd "$wt_crate" && rustc -Vv)
cargo_v=$(cd "$wt_crate" && cargo -V)
cp "$wt_crate/target/release/vmcrate" "$pkg/vmcrate"
git -C "$vmcrate_repo" worktree remove "$wt_crate"

# --- vmicro ---------------------------------------------------------------------
prepare_repo "$vmicro_repo" "$vmicro_sha" "$wt_micro" vmicro
vmicro_tree=$(git -C "$wt_micro" rev-parse "HEAD^{tree}")
build_repo "$wt_micro" vmicro vmicro
vmicro_version=$(awk -F'"' '/^version = "/{print $2; exit}' "$wt_micro/Cargo.toml")
[[ "$vmicro_version" =~ ^[0-9A-Za-z.+_-]+$ ]] ||
  refuse "vmicro: cannot read the crate version from Cargo.toml"
vmicro_rustc=$(cd "$wt_micro" && rustc -V)
[[ "$vmicro_rustc" == "$(awk 'NR==1' <<<"$rustc_vv")" ]] ||
  refuse "pinned toolchains differ between the repositories: vmcrate '$(awk 'NR==1' <<<"$rustc_vv")' vs vmicro '$vmicro_rustc'"
# The RPC protocol version pins vmicro<->vmcrate pair compatibility.
proto_lines=$(grep -hE '^pub const PROTOCOL_VERSION: u8 = [0-9]+;' \
  "$wt_micro"/crates/micro-rpc/src/*.rs || true)
proto_count=$(printf '%s' "$proto_lines" | grep -c . || true)
[[ "$proto_count" == 1 ]] ||
  refuse "cannot read the RPC protocol version: expected exactly one 'pub const PROTOCOL_VERSION: u8 = <n>;' under <vmicro>/crates/micro-rpc/src/, found $proto_count"
rpc_protocol_version=${proto_lines##* = }
rpc_protocol_version=${rpc_protocol_version%%;*}
cp "$wt_micro/target/release/vmicro" "$pkg/vmicro"
git -C "$vmicro_repo" worktree remove "$wt_micro"

# --- host facts ------------------------------------------------------------------
host_target=$(awk '/^host: /{print $2; exit}' <<<"$rustc_vv")
[[ -n "$host_target" ]] || refuse "cannot read the host target triple from 'rustc -Vv'"
host_os=$(uname -s)
host_arch=$(uname -m)

# --- archive (normalised for byte-identical rebuilds from the same SHAs) ---------
tarname="vmcrate-${vmcrate_version}-${host_target}.tar.gz"
epoch_touch=$(date -u -r "$epoch" '+%Y%m%d%H%M.%S' 2>/dev/null ||
  date -u -d "@$epoch" '+%Y%m%d%H%M.%S')
touch -t "$epoch_touch" "$pkg/vmcrate" "$pkg/vmicro"
(cd "$pkg" && tar -cf - vmcrate vmicro | gzip -n > "$tarname")

# --- hashes and manifest ----------------------------------------------------------
h_vmcrate=$(shasum -a 256 "$pkg/vmcrate" | awk '{print $1}')
h_vmicro=$(shasum -a 256 "$pkg/vmicro" | awk '{print $1}')
h_tar=$(shasum -a 256 "$pkg/$tarname" | awk '{print $1}')
build_timestamp=$(date -u '+%Y-%m-%dT%H:%M:%SZ')

# Manifest commands are recorded with path placeholders (<tmp>, <out>) so no
# absolute user path, token or log line enters the manifest.
commands=$(cat <<COMMANDS
git -C <vmcrate-repo> worktree add --detach <tmp>/wt-vmcrate $vmcrate_sha
cd <tmp>/wt-vmcrate && SOURCE_DATE_EPOCH=$epoch cargo build --release --locked
cp <tmp>/wt-vmcrate/target/release/vmcrate <tmp>/pkg/vmcrate
git -C <vmcrate-repo> worktree remove <tmp>/wt-vmcrate
git -C <vmicro-repo> worktree add --detach <tmp>/wt-vmicro $vmicro_sha
cd <tmp>/wt-vmicro && SOURCE_DATE_EPOCH=$epoch cargo build --release --locked
cp <tmp>/wt-vmicro/target/release/vmicro <tmp>/pkg/vmicro
git -C <vmicro-repo> worktree remove <tmp>/wt-vmicro
cd <tmp>/pkg && touch -t $epoch_touch vmcrate vmicro
cd <tmp>/pkg && tar -cf - vmcrate vmicro | gzip -n > $tarname
cd <tmp>/pkg && shasum -a 256 vmcrate vmicro $tarname
cd <tmp>/pkg && shasum -a 256 vmcrate vmicro $tarname BUILD-MANIFEST.json > SHA256SUMS
cd <tmp>/pkg && shasum -a 256 -c --strict SHA256SUMS
mv <tmp>/pkg <out>/veltile-rc-$short
COMMANDS
)

RC_VMCRATE_SHA=$vmcrate_sha \
RC_VMCRATE_TREE=$vmcrate_tree \
RC_VMCRATE_VERSION=$vmcrate_version \
RC_VMICRO_SHA=$vmicro_sha \
RC_VMICRO_TREE=$vmicro_tree \
RC_VMICRO_VERSION=$vmicro_version \
RC_RPC_PROTOCOL_VERSION=$rpc_protocol_version \
RC_RUSTC_VV=$rustc_vv \
RC_CARGO_V=$cargo_v \
RC_HOST_OS=$host_os \
RC_HOST_ARCH=$host_arch \
RC_HOST_TARGET=$host_target \
RC_EPOCH=$epoch \
RC_BUILD_TIMESTAMP=$build_timestamp \
RC_H_VMCRATE=$h_vmcrate \
RC_H_VMICRO=$h_vmicro \
RC_H_TAR=$h_tar \
RC_TARNAME=$tarname \
RC_COMMANDS=$commands \
python3 -I -B - "$pkg/BUILD-MANIFEST.json" <<'PY'
import json
import os
import sys

lines = [line for line in os.environ["RC_COMMANDS"].split("\n") if line]
manifest = {
    "schema_version": 1,
    "kind": "veltile-rc",
    "vmcrate_sha": os.environ["RC_VMCRATE_SHA"],
    "vmcrate_tree": os.environ["RC_VMCRATE_TREE"],
    "vmcrate_version": os.environ["RC_VMCRATE_VERSION"],
    "vmicro_sha": os.environ["RC_VMICRO_SHA"],
    "vmicro_tree": os.environ["RC_VMICRO_TREE"],
    "vmicro_version": os.environ["RC_VMICRO_VERSION"],
    "rpc_protocol_version": int(os.environ["RC_RPC_PROTOCOL_VERSION"]),
    "rustc_version_verbose": os.environ["RC_RUSTC_VV"],
    "cargo_version": os.environ["RC_CARGO_V"],
    "host_os": os.environ["RC_HOST_OS"],
    "host_arch": os.environ["RC_HOST_ARCH"],
    "host_target": os.environ["RC_HOST_TARGET"],
    "source_date_epoch": int(os.environ["RC_EPOCH"]),
    "build_timestamp_utc": os.environ["RC_BUILD_TIMESTAMP"],
    "outputs": {
        "vmcrate": {"sha256": os.environ["RC_H_VMCRATE"]},
        "vmicro": {"sha256": os.environ["RC_H_VMICRO"]},
        os.environ["RC_TARNAME"]: {"sha256": os.environ["RC_H_TAR"]},
    },
    "coverage": {
        "SHA256SUMS": "covers every other file in the output directory "
        "(vmcrate, vmicro, the archive and BUILD-MANIFEST.json itself)",
        "BUILD-MANIFEST.json": "records the sha256 of every built output; "
        "its own bytes are anchored by SHA256SUMS and by whatever out-of-band "
        "channel publishes the manifest. Nothing here is signed.",
    },
    "commands": lines,
}
with open(sys.argv[1], "w", encoding="ascii") as stream:
    json.dump(manifest, stream, sort_keys=True, indent=2)
    stream.write("\n")
PY

(cd "$pkg" && shasum -a 256 vmcrate vmicro "$tarname" BUILD-MANIFEST.json > SHA256SUMS)
(cd "$pkg" && shasum -a 256 -c --strict SHA256SUMS)

# --- publish (never overwrite; re-checked immediately before the rename) ----------
[[ ! -e "$final" && ! -L "$final" ]] ||
  refuse "output directory appeared during the build; refusing to overwrite: $final"
mv "$pkg" "$final"
echo "RC_BUILD_OK $final"
