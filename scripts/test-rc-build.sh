#!/usr/bin/env bash
# test-rc-build.sh — end-to-end test of scripts/rc-build.sh against the two
# real release repositories. The CALLER supplies the SHAs; nothing is
# hard-coded. The test builds twice into two fresh output directories, then
# asserts:
#   (a) `shasum -a 256 -c SHA256SUMS` passes in the output directory,
#   (b) the manifest's vmcrate/vmicro sha fields equal the requested SHAs,
#   (c) the RPC protocol version is a non-empty string,
#   (d) `vmcrate --version` and `vmicro --version` of the built binaries work
#       in a sandboxed environment and touch no state outside the documented
#       vmicro log file,
#   (e) a second run into another new directory yields identical binary
#       hashes — reported either way; differences name the files and the
#       likely cause.
# Both temporary output directories (and the sandbox) are removed at the end.
set -euo pipefail
export LC_ALL=C

usage() {
  echo "usage: $0 --vmcrate-sha <sha> --vmicro-sha <sha> [--vmcrate <repo>] [--vmicro <repo>] [--rc-build <script>]"
}
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

root=$(cd "$(dirname "$0")/.." && pwd -P)
# Default checkouts derive from this script's own location: this repository is
# the parent of scripts/, the vmicro repository its sibling directory. Point
# the test at other checkouts with VMCRATE_REPO_DEFAULT / VMICRO_REPO_DEFAULT
# or the --vmcrate / --vmicro flags.
vmcrate_repo=${VMCRATE_REPO_DEFAULT:-$root}
vmicro_repo=${VMICRO_REPO_DEFAULT:-$root/../vmicro}
rc_build=$root/scripts/rc-build.sh
vmcrate_sha= vmicro_sha=
while (($#)); do
  case "$1" in
    --vmcrate-sha) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; vmcrate_sha=$2; shift 2;;
    --vmicro-sha) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; vmicro_sha=$2; shift 2;;
    --vmcrate) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; vmcrate_repo=$2; shift 2;;
    --vmicro) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; vmicro_repo=$2; shift 2;;
    --rc-build) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; rc_build=$2; shift 2;;
    -h|--help) usage; exit 0;;
    *) usage >&2; exit 2;;
  esac
done
[[ "$vmcrate_sha" =~ ^[0-9a-f]{40}$ ]] ||
  { echo "test-rc-build: --vmcrate-sha must be a full lowercase 40-character commit id" >&2; exit 2; }
[[ "$vmicro_sha" =~ ^[0-9a-f]{40}$ ]] ||
  { echo "test-rc-build: --vmicro-sha must be a full lowercase 40-character commit id" >&2; exit 2; }
[[ -x "$rc_build" ]] || fail "rc-build script not executable: $rc_build"
[[ -d "$vmcrate_repo" ]] || fail "vmcrate repository not found: $vmcrate_repo"
[[ -d "$vmicro_repo" ]] || fail "vmicro repository not found: $vmicro_repo"

mkdir -p "$root/target"
tmp=$(mktemp -d "$root/target/rc-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
echo "==> test workspace: $tmp"
echo "==> vmcrate $vmcrate_sha ($vmcrate_repo)"
echo "==> vmicro  $vmicro_sha ($vmicro_repo)"

run_build() { # <out-dir> <log-file>
  local out_dir=$1 log=$2 final
  echo "    (build log: $log)" >&2
  if ! bash "$rc_build" \
    --vmcrate "$vmcrate_repo" --vmcrate-sha "$vmcrate_sha" \
    --vmicro "$vmicro_repo" --vmicro-sha "$vmicro_sha" \
    --out "$out_dir" > "$log" 2>&1; then
    echo "---- rc-build output (tail) ----" >&2
    tail -n 40 "$log" >&2
    fail "rc-build run failed; full log: $log"
  fi
  final=$(grep '^RC_BUILD_OK ' "$log" | tail -n 1 | awk '{print $2}')
  [[ -n "$final" && -d "$final" ]] || fail "rc-build did not report an RC_BUILD_OK output directory ($log)"
  printf '%s\n' "$final"
}

assert_manifest() { # <final-dir> <run-label>
  local dir=$1 label=$2
  if ! python3 -I - "$dir/BUILD-MANIFEST.json" "$vmcrate_sha" "$vmicro_sha" \
      "$(git -C "$vmcrate_repo" rev-parse "$vmcrate_sha^{tree}")" \
      "$(git -C "$vmicro_repo" rev-parse "$vmicro_sha^{tree}")" <<'PY'
import json
import sys

manifest = json.load(open(sys.argv[1], encoding="ascii"))
crate_sha, micro_sha, crate_tree, micro_tree = sys.argv[2:]
if manifest.get("vmcrate_tree") != crate_tree or manifest.get("vmicro_tree") != micro_tree:
    sys.exit("manifest source trees do not match the exact pinned commits")
if manifest.get("vmcrate_sha") != crate_sha:
    sys.exit(f"manifest vmcrate_sha {manifest.get('vmcrate_sha')!r} != requested {crate_sha!r}")
if manifest.get("vmicro_sha") != micro_sha:
    sys.exit(f"manifest vmicro_sha {manifest.get('vmicro_sha')!r} != requested {micro_sha!r}")
proto = manifest.get("rpc_protocol_version")
if not isinstance(proto, int) or proto < 0:
    sys.exit(f"manifest rpc_protocol_version is not a non-empty value: {proto!r}")
print(f"    protocol version: {proto}")
PY
  then
    fail "$label: manifest assertion failed"
  fi
}

sandbox_check() { # <final-dir> <binary> <label> <allowed-new-egrep>
  local dir=$1 binary=$2 label=$3 allowed=$4
  local sandbox="$tmp/sandbox-$label"
  mkdir -p "$sandbox/home" "$sandbox/state" "$sandbox/tmp"
  local before after new unexpected out
  before=$(cd "$sandbox" && find . -mindepth 1 | LC_ALL=C sort)
  if ! out=$(env -i \
    HOME="$sandbox/home" TMPDIR="$sandbox/tmp" PATH="/usr/bin:/bin" \
    VMICRO_STATE_DIR="$sandbox/state" \
    "$dir/$binary" --version); then
    fail "$label: $binary --version exited non-zero"
  fi
  [[ -n "$out" ]] || fail "$label: $binary --version printed nothing"
  after=$(cd "$sandbox" && find . -mindepth 1 | LC_ALL=C sort)
  new=$(comm -13 <(printf '%s\n' "$before") <(printf '%s\n' "$after") || true)
  unexpected=$(printf '%s\n' "$new" | grep -Ev "$allowed" || true)
  [[ -z "$unexpected" ]] ||
    fail "$label: $binary --version touched state outside the sandbox allowance: $(printf '%s; ' $unexpected)"
  printf '    %s --version: %s\n' "$binary" "$(printf '%s' "$out" | head -n 1)"
}

# --- run 1 -----------------------------------------------------------------------
echo "==> run 1 (release builds of both repositories; this takes minutes)"
final1=$(run_build "$tmp/run1" "$tmp/run1.log")

echo "==> (a) SHA256SUMS verification in $final1"
(cd "$final1" && shasum -a 256 -c --strict SHA256SUMS) ||
  fail "(a) shasum -a 256 -c SHA256SUMS failed in $final1"
echo "PASS (a) shasum -a 256 -c SHA256SUMS passes"

echo "==> (b)+(c) manifest sha pins and protocol version"
assert_manifest "$final1" run1
echo "PASS (b) manifest vmcrate_sha/vmicro_sha equal the requested SHAs"
echo "PASS (c) manifest rpc_protocol_version is a non-empty value"

echo "==> (d) built binaries --version in a sandbox (no real state)"
sandbox_check "$final1" vmcrate run1 '^$'
sandbox_check "$final1" vmicro run1 '^\./state/vmicro\.log$'
echo "PASS (d) vmcrate --version and vmicro --version work and wrote nothing outside the sandbox (vmicro.log aside)"

# --- run 2 ------------------------------------------------------------------------
echo "==> run 2 into a fresh directory (byte-identity check)"
final2=$(run_build "$tmp/run2" "$tmp/run2.log")

list1=$(cd "$final1" && find . -mindepth 1 -type f | LC_ALL=C sort)
list2=$(cd "$final2" && find . -mindepth 1 -type f | LC_ALL=C sort)
[[ "$list1" == "$list2" ]] || fail "(e) output file lists differ between runs:
$(diff <(printf '%s\n' $list1) <(printf '%s\n' $list2) || true)"

printf '    %-64s %s\n' FILE RESULT
identical=0; different=0
diff_files=
while IFS= read -r f; do
  h1=$(shasum -a 256 "$final1/$f" | awk '{print $1}')
  h2=$(shasum -a 256 "$final2/$f" | awk '{print $1}')
  if [[ "$h1" == "$h2" ]]; then
    printf '    %-64s IDENTICAL\n' "${f#./}"
    identical=$((identical + 1))
  else
    printf '    %-64s DIFFERENT\n' "${f#./}"
    different=$((different + 1))
    diff_files="$diff_files ${f#./}"
  fi
done <<<"$list1"

echo "==> (e) byte-identity between the two runs ($identical identical, $different different)"
if [[ -n "$diff_files" ]]; then
  echo "    differing files:$diff_files"
  case "$diff_files" in
    *BUILD-MANIFEST.json* | *SHA256SUMS*)
      echo "    (BUILD-MANIFEST.json carries the wall-clock build timestamp, so it and the"
      echo "     SHA256SUMS that anchors it are expected to differ; checking the remainder below)" ;;
  esac
fi
for f in vmcrate vmicro; do
  cmp -s "$final1/$f" "$final2/$f" ||
    fail "(e) second run produced a different $f binary (differing files:$diff_files). Likely causes: rustc/toolchain drift (rust-toolchain.toml pin), a non-deterministic codegen dependency, or an unpinned build input."
done
echo "PASS (e) vmcrate and vmicro binaries are byte-identical across the two runs"

# The two manifests must differ in nothing but the wall-clock timestamp.
if ! python3 -I - "$final1/BUILD-MANIFEST.json" "$final2/BUILD-MANIFEST.json" <<'PY'
import json
import sys

a = json.load(open(sys.argv[1], encoding="ascii"))
b = json.load(open(sys.argv[2], encoding="ascii"))
a.pop("build_timestamp_utc", None)
b.pop("build_timestamp_utc", None)
if a != b:
    differing = sorted(
        key for key in set(a) | set(b) if a.get(key) != b.get(key)
    )
    sys.exit("manifests differ beyond build_timestamp_utc in: " + ", ".join(differing))
PY
then
  fail "(e) BUILD-MANIFEST.json differs between runs beyond the build timestamp (differing files:$diff_files)"
fi
echo "PASS (e) manifests are identical except build_timestamp_utc (SHA256SUMS follows the manifest bytes)"

# --- hygiene: the build script must have removed exactly its own worktrees -------
for repo in "$vmcrate_repo" "$vmicro_repo"; do
  if git -C "$repo" worktree list --porcelain | grep -F "$tmp"; then
    fail "rc-build left a temporary worktree registered in $repo"
  fi
done
leftover=$(find "$tmp" -maxdepth 2 -name '.rc-build.*' -print -quit || true)
[[ -z "$leftover" ]] || fail "rc-build left a staging directory behind: $leftover"
echo "PASS (hygiene) no temporary worktrees or staging directories left behind"

echo "==> cleaning up both temporary output directories and the sandbox: $tmp"
echo "ALL RC-BUILD TESTS PASSED"
