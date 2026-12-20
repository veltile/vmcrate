#!/usr/bin/env bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd -P)
kernel=${1:-$repo/dist/native-beta/demo/image/vmlinux}
[[ "$kernel" == /* && -f "$kernel" ]] || { echo "kernel missing: $kernel" >&2; exit 2; }
tmp=$(mktemp -d "${TMPDIR:-/tmp}/native-beta-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
out="$tmp/published"
builder="$repo/scripts/build-native-beta.sh"
verifier="$repo/scripts/check-project-vz.sh"
report() { printf '%s\n' "$1"; }

"$builder" --kernel "$kernel" --build-helper --out "$out"
"$verifier" --verify-only "$out"
[[ -f "$out/.veltile-native-beta" && -f "$out/SHA256SUMS" && -f "$out/BUILD-MANIFEST.txt" ]]
report 'PASS (a) new output published with marker, SHA256SUMS, and BUILD-MANIFEST'

snapshot=$(cd "$out" && find . -type f -print0 | sort -z | xargs -0 shasum -a 256 | shasum -a 256 | awk '{print $1}')
if "$builder" --kernel "$kernel" --build-helper --out "$out" >"$tmp/refused.log" 2>&1; then
    echo 'imposter destination run unexpectedly succeeded' >&2; exit 1
fi
[[ "$snapshot" == "$(cd "$out" && find . -type f -print0 | sort -z | xargs -0 shasum -a 256 | shasum -a 256 | awk '{print $1}')" ]]
grep -q 'refusing to overwrite existing output' "$tmp/refused.log"
report 'PASS (b) existing verified output was refused and remained byte-identical (tree digest unchanged)'

cp -R "$out" "$tmp/incomplete"
rm "$tmp/incomplete/demo/root/vmagent"
if "$verifier" --verify-only "$tmp/incomplete" >"$tmp/incomplete.log" 2>&1; then
    echo 'incomplete bundle unexpectedly verified' >&2; exit 1
fi
grep -q 'SHA256SUMS entries do not match bundle files' "$tmp/incomplete.log"
report 'PASS (d) incomplete copied bundle stayed unpublished; verifier refused missing file'

printf '\nTAMPERED\n' >> "$out/demo/root/vmagent"
if "$verifier" --verify-only "$out" >"$tmp/tamper.log" 2>&1; then
    echo 'tampered bundle unexpectedly verified' >&2; exit 1
fi
grep -F 'demo/root/vmagent: FAILED' "$tmp/tamper.log"
report 'PASS (c) final verification checked the actual bundle and reported the tampered file'
