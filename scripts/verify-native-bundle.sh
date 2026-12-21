#!/bin/bash
# Read-only native bundle integrity verification. Never builds or boots a VM.
set -euo pipefail
if [[ $# != 1 || $1 != /* || ! -d "$1" || -L "$1" ]]; then
    echo "usage: $0 /absolute/path/to/inactive-native-beta" >&2
    exit 2
fi
bundle=$(cd "$1" && pwd -P)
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
verify_bundle
