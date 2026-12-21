#!/usr/bin/env bash
set -u

run_step() {
    label=$1
    shift
    printf '==> %s\n' "$label"
    if "$@"; then
        printf 'PASS: %s\n' "$label"
    else
        status=$?
        printf 'FAIL: %s (exit %s)\n' "$label" "$status" >&2
        exit "$status"
    fi
}

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
run_step 'Rust baseline' ./scripts/check.sh --baseline
run_step 'cargo check --locked --target x86_64-pc-windows-msvc --all-targets' cargo check --locked --target x86_64-pc-windows-msvc --all-targets
run_step 'cargo audit' cargo audit
run_step 'typos' typos
run_step 'vale English Markdown docs' vale docs/*.md README.md

if command -v harper >/dev/null 2>&1 || [ -x "$HOME/.local/bin/harper" ]; then
    harper_bin=$(command -v harper || printf '%s' "$HOME/.local/bin/harper")
    # Harper has no ignore-file support and flags project terms, code
    # identifiers and Russian text; its output is review-only, never a gate.
    printf 'INFO: harper findings (review-only, not a gate):\n'
    for file in docs/*.md README.md; do
        "$harper_bin" lint "$file" || true
    done
else
    printf 'SKIP: harper (not installed)\n'
fi

