#!/usr/bin/env bash
set -euo pipefail

# Abort if cargo deny is not installed
if ! command -v cargo-deny &>/dev/null; then
    echo "Error: cargo-deny is not installed" >&2
    exit 2
fi

# Run from the repository root
repo=$(cd $(dirname $0)/.. && pwd -P)
cd "$repo"

# Run cargo deny check
cargo-deny --locked --offline check licenses advisories bans sources

# Set SOURCE_DATE_EPOCH from git log
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH

# Run sbom.py to generate the SBOM and notices
python3 scripts/sbom.py --notices dist/sbom/THIRD_PARTY_NOTICES.md --out dist/sbom/vmcrate.cdx.json

# Fail if any component has no license field or a license containing NOASSERTION
python3 << 'PYEOF'
import json
import sys

with open("dist/sbom/vmcrate.cdx.json") as f:
    sbom = json.load(f)

components = sbom.get("components", [])
problematic = False
for comp in components:
    lic = comp.get("license")
    if lic is None:
        print("Error: component {} {} has no license field".format(comp["name"], comp["version"]), file=sys.stderr)
        problematic = True
    elif "NOASSERTION" in lic:
        print("Error: component {} {} has NOASSERTION license".format(comp["name"], comp["version"]), file=sys.stderr)
        problematic = True

if problematic:
    sys.exit(1)

print("All components have valid licenses")
PYEOF