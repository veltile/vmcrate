#!/usr/bin/env python3
"""Generate a CycloneDX 1.5 SBOM for vmcrate."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Generate a CycloneDX 1.5 SBOM for vmcrate"
    )
    parser.add_argument(
        "--out", required=True, help="Output path for SBOM JSON"
    )
    parser.add_argument(
        "--notices", default=None, help="Path for third-party notices Markdown file"
    )
    return parser.parse_args(argv)


def run_cargo_metadata():
    """Run cargo metadata and return parsed JSON, or exit on failure."""
    try:
        result = subprocess.run(
            [
                "cargo",
                "metadata",
                "--locked",
                "--offline",
                "--format-version",
                "1",
                "--manifest-path",
                "Cargo.toml",
            ],
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        print("Error: cargo not found", file=sys.stderr)
        sys.exit(2)
    if result.returncode != 0:
        print(
            f"Error: cargo metadata failed (exit {result.returncode}): {result.stderr}",
            file=sys.stderr,
        )
        sys.exit(2)
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as e:
        print(f"Error: failed to parse cargo metadata JSON: {e}", file=sys.stderr)
        sys.exit(2)


def cargo_lock_sha256():
    """Compute SHA-256 of Cargo.lock."""
    lock_path = Path("Cargo.lock")
    if not lock_path.is_file():
        print("Error: Cargo.lock not found", file=sys.stderr)
        sys.exit(2)
    return hashlib.sha256(lock_path.read_bytes()).hexdigest()


def parse_cargo_lock_checksums():
    """Parse Cargo.lock [[package]] entries to map name@version -> checksum.

    Returns a dict where keys are (name, version) tuples and values are
    the SHA-256 checksum string, or None if no checksum is present.
    """
    checksums = {}
    in_package = False
    name = None
    version = None
    checksum = None

    for line in Path("Cargo.lock").read_text().splitlines():
        stripped = line.strip()
        if stripped == "[[package]]":
            in_package = True
            name = None
            version = None
            checksum = None
            continue
        if not in_package:
            continue
        if stripped.startswith("name = "):
            name = stripped.split("=", 1)[1].strip().strip('"').strip("'")
        elif stripped.startswith("version = "):
            version = stripped.split("=", 1)[1].strip().strip('"').strip("'")
        elif stripped.startswith("checksum = "):
            checksum = stripped.split("=", 1)[1].strip().strip('"').strip("'")
        # Package entry ends on blank line or next [[package]]
        if stripped == "" or stripped.startswith("[[package]]"):
            in_package = False
            if name is not None and version is not None:
                checksums[(name, version)] = checksum
    # Last package
    if name is not None and version is not None:
        checksums[(name, version)] = checksum
    return checksums


def get_repository_url(package):
    """Get the distribution URL for a package."""
    repo = package.get("repository")
    if repo:
        return repo
    name = package.get("name", "")
    return f"https://crates.io/crates/{name}"


def main(argv=None):
    parsed = parse_args(argv)
    out_path = parsed.out
    notices_path = parsed.notices

    # Run cargo metadata
    metadata = run_cargo_metadata()

    # Get root package
    root_package = None
    for pkg in metadata["packages"]:
        if pkg["name"] == "vmcrate":
            root_package = pkg
            break
    if root_package is None:
        print("Error: root package 'vmcrate' not found in metadata", file=sys.stderr)
        sys.exit(2)

    crate_version = root_package["version"]

    # Determinism
    source_date_epoch = os.environ.get("SOURCE_DATE_EPOCH")
    lock_hash = cargo_lock_sha256()

    if source_date_epoch:
        epoch = int(source_date_epoch)
        timestamp = datetime.fromtimestamp(epoch, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        serial_number = "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, lock_hash))
    else:
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        serial_number = "urn:uuid:" + str(uuid.uuid4())

    # Parse Cargo.lock checksums
    lock_checksums = parse_cargo_lock_checksums()

    # Build components (all packages except the root crate)
    components = []
    for pkg in metadata["packages"]:
        if pkg["name"] == "vmcrate":
            continue

        name = pkg["name"]
        version = pkg["version"]
        purl = f"pkg:cargo/{name}@{version}"

        # License
        license_value = pkg.get("license")
        if license_value is None:
            license_str = None
        else:
            license_str = license_value

        # Hashes from Cargo.lock
        checksum = lock_checksums.get((name, version))
        hashes = None
        if checksum is not None and checksum != "":
            hashes = [{"alg": "SHA-256", "content": checksum}]

        # External references
        url = get_repository_url(pkg)
        external_refs = [{"type": "distribution", "url": url}]

        component = {
            "type": "library",
            "name": name,
            "version": version,
            "purl": purl,
            "scope": "required",
        }
        if hashes is not None:
            component["hashes"] = hashes
        if license_str is not None:
            component["license"] = license_str
        component["externalReferences"] = external_refs

        components.append(component)

    # Sort components by (name, version)
    components.sort(key=lambda c: (c["name"], c["version"]))

    # Build dependencies entries from resolve.nodes / resolve.root
    nodes_by_id = {}
    for node in metadata["resolve"]["nodes"]:
        nodes_by_id[node["id"]] = node

    dep_entries = []
    for pkg in metadata["packages"]:
        pkg_name = pkg["name"]
        pkg_version = pkg["version"]
        ref_purl = f"pkg:cargo/{pkg_name}@{pkg_version}"

        node_id = pkg.get("id", "")
        node = nodes_by_id.get(node_id)

        if node is None:
            depends_on = []
        else:
            deps = node.get("dependencies", [])
            depends_on = []
            for dep_id in deps:
                if "#" in dep_id:
                    dep_purl_part = dep_id.split("#", 1)[1]
                    dep_purl = f"pkg:cargo/{dep_purl_part}"
                    depends_on.append(dep_purl)
                else:
                    depends_on.append(dep_id)
            depends_on_sorted = sorted(depends_on)

        dep_entry = {
            "ref": ref_purl,
            "dependsOn": depends_on_sorted,
        }
        dep_entries.append(dep_entry)

    # Sort dependencies by ref
    dep_entries.sort(key=lambda e: e["ref"])

    # Construct SBOM
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial_number,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "component": {
                "type": "application",
                "name": "vmcrate",
                "version": crate_version,
                "purl": f"pkg:cargo/vmcrate@{crate_version}",
                "hashes": [
                    {"alg": "SHA-256", "content": lock_hash}
                ],
            },
            "tools": [
                {
                    "name": "scripts/sbom.py",
                    "version": "1",
                }
            ],
        },
        "components": components,
        "dependencies": dep_entries,
    }

    # Write output JSON
    out_dir = os.path.dirname(out_path)
    if out_dir:
        os.makedirs(out_dir, mode=0o755, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(sbom, f, indent=2)
        f.write("\n")

    # Write notices if requested
    if notices_path is not None:
        write_notices(sbom, notices_path)

    return 0


def write_notices(sbom, notices_path):
    """Write the third-party notices Markdown file."""
    crate_version = sbom["metadata"]["component"]["version"]

    lines = []
    title = f"# Third-party notices for vmcrate {crate_version}"
    lines.append(title)
    lines.append("")

    components = sbom["components"]
    for comp in components:
        name = comp["name"]
        comp_version = comp["version"]
        license_value = comp.get("license")
        if license_value is None:
            license_str = "NOASSERTION"
        else:
            license_str = license_value
        lines.append(f"- {name} {comp_version} — {license_str}")

    # Distinct licenses sorted
    all_licenses = sorted(set(
        comp.get("license") for comp in components if comp.get("license") is not None
    ))
    lines.append("")
    lines.append("## License set")
    for lic in all_licenses:
        lines.append(lic)

    notices_dir = os.path.dirname(notices_path)
    if notices_dir:
        os.makedirs(notices_dir, mode=0o755, exist_ok=True)
    with open(notices_path, "w") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    sys.exit(main())
