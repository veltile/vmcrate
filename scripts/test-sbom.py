import json
import os
import subprocess
import tempfile
import unittest
from unittest import mock
from pathlib import Path

# The repository this test file lives in — never a hard-coded checkout.
REPO_ROOT = str(Path(__file__).resolve().parent.parent)


def load_metadata():
    """The dependency resolve the SBOM must cover, from this repository."""
    result = subprocess.run(
        [
            "cargo", "metadata", "--locked", "--offline",
            "--format-version", "1", "--manifest-path", "Cargo.toml",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"cargo metadata failed: {result.stderr}")
    return json.loads(result.stdout)


def run_sbom(tmp_dir, source_date_epoch, create_notices=True):
    """Run the offline SBOM generator; report its stderr on failure."""
    out_path = os.path.join(tmp_dir, "vmcrate.cdx.json")
    if create_notices:
        notices_path = os.path.join(tmp_dir, "THIRD_PARTY_NOTICES.md")
    else:
        notices_path = None
    env = os.environ.copy()
    env["SOURCE_DATE_EPOCH"] = str(source_date_epoch)
    flags = ["--out", out_path]
    if create_notices:
        flags += ["--notices", notices_path]
    result = subprocess.run(
        ["python3", "scripts/sbom.py"] + flags,
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"sbom.py failed (exit {result.returncode}): {result.stderr}"
        )
    with open(out_path) as f:
        sbom = json.load(f)
    return 0, sbom, notices_path


class TestSBOM(unittest.TestCase):
    """SBOM generation correctness and determinism tests."""

    def test_determinism(self):
        """Two runs with the same SOURCE_DATE_EPOCH produce byte-identical files."""
        with tempfile.TemporaryDirectory() as tmp_dir1:
            with tempfile.TemporaryDirectory() as tmp_dir2:
                code1, _, _ = run_sbom(tmp_dir1, 1766102400)
                self.assertEqual(code1, 0, "sbom.py should exit 0")
                code2, _, _ = run_sbom(tmp_dir2, 1766102400)
                self.assertEqual(code2, 0, "sbom.py should exit 0")

                out1 = os.path.join(tmp_dir1, "vmcrate.cdx.json")
                out2 = os.path.join(tmp_dir2, "vmcrate.cdx.json")
                with open(out1, "rb") as f1, open(out2, "rb") as f2:
                    content1 = f1.read()
                    content2 = f2.read()
                self.assertEqual(content1, content2,
                    "Two runs with same SOURCE_DATE_EPOCH should produce byte-identical files")

    def test_required_top_level_keys_and_order(self):
        """Assert the required top-level keys exist and are in the correct order."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            code, sbom, _ = run_sbom(tmp_dir, 1766102400)
            self.assertEqual(code, 0)

            # Read the raw JSON inside the temp dir block
            with open(os.path.join(tmp_dir, "vmcrate.cdx.json")) as f:
                raw = f.read()

        d = json.loads(raw, object_pairs_hook=lambda pairs: pairs)
        keys = [k for k, v in d]
        expected_order = [
            "bomFormat", "specVersion", "serialNumber", "version",
            "metadata", "components", "dependencies"
        ]
        self.assertEqual(keys, expected_order,
            f"Top-level keys must be in order {expected_order}, got {keys}")
        # CycloneDX 1.5: the serial number is a UUID URI, not a bare UUID.
        serial = dict(d)["serialNumber"]
        self.assertRegex(serial, r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

    def test_components_have_right_purl(self):
        """Assert every non-root package appears exactly once in components with the right purl."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            code, sbom, _ = run_sbom(tmp_dir, 1766102400)
            self.assertEqual(code, 0)

        components = sbom["components"]
        meta = load_metadata()

        comp_purls = set()
        for comp in components:
            purl = comp["purl"]
            parts = purl.replace("pkg:cargo/", "").split("@", 1)
            comp_name = parts[0]
            comp_version = parts[1] if len(parts) > 1 else ""
            comp_purls.add((comp_name, comp_version))

        meta_purls = set()
        for pkg in meta["packages"]:
            if pkg["name"] == "vmcrate":
                continue
            meta_purls.add((pkg["name"], pkg["version"]))

        self.assertEqual(comp_purls, meta_purls,
            "Components should contain exactly one entry per non-root package")

        self.assertEqual(len(components), len(comp_purls),
            "No duplicate components should exist")

    def test_dependencies_refs_valid(self):
        """Assert every dependencies[].ref purl is either the root or a component."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            code, sbom, _ = run_sbom(tmp_dir, 1766102400)
            self.assertEqual(code, 0)

        components_purls = set()
        for comp in sbom["components"]:
            components_purls.add(comp["purl"])

        root_purl = f"pkg:cargo/vmcrate@{sbom['metadata']['component']['version']}"

        for dep in sbom["dependencies"]:
            ref = dep["ref"]
            self.assertIn(
                ref, [root_purl] + list(components_purls),
                f"Dependency ref {ref} is not root or a component purl"
            )

    def test_notices_file_format(self):
        """Assert the notices file has one line per component and a ## License set section."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            code, sbom, notices_path = run_sbom(tmp_dir, 1766102400)
            self.assertEqual(code, 0)
            self.assertIsNotNone(notices_path)

            # Read the notices file inside the temp dir block
            with open(notices_path) as f:
                content = f.read()

        lines = content.strip().split("\n")
        self.assertTrue(
            lines[0].startswith("# Third-party notices for vmcrate"),
            f"First line should be title, got: {lines[0]}"
        )

        self.assertIn(
            "## License set",
            content,
            "Notices file must contain '## License set' section"
        )

        component_lines = [l for l in lines if l.startswith("- ")]
        meta = load_metadata()
        num_components = len([p for p in meta["packages"] if p["name"] != "vmcrate"])
        self.assertEqual(
            len(component_lines), num_components,
            f"Should have one line per component: got {len(component_lines)}, expected {num_components}"
        )

    def test_invalid_out_path_exit_non_zero(self):
        """Assert invalid --out inside a non-writable path makes the tool exit non-zero."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            # Missing directories are supported by the generator. A regular
            # file cannot be used as the output's parent directory.
            parent = Path(tmp_dir) / "invalid-parent"
            sentinel = b"do not replace this file"
            parent.write_bytes(sentinel)
            bad_path = str(parent / "vmcrate.cdx.json")
            notices = Path(tmp_dir) / "notices.md"
            env = os.environ.copy()
            env["SOURCE_DATE_EPOCH"] = "1766102400"
            result = subprocess.run(
                [
                    "python3",
                    "scripts/sbom.py",
                    "--out",
                    bad_path,
                    "--notices",
                    str(notices),
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(result.returncode, 0, result.stderr)
            self.assertRegex(result.stderr, "FileExistsError|NotADirectoryError")
            self.assertIn(str(parent), result.stderr)
            self.assertFalse(os.path.exists(bad_path))
            self.assertFalse(notices.exists())
            self.assertEqual(parent.read_bytes(), sentinel)

    def test_offline_metadata_failure_is_not_hidden(self):
        """A missing locked cache is a hard failure with a useful diagnostic."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            cargo = tmp_path / "cargo"
            cargo.write_text(
                "#!/bin/sh\n"
                '[ "$*" = "metadata --locked --offline --format-version 1 --manifest-path Cargo.toml" ] || exit 99\n'
                "echo 'fixture: locked dependency absent from offline cache' >&2\n"
                "exit 101\n"
            )
            cargo.chmod(0o700)
            with mock.patch.dict(os.environ, {"PATH": tmp_dir + os.pathsep + os.environ["PATH"]}):
                with self.assertRaisesRegex(RuntimeError, "locked dependency absent from offline cache"):
                    run_sbom(tmp_dir, 1766102400)
            self.assertFalse((tmp_path / "vmcrate.cdx.json").exists())
            self.assertFalse((tmp_path / "THIRD_PARTY_NOTICES.md").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
