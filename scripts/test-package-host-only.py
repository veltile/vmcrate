"""Check the public archive format with inert fixture bytes and local Git objects."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest


spec = importlib.util.spec_from_file_location("host_package", Path(__file__).with_name("package-host-only.py"))
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
VERSION = "0.2.0-rc.2"


class HostArchive(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repos = {}
        self.commits = {}
        for name in ("vmicro", "vmcrate"):
            repo = self.root / name
            repo.mkdir()
            self.repos[name] = repo
            version = VERSION if name == "vmcrate" else "0.1.1"
            section = "package" if name == "vmcrate" else "workspace.package"
            (repo / "Cargo.toml").write_text("[" + section + ']\nversion = "' + version + '"\n')
            (repo / "Cargo.lock").write_text('[[package]]\nname = "' + name +
                                            '"\nversion = "' + version + '"\n')
            for license_name in ("LICENSE-MIT", "LICENSE-APACHE"):
                (repo / license_name).write_text(name + " " + license_name + "\n")
            if name == "vmcrate":
                (repo / "release").mkdir()
                (repo / "release/vmicro.sha").write_text(self.commits["vmicro"] + "\n")
                (repo / "docs").mkdir()
                (repo / "docs/host-only-install.md").write_text("Fixture instructions.\n")
            self.git(name, "init", "--quiet")
            self.git(name, "add", ".")
            self.git(name, "-c", "user.name=Release fixture", "-c", "user.email=fixture@invalid",
                     "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
            self.commits[name] = self.git(name, "rev-parse", "HEAD").strip()
        self.binaries = self.root / "bin"
        self.binaries.mkdir()
        self.record = self.root / "record.json"

    def git(self, name, *args):
        return subprocess.check_output(["git", "-C", str(self.repos[name]), *args], text=True)

    def inputs(self, target):
        for name in tool.TARGETS[target]:
            (self.binaries / name).write_bytes(("inert fixture " + name).encode())
        hashes = {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in self.binaries.iterdir()}
        self.record.write_text(json.dumps({"source": self.commits, "target": target,
                                           "host_artifacts": hashes}))
        return hashes

    def make(self, target, directory):
        return tool.package(self.repos, self.commits, target, self.binaries, self.record, directory)

    def check_target(self, target):
        hashes = self.inputs(target)
        artifacts = []
        for name in ("first", "second"):
            out = self.root / name
            out.mkdir()
            artifacts.append(self.make(target, out))
        self.assertEqual(artifacts[0].read_bytes(), artifacts[1].read_bytes())
        with tarfile.open(artifacts[0]) as archive:
            members = archive.getmembers()
            self.assertEqual([m.name for m in members], sorted(m.name for m in members))
            files = {}
            for m in members:
                self.assertTrue(m.isfile())
                prefix, file = m.name.split("/", 1)
                self.assertEqual(prefix, "veltile-" + target + "-" + VERSION)
                self.assertEqual((m.uid, m.gid, m.uname, m.gname), (0, 0, "", ""))
                self.assertEqual(m.mode, 0o755 if file.startswith("bin/") else 0o644)
                files[file] = archive.extractfile(m).read()
            self.assertEqual(set(files), {"bin/" + n for n in hashes} |
                             {f"licenses/{n}-{l}" for n in self.repos for l in ("LICENSE-MIT", "LICENSE-APACHE")} |
                             {"README.md", "PROVENANCE.json", "SHA256SUMS"})
            provenance = json.loads(files["PROVENANCE.json"])
            self.assertEqual(provenance["host_artifacts"], hashes)
            self.assertEqual(provenance["source"], self.commits)
            self.assertEqual(provenance["package_versions"], {"vmcrate": VERSION, "vmicro": "0.1.1"})
            sums = files.pop("SHA256SUMS").decode().splitlines()
            self.assertEqual(sums, [hashlib.sha256(files[n]).hexdigest() + "  " + n for n in sorted(files)])
        before = artifacts[0].read_bytes()
        with self.assertRaises(FileExistsError):
            self.make(target, artifacts[0].parent)
        self.assertEqual(before, artifacts[0].read_bytes())

    def test_linux_archive(self):
        self.check_target("linux-arm64")

    def test_macos_archive(self):
        self.check_target("macos-arm64")

    def test_changed_binary_is_not_packaged(self):
        self.inputs("linux-arm64")
        (self.binaries / "vmicro").write_bytes(b"other inert content")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            self.make("linux-arm64", self.root)
        self.assertFalse(list(self.root.glob("*.tar.*")))

    def test_mismatched_source_is_not_packaged(self):
        self.inputs("linux-arm64")
        facts = json.loads(self.record.read_text())
        facts["source"]["vmicro"] = "0" * 40
        self.record.write_text(json.dumps(facts))
        with self.assertRaisesRegex(ValueError, "independent build record"):
            self.make("linux-arm64", self.root)
        self.assertFalse(list(self.root.glob("*.tar.*")))

    def test_extra_host_payload_is_refused(self):
        self.inputs("linux-arm64")
        (self.binaries / "guest.img").write_bytes(b"not host payload")
        with self.assertRaisesRegex(ValueError, "allowlist"):
            self.make("linux-arm64", self.root)
        self.assertFalse(list(self.root.glob("*.tar.*")))


if __name__ == "__main__":
    unittest.main()
