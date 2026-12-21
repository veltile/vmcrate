"""Host-only regression tests; no application, device, or network calls."""
import base64
import hashlib
import os
import pathlib
import runpy
import stat
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

SCRIPT = pathlib.Path(__file__).resolve().with_name("prepare-linux-arm64-utm-lab.py")
m = runpy.run_path(SCRIPT)
entry = (stat.S_IFDIR | 0o700, b"", 2, (0, 0))
outer = {name: entry for name in m["EXPECTED_BOOT_DIRS"] if name != b"dev/pts"}
outer[b"."] = entry
outer[b"dev/console"] = (0o20600,b"",1,(5,1))


class StageTests(unittest.TestCase):
    def test_archive_has_required_types_modes_and_can_round_trip(self):
        result = m["parse_newc"](m["assemble"](m["emit_newc"](outer), {b"bin/vmcrate": b"dummy"}))
        for name,mode in m["EXPECTED_BOOT_DIRS"].items():
            self.assertEqual(result[name][0],stat.S_IFDIR | mode)
        self.assertEqual(result[b"dev/console"],outer[b"dev/console"])
        self.assertEqual(result[b"f3c/candidate/bin/vmcrate"][0],0o100500)

    def test_v1_mountpoint_omission_is_refused(self):
        bad = dict(outer)
        del bad[b"proc"]
        with self.assertRaisesRegex(m["Invalid"],"mountpoint proc"):
            m["assemble"](m["emit_newc"](bad), {})

    def test_symlink_mountpoint_and_preexisting_effect_are_refused(self):
        for target, row in [(b"sys",(0o120777,b"/proc",1,(0,0))),
                            (b"s",entry)]:
            with self.subTest(target=target):
                bad = dict(outer)
                bad[target] = row
                with self.assertRaises(m["Invalid"]):
                    m["assemble"](m["emit_newc"](bad), {})

    def test_entry_with_symlink_parent_is_refused(self):
        bad = dict(outer)
        bad[b"link"] = (0o120777,b"/proc",1,(0,0))
        bad[b"link/leaf"] = (0o100400,b"a",1,(0,0))
        with self.assertRaisesRegex(m["Invalid"],"parent"):
            m["assemble"](m["emit_newc"](bad), {})

    def test_wrong_tmp_mode_or_missing_console_is_refused(self):
        bad = m["parse_newc"](m["assemble"](m["emit_newc"](outer),{}))
        bad[b"tmp"] = entry
        with self.assertRaisesRegex(m["Invalid"],"bad mode"):
            m["check_boot_tree"](bad, True)
        del bad[b"dev/console"]
        with self.assertRaisesRegex(m["Invalid"],"console"):
            m["check_boot_tree"](bad,True)

    def test_bad_image_digest_does_not_create_output(self):
        with tempfile.TemporaryDirectory() as root:
            base_path = pathlib.Path(root).resolve()
            base = base_path/"base.cpio"
            kernel = base_path/"Image"
            out = base_path/"never-created.utm"
            base.write_bytes(m["emit_newc"](outer))
            kernel.write_bytes(b"unverified modified Image")
            env = m["stage"].__globals__
            with patch.dict(env, BASE=hashlib.sha256(base.read_bytes()).hexdigest()):
                with self.assertRaisesRegex(m["Invalid"],"digest mismatch"):
                    m["stage"](base,kernel,base_path,out)
            self.assertFalse(out.exists())

    def test_corrupt_base_via_entry_point_no_output(self):
        with tempfile.TemporaryDirectory() as root:
            base = pathlib.Path(root).resolve()
            (base/"bad").write_bytes(b"not the approved cpio")
            out = base/"never-created.utm"
            p = subprocess.run([sys.executable,"-IB",SCRIPT,"--base-cpio",base/"bad",
                                "--kernel",base/"bad","--candidate",base,"--output",out],
                               capture_output=True)
            self.assertEqual(p.returncode,2)
            self.assertIn(b"HOLD",p.stderr)
            self.assertFalse(out.exists())

    def test_caller_cannot_overwrite_existing_output_or_use_symlink(self):
        with tempfile.TemporaryDirectory() as root:
            base = pathlib.Path(root).resolve()
            present = base/"prior.utm"
            present.mkdir()
            (present/"do-not-touch").write_bytes(b"keep")
            with self.assertRaisesRegex(m["Invalid"],"output already exists"):
                m["stage"](base/"no",base/"no",base,present)
            self.assertEqual((present/"do-not-touch").read_bytes(),b"keep")
            target = base/"link.utm"
            target.symlink_to(base/"never-created")
            with self.assertRaisesRegex(m["Invalid"],"output already exists"):
                m["stage"](base/"no",base/"no",base,target)

    def test_two_control_phases_are_not_ambiguous(self):
        init = (m["FIXTURES"]/"init").read_text()
        check = (m["FIXTURES"]/"check.sh").read_text()
        self.assertIn("F3C62E_V2_EARLY_NO_INNER_START", init)
        self.assertIn("hold inner_effect_unconfirmed", init)
        self.assertLess(check.index("set -C; : > /f3c/inner-effects-may-exist"),
                        check.index("project apply || fail"))
        c = m["config"]("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        self.assertEqual(c["Serial"], [{"Mode":"Ptty"}])
        for k in ("Display","Drive","Network","SharedDirectory"):
            self.assertEqual(c[k], [])


v = runpy.run_path(m["FIXTURES"] / "verify-serial.py")


class SerialEvidenceTests(unittest.TestCase):
    @staticmethod
    def frame(label, data=b"test"):
        digest = hashlib.sha256(data).hexdigest().encode()
        return b" ".join((v["EVIDENCE"], label.encode(), digest, base64.b64encode(data)))

    def test_expected_frames_allow_console_noise(self):
        lines = [self.frame(label) for label in v["RECORD_ORDER"]]
        lines += [v["INNER_COMPLETE"], v["OUTER_SHUTDOWN"]]
        report = b"boot noise\r\n" + b"\r\n".join(lines) + b"\r\nPower down\r\n"
        self.assertEqual(tuple(v["ordered_evidence"](report)), v["RECORD_ORDER"])

    def test_early_completion_shuffled_and_repeated_frames_do_not_pass(self):
        frames = [self.frame(label) for label in v["RECORD_ORDER"]]
        for name, lines in {
            "early completion": [v["INNER_COMPLETE"], *frames, v["OUTER_SHUTDOWN"]],
            "shuffled": [frames[1], frames[0], *frames[2:], v["INNER_COMPLETE"], v["OUTER_SHUTDOWN"]],
            "repeat": [frames[0], *frames, v["INNER_COMPLETE"], v["OUTER_SHUTDOWN"]],
            "omitted": [*frames[:-1], v["INNER_COMPLETE"], v["OUTER_SHUTDOWN"]],
            "terminal without detail": [*frames, v["INNER_COMPLETE"], v["OUTER_SHUTDOWN"], b"F3C62E_V2_HOLD"],
        }.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                v["ordered_evidence"](b"\n".join(lines))

    def test_oversized_frame_is_refused_before_decoding(self):
        frame = self.frame(v["RECORD_ORDER"][0], b"a" * (v["MAX_RECORD_BYTES"] + 3))
        with patch.object(base64, "b64decode", side_effect=AssertionError("decoded oversized data")):
            with self.assertRaisesRegex(ValueError, "oversized evidence"):
                v["ordered_evidence"](frame)

    def test_read_cap_applies_even_when_initial_size_is_smaller(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "serial"
            limit = v["MAX_CAPTURE_BYTES"]
            path.write_bytes(b"x" * (limit + 4096))
            initial_stat = SimpleNamespace(st_mode=stat.S_IFREG, st_size=1)
            with patch.object(os, "fstat", return_value=initial_stat), patch.object(os, "read", wraps=os.read) as reader:
                with self.assertRaisesRegex(ValueError, "oversized serial"):
                    v["read_capture"](path)
            self.assertEqual(sum(call.args[1] for call in reader.call_args_list), limit + 1)

    def test_read_rejects_aliases_and_nonregular_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            raw = root / "serial"
            raw.write_bytes(b"known")
            self.assertEqual(v["read_capture"](raw), b"known")
            alias = root / "alias"
            alias.symlink_to(raw)
            with self.assertRaises(OSError):
                v["read_capture"](alias)
            fifo = root / "pipe"
            os.mkfifo(fifo)
            with self.assertRaisesRegex(ValueError, "not a regular file"):
                v["read_capture"](fifo)


if __name__ == "__main__":
    unittest.main()
