#!/usr/bin/env python3
"""No-provider tests of manual Linux KVM qualification admission and evidence."""
import hashlib
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("runner",HERE/"check-linux-kvm-e2e.py")
r=importlib.util.module_from_spec(spec); spec.loader.exec_module(r)


def git(repo,*args):
    env={k:v for k,v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null")
    return subprocess.check_output(["git","-c","init.templateDir=","-c","core.hooksPath=/dev/null",
        "-c","commit.gpgSign=false","-C",str(repo),*args],env=env,text=True,timeout=10).strip()


def write_json(path,value):
    path.write_text(json.dumps(value,sort_keys=True))
    return r.digest(path)


class GateTests(unittest.TestCase):
    def test_x64_explicitly_not_run_even_if_kvm_available(self):
        with patch.object(r.platform,"system",return_value="Linux"),patch.object(r.platform,"machine",return_value="x86_64"),patch.object(r,"kvm_api") as kvm:
            with self.assertRaisesRegex(r.NotRun,"unsupported"): r.host_gate({"arch":"x86_64"})
            kvm.assert_not_called()

    def test_wrong_arch_never_checks_kvm(self):
        with patch.object(r.platform,"system",return_value="Linux"),patch.object(r.platform,"machine",return_value="x86_64"),patch.object(r,"kvm_api") as kvm:
            with self.assertRaisesRegex(r.NotRun,"architecture"): r.host_gate({"arch":"arm64"})
            kvm.assert_not_called()

    def test_root_required_before_kvm(self):
        with patch.object(r.platform,"system",return_value="Linux"),patch.object(r.platform,"machine",return_value="aarch64"),patch.object(r.os,"getuid",return_value=1000),patch.object(r,"kvm_api") as kvm:
            with self.assertRaisesRegex(r.NotRun,"root"): r.host_gate({"arch":"arm64"})
            kvm.assert_not_called()

    def test_missing_kvm_never_creates_device(self):
        with patch.object(r.os,"open",side_effect=FileNotFoundError(2,"fixture missing")) as opened:
            with self.assertRaisesRegex(r.NotRun,"KVM device unavailable"): r.kvm_api()
            opened.assert_called_once_with("/dev/kvm",os.O_RDWR|os.O_CLOEXEC|os.O_NOFOLLOW)

    def test_symlink_and_hardlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); p=root/"ordinary";p.write_bytes(b"data")
            self.assertEqual(r.digest(p),hashlib.sha256(b"data").hexdigest())
            (root/"link").symlink_to(p)
            with self.assertRaises(ValueError): r.digest(root/"link")
            os.link(p,root/"alias")
            with self.assertRaises(ValueError): r.digest(p)

    def test_evidence_cannot_pass_without_commands(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(ValueError,"exact command"): r.verify_command_records(Path(d),{},{})

    def test_visible_cgroup_ancestor_limits_and_root_without_limits(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); parent=root/"parent"; parent.mkdir(); leaf=parent/"leaf"; leaf.mkdir()
            for path,maximum,current,cpu in ((parent,"400","100","300000 100000"),
                                             (leaf,"max","50","200000 100000")):
                (path/"memory.max").write_text(maximum);(path/"memory.current").write_text(current)
                (path/"cpu.max").write_text(cpu)
            self.assertEqual(r.cgroup_headroom(root,leaf),([300],[2,3]))
            self.assertEqual(r.cgroup_headroom(root,root),([],[]))
            (parent/"memory.max").unlink()
            with self.assertRaisesRegex(ValueError,"missing cgroup memory"):r.cgroup_headroom(root,leaf)

    def test_failed_final_evidence_cannot_publish_pass(self):
        from contextlib import redirect_stdout, redirect_stderr
        import io
        fake=type("RunnerFixture",(),{"growth":True,"evidence":Path("/not-used"),"e":{},
                                      "run":lambda self: {"result":"PASS"},
                                      "take":lambda *args: self.fail("must not publish PASS")})()
        plan={"arch":"arm64","sources":{"vmcrate":{},"vmicro":{}},"official_image":{},
              "inputs":{"official.zip":"a"*64}}
        argv=["runner","--review","/review","--review-sha256","b"*64,
              "--inputs","/inputs","--app-source","/app","--engine-source","/engine",
              "--work","/work","--run-one"]
        with patch.object(sys,"argv",argv), patch.object(r,"held_bytes",return_value=b"fixture"), \
             patch.object(r,"check_review",return_value=plan),patch.object(r,"verify_inputs"), \
             patch.object(r,"host_gate"),patch.object(r,"require_unused"),patch.object(r,"work_gate"),patch.object(r.os,"umask"), \
             patch.object(r,"Runner",return_value=fake),patch.object(r,"source"), \
             patch.object(r,"digest",return_value="a"*64),patch.object(r,"verify_command_records"), \
             patch.object(r,"verify_membership",side_effect=ValueError("incomplete final evidence")), \
             redirect_stdout(io.StringIO()),redirect_stderr(io.StringIO()) as err:
            self.assertEqual(r.main(),2)
            self.assertIn("HOLD",err.getvalue())

    def test_wrong_plan_action(self):
        valid={"schema":"veltile.dev/plan/v1","static":True,"machines":[{"machine_id":"smoke","action":"create"}]}
        r.verify_plan(json.dumps(valid).encode(),"create")
        with self.assertRaises(ValueError): r.verify_plan(json.dumps(valid).encode(),"start")

    def test_root_checkout_ancestry_refused_before_git(self):
        with tempfile.TemporaryDirectory() as d:
            repo=Path(d);(repo/".git").mkdir();(repo/".git/config").write_text("[core]\nbare = false\n")
            with patch.object(r.os,"geteuid",return_value=0),patch.object(r.subprocess,"check_output") as command:
                with self.assertRaisesRegex(ValueError,"administrator-controlled"):
                    r.source(repo,{"commit":"1"*40,"tree":"2"*40})
                command.assert_not_called()

    def test_one_shot_actual_exclusive_marker_blocks_parallel_and_replay(self):
        with tempfile.TemporaryDirectory(prefix="vk-consume.") as d:
            scope=Path(d);a=scope/"work-a";b=scope/"work-b";a.mkdir();b.mkdir()
            plan={"approval_scope":str(scope),"nonce":"7"*32};review=b"external-review-fixture"
            # Only the production root-ownership precondition is isolated in
            # this nonroot fixture. O_EXCL, identity, fsync and replay are real.
            with patch.object(r,"admin_path"):
                r.require_unused(plan,review)
                def claim(work):
                    try:return r.consume_plan(plan,review,work,"fixture-boot")
                    except ValueError as ex:return str(ex)
                with ThreadPoolExecutor(max_workers=2) as pool:
                    replies=list(pool.map(claim,(a,b)))
                accepted=[x for x in replies if isinstance(x,bytes)]
                self.assertEqual(len(accepted),1)
                marker=scope/r.consumption_name(plan,review)
                self.assertEqual(marker.read_bytes(),accepted[0])
                with self.assertRaisesRegex(ValueError,"already consumed"):r.require_unused(plan,review)
                with self.assertRaisesRegex(ValueError,"already consumed"):r.consume_plan(plan,review,b,"fixture-boot")
                self.assertEqual(marker.read_bytes(),accepted[0])

    def test_marker_symlink_is_refused_without_touching_target(self):
        with tempfile.TemporaryDirectory(prefix="vk-consume.") as d:
            scope=Path(d);target=scope/"foreign";target.write_bytes(b"preserve")
            plan={"approval_scope":str(scope),"nonce":"7"*32};review=b"review-fixture"
            marker=scope/r.consumption_name(plan,review);marker.symlink_to(target)
            with patch.object(r,"admin_path"):
                with self.assertRaisesRegex(ValueError,"already consumed"):r.require_unused(plan,review)
                with self.assertRaisesRegex(ValueError,"already consumed"):r.consume_plan(plan,review,scope,"fixture-boot")
            self.assertTrue(marker.is_symlink());self.assertEqual(target.read_bytes(),b"preserve")

    def test_work_scope_refuses_nonempty_before_provider_observation(self):
        with tempfile.TemporaryDirectory(prefix="vk.") as d:
            work=Path(d).resolve(); (work/"foreign").write_text("sentinel")
            with patch.object(r,"providers") as providers:
                with self.assertRaises(ValueError): r.work_gate(work)
                providers.assert_not_called()
            self.assertEqual((work/"foreign").read_text(),"sentinel")


class EntrypointTests(unittest.TestCase):
    """Synthetic signed-off input shape is ONLY a no-VM fixture. No ELF is run."""
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(prefix="vk-entry.")
        cls.root=Path(cls.tmp.name).resolve()
        cls.app=cls.root/"app";cls.engine=cls.root/"engine";cls.inputs=cls.root/"inputs"
        for repo in (cls.app,cls.engine,cls.inputs):repo.mkdir()
        # Only archive metadata/member checks are exercised; the rootfs is
        # a bounded compressed zero fixture, not a bootable filesystem.
        kernel=b"synthetic kernel input"
        kh=hashlib.sha256(kernel).hexdigest()
        blank=bytes(1024*1024)
        h=hashlib.sha256()
        for _ in range(512):h.update(blank)
        root_hash=h.hexdigest()
        (cls.engine/"guest/micro").mkdir(parents=True)
        write_json(cls.engine/"guest/micro/kernel-inputs.json",{"artifacts":{a:{"image_size":len(kernel),"image_sha256":kh} for a in r.ARCHES}})
        cls.sources={}
        for name,repo in (("vmcrate",cls.app),("vmicro",cls.engine)):
            (repo/"README.md").write_text("temporary fixture\n")
            git(repo,"init","-q");git(repo,"add",".")
            git(repo,"-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","-qm","fixture")
            cls.sources[name]={"commit":git(repo,"rev-parse","HEAD"),"tree":git(repo,"rev-parse","HEAD^{tree}")}
        manifest={}
        with zipfile.ZipFile(cls.inputs/"official.zip","w",compression=zipfile.ZIP_DEFLATED,compresslevel=1) as z:
            for arch in r.ARCHES:
                prefix=f"/home/runner/work/vmicro/vmicro/out-{arch}/"
                manifest[arch]=(f"KERNEL={prefix}vmlinux\nROOTFS={prefix}rootfs.ext4\n"
                    f"CMDLINE=console=ttyS0 quiet ip=off init=/vmagent\nSHA256_KERNEL={kh}\nSHA256_ROOTFS={root_hash}\nARCH={arch}\n").encode()
                for n,raw in (("manifest",manifest[arch]),("vmlinux",kernel),("rootfs.ext4",None)):
                    i=zipfile.ZipInfo(f"out-{arch}/{n}");i.create_system=3;i.external_attr=0o100644<<16
                    i.compress_type=zipfile.ZIP_DEFLATED;i._compresslevel=1
                    if raw is not None:z.writestr(i,raw)
                    else:
                        with z.open(i,"w",force_zip64=True) as f:
                            for _ in range(512):f.write(blank)
        image_sha=r.digest(cls.inputs/"official.zip"); agent_hash="a"*64; head=cls.sources["vmicro"]["commit"]
        producer={"artifact_id":17,"run_id":19,"job_id":21,"head_sha":head,
                  "archive_size":(cls.inputs/"official.zip").stat().st_size,"rootfs_size":512*r.MIB,
                  "rootfs_sha256":root_hash,"kernel_sha256":kh,"manifest_sha256":hashlib.sha256(manifest["x86_64"]).hexdigest(),
                  "vmagent_sha256":agent_hash,"image_digest":"sha256:"+"1"*64}
        stepnames=["Require exact reviewed workflow source","Verify checkout and install pinned Rust toolchain",
                   "Test","Test rootfs mountpoint packaging","Test rootfs guest-tool packaging",
                   "Build static vmagent (both arches)","Test reviewed kernel input verification",
                   "Download and verify exact reviewed kernel artifacts","Build guest images",
                   "Run actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f"]
        metadata={"run":{"workflow_runs":[{"id":19,"workflow_id":451468169,"name":"guest-image","status":"completed","conclusion":"success"}]},
                  "jobs":{"jobs":[{"id":21,"run_id":19,"status":"completed","conclusion":"success",
                                   "steps":[{"name":n,"status":"completed","conclusion":"success"} for n in stepnames]}]},
                  "artifacts":{"artifacts":[{"id":17,"name":"micro-guest-images-qualification","size_in_bytes":producer["archive_size"],
                      "digest":"sha256:"+image_sha,"expired":False,"workflow_run":{"id":19,"repository_id":1494298072,
                      "head_repository_id":1494298072,"head_sha":head}}]}}
        write_json(cls.inputs/"official-metadata.json",metadata)
        (cls.inputs/"official-job.log").write_text(f"EXPECTED_SHA: {head}\nEXPECTED_TREE: {cls.sources['vmicro']['tree']}\n"
             f"{agent_hash}  target/x86_64-unknown-linux-musl/release/vmagent\n"
             f"SHA256 digest of uploaded artifact zip is {image_sha}\nArtifact ID 17\n")
        # Fake header is intentionally not executable code. The architecture
        # unsupported gate must fire before any provider or app dispatch.
        for name in r.EXECUTABLES:
            header=bytearray(64);header[:6]=b"\x7fELF\x02\x01";header[18:20]=(62).to_bytes(2,"little")
            p=cls.inputs/name;p.write_bytes(header);p.chmod(0o700)
        build={"schema_version":1,"kind":"veltile-rc","host_os":"Linux","host_arch":"x86_64",
               "host_target":"x86_64-unknown-linux-gnu","rustc_version_verbose":"rustc 1.100.1 fixture",
               "cargo_version":"cargo 1.100.1 fixture",
               "commands":["cd app && cargo build --release --locked","cd engine && cargo build --release --locked"],
               "outputs":{n:{"sha256":r.digest(cls.inputs/n)} for n in ("vmcrate","vmicro")}}
        for name in ("vmcrate","vmicro"):
            build[name+"_sha"]=cls.sources[name]["commit"];build[name+"_tree"]=cls.sources[name]["tree"]
        write_json(cls.inputs/"BUILD-MANIFEST.json",build)
        cls.plan={"schema":"veltile.dev/linux-kvm-qualification/v2","arch":"x86_64",
                  "approval_scope":str(cls.root),
                  "scope":"dedicated-disposable-linux-kvm-host","nonce":"3"*32,"sources":cls.sources,
                  "inputs":{n:r.digest(cls.inputs/n) for n in r.INPUTS},
                  "scripts":{n:r.digest(HERE/n) for n in ("check-linux-kvm-e2e.py","linux-kvm-proof.py")},
                  "official_image":producer}
        cls.review=cls.root/"review.json";cls.pin=write_json(cls.review,cls.plan)

    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()

    def invoke(self,*args,pin=None):
        return subprocess.run([sys.executable,"-B",str(HERE/"check-linux-kvm-e2e.py"),
             "--review",str(self.review),"--review-sha256",pin or self.pin,
             "--inputs",str(self.inputs),"--app-source",str(self.app),"--engine-source",str(self.engine),*args],
             capture_output=True,text=True,timeout=30)

    def test_verify_only_actual_entrypoint_no_vm(self):
        p=self.invoke()
        self.assertEqual(p.returncode,77,p.stderr); self.assertIn("verify-only",json.loads(p.stdout)["reason"])

    def test_explicit_run_on_unsupported_arch_never_creates_work(self):
        work=self.root/"nonexistent-work"
        p=self.invoke("--run-one","--work",str(work))
        self.assertEqual(p.returncode,77,p.stderr); self.assertEqual(json.loads(p.stdout)["result"],"NOT_RUN")
        self.assertFalse(work.exists())

    def test_review_pin_mismatch_refuses_before_dispatch(self):
        p=self.invoke("--run-one",pin="b"*64)
        self.assertEqual(p.returncode,2);self.assertIn("external review hash",p.stderr)

    def test_dirty_source_refused(self):
        marker=self.app/"untracked"
        try:
            marker.write_text("fixture")
            p=self.invoke()
            self.assertEqual(p.returncode,2); self.assertIn("source checkout is not clean",p.stderr)
        finally: marker.unlink()

    def test_wrong_binary_build_provenance_refused(self):
        p=self.inputs/"BUILD-MANIFEST.json";old=p.read_bytes()
        try:
            d=json.loads(old);d["vmicro_tree"]="e"*40;p.write_text(json.dumps(d))
            with self.assertRaisesRegex(ValueError,"exact binary source provenance"):r.verify_build(self.inputs,self.plan)
        finally:p.write_bytes(old)

    def test_relocated_review_refused(self):
        alternative=self.root/"different-approval-directory";alternative.mkdir()
        other=alternative/"review.json";other.write_bytes(self.review.read_bytes())
        with self.assertRaisesRegex(ValueError,"exact reviewed approval directory"):
            r.check_review(other.read_bytes(),self.pin,other)

    def test_local_git_executable_config_never_runs(self):
        marker=self.root/"executed";helper=self.root/"fsmonitor.sh"
        helper.write_text("#!/bin/sh\ntouch '"+str(marker)+"'\n");helper.chmod(0o700)
        for key,value in (("core.fsmonitor",str(helper)),("filter.evil.clean",str(helper)),
                          ("include.path",str(helper)),("core.worktree",str(self.root))):
            git(self.app,"config","--local",key,value)
            try:
                with self.assertRaisesRegex(ValueError,"unreviewed local Git configuration"):
                    r.source(self.app,self.sources["vmcrate"])
                self.assertFalse(marker.exists())
            finally:
                # --file avoids resolving the intentionally invalid local worktree.
                subprocess.run(["/usr/bin/git","config","--file",str(self.app/".git/config"),"--unset",key],
                               check=True,timeout=5)

    def test_wrong_source_tree_refused(self):
        bad=dict(self.sources["vmicro"],tree="c"*40)
        with self.assertRaisesRegex(ValueError,"wrong source commit/tree"): r.source(self.engine,bad)

    def test_tampered_input_refused(self):
        p=self.inputs/"official-job.log";old=p.read_bytes()
        try:
            p.write_bytes(old+b"altered")
            result=self.invoke("--run-one")
            self.assertEqual(result.returncode,2);self.assertIn("input pin official-job.log",result.stderr)
        finally:p.write_bytes(old)

    def test_artifact_wrong_head_refused(self):
        p=self.inputs/"official-metadata.json"; old=p.read_bytes()
        try:
            d=json.loads(old);d["artifacts"]["artifacts"][0]["workflow_run"]["head_sha"]="d"*40
            p.write_text(json.dumps(d))
            with self.assertRaisesRegex(ValueError,"official repository/head"):r.verify_official(self.inputs,self.plan,self.engine)
        finally:p.write_bytes(old)


if __name__=="__main__":
    unittest.main(verbosity=2)
