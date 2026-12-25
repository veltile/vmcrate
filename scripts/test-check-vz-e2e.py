import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import hashlib
import os
import shutil

spec=importlib.util.spec_from_file_location("h",Path(__file__).with_name("check-vz-e2e.py"))
h=importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)

def j(value): return json.dumps(value).encode()


def terminal_set(record,control):
    identity={k:record[k] for k in ("owner_run_id","generation","attempt_id","disk_id")}
    core={**identity,"name":"smoke","schema":1}
    terminal=j({"schema":1,"name":"smoke","generation":record["generation"],
        "attempt_id":record["attempt_id"],"monotonic_ns":1,
        "spawn_claim_id":record["spawn_claim_id"],"stop_control_claim_id":record["spawn_claim_id"],
        "stop_reason":"requested","provider_state":"stopped","flush_outcome":"unknown"})
    proof={"schema":1,"spawn_claim_id":record["spawn_claim_id"],"helper_pid":record["pid"],
        "helper_proc_start":record["proc_start"],"terminal_sha256":hashlib.sha256(terminal).hexdigest()}
    proofs={phase:j({**core,"phase":"confirmed" if phase=="flush" else "intent","spawn_claim_id":record["spawn_claim_id"],
              "helper_pid":record["pid"],"helper_proc_start":record["proc_start"],"guest_shutdown_request_id":"9"*32,
              "control_scope":control})
            for phase in ("intent","flush")}
    proof.update(stop_intent_sha256=hashlib.sha256(proofs["intent"]).hexdigest(),
                 flush_witness_sha256=hashlib.sha256(proofs["flush"]).hexdigest())
    return {"receipt":j({**core,"flush":"confirmed","stopped_unix":1,"vz_retirement_proof":proof}),
            "terminal":terminal,**proofs}


class Mock(h.Runner):
    """Injected only into the harness entry function by this test; no subprocess."""
    def __init__(self, root, corrupt=False, no_log=False, corrupt_negative=False):
        self.root=root; self.events=[]; self.count=0; self.corrupt=corrupt; self.no_log=no_log; self.corrupt_negative=corrupt_negative
        self.owner="p"+"1"*64; self.proj=root/"s"/"p"/self.owner[:25]
        self.rec={"owner_run_id":self.owner,"generation":"2"*32,"disk_id":"3"*32,
                  "attempt_id":"4"*32,"spawn_claim_id":"5"*32,"pid":42,"proc_start":123}

    def prepare(self): (self.root/"veltile.yaml").write_text("fixture"); return "mock"
    def before_growth(self): self.events.append("growth-check")
    def scope(self): return self.owner,self.proj
    def tui(self,label,scope,stop=False): self.events.append(label)
    def guest(self,label,*args,**kwargs): self.events.append(label)
    def metrics(self,label): self.events.append(label)
    def running_identity(self,label,owner,scope):
        instance=h.directory_identity(scope/"micro"/"smoke")
        control={"instance":instance,"control":{"device":instance["device"],"inode":instance["inode"]+1}}
        (self.root/(label+"-control.json")).write_text(json.dumps(control,sort_keys=True))
        return self.rec.copy()
    def engine_replay(self,scope,record):
        self.events.append("purge-completed-replay")
        paths=h.purge_paths(scope,record)
        names={"prepared":"prepared_sha256","completed":"completed_sha256","receipt":"stop_receipt_sha256",
               "terminal":"terminal_sha256","intent":"stop_intent_sha256","flush":"flush_witness_sha256"}
        return j({"schema":"veltile.dev/vz-purge-completion/v1","name":"smoke",
                 **{k:record[k] for k in ("owner_run_id","generation","attempt_id","disk_id")},
                 **{field:hashlib.sha256(path.read_bytes()).hexdigest() for kind,field in names.items() for path in [paths[kind]]}})
    def engine_negative(self,scope,record,label,flush,code):
        self.events.append(label)
        if self.corrupt_negative:
            (scope/"micro"/"smoke"/"instance.conf").write_bytes(b"changed")
        (self.root/(label+".exit")).write_text(str(code[0])+"\n")
        return b""
    def invoke(self,label,*args,code=0):
        self.events.append(label)
        if label=="validate": return j({"schema":"veltile.dev/validate/v1","valid":True,"machines":1})
        if label.startswith("plan"): return j({"schema":"veltile.dev/plan/v1","machines":[{"machine_id":"smoke","action":"create" if label=="plan" else "start"}]})
        if label=="apply-create":
            m=self.proj/"micro"/"smoke"; m.mkdir(parents=True); (m/"overlay.img").write_bytes(b"x")
            (self.proj/"project.json").write_bytes(b"{}")
            (m/"disk.json").write_bytes(b"disk identity")
            (m/"instance.conf").write_bytes(b"app marker")
        if label=="apply-resume":
            self.rec={**self.rec,"attempt_id":"6"*32,"spawn_claim_id":"7"*32,"pid":43,"proc_start":124}
        if label=="logs":
            if self.no_log: return b"[provider]\nno marker\n[boot] unavailable\n"
            return b"[provider]\nVELTILE_E2E_LOG "+(self.root/"nonce.txt").read_text().encode()+b"[boot] unavailable\n"
        if label=="destroy-preview": return b"would delete"
        if label=="destroy-confirm":
            micro=self.proj/"micro"
            (micro/"locks").mkdir()
            guard=micro/"locks"/"smoke.lifecycle"; guard.write_bytes(b"lock")
            m=guard.stat()
            context={"root":h.directory_identity(micro),"locks":h.directory_identity(micro/"locks"),
                     "guard":{"device":m.st_dev,"inode":m.st_ino},"receipts":h.directory_identity(micro/"receipts"),
                     "machine":h.directory_identity(micro/"receipts"/"smoke")}
            control=h.obj(h.raw(self.root/"second-control.json"))
            stamp={"binding":{"name":"smoke",**{k:self.rec[k] for k in ("owner_run_id","generation","attempt_id","disk_id")}},
                   "state_root":context["root"],"directory":control["instance"]}
            paths=h.purge_paths(self.proj,self.rec)
            for phase in ("prepared","completed"):
                paths[phase].write_bytes(j({"schema":2,"phase":phase,"context":context,"stamp":stamp}))
            shutil.rmtree(micro/"smoke")
            (self.proj/"project.json").write_bytes(j({"owner":self.owner,"machines":{}}))
        if label=="status-destroyed": return j({"schema":"veltile.dev/status/v1","machines":[]})
        return b""
    def stop(self,label,scope,record):
        self.events.append(label)
        if label=="stop-second": self.tui("stop-second-via-tui",scope,stop=True)
        ordinal="first" if label=="stop-first" else "second"
        control=h.obj(h.raw(self.root/(ordinal+"-control.json")))
        evidence=terminal_set(record,control)
        if self.corrupt: evidence["terminal"]=b"{}"
        h.check_terminal(record,evidence,control)
        paths=h.purge_paths(scope,record)
        for kind,data in evidence.items():
            p=paths[kind]; p.parent.mkdir(parents=True,exist_ok=True); p.write_bytes(data)
        paths["pointer"].write_bytes(j({"attempt_id":record["attempt_id"]}))
        return evidence


class Harness(unittest.TestCase):
    def test_one_logical_vm_two_starts_and_checked_destroy(self):
        with tempfile.TemporaryDirectory() as p:
            r=Mock(Path(p)); result=h.run_cycle(r)
            self.assertEqual(result["lifecycle"],"PASS")
            self.assertEqual(result["provider_guest_console"],"PASS")
            self.assertEqual(r.events.count("apply-create"),1)
            self.assertEqual(r.events.count("apply-resume"),1)
            self.assertEqual(r.events.count("stop-first"),1)
            self.assertEqual(r.events.count("stop-second"),1)
            self.assertEqual(r.events.count("stop-second-via-tui"),1)
            self.assertEqual(r.events.count("destroy-confirm"),1)
            self.assertEqual(r.events.count("purge-completed-replay"),1)
            self.assertEqual(r.events.count("purge-no-flush-refusal"),1)
            self.assertEqual(r.events.count("purge-stale-attempt-refusal"),1)
    def test_log_failure_does_not_skip_checked_stop(self):
        with tempfile.TemporaryDirectory() as p:
            r=Mock(Path(p),no_log=True); result=h.run_cycle(r)
            self.assertEqual(result["provider_guest_console"],"FAIL")
            self.assertIn("stop-first",r.events)
            self.assertIn("destroy-confirm",r.events)
    def test_wrong_terminal_keeps_state_and_never_resumes_or_destroys(self):
        with tempfile.TemporaryDirectory() as p:
            r=Mock(Path(p),corrupt=True)
            with self.assertRaises(h.Hold): h.run_cycle(r)
            self.assertTrue((r.proj/"micro"/"smoke"/"overlay.img").exists())
            self.assertNotIn("apply-resume",r.events)
            self.assertNotIn("destroy-confirm",r.events)
    def test_negative_purge_state_change_blocks_destroy(self):
        with tempfile.TemporaryDirectory() as p:
            r=Mock(Path(p),corrupt_negative=True)
            with self.assertRaises(h.Hold): h.run_cycle(r)
            self.assertNotIn("destroy-confirm",r.events)
            self.assertNotIn("purge-completed-replay",r.events)
    def test_stop_fails_on_wrong_request(self):
        r={"owner_run_id":"p"+"1"*64,"generation":"2"*32,"attempt_id":"3"*32,
           "disk_id":"4"*32,"spawn_claim_id":"5"*32,"pid":42,"proc_start":123}
        control={"instance":{"device":1,"inode":2},"control":{"device":1,"inode":3}}
        a=terminal_set(r,control); h.check_terminal(r,a,control)
        bad=h.obj(a["flush"]); bad["guest_shutdown_request_id"]="8"*32; a["flush"]=j(bad)
        with self.assertRaises(h.Hold): h.check_terminal(r,a,control)
    def test_exact_bundle_and_source_pins_then_tamper_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            b=Path(temp)
            for directory in sorted(h.DIRS): (b/directory).mkdir()
            for file in h.FILES: (b/file).write_bytes(b"fixture")
            (b/".veltile-native-beta").write_bytes(b"mode=validation-only\n")
            (b/"vmicro.sha256").write_text(h.digest(b/"bin/vmicro")+"  bin/vmicro\n")
            m={"kernel_sha256":h.digest(b/"demo/image/vmlinux"),"kernel_pin_verdict":"MATCH",
               "source_state":"validation-only","vmcrate_source_ref":"absent","vmicro_source_ref":"absent",
               "vmcrate_tree":"1"*40,"vmicro_tree":"2"*40,"helper_signature_check":"passed",
               "helper_sha256":h.digest(b/"bin/vz-micro"),"vmagent_sha256":h.digest(b/"demo/root/vmagent")}
            (b/"BUILD-MANIFEST.txt").write_text("".join(f"{k}={v}\n" for k,v in m.items()))
            (b/"SHA256SUMS").write_text("".join(h.digest(b/p)+"  "+p+"\n" for p in sorted(h.FILES)))
            a={"schema":"veltile.dev/native-acceptance-input/v1","vmcrate_tree":m["vmcrate_tree"],
               "vmicro_tree":m["vmicro_tree"],"checksums_sha256":h.digest(b/"SHA256SUMS"),
               "build_manifest_sha256":h.digest(b/"BUILD-MANIFEST.txt"),"kernel_sha256":m["kernel_sha256"],
               "fixture_sha256":h.digest(b/"demo/root/fixture"),"native_stop_review":True,"nonce_fixture_review":True}
            h.bundle_pin(b,a)
            wrong=dict(a,vmicro_tree="3"*40)
            with self.assertRaises(h.Hold): h.bundle_pin(b,wrong)
            (b/"demo/root/fixture").write_bytes(b"tampered")
            with self.assertRaises(h.Hold): h.bundle_pin(b,a)
    def test_real_pty_uses_one_reviewed_stop_key_sequence(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); bundle=root/"bundle"; (bundle/"bin").mkdir(parents=True)
            exe=bundle/"bin/vmcrate"
            exe.write_text("""#!/usr/bin/python3
import os, sys, tty
tty.setraw(0)
os.write(1,b"vmcrate Projects | Project dashboard\\nsmoke running verified read\\n")
assert os.read(0,1)==b"s"
os.write(1, ("Stop project machines\\nManifest: "+os.getcwd()+"/veltile.yaml\\nProject scope: 1 rows\\n  smoke").encode()+b"\\x1b[1;1Hy confirm")
assert os.read(0,1)==b"y"
os.write(1,b"Stop completed")
assert os.read(0,1)==b"q"
""".replace("\\n","\\n").replace("\\x1b","\\x1b"))
            exe.chmod(0o700)
            scope=root/"owned"; scope.mkdir(); (scope/"project.json").write_bytes(b"{}")
            runner=h.Runner(root,bundle,{"bin/vmicro":"fixture"})
            runner.tui("pty-stop",scope,stop=True)
            self.assertIn(b"Stop completed",(root/"pty-stop.pty").read_bytes())
    def test_duplicate_json_is_not_authority(self):
        with self.assertRaises(h.Hold): h.obj(b'{"schema":1,"schema":2}')
    def test_exact_binary_stream(self):
        self.assertEqual(h.bytes_value({"encoding":"base64","data":"AP8="}),b"\x00\xff")
        with self.assertRaises(h.Hold): h.bytes_value({"encoding":"other","data":"x"})


if __name__=="__main__": unittest.main(verbosity=2)
