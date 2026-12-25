#!/usr/bin/env python3
"""Single logical VM acceptance. Never retries, force-stops, or removes unknown state."""
import argparse
import base64
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import platform
import pty
import re
import secrets
import select
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time

NAME = "smoke"
MAX = 1024 * 1024
FILES = {".veltile-native-beta", "BUILD-MANIFEST.txt", "README.md", "vmcrate",
         "vmicro.sha256", "bin/vmcrate", "bin/vmicro", "bin/vz-micro",
         "demo/veltile.yaml", "demo/image/vmlinux", "demo/image/rootfs.ext4",
         "demo/root/vmagent", "demo/root/fixture"}
DIRS = {"bin", "demo", "demo/image", "demo/root"}


class Hold(RuntimeError):
    pass


def require(ok, reason):
    if not ok:
        raise Hold(reason)


def unique_pairs(pairs):
    data = {}
    for key, value in pairs:
        require(key not in data, f"duplicate key: {key}")
        data[key] = value
    return data


def obj(raw):
    require(len(raw) <= MAX, "oversized proof")
    value = json.loads(raw, object_pairs_hook=unique_pairs)
    require(type(value) is dict, "expected a JSON object")
    return value


def regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, f"unqualified file {path}")
    return info


def raw(path):
    expected = regular(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        held = os.fstat(stream.fileno())
        require((expected.st_dev, expected.st_ino) == (held.st_dev, held.st_ino), "file replaced")
        value = stream.read(MAX + 1)
        require(len(value) <= MAX and len(value) == held.st_size, "proof size mismatch")
    return value


def digest(path):
    regular(path)
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        for part in iter(lambda: stream.read(MAX), b""):
            hasher.update(part)
    return hasher.hexdigest()


def hexdigest(value, length):
    return type(value) is str and re.fullmatch(f"[0-9a-f]{{{length}}}", value) is not None and any(c != "0" for c in value)


def bundle_pin(bundle, approval):
    require(set(approval) == {"schema","vmcrate_tree","vmicro_tree","checksums_sha256",
                             "build_manifest_sha256","kernel_sha256","fixture_sha256",
                             "native_stop_review","nonce_fixture_review"}, "approval fields")
    require(approval["schema"] == "veltile.dev/native-acceptance-input/v1", "approval schema")
    require(all(hexdigest(approval[k], 40) for k in ("vmcrate_tree","vmicro_tree")), "source tree pin")
    require(all(hexdigest(approval[k], 64) for k in ("checksums_sha256","build_manifest_sha256","kernel_sha256","fixture_sha256")), "artifact pin")
    require(approval["native_stop_review"] is True and approval["nonce_fixture_review"] is True,
            "reviewed exact native Stop and nonce fixture required")
    layout = set()
    for path in bundle.rglob("*"):
        rel = path.relative_to(bundle).as_posix()
        layout.add(rel)
        if rel in DIRS:
            require(stat.S_ISDIR(path.lstat().st_mode), f"invalid directory {rel}")
        else:
            regular(path)
    require(layout == FILES | DIRS | {"SHA256SUMS"}, "bundle layout")
    require(digest(bundle/"SHA256SUMS") == approval["checksums_sha256"], "external bundle checksum pin")
    require(digest(bundle/"BUILD-MANIFEST.txt") == approval["build_manifest_sha256"], "external manifest pin")
    entries = {}
    for line in raw(bundle/"SHA256SUMS").decode().splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(m is not None and m[2] in FILES and m[2] not in entries, "invalid checksum entry")
        entries[m[2]] = m[1]
    require(set(entries) == FILES, "checksum membership")
    for name, expected in sorted(entries.items()):
        require(digest(bundle/name) == expected, f"artifact mismatch: {name}")
    require(entries["demo/image/vmlinux"] == approval["kernel_sha256"], "exact kernel pin")
    require(entries["demo/root/fixture"] == approval["fixture_sha256"], "exact fixture pin")
    require(raw(bundle/"vmicro.sha256") == f"{entries['bin/vmicro']}  bin/vmicro\n".encode(), "engine hash")
    manifest = unique_pairs([tuple(line.split("=",1)) for line in raw(bundle/"BUILD-MANIFEST.txt").decode().splitlines()])
    for key, expected in (("kernel_sha256", approval["kernel_sha256"]), ("kernel_pin_verdict","MATCH"),
                          ("source_state","validation-only"), ("vmcrate_source_ref","absent"),
                          ("vmicro_source_ref","absent"), ("vmcrate_tree",approval["vmcrate_tree"]),
                          ("vmicro_tree",approval["vmicro_tree"]),
                          ("helper_signature_check","passed"), ("helper_sha256", entries["bin/vz-micro"]),
                          ("vmagent_sha256", entries["demo/root/vmagent"])):
        require(manifest.get(key) == expected, f"manifest {key}")
    require(b"mode=validation-only" in raw(bundle/".veltile-native-beta").splitlines(), "validation-only marker")
    return entries, manifest


def image_digest(image):
    h = hashlib.sha256(b"vmicro-image-v1")
    for name in ("vmlinux","rootfs.ext4"):
        p = image/name
        h.update(struct.pack("<Q", regular(p).st_size))
        with p.open("rb") as stream:
            for part in iter(lambda: stream.read(MAX), b""):
                h.update(part)
    return "sha256:" + h.hexdigest()


def mac_preflight(bundle):
    require(platform.system() == "Darwin" and platform.machine() == "arm64", "requires Apple Silicon macOS")
    require(os.getuid() == os.geteuid() != 0, "matching nonroot credentials required")
    # No account installation may be bypassed by the test's private state.
    require(not os.path.lexists(f"/private/etc/veltile-compute/{os.geteuid()}.json"),
            "enrolled account requires separate admission qualification")
    pressure()
    helper = bundle/"bin/vz-micro"
    subprocess.run(["/usr/bin/codesign","--verify","--strict","--",str(helper)], check=True, timeout=15)
    ent = subprocess.run(["/usr/bin/codesign","-d","--entitlements",":-","--",str(helper)],
                         capture_output=True, check=True, timeout=15)
    policy = plistlib.loads(ent.stdout)
    require(policy.get("com.apple.security.virtualization") is True and
            policy.get("com.apple.security.get-task-allow") is not True, "helper entitlement")


def pressure():
    level = subprocess.run(["/usr/sbin/sysctl","-n","kern.memorystatus_vm_pressure_level"],
                           capture_output=True, check=True, timeout=5)
    require(level.stdout.strip() == b"1", "memory pressure is not exact NORMAL")


def bytes_value(value):
    require(set(value) == {"encoding","data"}, "guest stream shape")
    if value["encoding"] == "utf-8":
        return value["data"].encode("utf-8")
    require(value["encoding"] == "base64", "unknown stream encoding")
    return base64.b64decode(value["data"], validate=True)


def fields(actual, expected, label):
    require(all(actual.get(k) == v for k,v in expected.items()), label)


def only_machine(document, schema):
    require(document.get("schema") == schema and len(document.get("machines",[])) == 1, "machine document")
    item = document["machines"][0]
    require(item["machine_id"] == NAME, "foreign machine")
    return item


class Runner:
    def __init__(self, root, bundle, entries):
        self.root = root
        self.bundle = bundle
        self.entries = entries
        home=root/"home"
        home.mkdir(mode=0o700)
        config=home/"config"
        config.mkdir(mode=0o700)
        self.env = {"HOME":str(home), "XDG_CONFIG_HOME":str(config),
                    "PATH":"/usr/bin:/bin:/usr/sbin:/sbin",
                    "LANG":"C", "TERM":"xterm-256color",
                    "VMCRATE_STATE_DIR":str(root/"s"),
                    "VMCRATE_MICRO_BIN":str(bundle/"bin/vmicro"),
                    "VMCRATE_MICRO_SHA256":"sha256:"+entries["bin/vmicro"],
                    "VMICRO_VZ_HELPER":str(bundle/"bin/vz-micro")}
        self.command_count = 0

    def invoke(self, label, *args, code=0):
        argv = [str(self.bundle/"bin/vmcrate"), "project", *args]
        return self.invoke_exact(label,argv,self.env,code)

    def invoke_exact(self,label,argv,env,code):
        self.command_count += 1
        # No auto-kill of a mutating CLI on timeout. It and its evidence are
        # retained and the scenario stops; no further command is dispatched.
        with (self.root/(label+".stdout")).open("xb") as out, (self.root/(label+".stderr")).open("xb") as err:
            proc = subprocess.Popen(argv,cwd=self.root,env=env,stdin=subprocess.DEVNULL,stdout=out,stderr=err)
            try:
                rc = proc.wait(timeout=120)
            except subprocess.TimeoutExpired as ex:
                raise Hold(f"CLI timeout {label}; process {proc.pid} retained") from ex
        expected=code if isinstance(code,tuple) else (code,)
        (self.root/(label+".exit")).write_text(str(rc)+"\n")
        require(rc in expected, f"{label}: exit {rc}, expected {expected}")
        return raw(self.root/(label+".stdout"))

    def engine_replay(self,scope,record):
        require(digest(self.bundle/"bin/vmicro")==self.entries["bin/vmicro"],"engine changed before completed replay")
        argv=[str(self.bundle/"bin/vmicro"),"purge","--name",NAME,"--generation",record["generation"],
              "--attempt",record["attempt_id"],"--owner",record["owner_run_id"],"--disk-id",record["disk_id"],"--flush-guest"]
        return self.invoke_exact("purge-completed-replay",argv,{**self.env,"VMICRO_STATE_DIR":str(scope/"micro")},0)

    def engine_negative(self,scope,record,label,flush,code):
        require(digest(self.bundle/"bin/vmicro")==self.entries["bin/vmicro"],"engine changed before negative Purge")
        argv=[str(self.bundle/"bin/vmicro"),"purge","--name",NAME,"--generation",record["generation"],
              "--attempt",record["attempt_id"],"--owner",record["owner_run_id"],"--disk-id",record["disk_id"]]
        if flush: argv.append("--flush-guest")
        return self.invoke_exact(label,argv,{**self.env,"VMICRO_STATE_DIR":str(scope/"micro")},code)

    def prepare(self):
        # One exact private local project, no input from another project.
        local = self.root/"image"
        local.mkdir(mode=0o700)
        for name in ("vmlinux","rootfs.ext4"):
            shutil.copyfile(self.bundle/"demo/image"/name, local/name)
            require(digest(local/name) == self.entries["demo/image/"+name], "image copy changed")
        ident = image_digest(local)
        (self.root/"veltile.yaml").write_text(f"""apiVersion: veltile.dev/v1alpha1
kind: Project
machines:
  - name: {NAME}
    mode: micro
    driver: micro
    image: ./image
    imageDigest: {ident}
    resources: {{cpu: 2, memory_mib: 3072}}
    readiness: agent
    policy:
      network: {{mode: deny}}
      exec: {{mode: allow}}
""")
        return ident

    def scope(self):
        owner = "p"+hashlib.sha256(os.fsencode((self.root/"veltile.yaml").resolve())).hexdigest()
        scope = self.root/"s"/"p"/owner[:25]
        require((scope/"project.json").is_file(), "exact registry not created")
        require(list((self.root/"s"/"p").iterdir()) == [scope], "unexpected project")
        return owner, scope

    def tui(self, label, scope, stop=False):
        # Read-only dashboard by default; the selected second Stop may be confirmed once.
        original = raw(scope/"project.json")
        master, slave = pty.openpty()
        transcript = self.root/(label+".pty")
        proc = None
        buf = bytearray()
        def expect(pattern, start, timeout=20):
            deadline = time.monotonic()+timeout
            while True:
                if re.search(pattern, buf[start:]):
                    return
                require(time.monotonic() < deadline and len(buf)<MAX, "TUI view timeout")
                if select.select([master],[],[],.2)[0]:
                    try:
                        part = os.read(master,8192)
                    except OSError as ex:
                        if ex.errno != errno.EIO: raise
                        part = b""
                    require(part, "TUI closed before expected view")
                    buf.extend(part)
        try:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH",30,100,0,0))
            proc=subprocess.Popen([str(self.bundle/"bin/vmcrate"),"project","tui","--refresh","60"],
                                  cwd=self.root,env=self.env,stdin=slave,stdout=slave,stderr=slave)
            os.close(slave); slave=None
            row=rb"smoke +running +verified +read"
            expect(rb"vmcrate Projects \| Project dashboard",0)
            expect(row,0)
            start=len(buf)
            if stop:
                os.write(master,b"s")
                expect(rb"Stop project machines",start)
                expect(re.escape(os.fsencode(self.root/"veltile.yaml")),start)
                expect(rb"Project scope: 1 rows",start)
                expect(rb"  smoke(?=\x1b|$)",start)
                expect(rb"y confirm",start)
                require(raw(scope/"project.json")==original,"Stop preview changed registry")
                start=len(buf)
                os.write(master,b"y")
                expect(rb"Stop completed",start,120)
            else:
                os.write(master,b"m")
                expect(rb"Guest metrics: (?:cpu \d+/\d+ ticks \| )?up \d+\.\d{3}s \| mem \d+(?:/\d+)?B",start)
            os.write(master,b"q")
            require(proc.wait(timeout=8)==0,"TUI exit")
        finally:
            transcript.write_bytes(buf)
            if slave is not None: os.close(slave)
            os.close(master)
        if not stop:
            require(raw(scope/"project.json")==original,"TUI changed project")

    def before_growth(self):
        for file in ("bin/vmcrate","bin/vmicro","bin/vz-micro"):
            require(digest(self.bundle/file)==self.entries[file],"executable changed before growth")
        for file in ("vmlinux","rootfs.ext4"):
            require(digest(self.root/"image"/file)==self.entries["demo/image/"+file],
                    "pinned image changed before growth")
        pressure()

    def verify_status(self, label, phase, runtime, binding):
        item = only_machine(obj(self.invoke(label,"status","-o","json")), "veltile.dev/status/v1")
        fields(item, {"phase":phase,"runtime":runtime,"binding":binding,"profile":"macos/arm64 micro/micro"}, "status not exact")
        require(item.get("diagnostics")==[], "status diagnostics")
        return item

    def running_identity(self, label, owner, scope):
        status = self.verify_status(label+"-status","ready","running","verified")
        registry = obj(raw(scope/"project.json"))
        require(registry["owner"]==owner and set(registry["machines"])=={NAME},"registry identity")
        run=registry["machines"][NAME]
        fields(run, {k:status[k] for k in ("generation","attempt_id")}, "status registry mismatch")
        micro=scope/"micro"
        record_bytes = raw(micro/NAME/"instance.json")
        record = obj(record_bytes)
        expected = {"owner_run_id":owner, **{k:run[k] for k in ("generation","attempt_id","disk_id")}}
        fields(record,expected,"engine registry mismatch")
        require(all(hexdigest(record[k],32) for k in ("generation","attempt_id","disk_id","spawn_claim_id")),"opaque ID")
        require(type(record["pid"]) is int and record["pid"]>0 and type(record["proc_start"]) is int and record["proc_start"]>0,"helper identity")
        (self.root/(label+"-instance.json")).write_bytes(record_bytes)
        control=running_control_scope(micro/NAME)
        (self.root/(label+"-control.json")).write_text(json.dumps(control,sort_keys=True))
        disk=obj(raw(micro/NAME/"disk.json"))
        fields(disk,{"disk_id":run["disk_id"]},"disk ID")
        require((micro/NAME/"overlay.img").is_file(),"overlay missing")
        return record

    def guest(self,label,verb,nonce,out,err=b"",exit=0):
        doc=obj(self.invoke(label,"exec",NAME,"-o","json","--","/fixture",verb,nonce,code=exit))
        fields(doc,{"schema":"veltile.dev/exec/v2","machine_id":NAME,"exit":{"code":exit,"signal":None}},"exec identity/status")
        require(bytes_value(doc["stdout"])==out and bytes_value(doc["stderr"])==err,"exact guest streams")

    def metrics(self,label):
        doc=obj(self.invoke(label,"stats",NAME))
        fields(doc,{"schema":"veltile.dev/stats/v1","machine_id":NAME},"stats identity")
        guest=doc["guest"]
        require(guest["status"]=="ok" and guest["observation"]["status"]=="ok","no guest metrics")
        require(type(guest["age_ms"]) is int and 0<=guest["age_ms"]<=10000,"stale metric")
        sample=guest["observation"]["sample"]
        require(all(type(sample[k]) is int and sample[k]>0 for k in ("uptime_ms","mem_total_bytes")),"numeric guest sample")

    def stop(self,label,scope,record):
        micro=scope/"micro"
        attempt=record["attempt_id"]
        paths = {"receipt":micro/"receipts"/NAME/f"{attempt}.json",
                 "terminal":micro/"terminals"/NAME/f"{attempt}.json",
                 "intent":micro/"vz-stop"/NAME/f"{attempt}.intent.json",
                 "flush":micro/"vz-stop"/NAME/f"{attempt}.flush.json"}
        require(not any(os.path.lexists(p) for p in paths.values()),"prior stop evidence")
        if label=="stop-second":
            self.tui(label+"-via-tui",scope,stop=True)
        else:
            self.invoke(label,"stop")
        stopped=self.verify_status(label+"-status","stopped","stopped","missing")
        fields(stopped,{k:record[k] for k in ("generation","attempt_id")},"stopped attempt")
        collected={k:raw(p) for k,p in paths.items()}
        for k,data in collected.items():
            (self.root/(label+"-"+k+".json")).write_bytes(data)
        ordinal="first" if label=="stop-first" else "second"
        control=obj(raw(self.root/(ordinal+"-control.json")))
        check_terminal(record,collected,control)
        require(not os.path.lexists(micro/NAME/"instance.json") and
                not os.path.lexists(micro/NAME/"ctl"),"live engine/control record remains")
        return collected


def directory_identity(path):
    m=path.lstat()
    require(stat.S_ISDIR(m.st_mode) and m.st_uid==os.geteuid() and
            m.st_mode & 0o022==0 and m.st_ino>0,"directory custody")
    return {"device":m.st_dev,"inode":m.st_ino}


def running_control_scope(instance):
    ctl=instance/"ctl"
    require(ctl.lstat().st_mode & 0o777==0o700 and
            list(ctl.iterdir())==[ctl/"stop"],"unexpected control namespace")
    endpoint=(ctl/"stop").lstat()
    require(stat.S_ISSOCK(endpoint.st_mode) and endpoint.st_uid==os.geteuid(),"control endpoint not exact")
    scope={"instance":directory_identity(instance),"control":directory_identity(ctl)}
    require(scope["instance"]["device"]==scope["control"]["device"] and scope["instance"]!=scope["control"],
            "control scope identity")
    return scope


def check_terminal(record,collected,control):

    ids={k:record[k] for k in ("owner_run_id","generation","attempt_id","disk_id")}
    receipt=obj(collected["receipt"]); terminal=obj(collected["terminal"])
    fields(receipt,{"name":NAME,"schema":1,"flush":"confirmed",**ids},"stop receipt")
    require(type(receipt["stopped_unix"]) is int and receipt["stopped_unix"]>0,"stop epoch")
    proof={"schema":1,"spawn_claim_id":record["spawn_claim_id"],"helper_pid":record["pid"],
           "helper_proc_start":record["proc_start"],"terminal_sha256":hashlib.sha256(collected["terminal"]).hexdigest(),
           "stop_intent_sha256":hashlib.sha256(collected["intent"]).hexdigest(),
           "flush_witness_sha256":hashlib.sha256(collected["flush"]).hexdigest()}
    fields(receipt["vz_retirement_proof"],proof,"exact terminal digest/helper death")
    fields(terminal,{"schema":1,"name":NAME,"generation":record["generation"],"attempt_id":record["attempt_id"],
        "spawn_claim_id":record["spawn_claim_id"],"stop_control_claim_id":record["spawn_claim_id"],
        "stop_reason":"requested","provider_state":"stopped","flush_outcome":"unknown"},"terminal shape")
    require(type(terminal["monotonic_ns"]) is int and terminal["monotonic_ns"]>0,"terminal timestamp")
    for phase in ("intent","flush"):
        witness=obj(collected[phase])
        fields(witness,{"schema":1,"phase":"confirmed" if phase=="flush" else "intent","name":NAME,**ids,
                       "control_scope":control,**{k:proof[k] for k in ("spawn_claim_id","helper_pid","helper_proc_start")}},"stop "+phase)
        # D4's request-bound wire is mandatory; no inference from pathname.
        require(hexdigest(witness.get("guest_shutdown_request_id"),32),"missing exact stop request ID")
    require(obj(collected["intent"])["guest_shutdown_request_id"]==obj(collected["flush"])["guest_shutdown_request_id"],"stop request mismatch")


def purge_paths(scope,record):
    micro=scope/"micro"; receipts=micro/"receipts"/NAME; gen=record["generation"]; attempt=record["attempt_id"]
    return {"prepared":receipts/f"purge.{gen}.prepared.json",
            "completed":receipts/f"purge.{gen}.completed.json",
            "receipt":receipts/f"{attempt}.json","terminal":micro/"terminals"/NAME/f"{attempt}.json",
            "intent":micro/"vz-stop"/NAME/f"{attempt}.intent.json","flush":micro/"vz-stop"/NAME/f"{attempt}.flush.json",
            "pointer":receipts/"resume.json"}


def check_purge_completion(record,control,collected,output):
    ids={k:record[k] for k in ("owner_run_id","generation","attempt_id","disk_id")}
    ids["name"]=NAME
    prepared=obj(collected["prepared"]); completed=obj(collected["completed"])
    for phase,journal in (("prepared",prepared),("completed",completed)):
        fields(journal,{"schema":2,"phase":phase},"purge journal")
        fields(journal["stamp"],{"binding":ids,"directory":control["instance"],"state_root":journal["context"]["root"]},"purge stamp")
    require(prepared["stamp"]==completed["stamp"] and prepared["context"]==completed["context"],
            "purge journal chain changed")
    fields(obj(collected["pointer"]),{"attempt_id":record["attempt_id"]},"purge current pointer")
    check_terminal(record,collected,control)
    hash_names={"prepared":"prepared_sha256","completed":"completed_sha256","receipt":"stop_receipt_sha256",
                "terminal":"terminal_sha256","intent":"stop_intent_sha256","flush":"flush_witness_sha256"}
    expected={"schema":"veltile.dev/vz-purge-completion/v1",**ids,
              **{field:hashlib.sha256(collected[kind]).hexdigest() for kind,field in hash_names.items()}}
    require(obj(output)==expected,"typed completed Purge proof mismatch")


def stopped_snapshot(scope,first,second):
    micro=scope/"micro"; slot=micro/NAME
    require(not os.path.lexists(slot/"ctl") and not os.path.lexists(slot/"instance.json") and
            not os.path.lexists(micro/"locks"/f"{NAME}.purge-pending") and
            not os.path.lexists(micro/"reservations"/f"{NAME}.json"),"stopped refusal preflight")
    retained={}
    for record in (first,second):
        for kind,path in purge_paths(scope,record).items():
            if kind in ("prepared","completed"):
                require(not os.path.lexists(path),"unexpected purge journal before confirmation")
            else:
                retained[str(path)]=raw(path)
    for path in (scope/"project.json",slot/"instance.conf",slot/"disk.json"):
        retained[str(path)]=raw(path)
    disk=regular(slot/"overlay.img")
    return (directory_identity(slot),disk.st_dev,disk.st_ino,disk.st_size,disk.st_mtime_ns,retained)


def snapshot_record(snapshot):
    slot,device,inode,size,modified,retained=snapshot
    return json.dumps({"slot":slot,"disk":{"device":device,"inode":inode,"size":size,"mtime_ns":modified},
                       "raw_sha256":{path:hashlib.sha256(data).hexdigest() for path,data in retained.items()}},sort_keys=True)


def safe_purge_refusals(r,scope,first,second):
    # Only the exact, now-stopped private logical VM. No unknown VM names,
    # no force, and no retry on unexpected result.
    previous=stopped_snapshot(scope,first,second)
    (r.root/"purge-negative-before.json").write_text(snapshot_record(previous))
    for label,record,flush,code in (
        ("purge-no-flush-refusal",second,False,(1,)),
        ("purge-stale-attempt-refusal",first,True,(1,)),
    ):
        r.engine_negative(scope,record,label,flush,code)
        after=stopped_snapshot(scope,first,second)
        (r.root/f"{label}-after.json").write_text(snapshot_record(after))
        require(after==previous,"refused Purge changed owned state")


def verify_completed_replay(r,scope,record):
    micro=scope/"micro"; paths=purge_paths(scope,record)
    require(not os.path.lexists(micro/NAME) and not os.path.lexists(micro/"locks"/f"{NAME}.purge-pending") and
            not os.path.lexists(micro/"reservations"/f"{NAME}.json"),"completed Purge slot/pending/reservation remains")
    control=obj(raw(r.root/"second-control.json"))
    collected={kind:raw(path) for kind,path in paths.items()}
    saved=raw(scope/"project.json")
    prepared=obj(collected["prepared"]); completed=obj(collected["completed"])
    require(prepared["stamp"]==completed["stamp"] and prepared["context"]==completed["context"],
            "complete journal not exact before replay")
    context=prepared["context"]
    expected={"root":directory_identity(micro),"locks":directory_identity(micro/"locks"),
              "receipts":directory_identity(micro/"receipts"),"machine":directory_identity(micro/"receipts"/NAME)}
    guard=regular(micro/"locks"/f"{NAME}.lifecycle")
    expected["guard"]={"device":guard.st_dev,"inode":guard.st_ino}
    require(context==expected,"purge journal namespace identity")
    # Prove the complete journal and checked Stop before the read-only,
    # same-bound completed acknowledgement. No second destructive attempt.
    ids={k:record[k] for k in ("owner_run_id","generation","attempt_id","disk_id")}; ids["name"]=NAME
    fields(prepared,{"schema":2,"phase":"prepared"},"prepared journal")
    fields(completed,{"schema":2,"phase":"completed"},"completed journal")
    fields(prepared["stamp"],{"binding":ids,"directory":control["instance"],"state_root":context["root"]},"purge authority")
    check_terminal(record,collected,control)
    fields(obj(collected["pointer"]),{"attempt_id":record["attempt_id"]},"purge pointer")
    output=r.engine_replay(scope,record)
    check_purge_completion(record,control,collected,output)
    require(raw(scope/"project.json")==saved and not os.path.lexists(micro/NAME) and
            not os.path.lexists(micro/"locks"/f"{NAME}.purge-pending") and
            not os.path.lexists(micro/"reservations"/f"{NAME}.json") and
            all(raw(path)==collected[kind] for kind,path in paths.items()),"completed replay changed evidence/state")
    for kind,data in collected.items():
        (r.root/f"purge-{kind}.json").write_bytes(data)


def run_cycle(r):
    nonce=secrets.token_hex(16); out=lambda s:f"{s} {nonce}\n".encode()
    (r.root/"nonce.txt").write_text(nonce+"\n")
    r.prepare()
    valid=obj(r.invoke("validate","validate","veltile.yaml","-o","json"))
    fields(valid,{"schema":"veltile.dev/validate/v1","valid":True,"machines":1},"invalid project")
    p=only_machine(obj(r.invoke("plan","plan","-o","json")),"veltile.dev/plan/v1")
    require(p["action"]=="create" and not (r.root/"s").exists(),"plan not side-effect-free create")
    r.before_growth()
    r.invoke("apply-create","apply")
    owner,scope=r.scope()
    first=r.running_identity("first",owner,scope)
    r.tui("dashboard",scope)
    r.guest("write","e2e-write",nonce,out("WRITE"))
    r.guest("exit","e2e-exit",nonce,out("OUT")+b"\x00\xff",out("ERR"),37)
    r.metrics("first-metrics")
    log_failure=None
    try:
        r.guest("guest-console","e2e-log",nonce,out("LOG"))
        log=r.invoke("logs","logs",NAME)
        require(len(log)<=64*1024 and log.startswith(b"[provider]\n") and
                (b"VELTILE_E2E_LOG "+nonce.encode()) in log.split(b"[boot]")[0],"guest console marker missing")
    except (Hold,ValueError,KeyError) as ex:
        log_failure=str(ex)
        # A logs timeout may retain a CLI; it is not safe to advance then.
        if "timeout" in str(ex): raise
        current=r.running_identity("log-failure-recheck",owner,scope)
        require(current==first and raw(r.root/"first-control.json")==raw(r.root/"log-failure-recheck-control.json"),
                "identity changed after log failure")
    first_receipt=r.stop("stop-first",scope,first)
    p=only_machine(obj(r.invoke("plan-resume","plan","-o","json")),"veltile.dev/plan/v1")
    require(p["action"]=="start","not an exact resume plan")
    r.before_growth()
    r.invoke("apply-resume","apply")
    second=r.running_identity("second",owner,scope)
    fields(second,{k:first[k] for k in ("disk_id","generation","owner_run_id")},"resume retained disk/generation")
    require(second["attempt_id"]!=first["attempt_id"] and second["spawn_claim_id"]!=first["spawn_claim_id"],"resume reused attempt")
    r.guest("persistent-read","e2e-read",nonce,out("READ"))
    r.metrics("second-metrics")
    r.stop("stop-second",scope,second)
    safe_purge_refusals(r,scope,first,second)
    # Verify first attempt raw receipts remain immutable before any delete.
    first_paths=purge_paths(scope,first)
    for kind in ("receipt","terminal","intent","flush"):
        require(raw(first_paths[kind])==first_receipt[kind],"prior Stop evidence changed")
    previous=raw(scope/"project.json")
    overlay=scope/"micro"/NAME/"overlay.img"; identity=regular(overlay)
    preview=r.invoke("destroy-preview","destroy")
    require(b"would delete" in preview and raw(scope/"project.json")==previous and
            regular(overlay).st_ino==identity.st_ino,"destroy preview changed state")
    r.invoke("destroy-confirm","destroy","--confirm")
    require(not os.path.lexists(scope/"micro"/NAME/"overlay.img") and
            not os.path.lexists(scope/"micro"/NAME/"instance.json"),"destroy incomplete")
    registry=obj(raw(scope/"project.json"))
    require(registry["owner"]==owner and registry["machines"]=={},"destroyed project registry still owns machine")
    verify_completed_replay(r,scope,second)
    # No extra growth/recreate. Check static post-destroy state only.
    before_repeat=raw(scope/"project.json")
    repeat=r.invoke("destroy-repeat-preview","destroy")
    require(b"would delete" not in repeat.lower() and raw(scope/"project.json")==before_repeat,
            "repeated preview unexpectedly admits another purge")
    status=obj(r.invoke("status-destroyed","status","-o","json"))
    require(status["schema"]=="veltile.dev/status/v1" and all(m["runtime"]!="running" for m in status["machines"]),"post-destroy state")
    return {"lifecycle":"PASS","tui_stop":"PASS","purge_completed_replay":"PASS","unsafe_purge_refusals":"PASS","provider_guest_console":"FAIL" if log_failure else "PASS",
            "separate_boot_agent_logs":"NOT_QUALIFIED","log_failure":log_failure}


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--bundle",type=Path,required=True)
    parser.add_argument("--approval",type=Path,required=True)
    parser.add_argument("--approval-sha256",required=True)
    parser.add_argument("--run-one",action="store_true")
    args=parser.parse_args()
    os.umask(0o077)
    bundle=args.bundle.resolve(strict=True)
    approval_bytes=raw(args.approval)
    require(hexdigest(args.approval_sha256,64) and
            hashlib.sha256(approval_bytes).hexdigest()==args.approval_sha256,"external approval hash")
    pin=obj(approval_bytes)
    entries,manifest=bundle_pin(bundle,pin)
    if not args.run_one:
        print("VERIFY ONLY: exact external artifact pins match; native/provider NOT_RUN")
        return 0
    mac_preflight(bundle)
    root=Path(tempfile.mkdtemp(prefix="vt.",dir="/tmp")).resolve()
    print(f"Isolated evidence and VM root: {root}",flush=True)
    (root/"approval.json").write_bytes(approval_bytes)
    (root/"bundle-manifest.json").write_text(json.dumps(manifest,indent=2))
    (root/"BUNDLE-SHA256SUMS").write_bytes(raw(bundle/"SHA256SUMS"))
    try:
        result=run_cycle(Runner(root,bundle,entries))
        (root/"result.json").write_text(json.dumps(result,indent=2))
        print(json.dumps(result))
        return 0 if result["provider_guest_console"]=="PASS" else 1
    except Exception as ex:
        (root/"result.json").write_text(json.dumps({"lifecycle":"HOLD","reason":str(ex)},indent=2))
        print(f"HOLD: {ex}; preserved {root}; no automatic teardown",file=sys.stderr)
        return 1


if __name__=="__main__":
    try:
        sys.exit(main())
    except (Hold,ValueError,OSError,subprocess.SubprocessError) as ex:
        print(f"preflight HOLD: {ex}",file=sys.stderr)
        sys.exit(2)
