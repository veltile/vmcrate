#!/usr/bin/env python3
"""Root-HOLD fixture solely for a fresh hosted Linux ARM64 proof runner."""
import argparse
import ctypes
from collections import Counter
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import grp
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

STAGE = Path("/run/veltile-root-hold-stage")
ROOT = Path("/usr/libexec/veltile-root-hold-proof")
APP = ROOT / "vmcrate-hold"
ENGINE = ROOT / "vmicro"
BROKER = ROOT / "broker"
CONFIG = Path("/etc/veltile-compute")
STORE = Path("/var/lib/veltile")
RUN = Path("/run/veltile")
SOCKET = RUN / "host-effect-v2.sock"
A = ("veltile-hold-a",62001,Path("/home/veltile-hold-a"))
B = ("veltile-hold-b",62002,Path("/home/veltile-hold-b"))
BRANCH = "refs/heads/ci/qualification-app-arm64-root-hold-r2"
V3_ABSENT = (
    CONFIG / "host-v3.json",
    CONFIG / "host-v3-enabled.pending",
    STORE / "host-v3",
    STORE / "host-v3.pending",
    RUN / "host-authority-v3.sock",
    RUN / "host-effect-v3.sock",
)
REQUIRED_CAPS = sum(1 << bit for bit in (0, 1, 3, 5, 6, 7, 19))


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)

def absent(p):
    require(not os.path.lexists(p),f"preexisting fixture path: {p}")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()

def status_field(name):
    rows=[line.split(":",1)[1].strip() for line in Path("/proc/self/status").read_text().splitlines() if line.startswith(name+":")]
    require(len(rows)==1,"native status field missing")
    return rows[0]

def fstype(fd):
    libc=ctypes.CDLL(None,use_errno=True)
    raw=ctypes.create_string_buffer(256)
    require(libc.fstatfs(ctypes.c_int(fd),ctypes.byref(raw))==0,"fstatfs refused")
    return struct.unpack_from("=q",raw.raw)[0]

def static_elf(path, expected):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 128*1024*1024,"unqualified diagnostic executable")
    data=path.read_bytes()
    require(sha(data)==expected and len(data)>=64,"diagnostic digest mismatch")
    require(data[:7]==b"\x7fELF\x02\x01\x01","not little endian ELF64")
    kind,machine=struct.unpack_from("<HH",data,16)
    phoff=struct.unpack_from("<Q",data,32)[0]
    hdr,entsize,count=struct.unpack_from("<HHH",data,52)
    require((kind,machine,hdr,entsize)==(2,183,64,56) and 1<=count<=128 and 64<=phoff and phoff+entsize*count<=len(data),"not fixed static ARM ET_EXEC")
    types=[struct.unpack_from("<I",data,phoff+i*entsize)[0] for i in range(count)]
    require(1 in types and 2 not in types and 3 not in types,"dynamic or interpreted executable")

def preflight():
    require(platform.system()=="Linux" and platform.machine()=="aarch64" and os.getuid()==os.geteuid()==0,"requires root in disposable Linux ARM64 runner")
    require(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="veltile/vmcrate" and os.environ.get("GITHUB_REF")==BRANCH and os.environ.get("GITHUB_RUN_ATTEMPT")=="1" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted","not the scoped hosted proof")
    require(Path("/proc/self/uid_map").read_text().split()==["0","0","4294967295"],"not initial UID namespace")
    for namespace in ("pid","user","mnt"):
        require(os.readlink(f"/proc/self/ns/{namespace}")==os.readlink(f"/proc/1/ns/{namespace}"),f"not initial {namespace} namespace")
    for field in ("NSpid", "NStgid"):
        require(status_field(field).split() == [str(os.getpid())], "nested PID namespace")
    for field in ("CapEff", "CapPrm", "CapBnd"):
        require(int(status_field(field), 16) & REQUIRED_CAPS == REQUIRED_CAPS,
                "required root CHOWN/DAC_OVERRIDE/FOWNER/KILL/SETGID/SETUID/SYS_PTRACE unavailable")
    stage = STAGE.lstat()
    require(stat.S_ISDIR(stage.st_mode) and stage.st_uid == stage.st_gid == 0
            and stat.S_IMODE(stage.st_mode) == 0o700, "root staging custody refused")
    require(Path(__file__) == STAGE / "runner.py", "script outside fixed root stage")
    for name in ("runner.py", "app", "engine", "broker"):
        held = (STAGE / name).lstat()
        require(stat.S_ISREG(held.st_mode) and held.st_uid == held.st_gid == 0
                and held.st_nlink == 1 and stat.S_IMODE(held.st_mode) == 0o600,
                "root stage file custody refused")
    proc=os.open("/proc",os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try: require(fstype(proc)==0x9fa0,"procfs unqualified")
    finally: os.close(proc)
    left,right=socket.socketpair()
    try:
        raw=left.getsockopt(socket.SOL_SOCKET,77,4)
        fd=struct.unpack("=i",raw)[0]
        try:
            require(fd>=0 and fstype(fd)==0x50494446,"same-stream true PIDFS unavailable")
            require(fcntl.fcntl(fd,fcntl.F_GETFD)&fcntl.FD_CLOEXEC,"PIDFD not CLOEXEC")
            cred=struct.unpack("=3i",left.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            require(cred[0]==os.getpid() and cred[1]==0,"own same-stream credentials differ")
            pidline=[r.split(":",1)[1].strip() for r in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines() if r.startswith("Pid:")]
            require(pidline==[str(os.getpid())],"PIDFD projection differs")
        finally: os.close(fd)
    finally: left.close(); right.close()
    for name in ("firecracker","jailer","tart","utmctl"):
        require(shutil.which(name) is None,"unexpected provider in PATH")
    for path in (ROOT,CONFIG,STORE,RUN,A[2],B[2],*V3_ABSENT): absent(path)
    for name,uid,_ in (A,B):
        for lookup,key in ((pwd.getpwnam,name),(pwd.getpwuid,uid),(grp.getgrnam,name),(grp.getgrgid,uid)):
            try: lookup(key)
            except KeyError: continue
            raise RuntimeError("fixture account or group already exists")
    print("ROOT_PRECONDITIONS=PASS initial namespaces required capabilities PIDFS SO_PEERPIDFD root staging and absent fixture paths; no provider or KVM open",flush=True)

def fresh_dir(path,mode=0o700,uid=0,gid=0):
    absent(path); path.mkdir(mode=mode)
    os.chown(path,uid,gid); os.chmod(path,mode)

def fresh_file(path,data,mode,uid=0,gid=0):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode)
    with os.fdopen(fd,"wb") as f:
        f.write(data);f.flush()
        os.fchown(f.fileno(),uid,gid);os.fchmod(f.fileno(),mode);os.fsync(f.fileno())

def install(src,dst,digest):
    static_elf(src,digest); fresh_file(dst,src.read_bytes(),0o755)
    static_elf(dst,digest)
    m=dst.stat()
    require(m.st_uid==0 and m.st_nlink==1 and stat.S_IMODE(m.st_mode)==0o755,"installed exe custody")

def account(fixture):
    name,uid,home=fixture
    rc,_,err=scoped_call(["/usr/sbin/useradd","--uid",str(uid),"--user-group","--home-dir",str(home),"--no-create-home","--shell","/usr/sbin/nologin",name],limit=8)
    require(rc==0,"fixture account creation refused: "+err.decode(errors="replace"))
    who=pwd.getpwnam(name)
    require(who.pw_uid==uid and who.pw_dir==str(home) and who.pw_gid!=0,"fixture account mismatch")
    fresh_dir(home,0o700,uid,who.pw_gid)
    return who

def child_identity(user):
    def setid():
        os.setgroups([])
        os.setresgid(user.pw_gid,user.pw_gid,user.pw_gid)
        os.setresuid(user.pw_uid,user.pw_uid,user.pw_uid)
        require(os.getuid()==os.geteuid()==user.pw_uid,"fixture uid")
        require(os.getgid()==os.getegid()==user.pw_gid,"fixture gid")
        for field in ("CapEff","CapPrm","CapInh","CapAmb"):
            require(int(status_field(field),16)==0,"fixture retained capabilities")
    return setid

def scoped_call(argv,user=None,stdin=b"",limit=12):
    proc=subprocess.Popen([str(a) for a in argv],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
        env={},preexec_fn=child_identity(user) if user else None)
    pidfd=os.pidfd_open(proc.pid)
    try:
        try:
            out,err=proc.communicate(stdin,timeout=limit)
        except subprocess.TimeoutExpired:
            signal.pidfd_send_signal(pidfd,signal.SIGTERM)
            proc.wait(timeout=3)
            raise RuntimeError("scoped diagnostic child timed out")
        require(len(out)<=65536 and len(err)<=65536,"excess diagnostic output")
        return proc.returncode,out,err
    finally: os.close(pidfd)

def fixture(user):
    home=Path(user.pw_dir)
    manifest=home/"project.yaml"
    manifest_bytes=b"fixture-only: no runnable VM\n"
    fresh_file(manifest,manifest_bytes,0o600,user.pw_uid,user.pw_gid)
    owner="p"+sha(os.fsencode(str(manifest)))
    base=home/".vmcrate"
    fresh_dir(base,0o700,user.pw_uid,user.pw_gid)
    fresh_dir(base/"p",0o700,user.pw_uid,user.pw_gid)
    scope=base/"p"/owner[:25]
    fresh_dir(scope,0o700,user.pw_uid,user.pw_gid)
    state=scope/"micro"
    fresh_dir(state,0o700,user.pw_uid,user.pw_gid)
    fresh_dir(state/"locks",0o700,user.pw_uid,user.pw_gid)
    fresh_file(state/"locks"/"alpha.lifecycle",b"",0o600,user.pw_uid,user.pw_gid)
    image=home/"image"
    fresh_dir(image,0o700,user.pw_uid,user.pw_gid)
    fresh_dir(home/"other-image",0o700,user.pw_uid,user.pw_gid)
    kernel=b"NONBOOTABLE-FIXTURE-KERNEL"
    rootfs=b"NONBOOTABLE-FIXTURE-ROOTFS"
    for name,data in (("vmlinux",kernel),("rootfs.ext4",rootfs)):
        fresh_file(image/name,data,0o400,user.pw_uid,user.pw_gid)
    image_sha=sha(b"vmicro-image-v1"+struct.pack("<Q",len(kernel))+kernel+struct.pack("<Q",len(rootfs))+rootfs)
    slot=state/"alpha"
    attempt="c"*32
    spawn={"attempt_id":attempt,"cpu":1,"disk_id":attempt,"generation":"b"*32,"image":str(image),"image_digest":"sha256:"+image_sha,"intent":"create","memory_mb":512,"name":"alpha","overlay":str(slot/"overlay.img"),"owner_run_id":owner,"vsock_port_id":1024,"vsock_socket":str(slot/"rpc.sock")}
    spawn_raw=canonical(spawn)
    proposal={"owner":owner,"machine":"alpha","generation":"b"*32,"attempt":attempt,"manifest_rel":"project.yaml","scope_rel":str(scope.relative_to(home)),"image_rel":"image","manifest_sha256":sha(manifest_bytes),"image_sha256":image_sha,"spawn_sha256":sha(spawn_raw),"cpu":1,"memory_mib":512}
    return proposal,spawn_raw,slot,tuple(state.rglob("*"))

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--execute-hosted-root-hold",action="store_true",required=True)
    parser.add_argument("--proof-sha",required=True)
    for name in ("app","engine","broker"):
        parser.add_argument("--"+name,type=Path,required=True)
        parser.add_argument("--"+name+"-sha",required=True)
    args=parser.parse_args()
    require(len(args.proof_sha)==40 and all(c in "0123456789abcdef" for c in args.proof_sha) and args.proof_sha==os.environ.get("GITHUB_SHA"),"unexpected workflow commit")
    preflight()
    for name in ("app", "engine", "broker"):
        require(getattr(args, name) == STAGE / name, "source outside root stage")
        static_elf(getattr(args, name), getattr(args, name + "_sha"))
    fresh_dir(ROOT,0o755); fresh_dir(CONFIG); os.chmod(CONFIG,0o755)
    fresh_dir(STORE); fresh_dir(RUN); os.chmod(RUN,0o755)
    for source,destination,digest in ((args.app,APP,args.app_sha),(args.engine,ENGINE,args.engine_sha),(args.broker,BROKER,args.broker_sha)):
        install(source,destination,digest)
    # A whole-file digest mismatch without changing ELF loadable segments.
    wrong=ROOT/"wrong-app"
    fresh_file(wrong,APP.read_bytes()+b"fixture-pin-mismatch",0o755)
    account_a=account(A); account_b=account(B)
    require(account_a.pw_gid!=account_b.pw_gid,"fixture account groups alias")
    proposal,spawn,slot,prior_paths=fixture(account_a)
    policy={"schema":"veltile.dev/host-generation-lease/v2","installation":[35]*16,"authorized_uids":[account_a.pw_uid],"certified_fresh":True,"enabled":False,"coordinator_sha256":list(bytes.fromhex(args.app_sha)),"engine_sha256":list(bytes.fromhex(args.engine_sha)),"broker_sha256":list(bytes.fromhex(args.broker_sha)),"provider":"linux_firecracker","limit":{"vcpu":8,"memory_mib":8192,"disk_bytes":8<<30}}
    for path in V3_ABSENT:
        absent(path)
    fresh_file(CONFIG/"enrollment.lock",b"",0o600)
    policy_path=CONFIG/"host-v2.json"
    fresh_file(policy_path,canonical(policy),0o644)
    rc,out,err=scoped_call([BROKER,"__qualify-initialize"])
    require(rc==0,"fresh fixture initialization failed: "+err.decode(errors="replace"))
    policy["enabled"]=True
    fresh_file(CONFIG/"host-v2-enabled.pending",canonical(policy),0o644)
    os.replace(CONFIG/"host-v2-enabled.pending",policy_path)
    fd=os.open(CONFIG,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC);os.fsync(fd);os.close(fd)
    journal=STORE/"host-v2"/"journal";anchor=STORE/"host-v2"/"ledger-tip"
    def snapshot():
        entries = []
        for path in (journal, anchor):
            m = path.lstat()
            require(stat.S_ISREG(m.st_mode) and m.st_uid == m.st_gid == 0
                    and m.st_nlink == 1 and stat.S_IMODE(m.st_mode) == 0o600,
                    "ledger file custody refused")
            entries.append((path.read_bytes(), m.st_dev, m.st_ino, m.st_mode))
        require(entries[0][1:3] != entries[1][1:3], "journal aliases anchor")
        return entries

    before = snapshot()
    genesis, tip = before[0][0], before[1][0]
    require(genesis.endswith(b"\n") and len(genesis.splitlines()) == 1
            and json.loads(genesis) == policy, "fresh journal is not exact zero-charge genesis")
    header = b"VHTIP001" + bytes(policy["installation"])
    expected_tip = (header + struct.pack(">IQ", 0, len(genesis))
                    + hashlib.sha256(genesis[:-1]).digest() + hashlib.sha256(genesis).digest()
                    + hashlib.sha256(header).digest())
    require(tip == expected_tip, "anchor is not exact independent zero-event tip")
    for path in V3_ABSENT:
        absent(path)
    log=tempfile.TemporaryFile()
    daemon=subprocess.Popen([str(BROKER)],stdin=subprocess.DEVNULL,stdout=log,stderr=log,env={})
    daemon_pidfd=os.pidfd_open(daemon.pid)
    def audit_snapshot(label):
        # Positional read: the live child's shared log cursor must not move.
        audit = os.pread(log.fileno(), 65537, 0)
        require(len(audit) <= 65536, "broker audit overflow")
        print(label + " bytes=" + str(len(audit)) + " sha256=" + sha(audit), flush=True)
        print(audit.decode(errors="replace"), flush=True)
        return audit
    try:
        end=time.monotonic()+5
        while not SOCKET.exists():
            require(daemon.poll() is None and time.monotonic()<end,"broker listener unavailable")
            time.sleep(.02)
        require(stat.S_ISSOCK(SOCKET.stat().st_mode) and SOCKET.stat().st_uid==0,"wrong listener")
        def case(mode,binary=APP,accepted=True):
            rc,out,err=scoped_call([binary],account_a,canonical({"mode":mode,"proposal":proposal,"spawn":list(spawn)}))
            print("SCENARIO_RECEIPT mode=" + mode + " rc=" + str(rc)
                  + " stdout_sha256=" + sha(out) + " stderr_sha256=" + sha(err), flush=True)
            if err:
                print(err.decode(errors="replace"), flush=True)
            if accepted:
                require(rc==0 and out==b"root-hold-scenario-qualified\n","diagnostic scenario failed: "+mode+" "+err.decode(errors="replace"))
            else:
                require(rc!=0 and not out,"wrong pinned application accepted")
            print("SCENARIO="+mode+(" qualified" if accepted else " wrong-pin-refused"),flush=True)
        case("valid")
        case("replay")
        case("alias")
        case("writable")
        case("wrong_parent")
        case("valid",wrong,False)
        # Independent raw uid2 peer: no frame sent, so a close proves the
        # server's kernel-credential pre-frame gate rather than client policy.
        code="import socket; s=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect('/run/veltile/host-effect-v2.sock'); assert s.recv(1)==b''"
        rc,_,_=scoped_call(["/usr/bin/python3","-I","-c",code],account_b)
        require(rc==0,"UID2 pre-frame refusal not observed")
    except BaseException:
        # Evidence survives the first failed assertion. This cannot turn a
        # failed scenario into PASS or trigger a second exchange.
        try:
            audit_snapshot("BROKER_AUDIT_BEFORE_CLEANUP")
            current = snapshot()
            print("FAILURE_LEDGER_UNCHANGED=" + str(current == before)
                  + " JOURNAL_SHA256=" + sha(current[0][0])
                  + " ANCHOR_SHA256=" + sha(current[1][0]), flush=True)
            print("FAILURE_SCOPE_UNCHANGED=" + str(not slot.exists()
                  and tuple(slot.parent.rglob("*")) == prior_paths), flush=True)
        except Exception as diagnostic_error:
            print("FAILURE_RECEIPT_UNAVAILABLE: " + str(diagnostic_error), flush=True)
        raise
    finally:
        try:
            if daemon.poll() is None:
                try: signal.pidfd_send_signal(daemon_pidfd,signal.SIGTERM)
                except ProcessLookupError: pass
            waited = daemon.wait(timeout=5)
            print("BROKER_EXACT_CHILD_WAIT=" + str(waited), flush=True)
            require(waited==0,"broker exact child failed to exit normally")
        finally:
            os.close(daemon_pidfd)
            audit = audit_snapshot("BROKER_AUDIT_AFTER_CLEANUP")
            log.close()
    lines=audit.decode().splitlines()
    expected = {"opened": 5, "prepared_hold": 2, "session_refused": 1, "parent_refused": 1,
                "pin_refused": 1, "uid_refused": 1, "alias_refused": 1}
    observed = Counter(line for line in lines if line.startswith("ROOT_HOLD_AUDIT "))
    require(observed == Counter({"ROOT_HOLD_AUDIT " + key: count
                                for key, count in expected.items()}), "native audit witnesses differ")
    print("\n".join(lines))
    require(before == snapshot(), "ledger or anchor changed")
    for path in V3_ABSENT:
        absent(path)
    require(not slot.exists() and tuple(slot.parent.rglob("*"))==prior_paths,"engine runtime namespace changed")
    require(policy_path.read_bytes()==canonical(policy),"policy changed")
    print("ZERO_CHARGE_LEDGER_SHA256="+sha(genesis)+" ANCHOR_SHA256="+sha(tip))
    print("ROOT_HOLD_NATIVE_TRUST=PASS actual pinned nonroot direct client and root broker; no provider, VM, or grant")

if __name__=="__main__":
    main()
