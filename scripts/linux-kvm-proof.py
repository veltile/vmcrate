"""Typed Firecracker lifecycle evidence checks for the manual host qualification lane."""
import base64
import hashlib
import json
import re

MAX_FRAME = 1024 * 1024

def require(valid, message):
    if not valid: raise ValueError(message)

def sha(data): return hashlib.sha256(data).hexdigest()

def hx(v,n): return type(v) is str and re.fullmatch(f"[0-9a-f]{{{n}}}",v) is not None and any(x!="0" for x in v)

def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d,"duplicate JSON key"); d[k]=v
    return d

def doc(data):
    require(len(data)<=MAX_FRAME,"oversized JSON")
    value=json.loads(data,object_pairs_hook=unique)
    require(type(value) is dict,"JSON object")
    return value

def match(d,expected,why):
    require(all(k in d and type(d[k]) is type(v) and d[k]==v for k,v in expected.items()),why)

def capabilities(raw,plan=None):
    d=doc(raw)
    match(d,{"schema_version":1,"managed_firecracker_lifecycle_implementation_v2":True,"managed_firecracker_lifecycle_v2":True,"delegated_spawn":True,"project_flush":True},"native Linux lifecycle still unqualified")
    h=d["firecracker_host"]; match(h,{"status":"ready"},"host witness not ready")
    evidence=h["evidence"]
    match(evidence,{"jailer_uid":1000,"jailer_gid":1000},"pinned jailer IDs")
    match(evidence["kernel"],{"arch":"aarch64","kvm_api":12,"pidfs":True,"so_peerpidfd":True},"native KVM/PIDFS witness")
    match(evidence["provider"],{"firecracker_version":"1.19.0","jailer_version":"1.19.0"},"provider version")
    if plan is not None:
        match(evidence["provider"],{"firecracker_sha256":"sha256:"+plan["inputs"]["firecracker"],"jailer_sha256":"sha256:"+plan["inputs"]["jailer"],"mkfs_sha256":"sha256:"+plan["inputs"]["mkfs.ext4"]},"provider pins")

def agent_journal(raw,b):
    d=doc(raw); match(d,{"schema_version":1,"name":"smoke","owner_run_id":b["owner"],"generation":b["generation"],"attempt_id":b["attempt"],"source":"live_agent"},"exact guest journal binding")
    require(type(d["oldest"]) is int and d["oldest"]==0 and type(d["next"]) is int and isinstance(d["events"],list) and 2<=len(d["events"])<=128 and d["next"]==len(d["events"]),"journal range")
    allowed={"agent_initialized","exec_replied","exec_refused","copy_completed","copy_refused","export_completed","export_refused"}
    previous=-1; kinds=[]
    for i,event in enumerate(d["events"]):
        require(set(event)=={"sequence","millis","kind"} and type(event["sequence"]) is int and event["sequence"]==i and type(event["millis"]) is int and event["millis"]>=previous and event["millis"]>=0 and event["kind"] in allowed,"journal event")
        previous=event["millis"]; kinds.append(event["kind"])
    require(kinds[0]=="agent_initialized" and "exec_replied" in kinds,"missing intentional live guest events")

def project_logs(raw):
    require(len(raw)<=65536 and raw.startswith(b"[provider]\n") and b"\n[boot] unavailable\n" in raw and b"\n[agent] live (bounded event journal)\n" in raw,"CLI log source headings")
    agent=raw.split(b"\n[agent] live (bounded event journal)\n",1)[1]
    require(re.search(rb"(?m)^\d+ms agent_initialized$",agent) and re.search(rb"(?m)^\d+ms exec_replied$",agent),"CLI agent journal events")

def cid_release(e):
    d=doc(e["cid-release"]); completion=doc(e["purge-completion"])
    match(d,{"schema":"veltile.dev/firecracker-cid-release/v1"},"CID release schema")
    expected={k:completion[k] for k in ("name","generation","attempt_id","owner_run_id","disk_id")}
    expected["completion_sha256"]=sha(e["purge-completion"])
    require(d["completion"]==expected,"CID release exact completion")
    attempts=[]
    for n in (1,2):
        intent=doc(e[f"launch-intent-{n}"])
        attempts.append({"attempt":intent["binding"]["attempt"],"cid":intent["cid"],"intent_sha256":sha(e[f"launch-intent-{n}"])})
    require(d["attempts"]==attempts and attempts[0]["cid"]!=attempts[1]["cid"],"retained CID attempts released exactly")

def replay(e,ident):
    completion=doc(e["purge-completion"]); reply=doc(e["purge-replay"])
    require(reply.pop("completion_sha256",None)==sha(e["purge-completion"]) and reply==completion,"typed Purge replay")
    before,after=doc(e["replay-before"]),doc(e["replay-after"])
    commits=[doc(e[f"commit-{n}"])["binding"] for n in (1,2)]
    g=commits[1]["generation"]; prefix=f"smoke.{g}.firecracker-purge/"
    absent=["micro/smoke","micro-meta/smoke",f"micro/workspace-smoke-{g}.ext4"]+[f"micro/firecracker/{sha(b['attempt'].encode())[:16]}" for b in commits]
    require(before==after and before["registry_sha256"]==sha(e["destroyed-registry"]) and before["image_digest"]==ident and before["absent"]==absent and type(before["locks"]) is dict and bool(before["locks"]),"Purge replay altered authoritative state")
    expected={prefix+"completion.json":e["purge-completion"],prefix+"plan.json":e["purge-plan"],f"smoke.{g}.firecracker-cid-release.json":e["cid-release"]}
    for n,b in enumerate(commits,1):
        expected[f"smoke.{b['attempt']}.firecracker-commit.json"]=e[f"commit-{n}"]
        expected[f"smoke.{b['attempt']}.firecracker-qualified-terminal.json"]=e[f"terminal-{n}"]
    for n,entry in enumerate(json.loads(e["purge-ledger"]),1):
        expected[prefix+f"ledger/{n:05}.json"]=base64.b64decode(entry,validate=True)
    for name,raw in expected.items():
        fields=before["locks"][name]; require(type(fields) is list and len(fields)==4 and fields[3]==sha(raw),"snapshot not bound to exact retirement proof")
    require(b"would delete" not in e["destroy-repeat-preview"].lower(),"app repeat preview admitted another purge")

def refused_log(raw,b,owner,attempt):
    d=doc(raw); match(d,{"exit_code":2,"owner":owner,"attempt":attempt,"stdout_b64":""},"negative guest binding")
    require(base64.b64decode(d["stderr_b64"],validate=True)==b"bound guest logs unavailable or unconfirmed\n","negative diagnostic")
    m=status(base64.b64decode(d["status_b64"],validate=True),"ready","running","verified")
    require(m["attempt_id"]==b["attempt"] and hx(d["registry_sha256"],64),"negative changed current run")

def status(raw,phase,runtime,binding):
    d=doc(raw)
    match(d,{"schema":"veltile.dev/status/v1","steady":True},"status schema/steady")
    [m]=d["machines"]
    match(m,{"machine_id":"smoke","phase":phase,"runtime":runtime,"binding":binding,"diagnostics":[]},"status binding")
    require(m["profile"].startswith("linux/arm64 micro/micro"),"Linux provider profile")
    require(hx(m["generation"],32) and hx(m["attempt_id"],32),"status ids")
    return m

def commit_id(raw,ready):
    c=doc(raw); match(c,{"schema":"veltile.dev/firecracker-launch-commit/v1"},"commit schema")
    b=c["binding"]
    match(b,{"name":"smoke","generation":ready["generation"],"attempt":ready["attempt_id"]},"commit binding")
    require(hx(b["disk"],32) and b["owner"].startswith("p") and hx(b["owner"][1:],64),"owner/disk")
    require(hx(b["spec_sha256"],64) and b["image_digest"].startswith("sha256:") and hx(b["image_digest"][7:],64),"pinned spec/image")
    require(type(c["cid"]) is int and c["cid"]>2,"guest CID")
    p=c["provider"]
    require(set(p)=={"pid","birth","pidfs_device","pidfs_inode"} and all(type(v) is int and v>0 for v in p.values()),"PIDFS provider")
    return c

def stop_proof(e,n):
    ready=status(e[f"ready-{n}"],"ready","running","verified")
    stopped=status(e[f"stopped-{n}"],"stopped","stopped","missing")
    match(stopped,{k:ready[k] for k in ("generation","attempt_id")},"same attempt stopped")
    commit=commit_id(e[f"commit-{n}"],ready); b=commit["binding"]
    common={k:b[k] for k in ("name","owner","generation","attempt","disk")}
    common.update(provider=commit["provider"],launch_commit_sha256=sha(e[f"commit-{n}"]))
    intent=doc(e[f"intent-{n}"]); v2=doc(e[f"v2-{n}"]); terminal=doc(e[f"terminal-{n}"]); wait=doc(e[f"wait-{n}"])
    match(intent,{"schema":"veltile.dev/firecracker-stop-intent/v2","flush":"requested","guest_budget_ms":8000,**common},"durable Stop intent")
    rid=intent["request_id"]
    require(type(rid) is list and len(rid)==16 and all(type(i) is int and 0<=i<=255 for i in rid) and any(rid),"stop request ID")
    # The commit's boot field binds Linux host boot. The guest Q1 nonce is
    # separately stored in the immutable launch intent; see approval schema.
    nonce=bytes.fromhex(e[f"boot-nonce-{n}"].decode())
    require(len(nonce)==16 and any(nonce),"guest boot nonce")
    ack=b"Q\x01"+bytes.fromhex(b["attempt"])+nonce+bytes(rid)
    stop_common={**common,"flush":"confirmed","request_id":rid,"guest_budget_ms":8000,
                 "stop_intent_sha256":sha(e[f"intent-{n}"]),"guest_ack_sha256":sha(ack)}
    match(v2,{"schema":"veltile.dev/firecracker-terminal/v2","evidence":"guest-quiesce-sync-ack-plus-held-pidfd-exit",**stop_common},"exact guest ACK / v2 diagnostic")
    match(wait,{"schema":"veltile.dev/firecracker-child-wait/v1","boot":commit["boot"],
                "wait":{"kind":"exited","status":0},**common},"real parent wait exited zero")
    match(terminal,{"schema":"veltile.dev/firecracker-terminal/v3",**stop_common,
                    "child_wait_sha256":sha(e[f"wait-{n}"]),
                    "evidence":"guest-quiesce-sync-ack-plus-child-wait-cld-exited-zero"},"qualified V3 terminal")
    return b

def launch_nonce(e,n):
    c=doc(e[f"commit-{n}"]); i=doc(e[f"launch-intent-{n}"])
    require(c["intent_sha256"]==sha(e[f"launch-intent-{n}"]),"immutable launch intent hash")
    match(i,{"schema":"veltile.dev/firecracker-launch-intent/v1","binding":c["binding"],"boot":c["boot"],"cid":c["cid"]},"intent binding")
    nonce=i["shutdown_nonce"]
    if type(nonce) is list:
        require(len(nonce)==16 and all(type(x) is int and 0<=x<=255 for x in nonce),"nonce shape")
        nonce=bytes(nonce).hex()
    require(hx(nonce,32) and e[f"boot-nonce-{n}"]==nonce.encode(),"intent-born guest nonce")

def resume_predecessor(e):
    # Engine verifies V2 diagnostic bytes plus the independently qualified
    # V3 child-wait terminal, and uses only the latter as resume authority.
    # Never use the diagnostic V2 record's hash to admit a new attempt.
    a=stop_proof(e,1)
    for n in (1,2): launch_nonce(e,n)
    first=doc(e["commit-1"]);second=commit_id(e["commit-2"],status(e["ready-2"],"ready","running","verified"))
    b=second["binding"]
    require(a["attempt"]!=b["attempt"] and all(a[k]==b[k] for k in ("name","owner","generation","disk","image_digest")),"Resume retained binding")
    require(first["backing"]==second["backing"] and first["boot"]==second["boot"],"Resume backing/boot changed")
    i1=doc(e["launch-intent-1"]);i2=doc(e["launch-intent-2"])
    require(i1["previous"] is None and i1["ordinal"]==0 and i2["ordinal"]==1,"launch history ordinal")
    expected={"attempt":a["attempt"],"commit_sha256":sha(e["commit-1"]),"terminal_sha256":sha(e["terminal-1"]),"backing":first["backing"]}
    require(i2["previous"]==expected,"exact Resume qualified V3 predecessor")

def purge(e,b,terminal):
    completion=doc(e["purge-completion"])
    match(completion,{"schema":"veltile.dev/firecracker-purge-completion/v2","name":b["name"],
        "generation":b["generation"],"attempt_id":b["attempt"],"owner_run_id":b["owner"],"disk_id":b["disk"],
        "terminal_sha256":sha(terminal),"plan_sha256":sha(e["purge-plan"]),
        "ledger_tip_sha256":sha(e["purge-ledger-tip"])},"exact persisted Purge completion")
    plan=doc(e["purge-plan"]); roots=plan["roots"]
    require([r["origin"] for r in roots]==["jail","jail","slot","workspace"],"retirement must include two exact retained jails")
    commits=[doc(e[f"commit-{k}"]) for k in (1,2)]
    shape=lambda obj:{k:obj[k] for k in ("device","inode","mount")}
    require([shape(r["nodes"][-1]["properties"]["identity"]) for r in roots[:2]]
            ==[commit["jail"] for commit in commits],"exact two committed jail identities")
    require(shape(roots[-1]["nodes"][-1]["properties"]["identity"])==commits[1]["backing"]==commits[0]["backing"],"exact shared workspace backing")
    expected=[]
    for root in roots:
        node=root["nodes"][-1]
        require(node["relative"]==[],"retirement root order")
        obj=node["properties"]["identity"]
        expected.extend(((obj,"stage_intent"),(obj,"stage_done")))
    for root in roots:
        for node in root["nodes"]:
            obj=node["properties"]["identity"]
            expected.extend(((obj,"delete_intent"),(obj,"delete_done")))
    records=json.loads(e["purge-ledger"])
    require(len(records)==len(expected) and len(records)<=20000,"entire ledger required")
    tip="0"*64
    for k,(encoded,(identity,phase)) in enumerate(zip(records,expected),1):
        leaf=base64.b64decode(encoded,validate=True)
        match(doc(leaf),{"plan_sha256":sha(e["purge-plan"]),"sequence":k,
                         "previous_sha256":tip,"object":identity,"phase":phase},"ledger chain")
        tip=sha(leaf)
    require(tip==completion["ledger_tip_sha256"] and leaf==e["purge-ledger-tip"],"ledger tip")
    match(doc(e["destroyed-registry"]),{"owner":b["owner"],"machines":{}},"registry not retired")

def linux_dev_t(value):
    require(type(value) is int and 0<=value<1<<64,"Linux dev_t bound")
    # Linux gnu_dev_major/minor encoding, independent of host OS packing.
    return (((value & 0x00000000000fff00)>>8)|((value & 0xfffff00000000000)>>32),
            (value & 0xff)|((value & 0x00000ffffff00000)>>12))

def storage_evidence(raw,nonce):
    storage=doc(raw)
    match(storage,{"schema":"veltile.dev/exec/v2","machine_id":"smoke","exit":{"code":0,"signal":None}},"storage evidence identity")
    require(storage["stdout"]["encoding"]=="utf-8" and storage["stderr"]["encoding"]=="utf-8","storage output encoding")
    lines=storage["stdout"]["data"].splitlines()
    require(len(lines)>=10 and lines[:2]==[f"STORAGE {nonce}","MOUNTINFO"] and lines[-1]=="ROOT_WRITE_REFUSED","storage frame")
    require(lines.count("BLOCKS")==lines.count("DEVICE_IDS")==1,"storage marker uniqueness")
    blocks=lines.index("BLOCKS"); devices=lines.index("DEVICE_IDS")
    require(devices==blocks+3 and len(lines)==devices+4,"storage field bounds")
    rawdev=lines[blocks+1:devices]; ids=lines[devices+1:-1]
    require(all(re.fullmatch(r"[0-9a-fA-F]+:[0-9a-fA-F]+",x) for x in rawdev) and all(x.isdecimal() for x in ids),"device identity format")
    devs=[tuple(int(k,16) for k in x.split(":")) for x in rawdev]
    require(devs[0]!=devs[1] and [linux_dev_t(int(x)) for x in ids]==devs,"mounted filesystems distinct and same block identities")
    matching={}
    for line in lines[2:blocks]:
        left, sep, right=line.partition(" - "); fields=left.split(); fs=right.split()
        require(sep and len(fields)>=6 and len(fs)>=3,"mountinfo record")
        target=fields[4]
        if target in ("/","/workspace"):
            require(target not in matching,"duplicate mountpoint")
            matching[target]=(fields,fs)
    require(set(matching)=={"/","/workspace"},"exact root and workspace mounts")
    for idx,(target,access) in enumerate((("/","ro"),("/workspace","rw"))):
        fields,fs=matching[target]
        require(fields[2]==f"{devs[idx][0]}:{devs[idx][1]}" and fields[3]=="/" and access in fields[5].split(",")
                and fs[0]=="ext4","mountinfo root/workspace ext4 access and identity")
    err=storage["stderr"]["data"].splitlines()
    require(len(err)==1 and f"/veltile-kvm-{nonce}" in err[0] and "Read-only file system" in err[0],"actual read-only filesystem refusal")
