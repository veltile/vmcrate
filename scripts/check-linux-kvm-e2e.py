#!/usr/bin/env python3
"""Manual one-machine Firecracker qualification on a dedicated Linux KVM host.

No automatic VM launch, host setup, privilege escalation, network changes,
retry, force stop, or cleanup. Verify-only is the default. The reviewed plan
and its independent SHA-256 bind the exact source, executable and image inputs.
"""
import argparse
import base64
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import stat
import struct
import subprocess
import sys
import zipfile

# Root execution is reserved for deliberately administrator-owned inputs.
# Never invoke Git or import a sibling helper from a contributor-writable tree.
def admin_path(path):
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("administrator path must be canonical")
    for node in (path, *path.parents):
        st = node.lstat()
        if st.st_uid != 0 or st.st_mode & 0o022 or not (stat.S_ISDIR(st.st_mode) or
                                                       (node == path and stat.S_ISREG(st.st_mode))):
            raise ValueError(f"administrator-controlled path required: {node}")


sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if os.geteuid() == 0:
    admin_path(Path(__file__).absolute())
    admin_path(HERE / "linux-kvm-proof.py")
spec = importlib.util.spec_from_file_location("linux_kvm_proof", HERE / "linux-kvm-proof.py")
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)
require = proof.require
MAX = 1024 * 1024
MIB = 1024 * 1024
INPUTS = {"vmcrate", "vmicro", "firecracker", "jailer", "mkfs.ext4",
          "official.zip", "official-metadata.json", "official-job.log", "BUILD-MANIFEST.json"}
EXECUTABLES = {"vmcrate", "vmicro", "firecracker", "jailer", "mkfs.ext4"}
ARCHES = {"arm64": ("aarch64", 183), "x86_64": ("x86_64", 62)}
STORAGE = r"""printf 'STORAGE %s\n' "$1"
printf 'MOUNTINFO\n'
/bin/cat /proc/self/mountinfo
printf 'BLOCKS\n'
/bin/stat -c '%t:%T' /dev/vda /dev/vdb
printf 'DEVICE_IDS\n'
/bin/stat -c '%d' / /workspace
if (set -C; printf '%s' "$1" > "/veltile-kvm-$1"); then exit 92; fi
printf 'ROOT_WRITE_REFUSED\n'"""
WRITE = r"""set -C
file="/workspace/veltile-kvm-$1"
printf '%s\n' "$1" > "$file"
/bin/sync -f "$file"
printf 'WRITE '
/bin/cat "$file" """
READ = r"""file="/workspace/veltile-kvm-$1"
printf 'READ '
/bin/cat "$file" """
EXIT = r"""printf 'OUT %s\n\000\377' "$1"
printf 'ERR %s\n' "$1" >&2
exit 37"""


class NotRun(RuntimeError):
    pass


def held_bytes(path, bound=MAX):
    """Bounded ordinary file, no symlink or shared file adoption."""
    with held_file(path) as stream:
        before = os.fstat(stream.fileno())
        require(before.st_size <= bound, "input exceeds bound")
        value = stream.read(bound + 1)
        require(len(value) == before.st_size <= bound, "input size changed")
        require(identity(before) == identity(os.fstat(stream.fileno())), "input changed")
        return value


def held_file(path):
    named = path.lstat()
    require(stat.S_ISREG(named.st_mode) and named.st_nlink == 1, f"not a private regular file: {path.name}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    stream = os.fdopen(fd, "rb")
    if identity(named) != identity(os.fstat(fd)):
        stream.close()
        raise ValueError("input replaced")
    return stream


def identity(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def digest(path):
    with held_file(path) as stream:
        before = os.fstat(stream.fileno())
        h = hashlib.sha256()
        while block := stream.read(MAX):
            h.update(block)
        require(identity(before) == identity(os.fstat(stream.fileno())) == identity(path.lstat()),
                "input changed during hash")
    return h.hexdigest()


def trusted_checkout(path):
    admin_path(path)
    count=0
    for parent,dirs,files in os.walk(path,followlinks=False):
        for name in (*dirs,*files):
            count+=1
            require(count<=100000,"administrator checkout inventory bound")
            node=Path(parent)/name;st=node.lstat()
            require(st.st_uid==0 and st.st_mode&0o022==0 and
                    (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)),
                    "administrator-controlled ordinary checkout entries required")


def source(path, pin):
    """The external review pins real clean local Git checkout HEAD and tree."""
    require(path.resolve(strict=True)==path and path.is_dir(),"source path must be canonical")
    require(set(pin)=={"commit","tree"} and all(proof.hx(x,40) for x in pin.values()),"source pin")
    git_dir=path/".git";config=git_dir/"config"
    require(git_dir.is_dir() and not git_dir.is_symlink(),"standalone checkout required")
    require(not any(os.path.lexists(git_dir/leaf) for leaf in ("config.worktree","objects/info/alternates","info/grafts")),
            "external Git checkout configuration refused")
    if os.geteuid()==0:
        trusted_checkout(path)
        admin_path(Path("/usr/bin/git"))
    # Read only the ordinary local configuration, without following includes.
    # Reject executable filters, fsmonitor, config includes, foreign worktree
    # and all unreviewed keys before invoking any Git worktree operation.
    held_bytes(config)
    env={"PATH":"/usr/bin:/bin","HOME":"/nonexistent","LC_ALL":"C","GIT_CONFIG_NOSYSTEM":"1",
         "GIT_CONFIG_GLOBAL":"/dev/null","GIT_NO_REPLACE_OBJECTS":"1","GIT_OPTIONAL_LOCKS":"0",
         "GIT_TERMINAL_PROMPT":"0"}
    git=["/usr/bin/git","-c",f"safe.directory={path}","-c","core.fsmonitor=false",
         "-c","core.hooksPath=/dev/null","-c","core.untrackedCache=false"]
    raw=subprocess.check_output([*git,"config","--file",str(config),"--no-includes","--null","--list"],
                                cwd="/",env=env,timeout=15)
    allowed={"core.repositoryformatversion","core.filemode","core.bare","core.logallrefupdates",
             "core.ignorecase","core.precomposeunicode"}
    for row in raw.split(b"\0"):
        if not row: continue
        key,sep,value=row.partition(b"\n");key=key.decode("ascii").lower()
        require(sep and (key in allowed or re.fullmatch(r"remote\.[a-z0-9_./-]+\.(url|fetch)",key) or
                         re.fullmatch(r"branch\.[a-z0-9_./-]+\.(remote|merge)",key)),
                "unreviewed local Git configuration")
        if key=="core.bare": require(value==b"false","bare checkout refused")
        if key=="core.repositoryformatversion": require(value==b"0","unsupported Git repository layout")
    def run(*args):
        return subprocess.check_output([*git,"-C",str(path),*args],env=env,timeout=15,text=True).strip()
    require(run("rev-parse","HEAD")==pin["commit"] and run("rev-parse","HEAD^{tree}")==pin["tree"],
            "wrong source commit/tree")
    require(not run("status","--porcelain","--untracked-files=all","--ignored=matching"),
            "source checkout is not clean")


def check_review(data, expected, review_path):
    require(proof.hx(expected, 64) and proof.sha(data) == expected, "external review hash")
    plan = proof.doc(data)
    require(set(plan) == {"schema", "arch", "scope", "nonce", "approval_scope", "sources", "inputs", "scripts", "official_image"},
            "review field inventory")
    proof.match(plan, {"schema": "veltile.dev/linux-kvm-qualification/v2"}, "review schema")
    require(plan["arch"] in ARCHES and proof.hx(plan["nonce"], 32), "architecture or nonce")
    scope=Path(plan["approval_scope"])
    require(scope.is_absolute() and review_path.resolve(strict=True)==review_path and
            scope==review_path.parent and scope.resolve(strict=True)==scope, "exact reviewed approval directory")
    if os.geteuid()==0: admin_path(review_path)
    require(plan["scope"] in ("dedicated-disposable-linux-kvm-host", "dedicated-disposable-hosted-kvm-guest"),
            "explicit dedicated test scope")
    require(set(plan["sources"]) == {"vmcrate", "vmicro"}, "source inventory")
    for pin in plan["sources"].values():
        require(set(pin) == {"commit", "tree"} and all(proof.hx(x, 40) for x in pin.values()), "source pin")
    require(set(plan["inputs"]) == INPUTS and all(proof.hx(h, 64) for h in plan["inputs"].values()),
            "input inventory/pins")
    require(set(plan["scripts"]) == {Path(__file__).name, "linux-kvm-proof.py"}, "script inventory")
    for name, pin in plan["scripts"].items():
        require(proof.hx(pin, 64) and digest(HERE / name) == pin, "reviewed script changed")
    image = plan["official_image"]
    require(set(image) == {"artifact_id", "run_id", "job_id", "head_sha", "archive_size",
                           "rootfs_size", "rootfs_sha256", "kernel_sha256", "manifest_sha256",
                           "vmagent_sha256", "image_digest"}, "official image fields")
    require(all(type(image[k]) is int and image[k] > 0 for k in ("artifact_id", "run_id", "job_id", "archive_size"))
            and image["archive_size"] < 128*MIB and image["rootfs_size"] == 512*MIB, "official image bounds")
    require(image["head_sha"] == plan["sources"]["vmicro"]["commit"] and
            all(proof.hx(image[k], 64) for k in ("rootfs_sha256", "kernel_sha256", "manifest_sha256", "vmagent_sha256"))
            and image["image_digest"].startswith("sha256:") and proof.hx(image["image_digest"][7:], 64),
            "official source/digest binding")
    return plan


def verify_inputs(root, plan, app, engine, trusted=False):
    source(app, plan["sources"]["vmcrate"])
    source(engine, plan["sources"]["vmicro"])
    require(root.resolve(strict=True) == root and root.is_dir(), "input directory must be canonical")
    require({p.name for p in root.iterdir()} == INPUTS, "input inventory differs")
    if trusted:
        admin_path(root)
        st = root.lstat()
        require(st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o700,
                "runtime inputs must be administrator-owned private directory")
    for name, pin in plan["inputs"].items():
        p = root / name
        require(digest(p) == pin, f"input pin {name}")
        if trusted:
            st = p.lstat()
            require(st.st_uid == 0 and st.st_mode & 0o022 == 0, "runtime input owner/mode")
        if name in EXECUTABLES:
            require(os.access(p, os.X_OK), f"non-executable input {name}")
            with held_file(p) as f:
                header = f.read(64)
            require(header[:6] == b"\x7fELF\x02\x01" and
                    int.from_bytes(header[18:20], "little") == ARCHES[plan["arch"]][1],
                    f"wrong native executable architecture: {name}")
    verify_build(root,plan)
    verify_official(root, plan, engine)


def verify_build(root,plan):
    """Bind binary pins to the independently reviewed actual RC build manifest."""
    manifest=proof.doc(held_bytes(root/"BUILD-MANIFEST.json"))
    proof.match(manifest,{"schema_version":1,"kind":"veltile-rc","host_os":"Linux",
         "host_arch":ARCHES[plan["arch"]][0]},"exact native build manifest")
    require(manifest["host_target"] in (ARCHES[plan["arch"]][0]+"-unknown-linux-gnu",
                                       ARCHES[plan["arch"]][0]+"-unknown-linux-musl"),"native build target")
    require(manifest["rustc_version_verbose"].startswith("rustc 1.100.1 ") and
            manifest["cargo_version"].startswith("cargo 1.100.1 "),"pinned build toolchain")
    for name in ("vmcrate","vmicro"):
        proof.match(manifest,{name+"_sha":plan["sources"][name]["commit"],
                            name+"_tree":plan["sources"][name]["tree"]},"exact binary source provenance")
        require(manifest["outputs"][name]["sha256"]==plan["inputs"][name],"actual build output pin")
    require(sum("cargo build --release --locked" in line for line in manifest["commands"])==2,
            "both recorded builds must use locked dependencies")


def verify_official(root, plan, engine):
    image = plan["official_image"]
    meta = json.loads(held_bytes(root/"official-metadata.json"), object_pairs_hook=proof.unique)
    [run] = meta["run"]["workflow_runs"]
    proof.match(run, {"id": image["run_id"], "workflow_id": 451468169, "name": "guest-image",
                      "status": "completed", "conclusion": "success"}, "official workflow")
    [job] = meta["jobs"]["jobs"]
    proof.match(job, {"id": image["job_id"], "run_id": image["run_id"], "status": "completed",
                      "conclusion": "success"}, "official job")
    names = {s["name"]:s for s in job["steps"]}
    require(len(names)==len(job["steps"]),"ambiguous official job steps")
    for name in ("Require exact reviewed workflow source", "Verify checkout and install pinned Rust toolchain",
                 "Test", "Test rootfs mountpoint packaging", "Test rootfs guest-tool packaging",
                 "Build static vmagent (both arches)", "Test reviewed kernel input verification",
                 "Download and verify exact reviewed kernel artifacts", "Build guest images",
                 "Run actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f"):
        proof.match(names[name], {"status": "completed", "conclusion": "success"}, "official step "+name)
    [artifact] = [a for a in meta["artifacts"]["artifacts"] if a["id"] == image["artifact_id"]]
    require(artifact["name"] in ("micro-guest-images-qualification", "micro-guest-images-protected-candidate"),
            "official artifact type")
    proof.match(artifact, {"size_in_bytes": image["archive_size"], "digest": "sha256:"+plan["inputs"]["official.zip"],
                            "expired": False}, "official archive identity")
    proof.match(artifact["workflow_run"], {"id": image["run_id"], "repository_id":1494298072,
                "head_repository_id":1494298072, "head_sha":image["head_sha"]}, "official repository/head")
    log = held_bytes(root/"official-job.log").decode()
    require(f'EXPECTED_SHA: {image["head_sha"]}' in log and
            f'EXPECTED_TREE: {plan["sources"]["vmicro"]["tree"]}' in log and
            f'SHA256 digest of uploaded artifact zip is {plan["inputs"]["official.zip"]}' in log and
            f'Artifact ID {image["artifact_id"]}' in log, "actual hosted exact source/upload log")
    triplet = ARCHES[plan["arch"]][0] + "-unknown-linux-musl"
    require(re.findall(r"([a-f0-9]{64})  target/"+re.escape(triplet)+r"/release/vmagent\b", log)
            == [image["vmagent_sha256"]], "actual static guest agent build pin")
    pins = proof.doc(held_bytes(engine/"guest/micro/kernel-inputs.json"))["artifacts"]
    require(pins[plan["arch"]]["image_sha256"] == image["kernel_sha256"], "reviewed kernel source pin")
    require((root/"official.zip").stat().st_size == image["archive_size"], "official archive size")
    with held_file(root/"official.zip") as stream, zipfile.ZipFile(stream) as archive:
        infos = archive.infolist()
        expected = {f"out-{a}/{n}" for a in ARCHES for n in ("manifest", "vmlinux", "rootfs.ext4")}
        require(len(infos)==6 and set(archive.namelist())==expected, "official member inventory")
        for info in infos:
            require(info.filename==info.orig_filename and info.create_system==3 and
                    stat.S_ISREG(info.external_attr >> 16) and not info.flag_bits & 1, "official member type")
            arch,name=info.filename.split("/")
            size={"rootfs.ext4":512*MIB,"vmlinux":pins[arch.removeprefix("out-")]["image_size"]}.get(name)
            require(info.file_size==size if size is not None else 0<info.file_size<=8192, "official member bound")
        raw=archive.read(f"out-{plan['arch']}/manifest")
        require(proof.sha(raw)==image["manifest_sha256"], "official manifest pin")
        pairs=[line.split("=",1) for line in raw.decode("ascii").splitlines()]
        require(len(pairs)==6 and all(len(p)==2 for p in pairs), "manifest shape")
        fields=proof.unique(pairs); prefix=f"/home/runner/work/vmicro/vmicro/out-{plan['arch']}/"
        require(fields=={"KERNEL":prefix+"vmlinux","ROOTFS":prefix+"rootfs.ext4",
                         "CMDLINE":"console=ttyS0 quiet ip=off init=/vmagent",
                         "SHA256_KERNEL":image["kernel_sha256"], "SHA256_ROOTFS":image["rootfs_sha256"],
                         "ARCH":plan["arch"]}, "official manifest binding")


def kvm_api():
    try:
        fd = os.open("/dev/kvm", os.O_RDWR|os.O_CLOEXEC|os.O_NOFOLLOW)
        try:
            if not stat.S_ISCHR(os.fstat(fd).st_mode) or fcntl.ioctl(fd, 0xAE00, 0) != 12:
                raise NotRun("KVM API 12 unavailable")
        finally:
            os.close(fd)
    except OSError as ex:
        raise NotRun(f"KVM device unavailable or inaccessible: errno {ex.errno}") from ex


def host_gate(plan):
    if platform.system() != "Linux" or platform.machine() != ARCHES[plan["arch"]][0]:
        raise NotRun("native host architecture does not match review")
    if plan["arch"] == "x86_64":
        raise NotRun("current vmcrate x86-64 Linux microvm profile is unsupported")
    if os.getuid()!=0 or os.geteuid()!=0:
        raise NotRun("existing root Firecracker/jailer profile required; no privilege escalation")
    kvm_api()
    if os.path.lexists("/etc/veltile-compute/0.json"):
        raise NotRun("existing host-authority enrollment; use a dedicated disposable host")


def providers():
    results=[]
    for p in Path("/proc").iterdir():
        if not p.name.isdecimal(): continue
        try: name=(p/"comm").read_text().strip()
        except FileNotFoundError: continue
        if name in ("firecracker","jailer"): results.append(int(p.name))
    return sorted(results)


def cgroup_headroom(root,group):
    """Observe every visible v2 ancestor; do not infer hidden host limits."""
    memory,quota=[],[]
    for directory in (group,*group.parents):
        if not directory.is_relative_to(root): break
        max_file=directory/"memory.max"; current_file=directory/"memory.current"
        if max_file.exists():
            maximum=max_file.read_text().strip(); current=int(current_file.read_text())
            require(current>=0,"invalid cgroup memory usage")
            if maximum!="max": memory.append(max(0,int(maximum)-current))
        else:
            # The top of a complete visible hierarchy may lack limit files.
            # Any missing child/ancestor controller remains an unknown scope.
            require(directory==root,"missing cgroup memory limit")
        cpu_file=directory/"cpu.max"
        if cpu_file.exists():
            maximum,period=cpu_file.read_text().split(); period=int(period)
            require(period>0,"invalid cgroup CPU period")
            if maximum!="max": quota.append(int(maximum)/period)
        else:
            require(directory==root,"missing cgroup CPU limit")
        if directory==root: break
    return memory,quota


def resources(work):
    fs=os.statvfs(work); free=fs.f_bavail*fs.f_frsize
    memory=[int(x.split()[1])*1024 for x in Path("/proc/meminfo").read_text().splitlines()
            if x.startswith("MemAvailable:")]
    require(len(memory)==1,"host memory evidence unavailable")
    # The kernel may expose no limit files at the visible cgroup root. Validate
    # the unified actual mount before treating that root as locally unlimited;
    # this is not a bare-metal or hidden host-headroom claim.
    root=Path("/sys/fs/cgroup")
    mounts=[]
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        left,sep,right=line.partition(" - "); fields=left.split(); fsinfo=right.split()
        if sep and len(fields)>=6 and fields[4]==str(root):
            mounts.append((fields[3],fsinfo[0]))
    require(mounts==[("/","cgroup2")],"complete visible cgroup v2 mount unavailable")
    groups=[x.split(":",2)[2] for x in Path("/proc/self/cgroup").read_text().splitlines() if x.startswith("0::")]
    require(len(groups)==1 and groups[0].startswith("/") and ".." not in Path(groups[0]).parts,
            "cgroup v2 resource scope unavailable")
    group=root/groups[0].lstrip("/")
    limits,quotas=cgroup_headroom(root,group)
    available=min([memory[0],*limits]); cpus=len(os.sched_getaffinity(0)); effective_cpu=min([cpus,*quotas])
    require(free>=1536*MIB and available>=2048*MIB and effective_cpu>=2,"insufficient local disk/RAM/CPU")
    return {"ext4_free_bytes":free,"mem_available_bytes":memory[0],"effective_memory_available_bytes":available,
            "affinity_cpus":cpus,"effective_cpu_capacity":effective_cpu,"scope":"visible cgroup hierarchy"}


def work_gate(work):
    require(work.resolve(strict=True)==work and len(os.fsencode(work))<=32, "short canonical private work directory required")
    st=work.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o700 and
            not list(work.iterdir()), "work must be fresh administrator-owned mode0700")
    kind=subprocess.check_output(["stat","-f","-c","%t",str(work)],timeout=5,text=True).strip()
    require(kind=="ef53", "actual ext-family filesystem required")
    require(not any(k in ("system.posix_acl_access","system.posix_acl_default") for k in os.listxattr(work)),
            "private work directory has unexpected ACL")
    require(not providers(), "another provider process on purported dedicated host")
    try: return resources(work)
    except (ValueError,OSError) as ex: raise NotRun(f"resource preflight unavailable: {ex}") from ex


def image_digest(directory):
    h=hashlib.sha256(b"vmicro-image-v1")
    for name in ("vmlinux","rootfs.ext4"):
        with held_file(directory/name) as stream:
            before=os.fstat(stream.fileno()); h.update(struct.pack("<Q",before.st_size))
            while block:=stream.read(MAX): h.update(block)
            require(identity(before)==identity(os.fstat(stream.fileno())), "image changed")
    return "sha256:"+h.hexdigest()


def stage_image(root, work, plan):
    directory=work/"image"; directory.mkdir(mode=0o700)
    image=plan["official_image"]
    with held_file(root/"official.zip") as source, zipfile.ZipFile(source) as archive:
        for name,key in (("vmlinux","kernel_sha256"),("rootfs.ext4","rootfs_sha256")):
            info=archive.getinfo(f"out-{plan['arch']}/{name}"); h=hashlib.sha256(); count=0
            path=directory/name
            with archive.open(info) as inp,path.open("xb") as out:
                while block:=inp.read(MAX):
                    count+=len(block); require(count<=info.file_size,"image member overflow")
                    h.update(block)
                    if block==bytes(len(block)): out.seek(len(block),1)
                    else: out.write(block)
                require(count==info.file_size and h.hexdigest()==image[key],"image member digest")
                out.truncate(count); out.flush(); os.fsync(out.fileno())
            path.chmod(0o444); require(digest(path)==image[key],"staged image readback")
    require(image_digest(directory)==image["image_digest"],"exact bundle digest")
    return directory


def approval_directory(plan):
    scope=Path(plan["approval_scope"])
    admin_path(scope)
    st=scope.lstat()
    require(stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode)==0o700,"approval directory must be private 0700")
    fd=os.open(scope,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    held=os.fstat(fd)
    if (held.st_dev,held.st_ino)!=(st.st_dev,st.st_ino):
        os.close(fd);raise ValueError("approval directory replaced")
    return fd


def consumption_name(plan,review):
    return f"consumed-{plan['nonce']}-{proof.sha(review)}.json"


def require_unused(plan,review):
    fd=approval_directory(plan)
    try:
        try: os.stat(consumption_name(plan,review),dir_fd=fd,follow_symlinks=False)
        except FileNotFoundError: return
        raise ValueError("review already consumed; fresh approval required")
    finally: os.close(fd)


def consume_plan(plan,review,work,boot):
    """Commit one attempt authorization before first possible provider effect."""
    scope=Path(plan["approval_scope"]);name=consumption_name(plan,review)
    fd=approval_directory(plan)
    try:
        root=os.fstat(fd);st=work.stat()
        record={"schema":"veltile.dev/linux-kvm-plan-consumed/v1","nonce":plan["nonce"],
                "review_sha256":proof.sha(review),"approval_scope":str(scope),"work":str(work),
                "work_device":st.st_dev,"work_inode":st.st_ino,"boot_id":boot}
        raw=json.dumps(record,sort_keys=True).encode()
        try:
            leaf=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
        except FileExistsError as exc:
            raise ValueError("review already consumed; fresh approval required") from exc
        with os.fdopen(leaf,"wb") as stream:
            stream.write(raw);stream.flush();os.fsync(stream.fileno())
        os.fsync(fd)
        current=scope.lstat()
        require((root.st_dev,root.st_ino)==(current.st_dev,current.st_ino) and
                current.st_uid==root.st_uid and stat.S_IMODE(current.st_mode)==0o700,
                "approval directory replaced after consumption")
        # Do not unlink the marker on any later failure, including HOLD.
        return raw
    finally: os.close(fd)


class Runner:
    def __init__(self, work, inputs, plan, review):
        self.work, self.inputs, self.plan, self.review = work, inputs, plan, review
        self.growth = False
        self.e = {}
        self.evidence = work/"evidence"; self.evidence.mkdir(mode=0o700)
        home=work/"home"; home.mkdir(mode=0o700)
        config=home/"config"; config.mkdir(mode=0o700)
        engine_config=work/"vmicro.toml"
        engine_config.write_text("fc_uid = 1000\nfc_gid = 1000\n")
        self.env={"HOME":str(home),"XDG_CONFIG_HOME":str(config),
                  "PATH":str(inputs)+":/usr/bin:/bin:/usr/sbin:/sbin","LANG":"C","LC_ALL":"C",
                  "VMCRATE_STATE_DIR":str(work/"s"),"VMCRATE_MICRO_BIN":str(inputs/"vmicro"),
                  "VMCRATE_MICRO_SHA256":"sha256:"+plan["inputs"]["vmicro"],
                  "VMICRO_CONFIG":str(engine_config),
                  "VMICRO_FC_BIN":str(inputs/"firecracker"),"VMICRO_FC_JAILER":str(inputs/"jailer"),
                  "VMICRO_FC_SHA256":plan["inputs"]["firecracker"],
                  "VMICRO_FC_JAILER_SHA256":plan["inputs"]["jailer"],
                  "VMICRO_FC_MKFS_SHA256":plan["inputs"]["mkfs.ext4"],"VMICRO_FC_VERSION":"1.19.0"}
        self.take("review",review)
        self.work_id=(work.stat().st_dev,work.stat().st_ino)
        self.boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        self.take("host-before",json.dumps({"kernel":platform.release(),"machine":platform.machine(),
             "boot_id":self.boot,"input_path":str(inputs),"execution_scope":plan["scope"],"physical_host":"unverified",
             "providers":providers(),"resources":resources(work)},sort_keys=True).encode())

    def take(self,label,data):
        require(re.fullmatch(r"[a-z0-9-]{1,64}",label) and label not in self.e and len(data)<=MAX,
                "duplicate or oversized evidence")
        with (self.evidence/(label+".raw")).open("xb") as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        self.e[label]=data
        return data

    def command(self,label,argv,expected=0,env=None,timeout=180):
        env=self.env if env is None else env
        out=self.evidence/(label+".stdout"); err=self.evidence/(label+".stderr")
        status="launch_error"; rc=None
        try:
            with out.open("xb") as stdout, err.open("xb") as stderr:
                child=subprocess.Popen(argv,cwd=self.work,env=env,stdin=subprocess.DEVNULL,
                                       stdout=stdout,stderr=stderr,start_new_session=True)
                status="uncertain"
                try: rc=child.wait(timeout=timeout)
                except subprocess.TimeoutExpired as ex:
                    # Never kill a possibly mutating command. Preserve the
                    # process and all authoritative state for the operator.
                    raise RuntimeError(f"{label}: timeout; process {child.pid} retained") from ex
                status="completed"
        finally:
            self.take("command-"+label,json.dumps({"argv":list(argv),"status":status,"exit_code":rc,
                                                    "expected_code":expected},sort_keys=True).encode())
        require(rc==expected, f"{label}: exit {rc}, expected {expected}; see raw streams")
        return held_bytes(out,65536), held_bytes(err,65536)

    def app(self,label,*args,code=0):
        out,_=self.command(label,[str(self.inputs/"vmcrate"),"project",*args],expected=code)
        return self.take(label,out)

    def engine(self,label,scope,*args,code=0):
        env=dict(self.env)
        env["VMICRO_STATE_DIR"]=str(scope/"micro" if scope is not None else self.work/"probe-state")
        return self.command(label,[str(self.inputs/"vmicro"),*args],expected=code,env=env)

    def caps(self,n):
        st=self.work.lstat()
        require((st.st_dev,st.st_ino)==self.work_id and stat.S_ISDIR(st.st_mode) and st.st_uid==0 and
                stat.S_IMODE(st.st_mode)==0o700,"work custody changed")
        kvm_api()
        for name in EXECUTABLES:
            require(digest(self.inputs/name)==self.plan["inputs"][name],"runtime executable changed")
        raw,err=self.engine(f"caps-{n}",None,"capabilities")
        require(not err,"capability stderr")
        self.take(f"caps-{n}",raw)
        caps=proof.doc(raw)
        if caps.get("managed_firecracker_lifecycle_v2") is not True:
            if not self.growth:
                raise NotRun("actual engine host capability refused; see exact capability JSON")
            raise RuntimeError("engine capability changed after growth")
        proof.capabilities(raw,self.plan)
        self.take(f"resource-{n}",json.dumps(resources(self.work),sort_keys=True).encode())

    def scope(self):
        owner="p"+hashlib.sha256(os.fsencode((self.work/"veltile.yaml").resolve())).hexdigest()
        scope=self.work/"s"/"p"/owner[:25]
        require(list((self.work/"s"/"p").iterdir())==[scope] and (scope/"project.json").is_file(),
                "exact one project registry")
        return owner,scope

    def committed(self,n,owner,scope):
        self.app(f"ready-{n}","status","-o","json")
        ready=proof.status(self.e[f"ready-{n}"],"ready","running","verified")
        a=ready["attempt_id"]; lock=scope/"micro"/"locks"
        for label,suffix in (("commit","firecracker-commit.json"),("launch-intent","firecracker-intent.json")):
            self.take(f"{label}-{n}",held_bytes(lock/f"smoke.{a}.{suffix}"))
        self.take(f"boot-nonce-{n}",proof.doc(self.e[f"launch-intent-{n}"])["shutdown_nonce"].encode())
        proof.launch_nonce(self.e,n)
        b=proof.commit_id(self.e[f"commit-{n}"],ready)["binding"]
        require(b["owner"]==owner and b["image_digest"]==self.plan["official_image"]["image_digest"],
                "wrong project/image")
        require((scope/"micro-meta"/"smoke"/"instance.conf").is_file() and
                not os.path.lexists(scope/"micro"/"smoke"/"instance.conf"),"mixed metadata")
        return b

    def stop(self,n,scope,b):
        lock=scope/"micro"/"locks"
        leaves={"intent":"firecracker-stop-intent.json","v2":"firecracker-terminal.json",
                "wait":"firecracker-child-wait.json","terminal":"firecracker-qualified-terminal.json"}
        paths={k:lock/f"smoke.{b['attempt']}.{suffix}" for k,suffix in leaves.items()}
        require(not any(os.path.lexists(p) for p in paths.values()),"prior terminal authority")
        self.app(f"stop-{n}","stop")
        self.app(f"stopped-{n}","status","-o","json")
        for label,path in paths.items(): self.take(f"{label}-{n}",held_bytes(path))
        proof.stop_proof(self.e,n)

    def guest(self,n,scope,b,nonce,first):
        self.app(f"storage-{n}","exec","smoke","-o","json","--","/bin/sh","-eu","-c",STORAGE,"veltile-kvm",nonce)
        proof.storage_evidence(self.e[f"storage-{n}"],nonce)
        if first is None:
            self.app("write","exec","smoke","-o","json","--","/bin/sh","-eu","-c",WRITE,"veltile-kvm",nonce)
        else:
            self.app("read","exec","smoke","-o","json","--","/bin/sh","-eu","-c",READ,"veltile-kvm",first)
        self.app(f"exit-{n}","exec","smoke","-o","json","--","/bin/sh","-eu","-c",EXIT,"veltile-kvm",nonce,code=37)
        self.app(f"stats-{n}","stats","smoke")
        raw,err=self.engine(f"agent-{n}",scope,"guest-logs","--name","smoke","--owner",b["owner"],
                            "--generation",b["generation"],"--attempt",b["attempt"])
        require(not err,"guest journal stderr")
        self.take(f"agent-{n}",raw); proof.agent_journal(raw,b)
        self.app(f"logs-{n}","logs","smoke"); proof.project_logs(self.e[f"logs-{n}"])
        verify_guest_cycle(self.e,n,nonce,self.plan["nonce"])

    def refuse_guest_log(self,n,scope,b,owner,attempt):
        registry=held_bytes(scope/"project.json")
        raw,err=self.engine(f"negative-{n}",scope,"guest-logs","--name","smoke","--owner",owner,
                            "--generation",b["generation"],"--attempt",attempt,code=2)
        require(not raw and err==b"bound guest logs unavailable or unconfirmed\n","exact negative guest refusal")
        require(held_bytes(scope/"project.json")==registry,"negative altered registry")
        current=self.app(f"negative-status-{n}","status","-o","json")
        record={"exit_code":2,"owner":owner,"attempt":attempt,"stdout_b64":base64.b64encode(raw).decode(),
                "stderr_b64":base64.b64encode(err).decode(),"status_b64":base64.b64encode(current).decode(),
                "registry_sha256":proof.sha(registry)}
        self.take(f"negative-{n}",json.dumps(record,sort_keys=True).encode())
        proof.refused_log(self.e[f"negative-{n}"],b,owner,attempt)

    def retired(self,scope,a,b,ident):
        micro=scope/"micro"; locks=micro/"locks"
        gone=[micro/"smoke",scope/"micro-meta"/"smoke",micro/f"workspace-smoke-{b['generation']}.ext4"]
        gone += [micro/"firecracker"/proof.sha(x["attempt"].encode())[:16] for x in (a,b)]
        require(not any(os.path.lexists(x) for x in gone),"retired runtime object remains")
        nodes={}
        for path in sorted(locks.rglob("*")):
            st=path.lstat(); key=str(path.relative_to(locks))
            require(len(nodes)<20000,"retirement snapshot bound")
            if stat.S_ISDIR(st.st_mode): nodes[key]=[st.st_dev,st.st_ino,stat.S_IMODE(st.st_mode),"directory"]
            else:
                require(stat.S_ISREG(st.st_mode) and st.st_nlink==1,"foreign retirement object")
                nodes[key]=[st.st_dev,st.st_ino,stat.S_IMODE(st.st_mode),digest(path)]
        require(image_digest(micro/"images"/"objects"/ident.removeprefix("sha256:"))==ident,"image cache changed")
        return {"absent":[str(x.relative_to(scope)) for x in gone],"locks":nodes,
                "registry_sha256":digest(scope/"project.json"),"image_digest":ident}

    def purge(self,scope,a,b):
        old=held_bytes(scope/"project.json")
        self.app("destroy-preview","destroy")
        require(b"would delete" in self.e["destroy-preview"] and held_bytes(scope/"project.json")==old,
                "destroy preview mutated registry")
        self.app("destroy-confirm","destroy","--confirm")
        root=scope/"micro"/"locks"/f"smoke.{b['generation']}.firecracker-purge"
        self.take("purge-completion",held_bytes(root/"completion.json"))
        self.take("purge-plan",held_bytes(root/"plan.json"))
        p=proof.doc(self.e["purge-plan"])
        count=2*(len(p["roots"])+sum(len(r["nodes"]) for r in p["roots"]))
        require(0<count<=20000,"purge ledger count")
        expected=[root/"ledger"/f"{i:05}.json" for i in range(1,count+1)]
        require(set((root/"ledger").iterdir())==set(expected),"exact purge ledger membership")
        ledger=[held_bytes(path) for path in expected]
        self.take("purge-ledger",json.dumps([base64.b64encode(data).decode() for data in ledger]).encode())
        self.take("purge-ledger-tip",ledger[-1])
        self.take("destroyed-registry",held_bytes(scope/"project.json"))
        proof.purge(self.e,b,self.e["terminal-2"])
        self.take("cid-release",held_bytes(scope/"micro"/"locks"/f"smoke.{b['generation']}.firecracker-cid-release.json"))
        proof.cid_release(self.e)
        ident=b["image_digest"]
        self.take("replay-before",json.dumps(self.retired(scope,a,b,ident),sort_keys=True).encode())
        raw,err=self.engine("purge-replay",scope,"purge","--name","smoke","--generation",b["generation"],
                            "--attempt",b["attempt"],"--owner",b["owner"],"--disk-id",b["disk"],"--flush-guest")
        require(not err,"purge replay stderr")
        self.take("purge-replay",raw)
        self.app("destroy-repeat-preview","destroy")
        self.take("replay-after",json.dumps(self.retired(scope,a,b,ident),sort_keys=True).encode())
        proof.replay(self.e,ident)

    def run(self):
        image=stage_image(self.inputs,self.work,self.plan); ident=self.plan["official_image"]["image_digest"]
        before={p.name:identity(p.stat()) for p in image.iterdir()}
        self.take("staged-image",json.dumps({"image_digest":image_digest(image),
            "kernel_sha256":digest(image/"vmlinux"),"rootfs_sha256":digest(image/"rootfs.ext4")},sort_keys=True).encode())
        (self.work/"veltile.yaml").write_text(f"""apiVersion: veltile.dev/v1alpha1
kind: Project
machines:
  - name: smoke
    mode: micro
    driver: micro
    image: ./image
    imageDigest: {ident}
    resources: {{cpu: 2, memory_mib: 512}}
    readiness: agent
    policy:
      network: {{mode: deny}}
      exec: {{mode: allow}}
""")
        self.app("validate","validate","veltile.yaml","-o","json")
        self.app("plan","plan","-o","json")
        proof.match(proof.doc(self.e["validate"]),{"schema":"veltile.dev/validate/v1","valid":True,"machines":1},"validate")
        verify_plan(self.e["plan"],"create")
        require(not os.path.lexists(self.work/"s"),"static plan created state")
        self.caps(1)
        require(not providers() and not os.path.lexists(self.work/"probe-state"),"unexpected provider/probe state")
        self.take("plan-consumed",consume_plan(self.plan,self.review,self.work,self.boot))
        self.growth=True
        self.app("apply-create","apply")
        owner,scope=self.scope(); a=self.committed(1,owner,scope)
        self.guest(1,scope,a,self.plan["nonce"],None)
        wrong_owner="p"+("1"*64 if a["owner"]!="p"+"1"*64 else "2"*64)
        self.refuse_guest_log(1,scope,a,wrong_owner,a["attempt"])
        self.stop(1,scope,a)
        verify_plan(self.app("plan-resume","plan","-o","json"),"start")
        self.caps(2)
        require(not providers(),"provider remained after first typed Stop")
        require(before=={p.name:identity(p.stat()) for p in image.iterdir()} and image_digest(image)==ident,
                "image changed before Resume")
        self.app("apply-resume","apply")
        b=self.committed(2,owner,scope); proof.resume_predecessor(self.e)
        self.guest(2,scope,b,self.e["boot-nonce-2"].decode(),self.plan["nonce"])
        self.refuse_guest_log(2,scope,b,b["owner"],a["attempt"])
        self.stop(2,scope,b)
        self.purge(scope,a,b)
        require(not providers(),"provider remains after Purge")
        require(self.boot==Path("/proc/sys/kernel/random/boot_id").read_text().strip(),"host boot changed")
        require(before=={p.name:identity(p.stat()) for p in image.iterdir()} and image_digest(image)==ident,
                "immutable image changed")
        self.take("final-image",json.dumps({"image_digest":image_digest(image),
             "kernel_sha256":digest(image/"vmlinux"),"rootfs_sha256":digest(image/"rootfs.ext4")},sort_keys=True).encode())
        self.take("host-after",json.dumps({"boot_id":self.boot,"providers":providers(),"physical_host":"unverified"},
                                        sort_keys=True).encode())
        verify_lifecycle(self.e,self.plan)
        return {"result":"PASS","scope":"actual Linux ARM64 KVM execution",
                "physical_host":"unverified","tui":"NOT_RUN","provider_guest_console":"NOT_QUALIFIED",
                "separate_boot_log":"NOT_QUALIFIED"}


def verify_plan(raw, action):
    p=proof.doc(raw); [m]=p["machines"]
    proof.match(p,{"schema":"veltile.dev/plan/v1","static":True},"static plan")
    proof.match(m,{"machine_id":"smoke","action":action},"plan action")


def verify_guest_cycle(e,n,nonce,first):
    proof.storage_evidence(e[f"storage-{n}"],nonce)
    for label,code,verb,key in ((("write" if n==1 else "read"),0,("WRITE" if n==1 else "READ"),first),
                                (f"exit-{n}",37,"OUT",nonce)):
        d=proof.doc(e[label])
        proof.match(d,{"schema":"veltile.dev/exec/v2","machine_id":"smoke","exit":{"code":code,"signal":None}},"typed guest exec")
        def stream(x):
            require(x["encoding"] in ("utf-8","base64"),"output encoding")
            return x["data"].encode() if x["encoding"]=="utf-8" else base64.b64decode(x["data"],validate=True)
        require(stream(d["stdout"])==f"{verb} {key}\n".encode()+(b"\0\xff" if code==37 else b""),
                "guest output mismatch")
        require(stream(d["stderr"])==(f"ERR {nonce}\n".encode() if code==37 else b""),"guest stderr mismatch")
    stats=proof.doc(e[f"stats-{n}"])
    proof.match(stats,{"schema":"veltile.dev/stats/v1","machine_id":"smoke"},"guest stats")
    guest=stats["guest"]
    require(guest["status"]=="ok" and guest["observation"]["status"]=="ok" and
            type(guest["age_ms"]) is int and 0<=guest["age_ms"]<=10000,"fresh guest metrics")
    sample=guest["observation"]["sample"]
    require(all(type(sample[k]) is int and sample[k]>0 for k in ("uptime_ms","mem_total_bytes")),"guest sample")


def verify_lifecycle(e,plan):
    a,b=(proof.stop_proof(e,n) for n in (1,2))
    require(a["disk"]==a["attempt"],"Create disk identity")
    proof.resume_predecessor(e); proof.purge(e,b,e["terminal-2"]); proof.cid_release(e); proof.replay(e,b["image_digest"])
    verify_plan(e["plan"],"create"); verify_plan(e["plan-resume"],"start")
    image=plan["official_image"]
    require(a["image_digest"]==b["image_digest"]==image["image_digest"],"official launch image")
    expected={k:image[k] for k in ("kernel_sha256","rootfs_sha256","image_digest")}
    require(proof.doc(e["staged-image"])==proof.doc(e["final-image"])==expected,"immutable source image")
    wrong_owner="p"+("1"*64 if a["owner"]!="p"+"1"*64 else "2"*64)
    proof.refused_log(e["negative-1"],a,wrong_owner,a["attempt"])
    proof.refused_log(e["negative-2"],b,b["owner"],a["attempt"])
    for n,bound in ((1,a),(2,b)):
        proof.capabilities(e[f"caps-{n}"],plan)
        resources=proof.doc(e[f"resource-{n}"])
        require(type(resources["ext4_free_bytes"]) is int and resources["ext4_free_bytes"]>=1536*MIB and
                type(resources["effective_memory_available_bytes"]) is int and resources["effective_memory_available_bytes"]>=2048*MIB and
                type(resources["effective_cpu_capacity"]) in (int,float) and resources["effective_cpu_capacity"]>=2,
                "recorded resource headroom")
        proof.agent_journal(e[f"agent-{n}"],bound); proof.project_logs(e[f"logs-{n}"])
        verify_guest_cycle(e,n,plan["nonce"] if n==1 else e["boot-nonce-2"].decode(),plan["nonce"])
    pre,post=proof.doc(e["host-before"]),proof.doc(e["host-after"])
    consumed=proof.doc(e["plan-consumed"])
    proof.match(consumed,{"schema":"veltile.dev/linux-kvm-plan-consumed/v1","nonce":plan["nonce"],
                  "review_sha256":proof.sha(e["review"]),"approval_scope":plan["approval_scope"],
                  "boot_id":pre["boot_id"]},"exact consumed review")
    require(type(consumed["work_device"]) is int and consumed["work_device"]>0 and
            type(consumed["work_inode"]) is int and consumed["work_inode"]>0, "consumed work identity")
    require(pre["boot_id"]==post["boot_id"]==proof.doc(e["commit-1"])["boot"]==proof.doc(e["commit-2"])["boot"] and
            pre["providers"]==post["providers"]==[] and pre["physical_host"]==post["physical_host"]=="unverified" and
            pre["machine"]=="aarch64" and pre["execution_scope"]==plan["scope"],
            "actual host/process continuity")


def verify_command_records(directory,e,plan):
    expected={name:0 for name in ("validate","plan","caps-1","apply-create","ready-1","storage-1","write",
        "stats-1","agent-1","logs-1","negative-status-1","stop-1","stopped-1","plan-resume",
        "caps-2","apply-resume","ready-2","storage-2","read","stats-2","agent-2","logs-2","negative-status-2",
        "stop-2","stopped-2","destroy-preview","destroy-confirm","purge-replay","destroy-repeat-preview")}
    expected.update({"exit-1":37,"exit-2":37,"negative-1":2,"negative-2":2})
    require({key.removeprefix("command-") for key in e if key.startswith("command-")}==set(expected),
            "exact command records")
    action={"validate":"validate","plan":"plan","plan-resume":"plan","apply-create":"apply","apply-resume":"apply",
            "write":"exec","read":"exec","destroy-preview":"destroy","destroy-confirm":"destroy",
            "destroy-repeat-preview":"destroy","purge-replay":"purge"}
    for n in (1,2):
        action.update({f"caps-{n}":"capabilities",f"ready-{n}":"status",f"storage-{n}":"exec",
                       f"exit-{n}":"exec",f"stats-{n}":"stats",f"agent-{n}":"guest-logs",f"logs-{n}":"logs",
                       f"negative-{n}":"guest-logs",f"negative-status-{n}":"status",
                       f"stop-{n}":"stop",f"stopped-{n}":"status"})
    for label,code in expected.items():
        record=proof.doc(e["command-"+label])
        proof.match(record,{"status":"completed","exit_code":code,"expected_code":code},"completed actual command")
        argv=record["argv"]
        require(type(argv) is list and all(type(x) is str for x in argv) and len(argv)>=2,"actual argv")
        name="vmicro" if label.startswith(("caps-","agent-","negative-")) and not label.startswith("negative-status-") or label=="purge-replay" else "vmcrate"
        require(argv[0]==str(Path(proof.doc(e["host-before"])["input_path"])/name),"actual executable input path")
        require(name!="vmcrate" or argv[1]=="project","actual project command")
        operands=argv[2:] if name=="vmcrate" else argv[1:]
        require(operands and operands[0]==action[label],"actual command action")
        if label in ("destroy-preview","destroy-repeat-preview","destroy-confirm"):
            require(operands==(["destroy","--confirm"] if label=="destroy-confirm" else ["destroy"]),
                    "exact lifecycle confirmation")
        if label in ("storage-1","storage-2","exit-1","exit-2","write","read"):
            script=STORAGE if label.startswith("storage-") else EXIT if label.startswith("exit-") else WRITE if label=="write" else READ
            nonce=e["boot-nonce-2"].decode() if label in ("storage-2","exit-2") else plan["nonce"]
            require(operands==["exec","smoke","-o","json","--","/bin/sh","-eu","-c",script,"veltile-kvm",nonce],
                    "exact literal workload argv")
        if label.startswith(("agent-","negative-")) and not label.startswith("negative-status-") or label=="purge-replay":
            n=2 if label=="purge-replay" else int(label[-1])
            b=proof.doc(e[f"commit-{n}"])["binding"]
            owner,attempt=b["owner"],b["attempt"]
            if label.startswith("negative-"):
                neg=proof.doc(e[label]);owner,attempt=neg["owner"],neg["attempt"]
            if label=="purge-replay":
                expected_args=["purge","--name","smoke","--generation",b["generation"],"--attempt",attempt,
                               "--owner",owner,"--disk-id",b["disk"],"--flush-guest"]
            else:
                expected_args=["guest-logs","--name","smoke","--owner",owner,
                               "--generation",b["generation"],"--attempt",attempt]
            require(operands==expected_args,"exact bound engine argv")
        out=held_bytes(directory/(label+".stdout"),65536)
        err=held_bytes(directory/(label+".stderr"),65536)
        if label in ("negative-1","negative-2"):
            d=proof.doc(e[label]); require(out==base64.b64decode(d["stdout_b64"],validate=True) and
                                            err==base64.b64decode(d["stderr_b64"],validate=True) and
                                            e["negative-status-"+label[-1]]==base64.b64decode(d["status_b64"],validate=True),
                                            "negative streams and actual status")
        else:
            require(out==e[label],f"semantic evidence differs from literal stdout: {label}")
            require(label not in ("caps-1","caps-2","agent-1","agent-2","purge-replay") or not err,
                    "bound command stderr")
    require({p.name for p in directory.glob("*.stdout")}=={label+".stdout" for label in expected} and
            {p.name for p in directory.glob("*.stderr")}=={label+".stderr" for label in expected},
            "exact command stream inventory")


def verify_membership(directory,e,final):
    nodes=list(directory.iterdir())
    require(len(nodes)<=256 and all(p.suffix in (".raw",".stdout",".stderr") for p in nodes),"bounded evidence inventory")
    commands={p.stem for p in nodes if p.suffix==".stdout"}
    raw_names={p.stem for p in nodes if p.suffix==".raw"}
    extra={"review","plan-consumed","host-before","host-after","staged-image","final-image","purge-completion",
           "purge-plan","purge-ledger","purge-ledger-tip","destroyed-registry","cid-release","replay-before","replay-after"}
    extra|={f"{n}-{cycle}" for n in ("resource","commit","launch-intent","boot-nonce","intent","v2","wait","terminal")
            for cycle in (1,2)}
    if final: extra.add("result")
    require(set(e)==raw_names==commands|{"command-"+n for n in commands}|extra,
            "exact semantic evidence membership")


def replay_evidence(directory,review,plan):
    require(directory.resolve(strict=True)==directory and directory.is_dir(),"canonical evidence directory")
    nodes=list(directory.iterdir())
    require(len(nodes)<=256,"bounded evidence inventory")
    e={p.stem:held_bytes(p) for p in nodes if p.suffix==".raw"}
    require(e["review"]==review,"external review mismatch")
    verify_membership(directory,e,final=True)
    result=proof.doc(e["result"])
    proof.match(result,{"result":"PASS","scope":"actual Linux ARM64 KVM execution","physical_host":"unverified",
        "tui":"NOT_RUN","provider_guest_console":"NOT_QUALIFIED","separate_boot_log":"NOT_QUALIFIED",
        "arch":plan["arch"],"review_sha256":proof.sha(review),"source":plan["sources"],
        "official_image":plan["official_image"]},"exact result")
    require(plan["arch"]=="arm64","unsupported architecture cannot pass")
    verify_lifecycle(e,plan)
    verify_command_records(directory,e,plan)
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__,epilog="The reviewed JSON contains schema, arch, scope, nonce, approval_scope, sources, inputs, scripts and official_image; exact fields are checked in check_review(). Inputs include the actual native rc-build BUILD-MANIFEST.json, reviewed executable SHA-256s, official guest-image ZIP, authenticated metadata and raw job log. Exit 77 means NOT_RUN, 2 refusal/HOLD, 0 recorded actual run or evidence replay.")
    for arg in ("review","inputs","app-source","engine-source"):
        parser.add_argument("--"+arg,type=Path,required=True)
    parser.add_argument("--review-sha256",required=True)
    parser.add_argument("--work",type=Path,help="existing fresh root-owned ext-family private directory (short path)")
    choice=parser.add_mutually_exclusive_group()
    choice.add_argument("--run-one",action="store_true",help="explicit one logical VM / two boots, dedicated disposable host only")
    choice.add_argument("--verify-evidence",type=Path,help="independently replay saved literal command and lifecycle evidence; no VM")
    args=parser.parse_args()
    runner=None
    try:
        review=held_bytes(args.review); plan=check_review(review,args.review_sha256,args.review)
        verify_inputs(args.inputs,plan,args.app_source,args.engine_source)
        if args.verify_evidence is not None:
            result=replay_evidence(args.verify_evidence,review,plan)
            print(json.dumps({"result":"verified-recorded-evidence","recorded_result":result},sort_keys=True)); return 0
        if not args.run_one:
            print(json.dumps({"result":"NOT_RUN","reason":"verify-only; exact input pins checked","arch":plan["arch"]}))
            return 77
        host_gate(plan)
        require_unused(plan,review)
        require(args.work is not None,"explicit fresh work directory required")
        work_gate(args.work)
        verify_inputs(args.inputs,plan,args.app_source,args.engine_source,trusted=True)
        os.umask(0o077)
        runner=Runner(args.work,args.inputs,plan,review)
        result=runner.run()
        source(args.app_source,plan["sources"]["vmcrate"]); source(args.engine_source,plan["sources"]["vmicro"])
        require(digest(args.inputs/"official.zip")==plan["inputs"]["official.zip"],"official archive changed")
        result.update(arch=plan["arch"],review_sha256=args.review_sha256,
                      source=plan["sources"],official_image=plan["official_image"])
        verify_command_records(runner.evidence,runner.e,plan)
        verify_membership(runner.evidence,runner.e,final=False)
        # Publish PASS only after all actual evidence checks have completed.
        # Independent replay is a separate, read-only invocation.
        runner.take("result",json.dumps(result,sort_keys=True).encode())
        print(json.dumps(result,sort_keys=True)); return 0
    except NotRun as ex:
        if runner is None or not runner.growth:
            result={"result":"NOT_RUN","reason":str(ex)}
            if runner is not None: runner.take("result",json.dumps(result,sort_keys=True).encode())
            print(json.dumps(result)); return 77
        print(json.dumps({"result":"HOLD","reason":str(ex)}),file=sys.stderr); return 2
    except (ValueError,OSError,RuntimeError,KeyError,TypeError,subprocess.SubprocessError) as ex:
        print(json.dumps({"result":"HOLD" if runner and runner.growth else "REFUSED",
                          "reason":str(ex),"work":str(args.work),"cleanup":"not attempted"}),file=sys.stderr)
        return 2


if __name__=="__main__":
    sys.exit(main())
