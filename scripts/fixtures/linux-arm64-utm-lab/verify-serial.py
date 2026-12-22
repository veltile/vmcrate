"""Independent bounded parse of exact disposable L1 serial; no VM actions."""
import base64, hashlib, json, os, pathlib, re, stat, sys

MAX_CAPTURE_BYTES = 1024 * 1024
MAX_RECORD_BYTES = 16384
EVIDENCE = b"F3C62E_V2_EVIDENCE"
INNER_COMPLETE = b"F3C62E_V2_INNER_TWO_CYCLES_CANDIDATE_VERIFY_SERIAL"
OUTER_SHUTDOWN = b"F3C62E_V2_OUTER_GUEST_SHUTDOWN_REQUESTED"
RECORD_ORDER = tuple(
    f"{kind}-{cycle}"
    for cycle in (1, 2)
    for kind in ("ready", "argv", "stats", "stopped", "receipt")
)
TERMINAL_FAILURE = (b"F3C62E_V2_HOLD", b"F3C62E_V2_EARLY_NO_INNER_START",
                    b"OUTER_L1_HOLD", b"OUTER_L1_SKIP")

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def unique(pairs):
    result = {}
    for k, v in pairs:
        require(k not in result, "duplicate JSON field")
        result[k] = v
    return result

def decode(data):
    require(len(data) <= MAX_RECORD_BYTES, "unbounded JSON")
    return json.loads(data, object_pairs_hook=unique)

def status(data, runtime):
    d=decode(data)
    require(d["schema"]=="veltile.dev/status/v1" and d["steady"] is True,"unsteady status")
    if runtime=="absent":
        require(d["machines"]==[], "nonempty registry")
        return None
    [m]=d["machines"]
    require(m["machine_id"]=="probe" and m["runtime"]==runtime,"wrong fixture or runtime")
    if runtime=="running":
        require(m["phase"]=="ready" and m["binding"]=="verified" and m["exec"] is True,"unverified active binding")
    else:
        require(m["phase"]=="stopped","provider stopped without committed stopped phase")
    require(all(re.fullmatch("[0-9a-f]{32}",m[k]) for k in ("attempt_id","generation")), "bad attempt identifiers")
    return m

def metrics(data):
    d=decode(data); g=d["guest"]; sample=g["observation"]["sample"]
    require(d["schema"]=="veltile.dev/stats/v1" and d["machine_id"]=="probe" and g["status"]=="ok"
        and g["observation"]["status"]=="ok" and type(g["age_ms"]) is int and 0<=g["age_ms"]<=5000
        and type(g["sampled_at_ms"]) is int and g["sampled_at_ms"]>0
        and type(sample["uptime_ms"]) is int and sample["uptime_ms"]>=0
        and type(sample["mem_total_bytes"]) is int and sample["mem_total_bytes"]>0,
        "guest-origin metrics unavailable")

def stop(data, ready):
    d=decode(data)
    require(set(d)=={"schema","name","generation","attempt_id","disk_id","owner_run_id","stopped_unix","flush"}
        and type(d["schema"]) is int and d["schema"]==1 and d["name"]=="probe" and d["flush"]=="confirmed"
        and all(d[k]==ready[k] for k in ("generation","attempt_id"))
        and re.fullmatch("[0-9a-f]{32}",d["disk_id"])
        and re.fullmatch("p[0-9a-f]{64}",d["owner_run_id"])
        and type(d["stopped_unix"]) is int and d["stopped_unix"]>0,"stop receipt unproven")
    return d

def read_capture(log):
    fd = os.open(log, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode), "serial capture is not a regular file")
        require(info.st_size <= MAX_CAPTURE_BYTES, "oversized serial")
        capture = bytearray()
        while len(capture) <= MAX_CAPTURE_BYTES:
            chunk = os.read(fd, min(65536, MAX_CAPTURE_BYTES + 1 - len(capture)))
            if not chunk:
                break
            capture.extend(chunk)
        require(len(capture) <= MAX_CAPTURE_BYTES, "oversized serial")
        final = os.fstat(fd)
        require((info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                == (final.st_size, final.st_mtime_ns, final.st_ctime_ns)
                and len(capture) == final.st_size, "serial capture changed while reading")
        return capture
    finally:
        os.close(fd)


def ordered_evidence(capture):
    seen = {}
    markers = []
    for line in capture.splitlines():
        if any(line == flag or line.startswith(flag + b" ") for flag in TERMINAL_FAILURE):
            raise ValueError("missing or ambiguous evidence")
        if line in (INNER_COMPLETE, OUTER_SHUTDOWN):
            markers.append(line)
            continue
        if line != EVIDENCE and not line.startswith(EVIDENCE + b" "):
            continue
        match = re.fullmatch(
            rb"F3C62E_V2_EVIDENCE ([a-z0-9-]+) ([a-f0-9]{64}) ([A-Za-z0-9+/=]+)", line
        )
        require(match is not None, "malformed envelope")
        label = match[1].decode()
        require(label in RECORD_ORDER and label not in seen, "duplicate or unexpected envelope")
        require(len(match[3]) <= ((MAX_RECORD_BYTES + 2) // 3) * 4, "oversized evidence")
        data = base64.b64decode(match[3], validate=True)
        require(len(data) <= MAX_RECORD_BYTES and hashlib.sha256(data).hexdigest().encode() == match[2],
                "evidence digest")
        seen[label] = data
        markers.append(label)
    require(markers == [*RECORD_ORDER, INNER_COMPLETE, OUTER_SHUTDOWN],
            "missing, ambiguous or out-of-order evidence")
    return seen


def verify(log):
    seen = ordered_evidence(read_capture(log))
    stops=[]
    for n in [1,2]:
        started=status(seen[f"ready-{n}"],"running")
        stopped=status(seen[f"stopped-{n}"],"stopped")
        if any(started[k]!=stopped[k] for k in ("generation","attempt_id")): raise ValueError("stopped identity")
        metrics(seen[f"stats-{n}"])
        if seen[f"argv-{n}"]!=b"9:74776f20776f726473\n11:243f3b206c69746572616c\n": raise ValueError("literal argv")
        stops.append(stop(seen[f"receipt-{n}"],started))
    a,b=stops
    if a["attempt_id"]==b["attempt_id"] or any(a[k]!=b[k] for k in ("owner_run_id","generation","disk_id")):
        raise ValueError("resume identity")
    return "INNER_EVIDENCE_OK_REQUIRES_INDEPENDENT_UTM_STOPPED"

def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: verify-serial.py SERIAL_LOG")
    try:
        print(verify(pathlib.Path(sys.argv[1])))
    except (ValueError, KeyError, TypeError, OSError) as err:
        print(f"HOLD: {err}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
