"""Independent bounded parse of exact disposable L1 serial; no VM actions."""
import base64, hashlib, json, pathlib, re, sys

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
    require(len(data) <= 16384, "unbounded JSON")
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

def verify(log):
    if log.stat().st_size>1024*1024: raise ValueError("HOLD: oversized serial")
    seen={}
    lines=log.read_bytes().splitlines()
    need={f"{k}-{n}" for k in ["ready","argv","stats","stopped","receipt"] for n in [1,2]}
    for line in lines:
        if not line.startswith(b"F3C62E_V2_EVIDENCE "): continue
        m=re.fullmatch(rb"F3C62E_V2_EVIDENCE ([a-z0-9-]+) ([a-f0-9]{64}) ([A-Za-z0-9+/=]+)",line)
        if not m: raise ValueError("HOLD: malformed envelope")
        label=m[1].decode()
        if label not in need or label in seen: raise ValueError("HOLD: duplicate or unexpected envelope")
        data=base64.b64decode(m[3],validate=True)
        if len(data)>16384 or hashlib.sha256(data).hexdigest().encode()!=m[2]: raise ValueError("HOLD: evidence digest")
        seen[label]=data
    if (set(seen)!=need or lines.count(b"F3C62E_V2_INNER_TWO_CYCLES_CANDIDATE_VERIFY_SERIAL")!=1
        or lines.count(b"F3C62E_V2_OUTER_GUEST_SHUTDOWN_REQUESTED")!=1
        or any(x.startswith((b"F3C62E_V2_HOLD ",b"F3C62E_V2_EARLY_NO_INNER_START ",b"OUTER_L1_HOLD ",b"OUTER_L1_SKIP ")) for x in lines)):
        raise ValueError("HOLD: missing or ambiguous evidence")
    stops=[]
    for n in [1,2]:
        started=status(seen[f"ready-{n}"],"running")
        stopped=status(seen[f"stopped-{n}"],"stopped")
        if any(started[k]!=stopped[k] for k in ("generation","attempt_id")): raise ValueError("HOLD: stopped identity")
        metrics(seen[f"stats-{n}"])
        if seen[f"argv-{n}"]!=b"9:74776f20776f726473\n11:243f3b206c69746572616c\n": raise ValueError("HOLD: literal argv")
        stops.append(stop(seen[f"receipt-{n}"],started))
    a,b=stops
    if a["attempt_id"]==b["attempt_id"] or any(a[k]!=b[k] for k in ("owner_run_id","generation","disk_id")):
        raise ValueError("HOLD: resume identity")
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
