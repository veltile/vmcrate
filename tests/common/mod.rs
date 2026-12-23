//! Shared integration-test harness: the fake `tart` and `vmicro` shims plus
//! the isolated per-test environment. The test binaries that include this
//! module use different subsets, hence the `dead_code` allowance.

#![allow(dead_code)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) static COUNTER: AtomicU32 = AtomicU32::new(0);

// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct Env {
    pub(crate) tmp: PathBuf,
    /// The fake tart binary (`VMCRATE_TART_BIN` points here).
    pub(crate) shim: PathBuf,
    /// The fake vmicro binary (`VMCRATE_MICRO_BIN` points here).
    pub(crate) micro_shim: PathBuf,
    /// A unique VM name per test — parallel tests must not see each other's
    /// processes in ps (`vm_run_mode` matches by name).
    pub(crate) vm: String,
}

/// The fake `tart`: the 2.42 CLI surface the project driver relies on. Every
/// argv is logged into calls.log; the registry lives in files —
/// `$FAKE/images` (cached OCI references, what `clone` accepts), `$FAKE/names`
/// (one local VM per line) and `$FAKE/state.<name>` (`running`; absent means
/// `stopped`). `tart run` is the VM: the same process keeps serving the run
/// and blocks until the guest "powers off" (the agent's power-off command
/// touches `$FAKE/poweroff.<name>`) or the process is cut, so callers observe
/// a real kernel identity that appears and disappears. The trap is armed
/// before the registry learns of the run, so a cut can never strand a dead
/// process behind a `running` state: bash delivers a trapped signal at once
/// out of `wait`, and a signal before the trap has nothing to strand — the
/// launch reports a VM that never ran. The holder starts `tart run` with a
/// cleared environment, so the directory is derived from this script's own
/// path. `$FAKE/run-refuses` makes `run` exit at once (a VM that fails to
/// start); `$FAKE/run-holds` keeps `run` alive until the harness writes
/// `$FAKE/run-gate.<name>` and then refuses exactly like `run-refuses` (a
/// start doomed after the holder has published); `$FAKE/run-crashes` is a
/// hung VM whose process dies two seconds in while its agent never answers;
/// `$FAKE/procfs` is the guest's `/proc` sample the metrics probe answers.
const SHIM: &str = r#"#!/bin/bash
FAKE="$(cd "$(dirname "$0")" && pwd -P)"
LOG="$FAKE/calls.log"
names="$FAKE/names"
log() { printf '%s\n' "$*" >> "$LOG"; }
log "$*"
listed() { [ -f "$names" ] && grep -Fxq -- "$1" "$names"; }
cached() { [ -f "$FAKE/images" ] && grep -Fxq -- "$1" "$FAKE/images"; }
state_of() { if [ -f "$FAKE/state.$1" ]; then cat "$FAKE/state.$1"; else echo stopped; fi; }
cmd="${1:-}"; shift 2>/dev/null
case "$cmd" in
  --version|-v) echo "tart ${FAKE_TART_VERSION:-2.42.0}"; exit 0 ;;
  list)
    if [ "${1:-}" = "--quiet" ]; then [ -f "$names" ] && cat "$names"; exit 0; fi
    if [ "$*" != "--format json" ]; then echo "fake tart: only --format json and --quiet are listed" >&2; exit 2; fi
    rows=""
    if [ -f "$FAKE/images" ]; then
      while IFS= read -r image; do
        [ -n "$image" ] || continue
        rows+="{\"Source\":\"OCI\",\"Name\":\"$image\",\"State\":\"stopped\",\"Running\":false},"
      done < "$FAKE/images"
    fi
    if [ -f "$names" ]; then
      while IFS= read -r n; do
        [ -n "$n" ] || continue
        state=$(state_of "$n"); running=false; [ "$state" = running ] && running=true
        rows+="{\"Source\":\"local\",\"Name\":\"$n\",\"State\":\"$state\",\"Running\":$running,\"Disk\":20,\"Size\":10,\"Accessed\":\"2026-12-19T10:00:00Z\"},"
      done < "$names"
    fi
    printf '[%s]\n' "${rows%,}"
    exit 0 ;;
  clone)
    image="$1"; name="$2"
    cached "$image" || { echo "fake tart: cannot clone $image: not in the local cache" >&2; exit 1; }
    if listed "$name"; then echo "fake tart: VM $name already exists" >&2; exit 1; fi
    echo "$name" >> "$names"; rm -f "$FAKE/state.$name"; exit 0 ;;
  set)
    name="$1"; shift
    listed "$name" || { echo "fake tart: VM $name not found" >&2; exit 1; }
    for a in "$@"; do
      case "$a" in
        --cpu|--memory) ;;
        -*) echo "fake tart: set: unsupported option $a" >&2; exit 1 ;;
      esac
    done
    exit 0 ;;
  run)
    name="${@: -1}"; count=$#; set -- "${@:1:count - 1}"
    log "run-options[$name] $*"
    [ -f "$FAKE/run-refuses" ] && { echo "fake tart: refusing to run $name" >&2; exit 1; }
    # a start doomed after publication: hold until the harness opens the
    # gate, then refuse — the holder must see a live child when it publishes
    if [ -f "$FAKE/run-holds" ]; then
      while [ ! -f "$FAKE/run-gate.$name" ]; do sleep 0.05 & wait "$!"; done
      echo "fake tart: refusing to run $name" >&2
      exit 1
    fi
    [ "$(state_of "$name")" = stopped ] || { echo "fake tart: VM $name is already running" >&2; exit 1; }
    for a in "$@"; do
      case "$a" in
        --no-graphics|--no-audio|--no-clipboard|--no-usb-accessories) ;;
        --net-fd=*)
          # the only network attachment: a live datagram socket in this child
          python3 -c 'import socket,sys; s=socket.socket(fileno=int(sys.argv[1])); sys.exit(0 if s.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)==socket.SOCK_DGRAM else 3)' "${a#--net-fd=}" || { echo "fake tart: $a is not a datagram socket in this process" >&2; exit 1; } ;;
        *) echo "fake tart: run: refusing $a" >&2; exit 1 ;;
      esac
    done
    # the VM is this same process from here on: the trap is armed before the
    # registry learns of the run, so a power cut (TERM) always finds a trap —
    # and out of `wait` bash delivers it at once, whatever the load; a signal
    # before this point has no state to strand, the VM simply never ran
    trap 'echo stopped > "$FAKE/state.$name" 2>/dev/null; exit 143' TERM INT HUP
    echo running > "$FAKE/state.$name"
    # a hung VM: the process dies on its own and the registry never learns of it
    [ -f "$FAKE/run-crashes" ] && { sleep 2; exit 1; }
    while [ ! -f "$FAKE/poweroff.$name" ]; do sleep 0.05 & wait "$!"; done
    rm -f "$FAKE/poweroff.$name"
    echo stopped > "$FAKE/state.$name"
    exit 0 ;;
  exec)
    [ "${1:-}" = -i ] || { echo "fake tart: exec needs -i <vm>" >&2; exit 2; }; name="$2"; shift 2
    # like real Tart 2.42: everything after the VM name IS the guest argv —
    # no separator is required, stripped or rejected; a `--` in the program
    # position reaches the guest and fails there, silently, with exit 125
    [ "${1:-}" = -- ] && exit 125
    [ "$(state_of "$name")" = running ] || { echo "fake tart: VM $name is not running" >&2; exit 1; }
    [ ! -f "$FAKE/run-crashes" ] || { echo "fake tart: VM $name: guest agent is unreachable" >&2; exit 1; }
    log "guest[$name] $*"
    case "$*" in
      "/usr/bin/true") exit 0 ;;
      "/bin/sh -c nohup /usr/bin/sudo -n /bin/systemctl poweroff >/dev/null 2>&1 &")
        : > "$FAKE/poweroff.$name"; exit 0 ;;
      "/bin/sh -c LC_ALL=C awk "*) cat "$FAKE/procfs"; exit 0 ;;
    esac
    # anything else is the caller's own guest command, executed verbatim
    exec "$@" ;;
  delete)
    name="$1"
    read -r answer; log "delete-answer[$name] $answer"
    [ "$answer" = y ] || { echo "fake tart: delete needs y on stdin" >&2; exit 1; }
    listed "$name" || { echo "fake tart: VM $name not found" >&2; exit 1; }
    [ "$(state_of "$name")" = stopped ] || { echo "fake tart: VM $name is running" >&2; exit 1; }
    grep -vFx -- "$name" "$names" > "$names.tmp"; mv "$names.tmp" "$names"
    rm -f "$FAKE/state.$name"; exit 0 ;;
  *) echo "fake tart: unknown command: $cmd $*" >&2; exit 2 ;;
esac
"#;

/// The fake `vmicro`: the micro backend's shim (M1.3), modeling the
/// vmcrate↔vmicro contract (`docs/micro/contract.md`, a byte-identical
/// copy of vmicro's `docs/contract.md` at vmicro `5b7caa4`). Logs argv into
/// `$FAKE/vmicro-calls.log`, keeps per-VM state files (`$FAKE/state.<name>`
/// = running; a missing file answers the contract's 129 unknown-instance
/// exit), dumps the spawn stdin spec into `$FAKE/spawn-spec.json`, and
/// honors the `FAKE_MICRO_EXIT` (generic), `FAKE_MICRO_SPAWN_EXIT`,
/// `FAKE_MICRO_STATUS_EXIT` and `FAKE_MICRO_STOP_EXIT` failure modes. `--version`
/// answers the pinned `vmicro <semver> sha256-<hex>` shape.
const MICRO_SHIM: &str = r#"#!/bin/bash
# Fake vmicro for the vmcrate integration tests.
FAKE="${VMCRATE_FAKE_DIR:?}"
LOG="$FAKE/vmicro-calls.log"
printf '%s\n' "$*" >> "$LOG"
printf '%s\n' "${VMICRO_STATE_DIR:-}" >> "$FAKE/vmicro-state-dirs.log"
cmd="$1"; shift
name=""; prev=""
for a in "$@"; do
  if [ "$prev" = "--name" ]; then name="$a"; fi
  prev="$a"
done
[ -n "${FAKE_MICRO_EXIT:-}" ] && { echo "fake vmicro failure" >&2; exit "$FAKE_MICRO_EXIT"; }
case "$cmd" in
  --version|-V) echo "vmicro 0.1.0-fake sha256-fake0123"; exit 0 ;;
  capabilities)
    printf '{"schema_version":1,"delegated_spawn":%s,"project_flush":%s,"helpers":{"process_identity":%s,"disk_id":%s,"intent":%s}}\n' "${FAKE_MICRO_DELEGATED_SPAWN:-true}" "${FAKE_MICRO_PROJECT_FLUSH:-true}" "${FAKE_MICRO_HELPER_PROCESS_IDENTITY:-true}" "${FAKE_MICRO_HELPER_DISK_ID:-true}" "${FAKE_MICRO_HELPER_INTENT:-true}"
    exit 0 ;;
  image)
    # digest resolution: a non-empty $FAKE/image-resolve-answer is the
    # bundle path the manifest "records"; without the file it is a miss
    [ -f "$FAKE/image-resolve-answer" ] && { cat "$FAKE/image-resolve-answer"; exit 0; }
    echo "fake vmicro: no recorded image for the requested digest" >&2
    exit 1 ;;
  spawn)
    cat > "$FAKE/spawn-spec.json"
    name="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("name", ""))' "$FAKE/spawn-spec.json")"
    [ -n "${FAKE_MICRO_SPAWN_EXIT:-}" ] && { echo "fake vmicro spawn failure" >&2; exit "$FAKE_MICRO_SPAWN_EXIT"; }
    cp "$FAKE/spawn-spec.json" "$FAKE/binding.$name.json"
    intent=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("intent", ""))' "$FAKE/spawn-spec.json")
    mkdir -p "${VMICRO_STATE_DIR:-$FAKE}/$name"
    [ -f "${VMICRO_STATE_DIR:-$FAKE}/$name/overlay.img" ] || printf 'overlay-persistent:%s\n' "$name" > "${VMICRO_STATE_DIR:-$FAKE}/$name/overlay.img"
    expected_disk=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("disk_id", ""))' "$FAKE/spawn-spec.json")
    if [ "$intent" = create ] || [ -z "$expected_disk" ]; then
      image_digest=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("image_digest", ""))' "$FAKE/spawn-spec.json")
      printf '{"disk_id":"fake-disk-%s","image_digest":"%s"}\n' "$name" "$image_digest" > "${VMICRO_STATE_DIR:-$FAKE}/$name/disk.json"
    else
      actual_disk=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("disk_id", ""))' "${VMICRO_STATE_DIR:-$FAKE}/$name/disk.json")
      [ -n "$expected_disk" ] && [ "$expected_disk" = "$actual_disk" ] || { echo "resume disk identity mismatch" >&2; exit 1; }
    fi
    echo "${FAKE_MICRO_SPAWN_STATE:-running}" > "$FAKE/state.$name"
    # marker for FAKE_MICRO_STATUS_EXIT_AFTER_SPAWN: status fails only for a
    # spawn this fake has already completed (a post-effect provider failure)
    : > "$FAKE/spawned.$name"
    exit 0 ;;
  status)
    if [ -n "${FAKE_MICRO_STATUS_EXIT_AFTER_SPAWN:-}" ] && [ -f "$FAKE/spawned.$name" ]; then
      echo "fake vmicro status failure after spawn" >&2
      exit "$FAKE_MICRO_STATUS_EXIT_AFTER_SPAWN"
    fi
    if [ -f "$FAKE/binding.$name.json" ]; then
      status_attempt=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("attempt_id", d.get("generation", "")))' "$FAKE/binding.$name.json")
      printf '%s %s\n' "$name" "$status_attempt" >> "$FAKE/status-attempts.log"
    fi
    if [ -n "${FAKE_MICRO_MUTATE_ON_STATUS:-}" ] && [ "$name" = "$FAKE_MICRO_MUTATE_ON_STATUS" ]; then
      count_file="$FAKE/status-count.$name"
      count=0; [ -f "$count_file" ] && count=$(cat "$count_file")
      count=$((count + 1)); echo "$count" > "$count_file"
      if [ "$count" = "2" ] && [ -n "${FAKE_MICRO_MUTATE_CONF:-}" ]; then
        printf 'OWNER_RUN_ID=foreign-during-destroy\n' > "$FAKE_MICRO_MUTATE_CONF"
      fi
      if [ "$count" = "2" ] && [ -n "${FAKE_MICRO_MUTATE_ATTEMPT_CONF:-}" ]; then
        printf 'OWNER_RUN_ID=%s\nATTEMPT_ID=foreign-during-exec\n' "$FAKE_MICRO_EXPECT_OWNER" > "$FAKE_MICRO_MUTATE_ATTEMPT_CONF"
      fi
    fi
    [ -n "${FAKE_MICRO_STATUS_EXIT:-}" ] && { echo "fake vmicro status failure" >&2; exit "$FAKE_MICRO_STATUS_EXIT"; }
    if [ -f "$FAKE/state.$name" ]; then
      state=$(cat "$FAKE/state.$name")
      if [ -n "${FAKE_MICRO_LEGACY_STATUS:-}" ]; then
        python3 -c 'import json,sys
spec=json.load(open(sys.argv[1]))
print(json.dumps(dict(schema_version=2, image=None, name=sys.argv[2], pid=4242, state=sys.argv[3], generation=spec.get("generation", "aabbccdd"), owner_run_id=spec.get("owner_run_id", ""))))' "$FAKE/binding.$name.json" "$name" "$state"
      elif [ -f "$FAKE/binding.$name.json" ]; then
        python3 -c 'import json,sys
spec=json.load(open(sys.argv[1]))
record=dict(schema_version=2, image=None, name=sys.argv[2], pid=4242, state=sys.argv[3], generation=spec.get("generation", "aabbccdd"), attempt_id=spec.get("attempt_id", spec.get("generation", "aabbccdd")))
if "owner_run_id" in spec: record["owner_run_id"]=spec["owner_run_id"]
record["agent"]={"peer":"v2","features":"0x0d","exec2":__import__("os").environ.get("FAKE_MICRO_EXEC2", "true").lower() == "true","flush":__import__("os").environ.get("FAKE_MICRO_FLUSH", "true").lower() == "true"}
print(json.dumps(record))' "$FAKE/binding.$name.json" "$name" "$state"
      else
        printf '{"schema_version":2,"image":null,"name":"%s","pid":4242,"state":"%s","generation":"aabbccdd","agent":{"peer":"v2","features":"0x0d","exec2":%s,"flush":%s}}\n' "$name" "$state" "${FAKE_MICRO_EXEC2:-true}" "${FAKE_MICRO_FLUSH:-true}"
      fi
      exit 0
    fi
    if [ -n "${FAKE_MICRO_CONTRADICTORY_ABSENCE:-}" ]; then
      printf '{"schema_version":2,"image":null,"name":"%s","pid":null,"state":"absent","generation":"aabbccdd"}\n' "$name"
    else
      printf '{"schema_version":2,"image":null,"name":"%s","pid":null,"state":"absent"}\n' "$name"
    fi
    exit 129 ;;
  stats)
    if [ -n "${FAKE_MICRO_STATS_STATUS:-}" ]; then
      printf '{"schema_version":1,"name":"%s","source":"guest","status":"%s","sample":null}\n' "$name" "$FAKE_MICRO_STATS_STATUS"
    else
      printf '{"schema_version":1,"name":"%s","source":"guest","status":"ok","sample":{"cpu_total_ticks":10,"cpu_busy_ticks":4,"uptime_ms":1000,"mem_total_bytes":2048,"mem_available_bytes":null}}\n' "${FAKE_MICRO_STATS_NAME:-$name}"
    fi
    exit 0 ;;
  stop)
    [ -n "${FAKE_MICRO_STOP_EXIT:-}" ] && { echo "fake vmicro stop failure" >&2; exit "$FAKE_MICRO_STOP_EXIT"; }
    generation=""; [ -f "$FAKE/binding.$name.json" ] && generation=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("generation", ""))' "$FAKE/binding.$name.json")
    [ -n "$generation" ] || generation=aabbccdd
    requested_generation=""; requested_attempt=""; requested_owner=""; flush=false; previous=""
    for arg in "$@"; do
      if [ "$previous" = "--generation" ]; then requested_generation="$arg"; fi
      if [ "$previous" = "--attempt" ]; then requested_attempt="$arg"; fi
      if [ "$previous" = "--owner" ]; then requested_owner="$arg"; fi
      [ "$arg" = "--flush-guest" ] && flush=true
      previous="$arg"
    done
    # Ordinary, non-delegated instances do not have a generation binding.
    # Keep their existing stop behavior; project stops always supply one and
    # use receipt semantics below.
    if [ -z "$requested_generation" ]; then
      [ -f "$FAKE/state.$name" ] || exit 1
      rm -f "$FAKE/state.$name"
      exit 0
    fi
    if [ "$generation" != "$requested_generation" ]; then exit 1; fi
    if [ -n "$requested_owner" ] && [ -f "$FAKE/binding.$name.json" ]; then
      owner_binding=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("owner_run_id", ""))' "$FAKE/binding.$name.json")
      [ "$owner_binding" = "$requested_owner" ] || { echo "foreign owner" >&2; exit 1; }
    fi
    if [ -f "$FAKE/binding.$name.json" ]; then
      bound_attempt=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("attempt_id", d.get("generation", "")))' "$FAKE/binding.$name.json")
      [ "$bound_attempt" = "$requested_attempt" ] || { echo "foreign attempt" >&2; exit 1; }
    fi
    if [ ! -f "$FAKE/state.$name" ]; then
      receipt="${VMICRO_STATE_DIR:-$FAKE}/receipts/$name.json"
      if [ "${FAKE_MICRO_STOP_RECEIPT:-}" = none ]; then
        rm -f "$receipt"
      elif [ "${FAKE_MICRO_STOP_RECEIPT:-}" = matching ] || [ "${FAKE_MICRO_STOP_RECEIPT:-}" = skipped ]; then
        mkdir -p "${VMICRO_STATE_DIR:-$FAKE}/receipts"
        receipt_flush=confirmed; [ "${FAKE_MICRO_STOP_RECEIPT:-}" = skipped ] && receipt_flush=skipped
        printf '{"schema":1,"name":"%s","generation":"%s","attempt_id":"%s","owner_run_id":"%s","disk_id":"fake-disk-%s","stopped_unix":1,"flush":"%s"}\n' "$name" "$requested_generation" "$requested_attempt" "$requested_owner" "$name" "$receipt_flush" > "$receipt"
      elif [ "${FAKE_MICRO_STOP_RECEIPT:-}" = mismatching ]; then
        mkdir -p "${VMICRO_STATE_DIR:-$FAKE}/receipts"
        printf '{"schema":1,"name":"%s","generation":"%s","attempt_id":"wrong","owner_run_id":"%s","disk_id":"fake-disk-%s","stopped_unix":1,"flush":"skipped"}\n' "$name" "$requested_generation" "$requested_owner" "$name" > "$receipt"
      elif [ "${FAKE_MICRO_STOP_RECEIPT:-}" = failed ]; then
        mkdir -p "${VMICRO_STATE_DIR:-$FAKE}/receipts"
        printf '{"schema":1,"name":"%s","generation":"%s","attempt_id":"%s","owner_run_id":"%s","disk_id":"fake-disk-%s","stopped_unix":1,"flush":"failed"}\n' "$name" "$requested_generation" "$requested_attempt" "$requested_owner" "$name" > "$receipt"
      elif [ "${FAKE_MICRO_STOP_RECEIPT:-}" = legacy ]; then
        mkdir -p "${VMICRO_STATE_DIR:-$FAKE}/receipts"
        printf '{"schema":1,"name":"%s","generation":"%s","owner_run_id":"%s","disk_id":"fake-disk-%s","stopped_unix":1,"flush":"confirmed"}\n' "$name" "$requested_generation" "$requested_owner" "$name" > "$receipt"
      fi
      receipt_attempt=""; receipt_generation=""
      if [ -f "$receipt" ]; then
        receipt_attempt=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("attempt_id", ""))' "$receipt")
        receipt_generation=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("generation", ""))' "$receipt")
      fi
      receipt_identity_matches=false
      [ "$receipt_attempt" = "$requested_attempt" ] && receipt_identity_matches=true
      if [ -z "$receipt_attempt" ] && [ "${FAKE_MICRO_STOP_RECEIPT:-}" = legacy ] && [ "$receipt_generation" = "$requested_generation" ]; then
        receipt_identity_matches=true
        # the real vmicro sentence verbatim (crates/vmicro/src/main.rs,
        # "legacy stop receipt acknowledged by generation only for …") —
        # the vmcrate stop guard keys on this wording
        echo "legacy stop receipt acknowledged by generation only for $name" >&2
      fi
      if [ -f "$receipt" ] && [ "$receipt_identity_matches" = true ] && [ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("owner_run_id", ""))' "$receipt")" = "$requested_owner" ]; then
        receipt_flush=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("flush", "none"))' "$receipt")
        [ "$receipt_flush" != failed ] || { echo "guest flush failed" >&2; exit 1; }
        if [ "$flush" = true ] && [ "$receipt_flush" != confirmed ]; then echo "flush was not confirmed" >&2; exit 1; fi
        exit 0
      fi
      exit 1
    fi
    if [ "$flush" = true ] && [ "${FAKE_MICRO_FLUSH_REFUSE:-}" = true ]; then echo "flush was not confirmed" >&2; exit 1; fi
    rm -f "$FAKE/state.$name"
    mkdir -p "${VMICRO_STATE_DIR:-$FAKE}/receipts"
    owner=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("owner_run_id", ""))' "$FAKE/binding.$name.json")
    disk_id=$(python3 -c 'import json,sys; p=sys.argv[1]; print(json.load(open(p)).get("disk_id", "")) if __import__("os").path.exists(p) else print("")' "${VMICRO_STATE_DIR:-$FAKE}/$name/disk.json")
    flush_value=skipped; [ "$flush" = true ] && flush_value=confirmed
    printf '{"schema":1,"name":"%s","generation":"%s","attempt_id":"%s","owner_run_id":"%s","disk_id":"%s","stopped_unix":1,"flush":"%s"}\n' "$name" "$requested_generation" "$requested_attempt" "$owner" "$disk_id" "$flush_value" > "${VMICRO_STATE_DIR:-$FAKE}/receipts/$name.json"
    exit 0 ;;
  purge)
    generation=""; attempt=""; owner=""; disk_id=""; previous=""
    for arg in "$@"; do [ "$previous" = "--generation" ] && generation="$arg"; [ "$previous" = "--attempt" ] && attempt="$arg"; [ "$previous" = "--owner" ] && owner="$arg"; [ "$previous" = "--disk-id" ] && disk_id="$arg"; previous="$arg"; done
    [ -n "${FAKE_MICRO_PURGE_EXIT:-}" ] && exit "$FAKE_MICRO_PURGE_EXIT"
    if [ "${FAKE_MICRO_PURGE_FAIL_NAME:-}" = "$name" ]; then exit 1; fi
    receipt="${VMICRO_STATE_DIR:-$FAKE}/receipts/$name.json"
    if [ ! -f "$receipt" ] || [ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("generation", ""))' "$receipt")" != "$generation" ]; then exit 1; fi
    if [ -f "$FAKE/state.$name" ] && [ "$(cat "$FAKE/state.$name")" = running ]; then exit 1; fi
    if [ -f "$FAKE/binding.$name.json" ]; then
      binding_generation=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("generation", ""))' "$FAKE/binding.$name.json")
      binding_owner=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("owner_run_id", ""))' "$FAKE/binding.$name.json")
      receipt_owner=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("owner_run_id", ""))' "$receipt")
      [ "$binding_generation" = "$generation" ] || exit 1
      [ "$binding_owner" = "$receipt_owner" ] || exit 1
    fi
    [ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("attempt_id", ""))' "$receipt")" = "$attempt" ] || exit 1
    [ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("owner_run_id", ""))' "$receipt")" = "$owner" ] || exit 1
    [ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("disk_id", ""))' "$receipt")" = "$disk_id" ] || exit 1
    python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "${VMICRO_STATE_DIR:-$FAKE}/$name/disk.json" >/dev/null 2>&1 || { echo "invalid disk.json proof" >&2; exit 1; }
    actual_disk=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("disk_id", ""))' "${VMICRO_STATE_DIR:-$FAKE}/$name/disk.json")
    [ "$actual_disk" = "$disk_id" ] || exit 1
    rm -rf "${VMICRO_STATE_DIR:-$FAKE}/$name"
    exit 0 ;;
  exec)
    printf '%s\n' "$*" >> "$FAKE/vmicro-exec.log"
    printf '%s\n' "exec:$*" >> "$FAKE/vmicro-markers.log"
    printf '%s\n' "exec $*" >> "$FAKE/vmicro-calls.log"
    printf '%s\n' "${VMICRO_STATE_DIR:-}" >> "$FAKE/vmicro-state-dirs.log"
    # bounded test hook: model a guest command that runs longer than a caller budget
    [ -n "${FAKE_MICRO_EXEC_SLEEP:-}" ] && sleep "${FAKE_MICRO_EXEC_SLEEP}"
    exit "${FAKE_MICRO_EXEC_EXIT:-0}" ;;
  copy-in)
    printf '%s\n' "$*" >> "$FAKE/vmicro-copy-in.log"
    printf '%s\n' "copy-in $*" >> "$FAKE/vmicro-calls.log"
    printf '%s\n' "${VMICRO_STATE_DIR:-}" >> "$FAKE/vmicro-state-dirs.log"
    exit_var=unset; [ "${FAKE_MICRO_COPY_EXIT+x}" = x ] && exit_var=set
    stderr_var=unset; [ "${FAKE_MICRO_COPY_STDERR+x}" = x ] && stderr_var=set
    src=""; prev=""
    for a in "$@"; do
      if [ "$prev" = "--src" ]; then src="$a"; break; fi
      prev="$a"
    done
    printf 'exit-var=%s stderr-var=%s src=%s\n' "$exit_var" "$stderr_var" "$src" >> "$FAKE/vmicro-copy-in.log"
    if [ -f "${FAKE_COPY_IN_SRC:-}" ]; then echo "--src must be a directory" >&2; exit 126; fi
    [ -n "${FAKE_MICRO_COPY_EXIT:-}" ] && { printf '%s' "${FAKE_MICRO_COPY_STDERR:-fake vmicro copy-in failure}" >&2; exit "$FAKE_MICRO_COPY_EXIT"; }
    exit "${FAKE_MICRO_COPY_EXIT:-0}" ;;
esac
echo "fake vmicro: unknown verb: $cmd" >&2
exit 2
"#;

// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn setup(tag: &str) -> Env {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    // IMPORTANT: never std::env::temp_dir() — on macOS it is /var/folders →
    // /private/var → a system zone. Keep the root directly under HOME to
    // leave room under macOS's ~104-byte AF_UNIX socket path limit.
    let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    let tmp = PathBuf::from(base).join(format!(".vmctest/{}-{tag}-{n}", std::process::id()));
    fs::create_dir_all(tmp.join("home")).unwrap();
    fs::create_dir_all(tmp.join("state")).unwrap();
    fs::set_permissions(tmp.join("state"), fs::Permissions::from_mode(0o700)).unwrap();
    let fake = tmp.join("fake");
    fs::create_dir_all(&fake).unwrap();
    let shim = fake.join("tart");
    fs::write(&shim, SHIM).unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
    // The fake vmicro: the micro adapter's contract shim (M1.3) — the same
    // call-logging protocol, vmicro verb shape (spawn/status/stop with
    // `--name <vm>`, JSON spawn spec on stdin).
    let micro_shim = fake.join("vmicro");
    fs::write(&micro_shim, MICRO_SHIM).unwrap();
    fs::set_permissions(&micro_shim, fs::Permissions::from_mode(0o755)).unwrap();
    let vm = format!("sandbox-dev{n}");
    Env {
        tmp,
        shim,
        micro_shim,
        vm,
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        self.kill_runners();
        let _ = fs::remove_dir_all(&self.tmp);
    }
}

impl Env {
    pub(crate) fn state_dir(&self) -> PathBuf {
        self.tmp.join("state")
    }

    /// Run vmcrate with an environment isolated to this test.
    pub(crate) fn run(&self, args: &[&str], extra: &[(&str, &str)]) -> Output {
        let mut cmd = self.base_cmd(args);
        for (k, v) in extra {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::null())
            .output()
            .expect("vmcrate invocation")
    }

    /// Start vmcrate without waiting for it: the holder-publish regression
    /// fixture coordinates with the detached holder through files while the
    /// command runs, then collects the output.
    pub(crate) fn run_detached(&self, args: &[&str]) -> Child {
        let mut cmd = self.base_cmd(args);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.spawn().expect("vmcrate invocation")
    }

    /// The shared command assembly — one isolated environment for every
    /// invocation.
    fn base_cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vmcrate"));
        cmd.args(args)
            .env("HOME", self.tmp.join("home"))
            .env("XDG_CONFIG_HOME", self.tmp.join("home/.config"))
            .env("VMCRATE_STATE_DIR", self.state_dir())
            .env("VMCRATE_BACKEND", "tart")
            .env("VMCRATE_LOCALE", "en")
            .env("VMCRATE_TART_BIN", &self.shim)
            .env("VMCRATE_FAKE_DIR", self.tmp.join("fake"));
        cmd
    }

    pub(crate) fn calls_log(&self) -> String {
        fs::read_to_string(self.tmp.join("fake/calls.log")).unwrap_or_default()
    }

    /// Every fake tart argv, in order.
    pub(crate) fn tart_calls(&self) -> Vec<String> {
        self.calls_log().lines().map(str::to_owned).collect()
    }

    /// The local VMs the fake Tart registry lists, in order.
    pub(crate) fn tart_registry(&self) -> Vec<String> {
        fs::read_to_string(self.tmp.join("fake/names"))
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// List local VMs in the fake registry, as if the user had created them.
    pub(crate) fn tart_register(&self, names: &[&str]) {
        let path = self.tmp.join("fake/names");
        let mut text = fs::read_to_string(&path).unwrap_or_default();
        for name in names {
            text.push_str(name);
            text.push('\n');
        }
        fs::write(path, text).unwrap();
    }

    /// The cached OCI references `tart clone` accepts (apply never downloads).
    pub(crate) fn tart_cache(&self, references: &[&str]) {
        let mut text = String::new();
        for reference in references {
            text.push_str(reference);
            text.push('\n');
        }
        fs::write(self.tmp.join("fake/images"), text).unwrap();
    }

    /// The fake vmicro argv log — the micro backend analogue of `calls_log`.
    pub(crate) fn micro_calls_log(&self) -> String {
        fs::read_to_string(self.tmp.join("fake/vmicro-calls.log")).unwrap_or_default()
    }
    /// The JSON spawn spec the fake vmicro received on stdin (the contract:
    /// the spec never travels on argv).
    pub(crate) fn micro_spawn_spec(&self) -> String {
        fs::read_to_string(self.tmp.join("fake/spawn-spec.json")).unwrap_or_default()
    }

    /// Kill the "running" fake VMs of this test: every `tart run` shim
    /// process hosts its VM inline, so the run argv is the kill pattern.
    pub(crate) fn kill_runners(&self) {
        let _ = Command::new("pkill")
            .arg("-f")
            .arg(format!("{}/fake/tart run", self.tmp.display()))
            .output();
    }
}

/// The canonical vmicro image digest of a bundle directory, computed
/// host-side with the published recipe (`docs/micro/contract.md`:
/// `sha256("vmicro-image-v1" || u64le(len) || vmlinux || u64le(len) ||
/// rootfs.ext4)`). Tests pin real digests — an allowlisted digest string is
/// authorization, the bundle bytes are the proof.
// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn canonical_bundle_digest(bundle: &std::path::Path) -> String {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"vmicro-image-v1");
    for name in ["vmlinux", "rootfs.ext4"] {
        let bytes = fs::read(bundle.join(name)).unwrap();
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
    }
    format!("sha256:{:x}", hasher.finalize())
}

// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn out_str(o: &Output) -> String {
    format!(
        "exit={}\n--stdout--\n{}--stderr--\n{}",
        o.status
            .code()
            .map_or_else(|| "signal".into(), |c| c.to_string()),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn assert_success(o: &Output, ctx: &str) {
    assert!(o.status.success(), "{ctx} must succeed:\n{}", out_str(o));
}

// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn assert_fail(o: &Output, ctx: &str) {
    assert!(!o.status.success(), "{ctx} must fail:\n{}", out_str(o));
}
