#!/bin/sh
# One caller-controlled, fresh offline Linux L1 only. No force or destroy.
set -eu
umask 077
export LC_ALL=C HOME=/root
fail(){ printf 'F3C62E_V2_HOLD %s\n' "$1" >&2; exit 1; }
export PATH=/opt/lab/bin:/usr/bin:/bin:/usr/sbin:/sbin
[ "$(uname -m)" = aarch64 ] && [ "$(id -u)" = 0 ] || fail host
case " $(cat /proc/cmdline) " in *" veltile.nested_lab=f3c62e-v2 "*) ;; *) fail marker;; esac
[ "$(ls -A /sys/class/net)" = lo ] || fail nic
[ "$(stat -c '%u:%g:%a' /dev/kvm)" = 0:34:660 ] || fail kvm_mode
C=/f3c/candidate
pin(){ p="$1"; [ -f "$p" ] && [ ! -L "$p" ] && [ "$(sha256sum "$p" | cut -d' ' -f1)" = "$2" ] || fail pinned_input; }
pin "$C/SHA256SUMS" ebfc3e7e0b20ee01ea514bbfe69e8009c14656ebcee7ef7f520831c92ff199cd
(cd "$C"; sha256sum -c SHA256SUMS) || fail package
pin /opt/lab/bin/firecracker ac5ea76a9751955a0c181c0fb4574426ff948c10d332eca6fc8a2e01539aa574
pin /opt/lab/bin/jailer f007d50446d859ca27482328fe67ade42818a4ba18f931de6091cff844cfce50
pin /opt/lab/bin/kvm-probe df56642c8fe681634d3ef425e0ea9293b1c655297b6ec2a0d443756b0a204fc2
/opt/lab/bin/kvm-probe || fail nested_kvm_preflight
unset VMICRO_STATE_DIR
export VMICRO_FC_BIN=/opt/lab/bin/firecracker VMICRO_FC_JAILER=/opt/lab/bin/jailer
export VMICRO_CONFIG=/lab/vmicro.toml VMCRATE_STATE_DIR=/s VMCRATE_MICRO_BIN="$C/bin/vmicro"
export VMCRATE_MICRO_SHA256=1beb0a514eef571849eefbb72df9786b0f9841c55ccef857d4be149ad44c39bd
[ "$(cat /lab/vmicro.toml)" = "$(printf 'fc_uid = 1000\nfc_gid = 34')" ] || fail cfg
[ ! -e /s ] && [ ! -L /s ] || fail state
mkdir -m 0700 /s /f3c/evidence || fail mkdir
E=/f3c/evidence
project(){ action=$1; shift; timeout 75 "$C/bin/vmcrate" project "$action" -f "$C/veltile.yaml" "$@"; }
guest(){ project exec probe -- /guest-smoke "$@"; }
# Preserve raw evidence on serial, bounded + sha256, independently parsed by host.
emit(){
  [ -f "$E/$1" ] && [ ! -L "$E/$1" ] && [ "$(wc -c < "$E/$1")" -le 16384 ] || fail evidence
  printf 'F3C62E_V2_EVIDENCE %s %s ' "$1" "$(sha256sum "$E/$1" | cut -d' ' -f1)"
  base64 "$E/$1" | tr -d '\n'
  printf '\n'
}
str(){
  matches=$(grep -oE '"'"$1"'"[[:space:]]*:[[:space:]]*"[^"]*"' "$2" || true)
  [ -n "$matches" ] && [ "$(printf '%s\n' "$matches" | wc -l)" -eq 1 ] || fail "json_$1"
  out=$(printf '%s\n' "$matches" | sed -E 's/^[^:]+:[[:space:]]*"([^"]*)"$/\1/')
  [ -n "$out" ] && [ "$(printf '%s\n' "$out" | wc -l)" -eq 1 ] || fail "json_$1"
  printf '%s' "$out"
}
hex(){ [ "${#1}" -eq 32 ] || fail hex_size; case "$1" in *[!a-f0-9]*) fail hex_value;; esac; }
"$C/bin/vmcrate" project validate "$C/veltile.yaml" || fail validate
project plan > "$E/plan" || fail plan
grep -q 'create' "$E/plan" || fail plan_create
nonce=$(tr -d '\n-' < /proc/sys/kernel/random/uuid); hex "$nonce"
(set -C; : > /f3c/inner-effects-may-exist) || fail effect_marker
for n in 1 2; do
  project apply || fail apply
  project status -o json > "$E/ready-$n" || fail ready
  test "$(str phase "$E/ready-$n")" = ready && test "$(str binding "$E/ready-$n")" = verified || fail binding
  test "$(str machine_id "$E/ready-$n")" = probe || fail machine
  attempt=$(str attempt_id "$E/ready-$n"); hex "$attempt"
  gen=$(str generation "$E/ready-$n"); hex "$gen"
  [ "$(guest ready)" = VELTILE_GUEST_SMOKE_OK ] || fail smoke
  guest argv 'two words' '$?; literal' > "$E/argv-$n" || fail argv
  expected=$(printf '9:74776f20776f726473\n11:243f3b206c69746572616c')
  [ "$(cat "$E/argv-$n")" = "$expected" ] || fail argv_literal
  project stats probe -o json > "$E/stats-$n" || fail stats
  if [ "$n" = 1 ]; then
    [ "$(guest store "$nonce")" = SMOKE_STORED ] || fail store
  else
    [ "$(guest check "$nonce")" = SMOKE_RETAINED ] || fail persistence
  fi
  project stop || fail checked_stop
  project status -o json > "$E/stopped-$n" || fail stopped
  [ "$(str phase "$E/stopped-$n")" = stopped ] && [ "$(str attempt_id "$E/stopped-$n")" = "$attempt" ] && [ "$(str generation "$E/stopped-$n")" = "$gen" ] || fail stopped_owner
  set -- /s/p/*/micro/receipts/probe/"$attempt.json"
  [ "$#" -eq 1 ] && [ -f "$1" ] && [ ! -L "$1" ] || fail receipt_file
  cp "$1" "$E/receipt-$n"
  [ "$(str attempt_id "$E/receipt-$n")" = "$attempt" ] && [ "$(str generation "$E/receipt-$n")" = "$gen" ] && [ "$(str flush "$E/receipt-$n")" = confirmed ] || fail receipt_scope
  disk=$(str disk_id "$E/receipt-$n"); hex "$disk"
  owner=$(str owner_run_id "$E/receipt-$n")
  if [ "$n" = 1 ]; then a=$attempt g=$gen d=$disk o=$owner
  else [ "$a" != "$attempt" ] && [ "$g" = "$gen" ] && [ "$d" = "$disk" ] && [ "$o" = "$owner" ] || fail resume_owner
  fi
  for leaf in "ready-$n" "argv-$n" "stats-$n" "stopped-$n" "receipt-$n"; do emit "$leaf"; done
done
printf 'F3C62E_V2_INNER_TWO_CYCLES_CANDIDATE_VERIFY_SERIAL\n'
