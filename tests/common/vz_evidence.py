"""Synthetic VZ lifecycle fixture. Never invokes a VM or provider."""

import hashlib
import json
import os
from pathlib import Path
import re
import sys


def require(condition, message):
    if not condition:
        print(message, file=sys.stderr)
        raise SystemExit(1)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def private_dir(path):
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    require(path.is_dir() and not path.is_symlink(), "foreign fixture directory")
    path.chmod(0o700)


def identity(path):
    info = path.lstat()
    require(not path.is_symlink(), "foreign fixture symlink")
    return {"device": info.st_dev, "inode": info.st_ino}


def raw(path):
    require(path.is_file() and not path.is_symlink(), f"missing fixture proof {path.name}")
    return path.read_bytes()


def read(path):
    return json.loads(raw(path))


def put(path, value, immutable=False):
    data = json.dumps(value, separators=(",", ":")).encode()
    if immutable and path.exists():
        require(raw(path) == data, f"immutable fixture proof changed: {path.name}")
        return data
    require(not path.is_symlink(), "foreign fixture proof")
    with path.open("xb" if immutable else "wb") as file:
        os.fchmod(file.fileno(), 0o600)
        file.write(data)
    return data


class Scope:
    def __init__(self, root, name, owner, generation, attempt):
        self.fake = Path(os.environ["VMCRATE_FAKE_DIR"]).resolve()
        self.root = Path(root).resolve(strict=True)
        require(self.root.name == "micro"
                and (self.fake.parent / "state") in self.root.parents, "not a test scope")
        require(re.fullmatch(r"[A-Za-z0-9_-]+", name), "invalid fixture name")
        require(re.fullmatch(r"p[0-9a-f]{64}", owner), "invalid fixture owner")
        require(all(re.fullmatch(r"[0-9a-f]{32}", i) and int(i, 16)
                    for i in (generation, attempt)), "invalid fixture attempt")
        self.key = dict(name=name, owner_run_id=owner, generation=generation, attempt_id=attempt)
        bound = read(self.fake / f"binding.{name}.json")
        require(all(bound.get(k) == v for k, v in self.key.items()), "foreign fixture binding")
        self.slot = self.root / name
        self.state = self.fake / f"state.{name}"
        self.receipts = self.root / "receipts" / name
        self.terminals = self.root / "terminals" / name
        self.witnesses = self.root / "vz-stop" / name
        self.locks = self.root / "locks"
        self.guard = self.locks / f"{name}.lifecycle"
        self.receipt = self.receipts / f"{attempt}.json"
        self.pointer = self.receipts / "resume.json"
        self.terminal = self.terminals / f"{attempt}.json"
        self.intent = self.witnesses / f"{attempt}.intent.json"
        self.flush = self.witnesses / f"{attempt}.flush.json"

    def disk(self):
        try:
            value = read(self.slot / "disk.json")["disk_id"]
            require(re.fullmatch(r"[0-9a-f]{32}", value) and int(value, 16), "invalid disk.json proof")
            return value
        except (OSError, ValueError, KeyError):
            require(False, "invalid disk.json proof")

    def stop_records(self):
        self.key["disk_id"] = self.disk()
        for directory in [self.root, self.slot, self.locks, self.receipts.parent,
                          self.receipts, self.terminals.parent, self.terminals,
                          self.witnesses.parent, self.witnesses]:
            private_dir(directory)
        if not self.guard.exists():
            put(self.guard, "fixture lifecycle lock", immutable=True)
        attempt = self.key["attempt_id"]
        claim = digest(("fixture-claim:" + attempt).encode())[:32]
        shutdown = digest(("fixture-shutdown:" + attempt).encode())[:32]
        if self.intent.exists():
            control = read(self.intent)["control_scope"]
            require(control["instance"] == identity(self.slot), "fixture stopped slot changed")
        else:
            ctl = self.slot / "ctl"
            require(not ctl.exists() and not ctl.is_symlink(), "foreign fixture control scope")
            private_dir(ctl)
            control = {"instance": identity(self.slot), "control": identity(ctl)}
            ctl.rmdir()
        terminal = dict(schema=1, name=self.key["name"], generation=self.key["generation"],
                        attempt_id=attempt, monotonic_ns=42, stop_reason="requested",
                        spawn_claim_id=claim, stop_control_claim_id=claim, flush_outcome="unknown",
                        provider_state="stopped")
        witness = dict(schema=1, **self.key, spawn_claim_id=claim, helper_pid=42,
                       helper_proc_start=7, guest_shutdown_request_id=shutdown, control_scope=control)
        proof = dict(schema=1, spawn_claim_id=claim, helper_pid=42, helper_proc_start=7,
                     terminal_sha256=digest(put(self.terminal, terminal, True)),
                     stop_intent_sha256=digest(put(self.intent, dict(phase="intent", **witness), True)),
                     flush_witness_sha256=digest(put(self.flush, dict(phase="confirmed", **witness), True)))
        put(self.receipt, dict(schema=1, **self.key, stopped_unix=8, flush="confirmed",
                               vz_retirement_proof=proof), True)
        current = {"attempt_id": attempt}
        if not self.pointer.exists() or read(self.pointer) != current:
            put(self.pointer, current)

    def stop(self, flush):
        mode = os.environ.get("FAKE_MICRO_STOP_RECEIPT", "")
        require(flush == "true", "managed VZ Stop requires --flush-guest")
        if mode == "legacy":
            # Model an obsolete engine's exit-zero response; the app must refuse it.
            old = dict(schema=1, **self.key, stopped_unix=8, flush="confirmed", disk_id=self.disk())
            old.pop("attempt_id")
            self.receipt.unlink(missing_ok=True)
            put(self.receipts.parent / f"{self.key['name']}.json", old)
            print(f"legacy stop receipt acknowledged by generation only for {self.key['name']}", file=sys.stderr)
            return
        if mode == "none":
            self.receipt.unlink(missing_ok=True)
            require(False, "stop receipt is missing")
        for failure, message in [("skipped", "flush was not confirmed"), ("failed", "guest flush failed"),
                                 ("mismatching", "foreign attempt")]:
            require(mode != failure, message)
        require(os.environ.get("FAKE_MICRO_FLUSH_REFUSE") != "true", "flush was not confirmed")
        if self.state.exists():
            require(self.state.read_text().strip() == "running", "guest agent unavailable")
            self.stop_records()
            self.state.unlink()
        elif mode == "matching":
            self.stop_records()
        else:
            self.key["disk_id"] = self.disk()
            self.stop_hashes()

    def stop_hashes(self):
        receipt = raw(self.receipt)
        doc = json.loads(receipt)
        proof = doc.get("vz_retirement_proof", {})
        require(all(doc.get(k) == v for k, v in self.key.items()) and doc.get("flush") == "confirmed",
                "fixture receipt binding mismatch")
        hashes = dict(stop_receipt_sha256=digest(receipt), terminal_sha256=digest(raw(self.terminal)),
                      stop_intent_sha256=digest(raw(self.intent)), flush_witness_sha256=digest(raw(self.flush)))
        require(all(proof.get(k) == v for k, v in hashes.items() if k != "stop_receipt_sha256"),
                "fixture exact Stop proof changed")
        require(read(self.pointer) == {"attempt_id":self.key["attempt_id"]}, "fixture current receipt changed")
        return hashes

    def purge(self, disk_id, flush):
        require(flush == "true", "fixture purge requires confirmed flush")
        require(not self.state.exists(), "fixture runtime is not stopped")
        self.key["disk_id"] = disk_id
        hashes = self.stop_hashes()
        control = read(self.intent)["control_scope"]
        context = dict(root=identity(self.root), locks=identity(self.locks), guard=identity(self.guard),
                       receipts=identity(self.receipts.parent), machine=identity(self.receipts))
        stamp = dict(binding=self.key, state_root=context["root"], directory=control["instance"])
        generation = self.key["generation"]
        prepared_path = self.receipts / f"purge.{generation}.prepared.json"
        completed_path = self.receipts / f"purge.{generation}.completed.json"

        def record(phase):
            return dict(schema=2, phase=phase, context=context, stamp=stamp)

        if self.slot.exists():
            require(not self.slot.is_symlink() and identity(self.slot) == stamp["directory"]
                    and self.disk() == disk_id, "invalid disk.json proof or replaced fixture slot")
            leaves = list(self.slot.iterdir())
            require({p.name for p in leaves} == {"instance.conf", "overlay.img", "disk.json"}
                    and all(p.is_file() and not p.is_symlink() for p in leaves), "foreign fixture slot")
            prepared = put(prepared_path, record("prepared"), True)
            for leaf in leaves:
                leaf.unlink()
            self.slot.rmdir()
            completed = put(completed_path, record("completed"), True)
        else:
            prepared, completed = raw(prepared_path), raw(completed_path)
            require(json.loads(prepared) == record("prepared")
                    and json.loads(completed) == record("completed"), "fixture replay mismatch")

        reply = dict(schema="veltile.dev/vz-purge-completion/v1", **self.key,
                     prepared_sha256=digest(prepared), completed_sha256=digest(completed), **hashes)
        mode = os.environ.get("FAKE_MICRO_PURGE_REPLY", "")
        if mode == "empty":
            return
        if mode == "wrong":
            reply["completed_sha256"] = "f" * 64
        print(json.dumps(reply, separators=(",", ":")))


if __name__ == "__main__":
    try:
        mode, root, name, owner, generation, attempt, *args = sys.argv[1:]
        scope = Scope(root, name, owner, generation, attempt)
        if mode == "stop":
            scope.stop(args[0])
        elif mode == "purge":
            scope.purge(args[0], args[1])
        else:
            require(False, "unsupported fixture verb")
    except (OSError, ValueError, KeyError) as error:
        require(False, f"fixture proof refused: {error}")
