//! Security regression tests for delegated VM operations.
#![cfg(unix)]

mod common;

use common::{assert_fail, assert_success, out_str, setup};
use serde_json::Value;
use sha2::Digest as _;
use std::fs;

fn vars(env: &common::Env) -> [(&'static str, &'static str); 2] {
    let path: &'static str = Box::leak(
        env.micro_shim
            .to_string_lossy()
            .into_owned()
            .into_boxed_str(),
    );
    [("VMCRATE_BACKEND", "micro"), ("VMCRATE_MICRO_BIN", path)]
}

fn owner(env: &common::Env, name: &str, run_id: &str, vars: &[(&str, &str)]) {
    let image = env.tmp.join(format!("{name}-image"));
    fs::create_dir_all(&image).unwrap();
    fs::write(image.join("vmlinux"), b"VMLINUX").unwrap();
    fs::write(image.join("rootfs.ext4"), b"ROOTFS").unwrap();
    let made = env.run(
        &[
            "create",
            name,
            "--os",
            "linux",
            "--image",
            image.to_str().unwrap(),
        ],
        vars,
    );
    assert_success(&made, "create delegation owner");
    let path = env.state_dir().join(format!("{name}.conf"));
    let mut conf = fs::read_to_string(&path).unwrap();
    conf.push_str(&format!("RUN_ID={run_id}\n"));
    fs::write(path, conf).unwrap();
}

/// Materialize the delegated bundle and return its real canonical digest:
/// policy and requests pin actual bundle digests, never a placeholder.
fn ensure_bundle(env: &common::Env) -> String {
    let bundle = env.tmp.join("delegated-bundle");
    fs::create_dir_all(&bundle).unwrap();
    fs::write(bundle.join("vmlinux"), b"VMLINUX").unwrap();
    fs::write(bundle.join("rootfs.ext4"), b"ROOTFS").unwrap();
    common::canonical_bundle_digest(&bundle)
}

fn policy(env: &common::Env, max_cpu: u32, max_memory: u32) {
    let path = env.tmp.join("home/.config/vmcrate/delegation.toml");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let digest = ensure_bundle(env);
    fs::write(path, format!("max_concurrent_micro=8\nmax_cpu={max_cpu}\nmax_memory_mb={max_memory}\nwall_clock_budget_secs=120\nimage_allowlist=[\"{digest}\"]\n")).unwrap();
}

fn delegate(
    env: &common::Env,
    vm: &str,
    digest: &str,
    cpu: &str,
    memory: &str,
    idem: &str,
    vars: &[(&str, &str)],
) -> std::process::Output {
    // A resolvable local bundle: digest-only delegation fails closed.
    let bundle = env.tmp.join("delegated-bundle");
    fs::create_dir_all(&bundle).unwrap();
    fs::write(bundle.join("vmlinux"), b"VMLINUX").unwrap();
    fs::write(bundle.join("rootfs.ext4"), b"ROOTFS").unwrap();
    let bundle: &str = Box::leak(bundle.to_string_lossy().into_owned().into_boxed_str());
    env.run(
        &[
            "delegate",
            vm,
            "--digest",
            digest,
            "--image",
            bundle,
            "--cmd",
            "echo delegated",
            "--cpu",
            cpu,
            "--memory",
            memory,
            "--idem",
            idem,
        ],
        vars,
    )
}

fn journal(env: &common::Env) -> Value {
    serde_json::from_slice(&fs::read(env.state_dir().join("delegation-journal.json")).unwrap())
        .unwrap()
}

#[test]
fn forged_request_channel_rejects_invalid_idempotency_keys_before_journaling() {
    let env = setup("delegation-forged-channel");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    policy(&env, 4, 2048);
    let digest = ensure_bundle(&env);
    for (i, key) in ["../../escape", "clé", &"x".repeat(65)].iter().enumerate() {
        let out = delegate(&env, &env.vm, &digest, "2", "512", key, &v);
        assert_fail(&out, "invalid idempotency key");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("delegation ID is invalid"),
            "{}",
            out_str(&out)
        );
        assert!(
            !env.tmp.join("fake/vmicro-calls.log").exists() || env.micro_calls_log().is_empty()
        );
        assert!(
            !env.state_dir().join("delegation-journal.json").exists(),
            "invalid case {i} wrote a journal"
        );
    }
}

#[test]
fn foreign_digest_and_prefix_tricks_reject_before_spawn() {
    let env = setup("delegation-foreign-digest");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    policy(&env, 4, 2048);
    for digest in [
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "sha256:0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "sha256:aaaa",
        "sha256:",
    ] {
        let out = delegate(&env, &env.vm, digest, "2", "512", "digest-key", &v);
        assert_fail(&out, "foreign or malformed digest");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("delegation image digest"),
            "{}",
            out_str(&out)
        );
    }
    assert!(env.micro_calls_log().is_empty());
    assert!(!env.state_dir().join("delegation-journal.json").exists());
}

#[test]
fn quota_exhaustion_rejects_over_caps_and_allows_cpu_boundary() {
    let env = setup("delegation-quota");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    policy(&env, 4, 2048);
    let digest = ensure_bundle(&env);
    for (cpu, memory, expected) in [
        ("5", "512", "delegation CPU request exceeds policy"),
        ("2", "2049", "delegation memory request exceeds policy"),
    ] {
        let out = delegate(&env, &env.vm, &digest, cpu, memory, "over-cap", &v);
        assert_fail(&out, "quota policy");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(expected),
            "{}",
            out_str(&out)
        );
    }
    assert!(env.micro_calls_log().is_empty());
    let boundary = delegate(&env, &env.vm, &digest, "4", "2048", "boundary", &v);
    assert_success(&boundary, "cpu and memory policy boundary");
    assert!(env.micro_calls_log().contains("spawn"));
}

#[test]
fn lease_replay_across_owners_refuses_without_spawning_for_second_owner() {
    let env = setup("delegation-owner-replay");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    owner(&env, "sandbox-owner-b-vm", "owner-b", &v);
    policy(&env, 4, 2048);
    let digest = ensure_bundle(&env);
    let first = delegate(&env, &env.vm, &digest, "2", "512", "shared-key", &v);
    assert_success(&first, "first owner delegation");
    let second = delegate(
        &env,
        "sandbox-owner-b-vm",
        &digest,
        "2",
        "512",
        "shared-key",
        &v,
    );
    assert_fail(&second, "a different owner cannot replay the lease");
    assert!(String::from_utf8_lossy(&second.stderr).contains("another owner"));
    assert_eq!(
        env.micro_calls_log()
            .lines()
            .filter(|line| line.starts_with("spawn"))
            .count(),
        1
    );
    assert_eq!(
        journal(&env)["shared-key"]["lease"]["owner_run_id"],
        "owner-a"
    );
}

#[test]
fn owner_scoped_stop_isolation_stops_only_the_requested_owner_instance() {
    let env = setup("delegation-stop-isolation");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    owner(&env, "sandbox-owner-b-vm", "owner-b", &v);
    policy(&env, 4, 2048);
    let digest = ensure_bundle(&env);
    for (vm, key) in [(&env.vm[..], "lease-a"), ("sandbox-owner-b-vm", "lease-b")] {
        let out = delegate(&env, vm, &digest, "2", "512", key, &v);
        assert_success(&out, "create owned lease");
    }
    let stopped = env.run(&["stop", &env.vm], &v);
    assert_success(&stopped, "stop owner A");
    let calls = env.micro_calls_log();
    let record = journal(&env);
    let generation = record["lease-a"]["lease"]["generation"].as_str().unwrap();
    assert!(calls.contains(&format!(
        "stop --name micro-lease-a --generation {generation} --attempt {generation} --owner owner-a"
    )));
    assert!(!calls.contains("stop --name micro-lease-b --generation "));
}

#[test]
fn revoked_lease_reuse_does_not_resurrect_instance() {
    let env = setup("delegation-revoked-replay");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    policy(&env, 4, 2048);
    let digest = ensure_bundle(&env);
    let first = delegate(&env, &env.vm, &digest, "2", "512", "revoked-key", &v);
    assert_success(&first, "create lease");
    let stopped = env.run(&["stop", &env.vm], &v);
    assert_success(&stopped, "stop instance before revoked replay");
    let calls_before = env
        .micro_calls_log()
        .lines()
        .filter(|line| line.starts_with("spawn"))
        .count();
    let replay = delegate(&env, &env.vm, &digest, "2", "512", "revoked-key", &v);
    assert_fail(&replay, "released lease replay must not report success");
    assert!(String::from_utf8_lossy(&replay.stderr).contains("Released"));
    assert_eq!(
        env.micro_calls_log()
            .lines()
            .filter(|line| line.starts_with("spawn"))
            .count(),
        calls_before
    );
}

/// A live journal record naming an instance that does not exist is an
/// unconfirmed state: the replay refuses with a concrete reason instead of
/// turning history into a permission to spawn, and it neither spawns nor
/// deletes anything.
#[test]
fn replay_of_a_live_lease_without_an_instance_refuses_instead_of_respawning() {
    let env = setup("delegation-unconfirmed-replay");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    policy(&env, 4, 2048);
    // Seed the journal with a live lease whose request core matches this
    // request exactly, but materialize nothing.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let digest = ensure_bundle(&env);
    let cmd = vec!["echo delegated".to_string()];
    let canonical = serde_json::to_vec(&(&digest, &cmd, 2u32, 512u32)).unwrap();
    let hash = format!("sha256:{:x}", sha2::Sha256::digest(&canonical));
    let record = serde_json::json!({
        "live-key": {
            "idempotency_key": "live-key",
            "request_hash": hash,
            "run_id": "owner-a",
            "timestamp_unix": now,
            "lease": {
                "micro_id": "micro-live-key",
                "owner_run_id": "owner-a",
                "guest_socket_path": "delegation/owner-a/live-key.sock",
                "generation": "aabbccdd",
                "phase": "active",
                "expiry_unix": now + 3600,
                "capabilities": [],
                "revoked": false
            }
        }
    });
    fs::write(
        env.state_dir().join("delegation-journal.json"),
        serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();

    let replay = delegate(&env, &env.vm, &digest, "2", "512", "live-key", &v);
    assert_fail(&replay, "a live lease without an instance must not respawn");
    assert!(
        String::from_utf8_lossy(&replay.stderr).contains("unconfirmed"),
        "{}",
        out_str(&replay)
    );
    assert!(
        !env.micro_calls_log().contains("spawn"),
        "{}",
        env.micro_calls_log()
    );
    assert!(
        !env.state_dir().join("micro/micro-live-key").exists(),
        "an unconfirmed replay must not materialize the instance"
    );
}

/// Two real vmcrate processes race one admission with quota 1: the journal
/// file lock makes the read-check-write sequence atomic across processes,
/// so exactly one lease exists and exactly one spawn happens.
#[test]
fn concurrent_admissions_with_quota_one_produce_one_lease() {
    let env = setup("delegation-quota-race");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    owner(&env, "sandbox-owner-b-vm", "owner-b", &v);
    let digest = ensure_bundle(&env);
    // Quota 1: the second admission must be refused, not serialized into
    // two leases.
    let path = env.tmp.join("home/.config/vmcrate/delegation.toml");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(
        &path,
        format!("max_concurrent_micro=1\nmax_cpu=4\nmax_memory_mb=2048\nwall_clock_budget_secs=120\nimage_allowlist=[\"{digest}\"]\n"),
    )
    .unwrap();

    let (out_a, out_b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| delegate(&env, &env.vm, &digest, "2", "512", "race-a", &v));
        let b = scope.spawn(|| {
            delegate(
                &env,
                "sandbox-owner-b-vm",
                &digest,
                "2",
                "512",
                "race-b",
                &v,
            )
        });
        (a.join().unwrap(), b.join().unwrap())
    });
    let successes = [out_a, out_b]
        .iter()
        .filter(|out| out.status.success())
        .count();
    assert_eq!(successes, 1, "exactly one admission may win quota 1");

    let data = journal(&env);
    let keys = ["race-a", "race-b"]
        .iter()
        .filter(|key| data.get(**key).is_some())
        .count();
    assert_eq!(keys, 1, "exactly one lease in the journal: {data}");
    let spawns = env
        .micro_calls_log()
        .lines()
        .filter(|line| *line == "spawn")
        .count();
    assert_eq!(spawns, 1, "exactly one spawn: {}", env.micro_calls_log());
}

#[test]
fn teardown_on_session_end_stops_owned_delegated_instances_and_keeps_lease_record() {
    let env = setup("delegation-teardown");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    policy(&env, 4, 2048);
    let digest = ensure_bundle(&env);
    let out = delegate(&env, &env.vm, &digest, "2", "512", "teardown-key", &v);
    assert_success(&out, "create delegated instance");
    let stopped = env.run(&["stop", &env.vm], &v);
    assert_success(&stopped, "stop owner session");
    let lease = &journal(&env)["teardown-key"]["lease"];
    let generation = lease["generation"].as_str().unwrap();
    let issue: Value =
        serde_json::from_slice(&fs::read(env.tmp.join("fake/spawn-spec.json")).unwrap()).unwrap();
    assert_eq!(issue["attempt_id"], generation);
    assert!(
        fs::read_to_string(env.tmp.join("fake/status-attempts.log"))
            .unwrap()
            .lines()
            .any(|line| line == format!("micro-teardown-key {generation}"))
    );
    assert!(env.micro_calls_log().contains(&format!(
        "stop --name micro-teardown-key --generation {generation} --attempt {generation} --owner owner-a"
    )));
    assert_eq!(lease["owner_run_id"], "owner-a");
    assert_eq!(lease["revoked"], true);
    assert_eq!(lease["phase"], "released");
}

#[test]
fn confirmed_owner_stop_releases_quota_and_preserves_released_history() {
    let env = setup("delegation-owner-stop-quota");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    policy(&env, 4, 2048);
    let config = env.tmp.join("home/.config/vmcrate/delegation.toml");
    let content = fs::read_to_string(&config)
        .unwrap()
        .replace("max_concurrent_micro=8", "max_concurrent_micro=1");
    fs::write(config, content).unwrap();
    let digest = ensure_bundle(&env);
    assert_success(
        &delegate(&env, &env.vm, &digest, "2", "512", "quota-old", &v),
        "first lease",
    );
    for _ in 0..5 {
        assert_success(
            &delegate(&env, &env.vm, &digest, "2", "512", "quota-old", &v),
            "same-key replay holds one lease",
        );
    }
    assert_eq!(journal(&env).as_object().unwrap().len(), 1);
    assert_eq!(
        env.micro_calls_log()
            .lines()
            .filter(|line| line == &"spawn")
            .count(),
        1
    );
    let full = delegate(&env, &env.vm, &digest, "2", "512", "quota-full", &v);
    assert_fail(&full, "replays must not return quota before confirmed stop");
    assert!(String::from_utf8_lossy(&full.stderr).contains("concurrency limit"));
    assert_success(&env.run(&["stop", &env.vm], &v), "confirmed owner stop");
    let old = &journal(&env)["quota-old"]["lease"];
    assert_eq!(old["revoked"], true);
    assert_eq!(old["phase"], "released");
    assert_success(
        &delegate(&env, &env.vm, &digest, "2", "512", "quota-new", &v),
        "admission after owner stop",
    );
    assert!(
        journal(&env).get("quota-old").is_some(),
        "released lease history is retained"
    );
}

#[test]
fn stopping_an_unrelated_name_does_not_release_lease_quota_or_mutate_provider() {
    let env = setup("delegation-foreign-stop-quota");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    policy(&env, 4, 2048);
    let path = env.tmp.join("home/.config/vmcrate/delegation.toml");
    let config = fs::read_to_string(&path)
        .unwrap()
        .replace("max_concurrent_micro=8", "max_concurrent_micro=1");
    fs::write(path, config).unwrap();
    let digest = ensure_bundle(&env);
    assert_success(
        &delegate(&env, &env.vm, &digest, "2", "512", "owned-key", &v),
        "create lease",
    );
    let before_calls = env.micro_calls_log();
    let foreign = env.run(&["stop", "micro-foreign-key"], &v);
    assert_fail(&foreign, "an unrelated name cannot release a lease");
    assert_eq!(
        env.micro_calls_log(),
        before_calls,
        "foreign stop must not call provider"
    );
    let retained = &journal(&env)["owned-key"]["lease"];
    assert_eq!(retained["revoked"], false);
    assert_eq!(retained["phase"], "active");
    let blocked = delegate(&env, &env.vm, &digest, "2", "512", "quota-blocked", &v);
    assert_fail(&blocked, "unrelated stop must leave quota held");
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("concurrency limit"));
}

#[test]
fn reaper_refuses_mismatched_attempt_without_issuing_stop() {
    let env = setup("delegation-reap-attempt-mismatch");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    policy(&env, 4, 2048);
    let path = env.tmp.join("home/.config/vmcrate/delegation.toml");
    let config = fs::read_to_string(&path)
        .unwrap()
        .replace("max_concurrent_micro=8", "max_concurrent_micro=1");
    fs::write(path, config).unwrap();
    let digest = ensure_bundle(&env);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let record = serde_json::json!({
        "expired-key": {
            "idempotency_key": "expired-key",
            "request_hash": "sha256:00",
            "run_id": "owner-a",
            "timestamp_unix": now - 600,
            "lease": {
                "micro_id": "micro-expired-key",
                "owner_run_id": "owner-a",
                "guest_socket_path": "delegation/owner-a/expired-key.sock",
                "generation": "aabbccdd",
                "expiry_unix": now - 10,
                "capabilities": [],
                "revoked": false,
                "phase": "active"
            }
        }
    });
    fs::write(
        env.state_dir().join("delegation-journal.json"),
        serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();
    let registry = env.state_dir().join("micro/micro-expired-key");
    fs::create_dir_all(&registry).unwrap();
    fs::write(
        registry.join("instance.conf"),
        "IMAGE=bundle\nOWNER_RUN_ID=owner-a\n",
    )
    .unwrap();
    fs::write(env.tmp.join("fake/state.micro-expired-key"), "running\n").unwrap();
    fs::write(
        env.tmp.join("fake/binding.micro-expired-key.json"),
        r#"{"generation":"aabbccdd","attempt_id":"foreign-attempt","owner_run_id":"owner-a"}"#,
    )
    .unwrap();

    let out = delegate(&env, &env.vm, &digest, "2", "512", "new-key", &v);
    assert_fail(&out, "mismatched attempt keeps expired lease capacity");
    assert!(String::from_utf8_lossy(&out.stderr).contains("attempt binding is unconfirmed"));
    assert!(
        !env.micro_calls_log()
            .lines()
            .any(|line| line.starts_with("stop --name micro-expired-key "))
    );
    let after = journal(&env);
    assert_eq!(after["expired-key"]["lease"]["revoked"], false);
    assert_eq!(after["expired-key"]["lease"]["phase"], "stop_pending");
    assert!(after.get("new-key").is_none());
}

#[test]
fn legacy_status_without_attempt_id_is_diagnosed_and_left_byte_identical() {
    let env = setup("delegation-legacy-attempt");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    policy(&env, 4, 2048);
    let digest = ensure_bundle(&env);
    assert_success(
        &delegate(&env, &env.vm, &digest, "2", "512", "legacy-key", &v),
        "create legacy-compatible lease",
    );
    let binding = env.tmp.join("fake/binding.micro-legacy-key.json");
    let before = fs::read(&binding).unwrap();
    let mut legacy_vars = v.to_vec();
    legacy_vars.push(("FAKE_MICRO_LEGACY_STATUS", "true"));
    let stopped = env.run(&["stop", &env.vm], &legacy_vars);
    assert_success(&stopped, "legacy generation-bound status compatibility");
    assert!(String::from_utf8_lossy(&stopped.stderr).contains("legacy status"));
    assert_eq!(
        fs::read(&binding).unwrap(),
        before,
        "legacy binding must not be silently rewritten"
    );
}

#[test]
fn legacy_stop_receipt_is_diagnosed_and_not_rewritten() {
    let env = setup("delegation-legacy-receipt");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    policy(&env, 4, 2048);
    let digest = ensure_bundle(&env);
    assert_success(
        &delegate(&env, &env.vm, &digest, "2", "512", "legacy-receipt-key", &v),
        "create lease",
    );
    let _ = fs::remove_file(env.tmp.join("fake/state.micro-legacy-receipt-key"));
    let mut legacy_vars = v.to_vec();
    legacy_vars.push(("FAKE_MICRO_STOP_RECEIPT", "legacy"));
    let stopped = env.run(&["stop", &env.vm], &legacy_vars);
    assert_success(&stopped, "generation-bound legacy receipt compatibility");
    assert!(String::from_utf8_lossy(&stopped.stderr).contains("legacy receipt"));
    let receipt = env
        .state_dir()
        .join("micro/receipts/micro-legacy-receipt-key.json");
    let bytes = fs::read(&receipt).unwrap();
    let receipt_json: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(receipt_json.get("attempt_id").is_none());
    assert_eq!(
        fs::read(&receipt).unwrap(),
        bytes,
        "legacy receipt was rewritten"
    );
    let lease = &journal(&env)["legacy-receipt-key"]["lease"];
    assert_eq!(lease["phase"], "released");
}
