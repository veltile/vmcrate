//! CLI integration tests for delegated VM commands.
#![cfg(unix)]

mod common;
use common::{assert_fail, assert_success, setup};
use std::fs;

/// A well-formed digest for cases refused before any bundle is looked at.
const SOME_DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn base(env: &common::Env) -> [(&'static str, &'static str); 2] {
    // The binary path lives under the per-test temp directory, so leak the
    // owned string for this test process's short lifetime.
    let path: &'static str = Box::leak(
        env.micro_shim
            .to_string_lossy()
            .into_owned()
            .into_boxed_str(),
    );
    [("VMCRATE_BACKEND", "micro"), ("VMCRATE_MICRO_BIN", path)]
}

fn prepare_owner(env: &common::Env, vars: &[(&str, &str)]) {
    let image = env.tmp.join("owner-image");
    fs::create_dir_all(&image).unwrap();
    fs::write(image.join("vmlinux"), b"VMLINUX").unwrap();
    fs::write(image.join("rootfs.ext4"), b"ROOTFS").unwrap();
    let create = env.run(
        &[
            "create",
            &env.vm,
            "--os",
            "linux",
            "--image",
            image.to_str().unwrap(),
        ],
        vars,
    );
    assert_success(&create, "create delegation owner");
    let path = env.state_dir().join(format!("{}.conf", env.vm));
    let mut conf = fs::read_to_string(&path).unwrap();
    conf.push_str("RUN_ID=run-owner-1\n");
    fs::write(path, conf).unwrap();
}

fn write_policy(env: &common::Env, allow: bool, digest: &str) {
    let path = env.tmp.join("home/.config/vmcrate/delegation.toml");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let allowlist = if allow {
        format!("[\"{digest}\"]")
    } else {
        "[]".into()
    };
    fs::write(path, format!("max_concurrent_micro=4\nmax_cpu=4\nmax_memory_mb=2048\nwall_clock_budget_secs=120\nimage_allowlist={allowlist}\n")).unwrap();
}

fn delegate_args<'a>(env: &'a common::Env, digest: &'a str) -> Vec<&'a str> {
    // Leak is bounded by the per-test temp dir lifetime, matching `base`.
    let image: &'a str = Box::leak(
        env.tmp
            .join("delegated-bundle")
            .to_string_lossy()
            .into_owned()
            .into_boxed_str(),
    );
    vec![
        "delegate",
        &env.vm,
        "--digest",
        digest,
        "--image",
        image,
        "--cmd",
        "echo delegated",
        "--cpu",
        "2",
        "--memory",
        "512",
        "--idem",
        "idem-1",
    ]
}

/// Materialize the local bundle the resolver accepts and return its real
/// canonical digest: policy and requests pin actual bundle digests, never
/// a fixed placeholder string.
fn write_bundle(env: &common::Env) -> String {
    let bundle = env.tmp.join("delegated-bundle");
    fs::create_dir_all(&bundle).unwrap();
    fs::write(bundle.join("vmlinux"), b"VMLINUX").unwrap();
    fs::write(bundle.join("rootfs.ext4"), b"ROOTFS").unwrap();
    common::canonical_bundle_digest(&bundle)
}

/// An expired lease must be reaped at the next admission: its instance is
/// stopped through the backend, its record is revoked, and the freed
/// concurrency slot admits the new request.
#[test]
fn delegation_admission_reaps_expired_leases_before_issuing() {
    let env = setup("delegate-reap");
    let vars = base(&env);
    prepare_owner(&env, &vars);
    let digest = write_bundle(&env);
    write_policy(&env, true, &digest);
    // A strict budget: without reaping, the expired record below would
    // block this admission outright.
    let policy_path = env.tmp.join("home/.config/vmcrate/delegation.toml");
    let policy = fs::read_to_string(&policy_path)
        .unwrap()
        .replace("max_concurrent_micro=4", "max_concurrent_micro=1");
    fs::write(&policy_path, policy).unwrap();
    // Pre-seed the journal with one expired, unrevoked lease.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let record = serde_json::json!({
        "idem-expired": {
            "idempotency_key": "idem-expired",
            "request_hash": "sha256:00",
            "run_id": "run-owner-1",
            "timestamp_unix": now - 600,
            "lease": {
                "micro_id": "micro-idem-expired",
                "owner_run_id": "run-owner-1",
                "guest_socket_path": "delegation/run-owner-1/idem-expired.sock",
                "generation": "aabbccdd",
                "expiry_unix": now - 300,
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
    // Register the expired instance with the micro backend so the reaper's
    // stop is observable through the shim (an unregistered stop is a no-op).
    let registry = env.state_dir().join("micro/micro-idem-expired");
    fs::create_dir_all(&registry).unwrap();
    fs::write(
        registry.join("instance.conf"),
        "IMAGE=bundle\nOWNER_RUN_ID=run-owner-1\n",
    )
    .unwrap();
    fs::write(env.tmp.join("fake/state.micro-idem-expired"), "running\n").unwrap();
    fs::write(
        env.tmp.join("fake/binding.micro-idem-expired.json"),
        r#"{"generation":"aabbccdd","owner_run_id":"run-owner-1"}"#,
    )
    .unwrap();

    let tart_default = [("VMCRATE_BACKEND", "tart"), vars[1]];
    let result = env.run(&delegate_args(&env, &digest), &tart_default);
    assert_success(&result, "admission after reaping an expired lease");
    assert!(
        env.micro_calls_log()
            .lines()
            .any(|l| l == "stop --name micro-idem-expired --generation aabbccdd --attempt aabbccdd --owner run-owner-1"),
        "the expired instance must be stopped: {}",
        env.micro_calls_log()
    );
    let journal: serde_json::Value =
        serde_json::from_slice(&fs::read(env.state_dir().join("delegation-journal.json")).unwrap())
            .unwrap();
    assert_eq!(journal["idem-expired"]["lease"]["revoked"], true);
    assert_eq!(journal["idem-expired"]["lease"]["phase"], "released");
    assert!(
        !env.calls_log()
            .lines()
            .any(|line| line.contains("micro-idem"))
    );
    assert!(journal.get("idem-1").is_some(), "{journal}");
    assert_eq!(journal["idem-1"]["lease"]["revoked"], false);
}

#[test]
fn delegation_policy_rejects_unallowlisted_digest_before_spawn() {
    let env = setup("delegate-denied");
    let vars = base(&env);
    prepare_owner(&env, &vars);
    // An empty allowlist refuses every digest before anything is resolved.
    write_policy(&env, false, "");
    let result = env.run(&delegate_args(&env, SOME_DIGEST), &vars);
    assert_fail(&result, "unallowlisted delegation digest");
    assert!(String::from_utf8_lossy(&result.stderr).contains("not allowlisted"));
    assert!(!env.micro_calls_log().contains("spawn"));
}

/// A digest with no local bundle cannot be materialized: the resolver fails
/// closed before any journal or registry write instead of cloning a name
/// that can never boot — and the failed lookup consumes no quota.
#[test]
fn delegation_refuses_digest_only_without_a_local_bundle() {
    let env = setup("delegate-digest-only");
    let vars = base(&env);
    prepare_owner(&env, &vars);
    let digest = write_bundle(&env);
    write_policy(&env, true, &digest);
    let mut args = delegate_args(&env, &digest);
    let image_pos = args.iter().position(|a| *a == "--image").unwrap();
    args.drain(image_pos..image_pos + 2);
    let result = env.run(&args, &vars);
    assert_fail(
        &result,
        "unresolvable digest-only delegation must not spawn",
    );
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("no usable entry"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!env.micro_calls_log().contains("clone"));
    assert!(!env.micro_calls_log().contains("spawn"));
    // Resolution precedes admission: no lease record, no registry entry.
    assert!(
        !env.state_dir().join("delegation-journal.json").exists(),
        "an unresolvable image must not create a lease"
    );
    assert!(
        !env.state_dir().join("micro/micro-idem-1").exists(),
        "an unmaterialized lease must not create a micro registry entry"
    );
}

/// An unusable --image path must fail the same closed way.
#[test]
fn delegation_refuses_an_incomplete_local_bundle() {
    let env = setup("delegate-bad-bundle");
    let vars = base(&env);
    prepare_owner(&env, &vars);
    let digest = write_bundle(&env);
    write_policy(&env, true, &digest);
    fs::create_dir_all(env.tmp.join("incomplete-bundle")).unwrap();
    let mut args = delegate_args(&env, &digest);
    let image_pos = args.iter().position(|a| *a == "--image").unwrap();
    args[image_pos + 1] = Box::leak(
        env.tmp
            .join("incomplete-bundle")
            .to_string_lossy()
            .into_owned()
            .into_boxed_str(),
    );
    let result = env.run(&args, &vars);
    assert_fail(&result, "incomplete bundle must not spawn");
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("missing required file 'vmlinux'"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!env.micro_calls_log().contains("spawn"));
}

/// Digest-only delegation succeeds when the vmicro manifest records the
/// bundle: the recorded path is materialized, cloned, and spawned.
#[test]
fn delegation_resolves_a_digest_through_the_vmicro_manifest() {
    let env = setup("delegate-manifest-hit");
    let vars = base(&env);
    prepare_owner(&env, &vars);
    let digest = write_bundle(&env);
    write_policy(&env, true, &digest);
    // The shim's manifest answer: the bundle path for any digest lookup.
    let bundle = env.tmp.join("delegated-bundle");
    fs::write(
        env.tmp.join("fake/image-resolve-answer"),
        bundle.to_string_lossy().as_bytes(),
    )
    .unwrap();
    let mut args = delegate_args(&env, &digest);
    let image_pos = args.iter().position(|a| *a == "--image").unwrap();
    args.drain(image_pos..image_pos + 2);

    let result = env.run(&args, &vars);
    assert_success(&result, "digest-only delegation via the manifest");
    let spec: serde_json::Value =
        serde_json::from_slice(&fs::read(env.tmp.join("fake/spawn-spec.json")).unwrap()).unwrap();
    assert_eq!(
        spec["image"],
        bundle.to_string_lossy().into_owned(),
        "the spawn spec must reference the manifest-resolved bundle"
    );
    let marker = env.state_dir().join("micro/micro-idem-1/instance.conf");
    let marker_text = fs::read_to_string(&marker).unwrap();
    assert!(
        marker_text.contains(&format!("IMAGE={}", bundle.to_string_lossy())),
        "{marker_text}"
    );
}

/// An instance marker without a journal record is partial state from an
/// earlier attempt: the admission refuses instead of reporting success, and
/// never cleans the marker up automatically.
#[test]
fn delegation_refuses_a_partial_instance_marker_without_a_journal_record() {
    let env = setup("delegate-partial-marker");
    let vars = base(&env);
    prepare_owner(&env, &vars);
    let digest = write_bundle(&env);
    write_policy(&env, true, &digest);
    let registry = env.state_dir().join("micro/micro-idem-1");
    fs::create_dir_all(&registry).unwrap();
    fs::write(registry.join("instance.conf"), "IMAGE=bundle\n").unwrap();

    let result = env.run(&delegate_args(&env, &digest), &vars);
    assert_fail(&result, "a partial marker must not read as success");
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("already exists; refusing delegation"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        !env.micro_calls_log().contains("spawn"),
        "{}",
        env.micro_calls_log()
    );
    assert!(
        registry.join("instance.conf").is_file(),
        "the marker is left exactly as found: no automatic cleanup"
    );
    assert!(!env.state_dir().join("delegation-journal.json").exists());
    let repeated = env.run(&delegate_args(&env, &digest), &vars);
    assert_fail(&repeated, "repeated collision must still refuse");
    assert!(!env.micro_calls_log().contains("spawn"));
    fs::remove_dir_all(&registry).unwrap();
    let fresh = env.run(&delegate_args(&env, &digest), &vars);
    assert_success(&fresh, "same key succeeds after collision is removed");
}

#[test]
fn unsupported_provider_does_not_issue_a_lease() {
    let env = setup("delegate-unsupported-provider");
    let mut vars = base(&env).to_vec();
    prepare_owner(&env, &vars);
    let digest = write_bundle(&env);
    write_policy(&env, true, &digest);
    vars.push(("FAKE_MICRO_DELEGATED_SPAWN", "false"));
    let refused = env.run(&delegate_args(&env, &digest), &vars);
    assert_fail(&refused, "legacy provider must fail admission");
    assert!(!env.state_dir().join("delegation-journal.json").exists());
    assert!(!env.micro_calls_log().lines().any(|line| line == "spawn"));
}

#[test]
fn spawn_failure_records_unknown_and_keeps_quota_held() {
    let env = setup("delegate-spawn-unknown");
    let vars = base(&env);
    prepare_owner(&env, &vars);
    let digest = write_bundle(&env);
    write_policy(&env, true, &digest);
    let policy_path = env.tmp.join("home/.config/vmcrate/delegation.toml");
    let text = fs::read_to_string(&policy_path)
        .unwrap()
        .replace("max_concurrent_micro=4", "max_concurrent_micro=1");
    fs::write(policy_path, text).unwrap();
    let mut failure_env = vars.to_vec();
    failure_env.push(("FAKE_MICRO_SPAWN_EXIT", "1"));
    let first = env.run(&delegate_args(&env, &digest), &failure_env);
    assert_fail(&first, "spawn failure must be recorded as uncertain");
    let spawn_count = || {
        env.micro_calls_log()
            .lines()
            .filter(|line| *line == "spawn")
            .count()
    };
    assert_eq!(spawn_count(), 1, "the fake runtime must receive the spawn");
    let replay = env.run(&delegate_args(&env, &digest), &vars);
    assert_fail(
        &replay,
        "an unknown lease must not report a successful replay",
    );
    assert_eq!(spawn_count(), 1, "the replay must not spawn again");
    let journal: serde_json::Value =
        serde_json::from_slice(&fs::read(env.state_dir().join("delegation-journal.json")).unwrap())
            .unwrap();
    assert_eq!(journal["idem-1"]["lease"]["phase"], "unknown");
    let mut next = delegate_args(&env, &digest);
    let idem_index = next.iter().position(|arg| *arg == "idem-1").unwrap();
    next[idem_index] = "idem-2";
    let refused = env.run(&next, &vars);
    assert_fail(&refused, "unknown phase continues holding quota");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("concurrency limit"));
}

#[test]
fn delegation_journal_is_idempotent_and_owner_stop_stops_micro() {
    let env = setup("delegate-valid");
    let vars = base(&env);
    prepare_owner(&env, &vars);
    let digest = write_bundle(&env);
    write_policy(&env, true, &digest);
    let args = delegate_args(&env, &digest);
    let first = env.run(&args, &vars);
    assert_success(&first, "delegation spawn");
    let out = String::from_utf8_lossy(&first.stdout);
    assert!(
        out.contains("lease:") && out.contains("guest socket:"),
        "{out}"
    );
    let spec: serde_json::Value =
        serde_json::from_slice(&fs::read(env.tmp.join("fake/spawn-spec.json")).unwrap()).unwrap();
    assert_eq!(spec["name"], "micro-idem-1");
    // Ownership travels flat so vmicro binds it into its runtime record; the
    // command is host-side metadata and never crosses the spawn wire.
    assert_eq!(spec["owner_run_id"], "run-owner-1");
    assert!(spec.get("delegation").is_none(), "{}", spec);
    assert!(spec.get("cmd").is_none(), "{}", spec);
    let calls_before = env
        .micro_calls_log()
        .lines()
        .filter(|l| l == &"spawn")
        .count();
    let again = env.run(&args, &vars);
    assert_success(&again, "idempotent delegation");
    assert_eq!(out, String::from_utf8_lossy(&again.stdout));
    assert_eq!(
        calls_before,
        env.micro_calls_log()
            .lines()
            .filter(|l| l == &"spawn")
            .count()
    );
    let journal: serde_json::Value =
        serde_json::from_slice(&fs::read(env.state_dir().join("delegation-journal.json")).unwrap())
            .unwrap();
    assert!(journal.get("idem-1").is_some());
    let stop = env.run(&["stop", &env.vm], &vars);
    assert_success(&stop, "owner stop");
    let spawn: serde_json::Value =
        serde_json::from_slice(&fs::read(env.tmp.join("fake/spawn-spec.json")).unwrap()).unwrap();
    assert_eq!(spawn["image_digest"], digest);
    let generation = spawn["generation"].as_str().unwrap();
    // Delegation's current ownership attempt is the lease generation.
    let status_attempts = fs::read_to_string(env.tmp.join("fake/status-attempts.log")).unwrap();
    assert!(
        status_attempts
            .lines()
            .any(|line| line == format!("micro-idem-1 {generation}"))
    );
    assert!(
        env.micro_calls_log()
            .lines()
            .any(|line| line == format!("stop --name micro-idem-1 --generation {generation} --attempt {generation} --owner run-owner-1"))
    );
}

/// A bundle whose bytes do not hash to the admitted digest is refused
/// before any journal mutation: the digest string is authorization, the
/// bytes at hand are the proof (review §1).
#[test]
fn delegation_refuses_a_bundle_whose_bytes_do_not_hash_to_the_digest() {
    let env = setup("delegate-tampered-bundle");
    let vars = base(&env);
    prepare_owner(&env, &vars);
    let digest = write_bundle(&env);
    write_policy(&env, true, &digest);
    // Tamper after the policy recorded the digest: same path, other bytes.
    let bundle = env.tmp.join("delegated-bundle");
    fs::write(bundle.join("rootfs.ext4"), b"TAMPERED").unwrap();
    let result = env.run(&delegate_args(&env, &digest), &vars);
    assert_fail(&result, "a tampered bundle must not spawn");
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("refusing to clone unverified bytes"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!env.micro_calls_log().contains("clone"));
    assert!(!env.micro_calls_log().contains("spawn"));
    assert!(
        !env.state_dir().join("delegation-journal.json").exists(),
        "a tampered bundle must not create a lease"
    );
}
