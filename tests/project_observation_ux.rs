//! CLI contract checks for the production read-only project adapter.
//! Provider responses are shim-tested; no virtualization or network is required.

use std::process::Command;

#[test]
fn version_entry_does_not_require_project_scope_or_provider() {
    let output = Command::new(env!("CARGO_BIN_EXE_vmcrate"))
        .arg("--version")
        .output()
        .expect("run vmcrate version entry");
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("vmcrate"));
}

#[cfg(unix)]
mod production_adapter {
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::{
        collections::BTreeMap,
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        process::{Command, Output},
        sync::atomic::{AtomicUsize, Ordering},
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    const GENERATION: &str = "abababababababababababababababab";
    const ATTEMPT: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    const PROVIDER: &str = r#"#!/bin/sh
set -eu
[ "$#" -eq 4 ] && [ "$1" = status ] && [ "$2" = --name ] && [ "$4" = --read-only ] || exit 2
[ "$VMICRO_STATE_DIR" = "$FIXTURE_MICRO_DIR" ] || exit 2
printf '%s\n' "$*" >> "$FIXTURE_CALLS"
state=running
case "$3" in
    unavailable) state=agent_unreachable ;;
    a-slow) /bin/sleep 1.25 ;;
    b-stalled) /bin/sleep 6 ;;
esac
case "$3" in
    exact|foreign|unavailable|a-slow|b-stalled|old-agent)
        attempt="$FIXTURE_ATTEMPT"
        shutdown=true
        [ "$3" != old-agent ] || shutdown=false
        [ "$3" != foreign ] || attempt=ffffffffffffffffffffffffffffffff
        printf '{"schema_version":2,"name":"%s","pid":123,"image":"fixture","state":"%s","generation":"%s","owner_run_id":"%s","attempt_id":"%s","agent":{"peer":"v2","flush":true,"shutdown":%s}}\n' \
            "$3" "$state" "$FIXTURE_GENERATION" "$FIXTURE_OWNER" "$attempt" "$shutdown"
        exit 0 ;;
esac
# This compatibility peer has no observed attempt ID. Do not mistake a
# matching owner/generation (or the registry's expected ID) for exact binding;
# the rc orchestrator refuses such a record outright.
printf '{"schema_version":2,"name":"%s","pid":123,"image":"fixture","state":"%s","generation":"%s","owner_run_id":"%s"}\n' \
    "$3" "$state" "$FIXTURE_GENERATION" "$FIXTURE_OWNER"
"#;

    struct Fixture {
        scratch: PathBuf,
        manifest: PathBuf,
        state: PathBuf,
        scope: PathBuf,
        owner: String,
    }

    impl Fixture {
        fn new(rows: &[(&str, &str)]) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let scratch = std::env::temp_dir().join(format!(
                "vmcrate-observation-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&scratch).unwrap();
            let scratch = scratch.canonicalize().unwrap();
            let manifest = scratch.join("project.yaml");
            fs::write(
                &manifest,
                "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines: []\n",
            )
            .unwrap();
            let owner = format!(
                "p{:x}",
                Sha256::digest(manifest.as_os_str().as_encoded_bytes())
            );
            let state = scratch.join("state");
            let scope = state.join("p").join(&owner[..25]);
            fs::create_dir_all(&scope).unwrap();
            fs::create_dir(scratch.join("home")).unwrap();
            fs::create_dir(scratch.join("temp")).unwrap();
            let mut machines = BTreeMap::new();
            for (name, phase) in rows {
                let slot = scope.join("micro").join(name);
                fs::create_dir_all(&slot).unwrap();
                fs::write(
                    slot.join("instance.conf"),
                    format!("ATTEMPT_ID={ATTEMPT}\n"),
                )
                .unwrap();
                machines.insert(name, json!({
                    "phase": phase,
                    "generation": GENERATION,
                    "attempt_id": ATTEMPT,
                    "desired": { "image": "fixture", "digest": "fixture", "cpu": 1, "memory": 384, "exec": false }
                }));
            }
            fs::write(
                scope.join("project.json"),
                json!({"owner": owner, "machines": machines}).to_string(),
            )
            .unwrap();
            let fake = scratch.join("vmicro");
            fs::write(&fake, PROVIDER).unwrap();
            fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
            Self {
                scratch,
                manifest,
                state,
                scope,
                owner,
            }
        }

        fn status(&self) -> Output {
            Command::new(env!("CARGO_BIN_EXE_vmcrate"))
                .args(["project", "status", "-f"])
                .arg(&self.manifest)
                .args(["-o", "json"])
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", self.scratch.join("home"))
                .env("XDG_CONFIG_HOME", self.scratch.join("home/.config"))
                .env("TMPDIR", self.scratch.join("temp"))
                .env("VMCRATE_STATE_DIR", &self.state)
                .env("VMCRATE_MICRO_BIN", self.scratch.join("vmicro"))
                .env("FIXTURE_MICRO_DIR", self.scope.join("micro"))
                .env("FIXTURE_CALLS", self.scratch.join("calls"))
                .env("FIXTURE_GENERATION", GENERATION)
                .env("FIXTURE_ATTEMPT", ATTEMPT)
                .env("FIXTURE_OWNER", &self.owner)
                .output()
                .expect("invoke production project status")
        }

        fn calls(&self) -> Vec<String> {
            fs::read_to_string(self.scratch.join("calls"))
                .unwrap()
                .lines()
                .map(str::to_owned)
                .collect()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.scratch);
        }
    }

    /// Snapshot path set and bytes; a read-only report must not create locks,
    /// temp records, logs or change pre-existing state, including outside its scope.
    fn state_contents(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        walkdir::WalkDir::new(root)
            .into_iter()
            .map(|entry| {
                let entry = entry.unwrap();
                let bytes = entry
                    .file_type()
                    .is_file()
                    .then(|| fs::read(entry.path()).unwrap());
                (entry.path().to_owned(), bytes)
            })
            .collect()
    }

    fn report(output: Output) -> Value {
        assert_eq!(
            output.status.code(),
            Some(1),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["schema"], "veltile.dev/status/v1");
        report
    }

    #[test]
    fn status_keeps_unavailable_agent_and_legacy_binding_unknown_without_writing_state() {
        let fixture = Fixture::new(&[("running", "ready"), ("unavailable", "ready")]);
        let before = state_contents(&fixture.state);
        let report = report(fixture.status());
        assert_eq!(
            fixture.calls(),
            [
                "status --name running --read-only",
                "status --name unavailable --read-only"
            ]
        );
        assert_eq!(report["steady"], false);
        let rows = report["machines"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["machine_id"], "running");
        // The compatibility peer's record carries no attempt_id: it is
        // refused at observation, not accepted as an unconfirmed runtime.
        assert_eq!(rows[0]["runtime"], "unknown");
        assert_eq!(rows[0]["binding"], "unknown:runtime_observation_failed");
        assert_eq!(
            rows[0]["diagnostics"][0]["code"],
            "runtime_observation_failed"
        );
        assert!(
            rows[0]["diagnostics"][0]["message"]
                .as_str()
                .unwrap()
                .contains("no attempt binding"),
            "{}",
            rows[0]["diagnostics"]
        );
        assert_eq!(rows[1]["machine_id"], "unavailable");
        assert_eq!(rows[1]["phase"], "ready");
        assert_eq!(rows[1]["runtime"], "agent_unreachable");
        assert_eq!(rows[1]["binding"], "unknown:agent_unreachable");
        assert_eq!(rows[1]["diagnostics"][0]["code"], "agent_unreachable");
        assert_eq!(state_contents(&fixture.state), before);
    }

    #[test]
    fn status_reports_exact_provider_attempt_and_refuses_foreign_attempt() {
        let fixture = Fixture::new(&[("exact", "ready"), ("foreign", "ready")]);
        let before = state_contents(&fixture.state);
        let report = report(fixture.status());
        let rows = report["machines"].as_array().unwrap();
        assert_eq!(rows[0]["machine_id"], "exact");
        assert_eq!(rows[0]["binding"], "verified");
        assert_eq!(rows[0]["attempt_id"], ATTEMPT);
        assert_eq!(rows[0]["generation"], GENERATION);
        assert_eq!(rows[0]["runtime"], "running");
        assert!(
            rows[1]["diagnostics"][0]["message"]
                .as_str()
                .unwrap()
                .contains("runtime attempt binding is unconfirmed")
        );
        assert_eq!(state_contents(&fixture.state), before);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn old_running_guest_never_reports_verified_managed_readiness() {
        let fixture = Fixture::new(&[("old-agent", "ready")]);
        let before = state_contents(&fixture.state);
        let report = report(fixture.status());
        let row = &report["machines"][0];
        assert_eq!(row["phase"], "ready"); // The old recorded phase remains intact.
        assert_eq!(row["binding"], "unknown:guest_shutdown_unverified");
        assert_eq!(row["diagnostics"][0]["code"], "guest_shutdown_unverified");
        assert_eq!(state_contents(&fixture.state), before);
    }

    #[test]
    fn status_shares_a_single_deadline_with_the_runner_and_skips_later_rows() {
        let fixture = Fixture::new(&[
            ("a-slow", "ready"),
            ("b-stalled", "ready"),
            ("c-skipped", "stopped"),
        ]);
        let before = state_contents(&fixture.state);
        let started = Instant::now();
        let report = report(fixture.status());
        let elapsed = started.elapsed();
        // The report allows 2s total, not 2s on top of the first probe's 1.25s.
        assert!(elapsed < Duration::from_secs(3), "status took {elapsed:?}");
        assert_eq!(
            fixture.calls(),
            [
                "status --name a-slow --read-only",
                "status --name b-stalled --read-only"
            ]
        );
        let rows = report["machines"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["runtime"], "running");
        assert_eq!(rows[2]["phase"], "stopped"); // recorded, not a runtime observation
        for (row, name) in rows[1..].iter().zip(["b-stalled", "c-skipped"]) {
            assert_eq!(row["machine_id"], name);
            assert_eq!(row["runtime"], "unknown");
            assert_eq!(row["binding"], "unknown:runtime_observation_deadline");
            assert_eq!(
                row["diagnostics"][0]["code"],
                "runtime_observation_deadline"
            );
        }
        assert_eq!(state_contents(&fixture.state), before);
    }
}
