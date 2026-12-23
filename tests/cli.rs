//! vmcrate integration tests for the released surface.
//!
//! The legacy Docker/Compose-compatible VM manager was removed with the rc
//! branch; the only shipped product surface is the declarative `project`
//! subcommands (see `tests/legacy_removed.rs` for the parser-level removal
//! guard over a representative set of removed names). The real providers
//! never run — every call goes to the shims in tests/common.
#![cfg(unix)]
mod common;

use common::{Env, assert_fail, assert_success, out_str, setup};

use std::fs;
use std::process::Output;

/// Write one manifest into the fixture and `project validate` it.
fn validate_document(env: &Env, name: &str, body: &str) -> Output {
    let path = env.tmp.join(name);
    fs::write(&path, body).unwrap();
    env.run(&["project", "validate", path.to_str().unwrap()], &[])
}

/// The violation row naming this field and this code must be present.
fn assert_violation(violations: &[serde_json::Value], field: &str, code: &str, document: &str) {
    assert!(
        violations
            .iter()
            .any(|v| v["field"] == field && v["code"] == code),
        "{document}"
    );
}

/// The text channel names every violation with its field, code and layer.
fn assert_text_violations(out: &Output) {
    assert_fail(out, "schema violations exit non-zero");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("machines[0].driver: driver_reserved (host)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("machines[0].ttl: malformed_ttl (project)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("machines[1].name: duplicate_machine_name (project)"),
        "{stdout}"
    );
}

/// JSON mode carries the same facts, machine-readable, still redacted.
fn assert_json_violations(env: &Env) {
    let out = env.run(
        &[
            "project",
            "validate",
            env.tmp.join("bad-project.yaml").to_str().unwrap(),
            "-o",
            "json",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(1));
    let document: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(document["schema"], "veltile.dev/validate/v1");
    assert_eq!(document["valid"], false);
    let violations = document["violations"].as_array().unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v["code"] == "driver_reserved" && v["layer"] == "host"),
        "{document}"
    );
    assert_violation(
        violations,
        "machines[1].name",
        "duplicate_machine_name",
        &document.to_string(),
    );
}

/// `project validate` is the read-only admission surface: a valid
/// document exits 0, schema violations and parse refusals exit 1 with
/// redacted field paths and codes (the layer that bound them included);
/// `-o json` carries the same facts in one `veltile.dev/validate/v1`
/// document (review §15).
#[test]
fn project_validate_reports_redacted_diagnostics() {
    let env = setup("project-validate");
    let out = validate_document(
        &env,
        "good-project.yaml",
        "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: builder\n    mode: micro\n    driver: micro\n",
    );
    assert_success(&out, "a valid document");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("valid (1 machine(s))"), "{stdout}");
    assert!(
        fs::read_dir(env.state_dir()).unwrap().next().is_none(),
        "validate must not create state entries or logs"
    );

    let out = validate_document(
        &env,
        "multi-project.yaml",
        "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines: []\n---\napiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines: []\n",
    );
    // the rc project surface reports refusals through the process error
    // channel with one exit code (1); the text still names the parse problem
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("expected a single YAML document, got 2"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = validate_document(
        &env,
        "null-rule.yaml",
        "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: builder\n    policy:\n      network: null\n",
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .contains("machines[0].policy.network: explicit_null_not_allowed (project)")
    );

    let bad = validate_document(
        &env,
        "bad-project.yaml",
        "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: builder\n    driver: avf\n    ttl: 90x\n  - name: builder\n",
    );
    assert_text_violations(&bad);

    // JSON mode carries the same facts, machine-readable, still redacted.
    assert_json_violations(&env);

    let out = validate_document(
        &env,
        "unknown-field.yaml",
        "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: a\n    nickname: a\n",
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "a parse refusal exits non-zero: {:?}",
        out.status.code()
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unknown field 'nickname'"), "{stderr}");
}

#[test]
fn stack_is_no_longer_a_command() {
    // the compose->stack->compose round trip ended on docker conventions;
    // the abandoned name must fail loudly, not silently alias
    let env = setup("nostack");
    let out = env.run(&["stack", "up"], &[]);
    assert_fail(&out, "the abandoned stack name is not a command");
    let err = out_str(&out);
    assert!(err.contains("error:"), "{err}");
}
