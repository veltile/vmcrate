//! Offline entry-point checks. No actual Apple Event or VM is launched.

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vmcrate"))
        .args(args)
        .env_clear()
        // A stateful route would reject this before running its command.
        .env("VMCRATE_BACKEND", "intentionally-invalid-driver")
        .output()
        .unwrap()
}

#[test]
fn utm_help_exposes_only_observation_and_planning_operations() {
    let output = run(&["utm", "--help"]);
    assert!(output.status.success());
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert!(stdout.contains("list"));
    assert!(stdout.contains("status"));
    assert!(stdout.contains("create"));
    assert!(!stdout.contains("start"));
    let rejected = run(&["utm", "start"]);
    assert_eq!(rejected.status.code(), Some(2));
}

#[test]
fn utm_rejects_names_before_context_or_provider_lookup() {
    let output = run(&["utm", "status", "--uuid", "Windows 11"]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = std::str::from_utf8(&output.stderr).unwrap();
    assert!(stderr.contains("provide an exact UTM VM UUID"), "{stderr}");
    assert!(!stderr.contains("intentionally-invalid-driver"), "{stderr}");
    assert!(output.stdout.is_empty());
}

#[cfg(not(target_os = "macos"))]
#[test]
fn utm_host_gate_does_not_invoke_a_provider() {
    let output = run(&["utm", "list", "--json"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        std::str::from_utf8(&output.stderr)
            .unwrap()
            .contains("available only on a macOS host")
    );
}

#[test]
fn utm_create_preview_uses_the_shared_plan_without_a_provider_or_context() {
    let output = run(&[
        "utm",
        "create",
        "win-lab",
        "--iso",
        "/fixture-does-not-exist/lab.iso",
        "--cpus",
        "4",
        "--memory-mib",
        "8192",
        "--disk-gib",
        "64",
        "--dry-run",
        "--json",
    ]);
    assert!(output.status.success(), "{:?}", output.stderr);
    let plan: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["schema_version"], 1);
    assert_eq!(plan["name"], "win-lab");
    assert_eq!(plan["cpus"], 4);
    assert_eq!(plan["disk_mib"], 65536);
    assert_eq!(plan["host_network"], "disabled");
    assert_eq!(plan["directory_share_mode"], "none");
    assert_eq!(plan["clipboard_verified"], false);
    assert_eq!(plan["installer_verified"], false);
    assert_eq!(plan["apply_ready"], false);
    assert_eq!(
        plan["apply_blockers"],
        serde_json::json!([
            "exact_utm_target",
            "verified_installer_handoff",
            "observed_vm_profile",
            "durable_ownership_receipt"
        ])
    );
    assert!(output.stderr.is_empty());
}

#[test]
fn utm_create_without_preview_is_refused_before_utm() {
    let output = run(&[
        "utm",
        "create",
        "win-lab",
        "--iso",
        "/fixture-does-not-exist/lab.iso",
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("requires --dry-run"));
    for evidence in [
        "exact verified running UTM process",
        "verified installer file to UTM",
        "actual VM UUID and isolation profile",
        "durable UUID ownership receipt without replay",
    ] {
        assert!(stderr.contains(evidence), "{stderr}");
    }
    assert!(!stderr.contains("intentionally-invalid-driver"));
}

#[test]
fn ps_and_tui_offer_explicit_utm_driver_without_live_configuration() {
    for (command, args) in [("ps", vec!["ps", "--help"]), ("tui", vec!["tui", "--help"])] {
        let help = run(&args);
        assert!(help.status.success(), "{command}: {:?}", help.stderr);
        let help = String::from_utf8(help.stdout).unwrap();
        assert!(help.contains("--driver") && help.contains("utm"), "{help}");
    }
    // Reject mismatched source selectors before initializing any provider.
    for args in [
        &["ps", "--driver", "unknown"][..],
        &["tui", "--driver", "utm", "--file", "/fixture/bewray.yaml"][..],
        &["tui", "--driver", "utm", "--vm", "managed"][..],
    ] {
        assert_eq!(run(args).status.code(), Some(2), "{args:?}");
    }
}

#[test]
#[cfg(not(target_os = "macos"))]
fn new_ps_route_refuses_non_macos_without_state_or_empty_json() {
    let output = run(&["ps", "--driver", "utm", "--json"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("available only on a macOS host"),
        "{stderr}"
    );
    assert!(!stderr.contains("intentionally-invalid-driver"), "{stderr}");
}

#[test]
fn utm_info_route_requires_exact_uuid_before_managed_context() {
    let help = run(&["info", "--help"]);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("exact UTM UUID"));
    let invalid = run(&["info", "--driver", "utm", "vm name, not uuid", "--json"]);
    assert_eq!(invalid.status.code(), Some(1));
    assert!(invalid.stdout.is_empty());
    let stderr = String::from_utf8(invalid.stderr).unwrap();
    assert!(stderr.contains("provide an exact UTM VM UUID"), "{stderr}");
    assert!(!stderr.contains("intentionally-invalid-driver"), "{stderr}");
}

#[test]
#[cfg(not(target_os = "macos"))]
fn utm_info_unsupported_host_is_failure_not_json_observation() {
    let report = run(&[
        "info",
        "--driver",
        "utm",
        "5D419106-2824-4FED-BFE1-24A7F7E253D8",
        "--json",
    ]);
    assert_eq!(report.status.code(), Some(1));
    assert!(report.stdout.is_empty());
    let stderr = String::from_utf8(report.stderr).unwrap();
    assert!(stderr.contains("UTM profile unavailable"), "{stderr}");
    assert!(!stderr.contains("intentionally-invalid-driver"), "{stderr}");
}
