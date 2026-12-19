//! Verifies the configured vmicro checksum gate through the project CLI:
//! an untrusted runtime binary is never executed, not by a mutation and not
//! by a guest query.
#![cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]

mod common;

use common::{assert_fail, assert_success, setup};
use sha2::{Digest, Sha256};
use std::fs;

#[test]
fn project_runs_only_a_vmicro_matching_the_configured_digest() {
    // Keep the tag short: the owner hash extends the socket path toward its limit.
    let env = setup("mi");
    let bundle = env.tmp.join("image");
    fs::create_dir_all(&bundle).unwrap();
    fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
    fs::write(bundle.join("rootfs.ext4"), b"disk").unwrap();
    let digest = common::canonical_bundle_digest(&bundle);
    let manifest = env.tmp.join("bewray.yaml");
    fs::write(
        &manifest,
        format!(
            "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: builder\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: {digest}\n"
        ),
    )
    .unwrap();
    let file = manifest.to_string_lossy().into_owned();
    let bin = env.micro_shim.to_str().unwrap();
    let trusted = format!("{:x}", Sha256::digest(fs::read(bin).unwrap()));
    let wrong = "00".repeat(32);
    let run = |args: &[&str], expected: &str| {
        env.run(
            args,
            &[
                ("VMCRATE_MICRO_BIN", bin),
                ("VMCRATE_MICRO_SHA256", expected),
            ],
        )
    };

    for (expected, message) in [
        (wrong.as_str(), "SHA-256 mismatch"),
        ("", "expected SHA-256"),
        ("not-hex", "expected SHA-256"),
    ] {
        // A static plan never reaches the runtime; the first command that
        // would execute vmicro refuses instead.
        let plan = run(&["project", "plan", "-f", &file], expected);
        assert_success(&plan, "static plan names no runtime");
        let refusal = run(&["project", "apply", "-f", &file], expected);
        assert_fail(&refusal, "untrusted vmicro must not run");
        assert!(
            common::out_str(&refusal).contains(message),
            "{}",
            common::out_str(&refusal)
        );
        assert!(
            env.micro_calls_log().is_empty(),
            "untrusted vmicro did run: {}",
            env.micro_calls_log()
        );
        assert!(
            !env.state_dir().join("p").exists(),
            "a refused runtime still wrote state"
        );
    }

    let ok = run(&["project", "apply", "-f", &file], &trusted);
    assert_success(&ok, "authenticated vmicro apply");
    let stats = run(&["project", "stats", "-f", &file, "builder"], &trusted);
    assert_success(&stats, "authenticated vmicro stats");
    assert!(env.micro_calls_log().contains("stats"));
}

/// The bundle-digest gate must tell the operator which machine refused, which
/// bundle it read, and both sides of the mismatch — before any effect, for
/// the whole set, in the static plan as well as in apply.
#[test]
fn image_digest_refusal_names_the_machine_the_bundle_and_both_digests() {
    let env = setup("dg");
    let bundle = env.tmp.join("image");
    fs::create_dir_all(&bundle).unwrap();
    fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
    fs::write(bundle.join("rootfs.ext4"), b"disk").unwrap();
    let actual = common::canonical_bundle_digest(&bundle);
    let pinned = format!("sha256:{}", "11".repeat(32));
    let manifest = env.tmp.join("bewray.yaml");
    fs::write(
        &manifest,
        format!(
            "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: probe\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: {pinned}\n"
        ),
    )
    .unwrap();
    let file = manifest.to_string_lossy().into_owned();
    let bin = env.micro_shim.to_str().unwrap();
    let trusted = format!("{:x}", Sha256::digest(fs::read(bin).unwrap()));
    let run = |args: &[&str]| {
        env.run(
            args,
            &[
                ("VMCRATE_MICRO_BIN", bin),
                ("VMCRATE_MICRO_SHA256", trusted.as_str()),
            ],
        )
    };

    for output in [
        run(&["project", "plan", "-f", &file]),
        run(&["project", "apply", "-f", &file]),
    ] {
        assert_fail(&output, "a pinned digest the bundle does not hash to");
        let text = common::out_str(&output);
        assert!(
            text.contains("project image digest mismatch for 'probe'"),
            "{text}"
        );
        assert!(
            text.contains(&format!("the manifest pins {pinned}")),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "the bundle at {} hashes to {actual}",
                env.tmp.join("image").display()
            )),
            "{text}"
        );
        assert!(text.contains("refusing to start any machines"), "{text}");
    }
    assert!(
        !env.micro_calls_log().contains("spawn"),
        "a refused digest still created a machine: {}",
        env.micro_calls_log()
    );
    assert!(
        !env.state_dir().join("p").exists(),
        "a refused digest still wrote state"
    );
}
