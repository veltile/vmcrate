//! Verifies the configured vmicro checksum gate through the public CLI.
#![cfg(unix)]

mod common;

use common::{assert_fail, assert_success, setup};
use sha2::{Digest, Sha256};

#[test]
fn stats_executes_only_a_candidate_matching_the_configured_digest() {
    let env = setup("micro-integrity");
    std::fs::create_dir_all(env.state_dir()).unwrap();
    std::fs::write(
        env.state_dir().join(format!("{}.conf", env.vm)),
        "BACKEND=micro\nMODE=micro\n",
    )
    .unwrap();
    let bin = env.micro_shim.to_str().unwrap();
    let digest = format!("{:x}", Sha256::digest(std::fs::read(bin).unwrap()));
    let wrong = "00".repeat(32);
    let args = ["stats", env.vm.as_str(), "--json"];
    let run = |expected| {
        env.run(
            &args,
            &[
                ("VMCRATE_BACKEND", "micro"),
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
        let refusal = run(expected);
        assert_fail(&refusal, "untrusted vmicro must not run");
        assert!(
            common::out_str(&refusal).contains(message),
            "{}",
            common::out_str(&refusal)
        );
        assert!(env.micro_calls_log().is_empty(), "untrusted vmicro did run");
    }

    let ok = run(&digest);
    assert_success(&ok, "authenticated vmicro stats");
    assert!(env.micro_calls_log().contains("stats"));
}
