use super::*;
use crate::application::project::{MachineKey, ProjectScopeKey};
use std::{fmt::Write as _, path::PathBuf};

const MANIFEST: &str = include_str!("fixtures/projection.yaml");
const SOURCE: &[u8] = include_bytes!("fixtures/api.json");
const DESTINATION: &[u8] = include_bytes!("fixtures/db.json");

fn scope() -> ProjectScopeKey {
    ProjectScopeKey(PathBuf::from("/fixture/route-project.yaml"))
}

fn run(name: &str, generation: &str, attempt: &str) -> RunKey {
    RunKey {
        machine: MachineKey {
            scope: scope(),
            machine: name.into(),
        },
        generation: generation.repeat(16),
        attempt: attempt.repeat(16),
    }
}

const fn broker() -> BrokerIdentity {
    BrokerIdentity {
        installation: [1; 16],
        incarnation: [2; 16],
    }
}

#[test]
fn exact_producer_matches_independently_consumed_wire_fixtures() -> RouteResult<()> {
    let policy = RoutePolicy::compile(scope(), MANIFEST)?;
    let source = run("api", "11", "33");
    let destination = run("db", "44", "55");
    for (local, bytes) in [(source.clone(), SOURCE), (destination.clone(), DESTINATION)] {
        let projection = project_launch(&policy, &local, broker())?;
        assert_eq!(projection.bytes, bytes);
        assert_eq!(projection.sha256, <[u8; 32]>::from(Sha256::digest(bytes)));
    }
    assert!(policy.authorize(&source, &destination, "http").is_ok());
    assert!(policy.authorize(&destination, &source, "http").is_err());
    assert!(policy.authorize(&source, &destination, "ssh").is_err());
    Ok(())
}

#[test]
fn foreign_scope_null_run_unrequested_machine_or_null_broker_refuse() -> RouteResult<()> {
    let policy = RoutePolicy::compile(scope(), MANIFEST)?;
    let good = run("api", "11", "33");
    let mut foreign = good.clone();
    foreign.machine.scope = ProjectScopeKey(PathBuf::from("/fixture/other.yaml"));
    for local in [
        foreign,
        run("api", "00", "33"),
        run("api", "11", "00"),
        run("ghost", "11", "33"),
    ] {
        assert!(project_launch(&policy, &local, broker()).is_err());
    }
    assert!(
        project_launch(
            &policy,
            &good,
            BrokerIdentity {
                installation: [0; 16],
                ..broker()
            }
        )
        .is_err()
    );
    assert!(
        project_launch(
            &policy,
            &good,
            BrokerIdentity {
                incarnation: [0; 16],
                ..broker()
            }
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn changed_epoch_never_matches_previous_projection() -> RouteResult<()> {
    let policy = RoutePolicy::compile(scope(), MANIFEST)?;
    let changed = RoutePolicy::compile(scope(), &format!("{MANIFEST}\n# revision\n"))?;
    let local = run("api", "11", "33");
    assert_ne!(
        project_launch(&policy, &local, broker())?.sha256,
        project_launch(&changed, &local, broker())?.sha256
    );
    Ok(())
}

#[test]
fn non_micro_or_direct_network_policy_never_emits_profile() -> RouteResult<()> {
    let local = run("api", "11", "33");
    for altered in [
        MANIFEST.replace("driver: micro", "driver: tart"),
        MANIFEST.replace("network: { mode: deny }", "network: { mode: allow }"),
        MANIFEST.replace("arch: arm64", "arch: x86_64"),
    ] {
        let policy = RoutePolicy::compile(scope(), &altered)?;
        assert!(project_launch(&policy, &local, broker()).is_err());
    }
    Ok(())
}

#[test]
fn aliases_collapse_to_one_wire_port_and_are_refused() -> RouteResult<()> {
    let source = MANIFEST.replace("services: [{ name: http, port: 8080, protocol: tcp }]",
        "services: [{ name: http, port: 8080, protocol: tcp }, { name: alias, port: 8080, protocol: tcp }]")
        + "  - { from: api, to: db, service: alias }\n";
    let policy = RoutePolicy::compile(scope(), &source)?;
    assert!(matches!(
        project_launch(&policy, &run("api", "11", "33"), broker()),
        Err(RouteError::InvalidPolicy)
    ));
    assert!(project_launch(&policy, &run("db", "44", "55"), broker()).is_err());
    Ok(())
}

#[test]
fn local_boot_inventory_cannot_exceed_eight_rules() -> RouteResult<()> {
    let mut source = MANIFEST.split("    services:").next().unwrap().to_owned();
    source.push_str("    services:\n");
    for i in 1..=9 {
        writeln!(
            &mut source,
            "      - {{ name: p{i}, port: {}, protocol: tcp }}",
            8000 + i
        )
        .unwrap();
    }
    source.push_str("routes:\n");
    for i in 1..=9 {
        writeln!(&mut source, "  - {{ from: api, to: db, service: p{i} }}").unwrap();
    }
    let policy = RoutePolicy::compile(scope(), &source)?;
    assert!(matches!(
        project_launch(&policy, &run("api", "11", "33"), broker()),
        Err(RouteError::Limit)
    ));
    Ok(())
}
