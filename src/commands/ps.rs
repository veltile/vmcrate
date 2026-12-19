//! `ps` — a table (docker ps) of all sandboxes from the state files + the honest tart status.

use crate::api;
use crate::application::machines::{ExternalUtmInventory, UTM_INVENTORY_BUDGET};
use crate::ctx::Ctx;
use anyhow::Result;

/// Print a table of VMs and their current states.
pub fn run(ctx: &Ctx) -> Result<i32> {
    // An uninstalled backend that no registered VM needs must not block the
    // inventory: every row observes through its own effective backend and
    // reports its own degradation; the registry read itself is the only
    // whole-command failure (review §11).
    println!(
        "{:<28} {:<8} {:<9} {:<8} {:<6} {:<16} MOUNTS",
        "NAME", "OS", "STATE", "BACKEND", "MODE", "IP"
    );
    let report = api::registered_machine_inventory(ctx)?;
    if let Some(notice) = report.notice() {
        crate::ui::warn(format!("ps: {notice}"));
    }
    for row in report.rows {
        if let Some(warning) = row.power.warning() {
            crate::ui::warn(format!(
                "ps: cannot read the state of '{}': {warning:#}",
                row.id.as_str()
            ));
        }
        // The display convention uppercases the live state; the inventory
        // model stays lowercase for structured consumers.
        let state = match row.power.state() {
            "running" => "RUNNING",
            state => state,
        };
        println!(
            "{:<28} {:<8} {:<9} {:<8} {:<6} {:<16} {}",
            row.id.as_str(),
            row.os,
            state,
            row.driver,
            row.mode,
            row.guest_ip.as_deref().unwrap_or("-"),
            row.mounts
        );
    }
    Ok(0)
}

/// Discover external UTM UUIDs without initializing managed state.
pub fn run_utm(json: bool) -> Result<i32> {
    let deadline = std::time::Instant::now() + UTM_INVENTORY_BUDGET;
    let report = api::discover_utm_machines(deadline)?;
    print_utm(&report, json);
    Ok(0)
}

fn utm_json(report: &ExternalUtmInventory) -> serde_json::Value {
    serde_json::json!({
        "schema_version": 1,
        "driver": "utm",
        "source": "provider",
        "uuids": report.utm_uuids().collect::<Vec<_>>(),
        "observation": report.observation(),
    })
}

fn print_utm(report: &ExternalUtmInventory, json: bool) {
    if json {
        println!("{}", utm_json(report));
    } else {
        let ids = report.utm_uuids();
        if ids.len() == 0 {
            println!("No VM UUIDs visible to UTM scripting.");
        } else {
            for uuid in ids {
                println!("{uuid}");
            }
        }
    }
}

/// Keep the original preview CLI output while both public routes migrate.
pub(super) fn print_legacy_utm_list(report: &ExternalUtmInventory, json: bool) {
    if json {
        println!(
            "{}",
            serde_json::json!({"schema_version": 1, "driver": "utm", "uuids": report.utm_uuids().collect::<Vec<_>>()})
        );
    } else {
        print_utm(report, false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::machines::{
        MachineInventory, MachineQueries, MachineReadFault, MachineReader, MachineScope,
        MachineService, MachineState, UtmUuid,
    };
    use std::time::Instant;

    #[test]
    fn utm_ps_json_is_provider_inventory_not_a_status_snapshot() {
        struct Fake;
        impl MachineReader for Fake {
            fn list_utm(&self, _: Instant) -> Result<Vec<UtmUuid>, MachineReadFault> {
                Ok(vec![UtmUuid::from_validated_provider_uuid(
                    "5D419106-2824-4FED-BFE1-24A7F7E253D8".into(),
                )])
            }

            fn inspect_utm(
                &self,
                _: &UtmUuid,
                _: Instant,
            ) -> Result<MachineState, MachineReadFault> {
                panic!("inventory must not inspect individual machine state")
            }
        }
        let report = MachineService(Fake)
            .list_machines(MachineScope::ExternalUtm {
                deadline: Instant::now() + UTM_INVENTORY_BUDGET,
            })
            .unwrap();
        let MachineInventory::ExternalUtm(report) = report else {
            panic!("wrong inventory source");
        };
        assert_eq!(
            utm_json(&report),
            serde_json::json!({
                "schema_version": 1,
                "driver": "utm",
                "source": "provider",
                "uuids": ["5D419106-2824-4FED-BFE1-24A7F7E253D8"],
                "observation": "not_checked",
            })
        );
    }
}
