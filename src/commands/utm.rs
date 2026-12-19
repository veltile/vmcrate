//! Read-only UTM inventory and creation preview, before the stateful context.

use crate::api;
use crate::cli::UtmAction;
use anyhow::Result;
use serde_json::json;

/// Serve UTM requests without adopting or changing any VM.
pub fn execute(action: UtmAction) -> Result<i32> {
    match action {
        UtmAction::Create {
            name,
            iso,
            cpus,
            memory_mib,
            disk_gib,
            dry_run,
            json,
        } => {
            if !dry_run {
                anyhow::bail!(
                    "UTM create currently requires --dry-run; no VM was created. Live creation blocked: {}.",
                    crate::utm_plan::explain_apply_blockers()
                );
            }
            let plan = api::plan_utm_create(api::UtmCreateRequest {
                name,
                installer_iso: iso,
                cpus,
                memory_mib,
                disk_gib,
            })?;
            if json {
                println!("{}", serde_json::to_string(&plan)?);
            } else {
                println!("{}", plan.summary());
            }
        }

        UtmAction::List {
            json: machine_readable,
        } => {
            let deadline =
                std::time::Instant::now() + crate::application::machines::UTM_INVENTORY_BUDGET;
            let report = api::discover_utm_machines(deadline)?;
            super::ps::print_legacy_utm_list(&report, machine_readable);
        }
        UtmAction::Status {
            uuid,
            json: machine_readable,
        } => {
            use crate::application::machines::{MachineObservation, UTM_INVENTORY_BUDGET};
            let snapshot =
                api::inspect_utm_machine(&uuid, std::time::Instant::now() + UTM_INVENTORY_BUDGET)?;
            let uuid = snapshot.id.as_str();
            let MachineObservation::Observed(state) = snapshot.observation else {
                anyhow::bail!("UTM status did not provide a known VM state");
            };
            let state = state.as_str();
            if machine_readable {
                println!(
                    "{}",
                    json!({"schema_version": 1, "driver": "utm", "uuid": uuid, "state": state})
                );
            } else {
                println!("{uuid}\t{state}");
            }
        }
    }
    Ok(0)
}
