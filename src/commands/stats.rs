//! Present a single read-only observation from the guest collector.

use crate::ctx::Ctx;
use crate::metrics::GuestStatsStatus;
use anyhow::Result;

/// Read and render guest stats for one registered VM.
pub fn run(ctx: &Ctx, raw_name: &str, json: bool, via_ssh: bool) -> Result<i32> {
    let name = ctx.normalize_name(raw_name)?;
    ctx.state.require_vm(&name)?;
    let cfg = ctx.config_for_vm(&name)?;
    let stats = if via_ssh {
        crate::api::vm_guest_stats_via_ssh(&cfg, &ctx.state, &name)?
    } else {
        crate::api::vm_guest_stats(&cfg, &name)?
    };

    if json {
        println!("{}", serde_json::to_string(&stats)?);
        return Ok(0);
    }

    println!("guest stats: {name}");
    if let Some(sample) = stats.sample {
        let display =
            |field: Option<u64>| field.map_or_else(|| "unavailable".to_owned(), |v| v.to_string());
        println!("uptime (ms): {}", display(sample.uptime_ms));
        println!(
            "CPU ticks (busy / total): {} / {}",
            display(sample.cpu_busy_ticks),
            display(sample.cpu_total_ticks)
        );
        println!(
            "memory (available / total bytes): {} / {}",
            display(sample.mem_available_bytes),
            display(sample.mem_total_bytes)
        );
    } else {
        let reason = match stats.status {
            GuestStatsStatus::Unsupported => "unsupported (no guest collector)",
            GuestStatsStatus::Unreachable => "unreachable (guest agent did not respond)",
            GuestStatsStatus::Absent => "absent (runtime instance does not exist)",
            GuestStatsStatus::RecordError => "unavailable (runtime instance state is invalid)",
            GuestStatsStatus::Ok => "unavailable",
        };
        println!("status: {reason}");
    }
    Ok(0)
}
