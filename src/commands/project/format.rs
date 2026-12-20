//! Renderers of the project reports. Every line goes through `out`, so a
//! closed reader (`| head`) never turns a report into a panic, and the same
//! observed facts feed the row, table and JSON renderings.

use crate::application::out;
use anyhow::Result;
use std::time::SystemTime;

/// The observed facts of one machine, as `project status` reports them.
pub(super) struct StatusFacts {
    pub machine: String,
    pub profile: &'static str,
    /// The recorded lifecycle phase.
    pub phase: &'static str,
    /// What the runtime and the kernel say: `running`, `stopped`,
    /// `agent_unreachable`, `unlisted`, `unknown` or
    /// `unknown (no runtime record)`.
    pub runtime: &'static str,
    /// `verified`, `missing`, or `unknown:<reason>` / `invalid:<reason>`.
    pub binding: String,
    pub attempt_id: String,
    pub generation: String,
    pub exec: bool,
    /// `age_ms` and `last_stage` of the recorded launch: how long ago the
    /// last milestone was reached, for a machine that is not steady yet.
    pub launch: serde_json::Value,
    pub diagnostics: Vec<(String, String)>,
}

impl StatusFacts {
    /// Ready and observed running by this very attempt, or Stopped and
    /// absent — with nothing to report besides.
    pub(super) fn is_steady(&self) -> bool {
        self.diagnostics.is_empty()
            && matches!(
                (self.phase, self.runtime, self.binding.as_str()),
                ("ready", "running", "verified") | ("stopped", "stopped", "missing")
            )
    }
}

/// `-o human` plan: a header, then one row per machine.
pub(super) fn plan_human<'a>(mut rows: impl Iterator<Item = (&'a str, &'a str)>) -> Result<()> {
    out::line("MACHINE\tACTION")?;
    for (name, action) in &mut rows {
        out::line(format!("{name}\t{action}"))?;
    }
    Ok(())
}

/// `-o human` status table.
pub(super) fn status_human(machines: &[StatusFacts]) -> Result<()> {
    out::line("MACHINE\tPHASE\tRUNTIME\tBINDING\tDIAGNOSTICS")?;
    for facts in machines {
        let diagnostics = facts
            .diagnostics
            .iter()
            .map(|(code, _)| code.as_str())
            .collect::<Vec<_>>()
            .join(",");
        out::line(format!(
            "{}\t{}\t{}\t{}\t{diagnostics}",
            facts.machine, facts.phase, facts.runtime, facts.binding
        ))?;
    }
    Ok(())
}

/// The `veltile.dev/status/v1` document. No host path and no debug rendering
/// travels in it: names, states and codes only.
pub(super) fn status_json(
    project: &str,
    machines: &[StatusFacts],
    observed_at: SystemTime,
    source: &str,
) -> serde_json::Value {
    let observed_at = jiff::Timestamp::try_from(observed_at)
        .map(|timestamp| timestamp.to_string())
        .unwrap_or_else(|_| "unknown".to_owned());
    serde_json::json!({
        "schema": "veltile.dev/status/v1",
        "project": project,
        "steady": machines.iter().all(StatusFacts::is_steady),
        "machines": machines.iter().map(|facts| serde_json::json!({
            "machine_id": facts.machine,
            "profile": facts.profile,
            "phase": facts.phase,
            "runtime": facts.runtime,
            "binding": facts.binding,
            "attempt_id": facts.attempt_id,
            "generation": facts.generation,
            "exec": facts.exec,
            "launch": facts.launch,
            "diagnostics": facts.diagnostics.iter().map(|(code, message)| serde_json::json!({
                "code": code,
                "message": message,
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "observed_at": observed_at,
        "source": source,
    })
}

/// `-o human` stats: one `name<TAB>value` line per field of the sample.
/// Unknown fields are absent from the sample and therefore not printed, so
/// they can never be read as zero.
pub(super) fn stats_human(document: &serde_json::Value) -> Result<()> {
    out::line(format!(
        "machine\t{}",
        document["machine_id"].as_str().unwrap_or("")
    ))?;
    let guest = &document["guest"];
    out::line(format!(
        "guest.status\t{}",
        guest["status"].as_str().unwrap_or("")
    ))?;
    if let Some(sample) = guest["observation"]["sample"].as_object() {
        for (field, value) in sample {
            let value = match value {
                serde_json::Value::String(text) => text.clone(),
                other => other.to_string(),
            };
            out::line(format!("guest.{field}\t{value}"))?;
        }
    }
    out::line("host.status\tunsupported")
}
