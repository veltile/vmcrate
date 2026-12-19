use crate::application::project::{Condition, ProjectReport};
use anyhow::Result;

pub(super) fn report_json(report: &ProjectReport) -> Result<String> {
    let mut value = serde_json::to_value(report)?;
    value["version"] = serde_json::json!(2);
    Ok(serde_json::to_string_pretty(&value)?)
}

pub(super) fn plan_human<'a>(actions: impl Iterator<Item = (&'a str, &'a str)>) {
    println!("MACHINE\tACTION");
    for (name, action) in actions {
        println!("{name}\t{action}");
    }
}

pub(super) fn report_human(report: &ProjectReport) {
    println!("MACHINE\tPHASE\tCONDITIONS\tBINDING\tDIAGNOSTICS");
    for machine in &report.machines {
        let conditions = machine
            .conditions
            .iter()
            .map(|condition| match condition {
                Condition::Runtime(value) => format!("runtime={value:?}"),
                Condition::AgentReady => "agent_ready".to_owned(),
                Condition::Binding(value) => format!("binding={value:?}"),
            })
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "{}\t{:?}\t{}\t{:?}\t{}",
            machine.key.machine,
            machine.phase,
            conditions,
            machine.binding,
            machine
                .diagnostics
                .iter()
                .map(|d| d.code)
                .collect::<Vec<_>>()
                .join(",")
        );
    }
}
