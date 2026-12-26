//! Authenticated live journal pages of the exact managed VZ guest.
//! The engine independently authenticates the same bound provider stream;
//! the app checks the scope and typed response without trusting guest text.
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
const MAX_EVENTS: usize = 128;
const MAX_PAGE: usize = 16 * 1024 + 1;
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Kind {
    AgentInitialized,
    ExecReplied,
    ExecRefused,
    CopyCompleted,
    CopyRefused,
    ExportCompleted,
    ExportRefused,
}
impl Kind {
    const fn label(self) -> &'static str {
        match self {
            Self::AgentInitialized => "agent_initialized",
            Self::ExecReplied => "exec_replied",
            Self::ExecRefused => "exec_refused",
            Self::CopyCompleted => "copy_completed",
            Self::CopyRefused => "copy_refused",
            Self::ExportCompleted => "export_completed",
            Self::ExportRefused => "export_refused",
        }
    }
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Event {
    sequence: u64,
    millis: u64,
    kind: Kind,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    schema_version: u8,
    name: String,
    owner_run_id: String,
    generation: String,
    attempt_id: String,
    source: String,
    oldest: u64,
    next: u64,
    events: Vec<Event>,
}
struct Request<'a> {
    name: &'a str,
    owner: &'a str,
    generation: &'a str,
    attempt: &'a str,
    cursor: u64,
}
fn decode(raw: &[u8], request: &Request<'_>) -> Result<Journal> {
    if raw.len() > MAX_PAGE {
        bail!("guest journal frame exceeds bound");
    }
    let body = raw
        .strip_suffix(b"\n")
        .ok_or_else(|| anyhow::anyhow!("guest journal frame missing newline"))?;
    let page: Journal = serde_json::from_slice(body)?;
    let canonical = serde_json::to_vec(&serde_json::to_value(&page)?)?;
    if canonical != body
        || page.schema_version != 1
        || page.source != "live_agent"
        || page.name != request.name
        || page.owner_run_id != request.owner
        || page.generation != request.generation
        || page.attempt_id != request.attempt
    {
        bail!("guest journal frame or exact attempt binding differs");
    }
    let cursor = request.cursor;
    let oldest = page.oldest;
    let next = page.next;
    let first = oldest.max(cursor);
    if oldest >= next
        || cursor > next
        || next - oldest > MAX_EVENTS as u64
        || next - first != page.events.len() as u64
        || page
            .events
            .iter()
            .enumerate()
            .any(|(i, event)| event.sequence != first + i as u64)
        || page.events.windows(2).any(|w| w[0].millis > w[1].millis)
    {
        bail!("guest journal cursor interval is invalid");
    }
    Ok(page)
}
fn render(page: &Journal, cursor: u64) -> Result<String> {
    use std::fmt::Write as _;
    let mut text = String::new();
    if page.oldest > cursor {
        text.push_str("[earlier log data no longer available]\n");
    }
    for event in &page.events {
        writeln!(
            text,
            "{} +{}ms {}",
            event.sequence,
            event.millis,
            event.kind.label()
        )?;
    }
    Ok(text)
}
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(super) fn read(
    scope: &super::ProjectScope,
    machine: &str,
    run: &super::MachineRun,
    budget: super::LogsBudget,
) -> Result<Option<String>> {
    // Unpinned/legacy local runtime state is not a live journal admission.
    // Provider logs remain available; do not launch an unpinned executable.
    if std::env::var_os("VMCRATE_MICRO_SHA256").is_none() {
        return Ok(None);
    }
    let request = Request {
        name: machine,
        owner: &scope.owner,
        generation: &run.generation,
        attempt: &run.attempt_id,
        cursor: 0,
    };
    let cfg = &scope.ctx.cfg;
    require_live(cfg, &request, budget)?;
    super::logs_deadline(budget)?;
    let out = query_bound_page(cfg, &request, budget)?;
    // Even an unsupported peer result belongs only to the exact current
    // run. Observe again before interpreting the bytes.
    require_live(cfg, &request, budget)?;
    super::logs_deadline(budget)?;
    if out.status.code() == Some(131) && out.stdout.is_empty() {
        return Ok(None);
    }
    if !out.status.success() {
        bail!("bound guest journal failed or is unconfirmed");
    }
    let page = decode(&out.stdout, &request)?;
    render(&page, request.cursor).map(Some)
}
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn query_bound_page(
    cfg: &crate::config::Config,
    request: &Request<'_>,
    budget: super::LogsBudget,
) -> Result<std::process::Output> {
    let mut command = crate::backends::micro::vmicro_command(cfg)?;
    crate::backends::run_bounded(
        command.args([
            "guest-logs",
            "--name",
            request.name,
            "--owner",
            request.owner,
            "--generation",
            request.generation,
            "--attempt",
            request.attempt,
            "--cursor",
            &request.cursor.to_string(),
        ]),
        budget.remaining(),
        "vmicro bound guest journal",
    )
}
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn require_live(
    cfg: &crate::config::Config,
    request: &Request<'_>,
    budget: super::LogsBudget,
) -> Result<()> {
    super::logs_deadline(budget)?;
    let observed = crate::api::observe_project_run_detail_until(
        cfg,
        request.name,
        request.owner,
        request.generation,
        request.attempt,
        budget.deadline,
    )?
    .ok_or_else(|| anyhow::anyhow!("guest journal exact live run is missing"))?;
    if observed.state != "running"
        || observed.attempt_id.as_deref() != Some(request.attempt)
        || !observed.capabilities.peer_v2
    {
        bail!("guest journal current attempt or agent readiness is unconfirmed");
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    fn request(cursor: u64) -> Request<'static> {
        Request {
            name: "smoke",
            owner: "owner",
            generation: "generation",
            attempt: "attempt",
            cursor,
        }
    }
    fn fixture() -> Value {
        json!({"schema_version":1,"name":"smoke","owner_run_id":"owner","generation":"generation","attempt_id":"attempt","source":"live_agent","oldest":4,"next":6,"events":[{"sequence":4,"millis":50,"kind":"agent_initialized"},{"sequence":5,"millis":60,"kind":"exec_replied"}]})
    }
    fn frame(value: &Value) -> Vec<u8> {
        let mut raw = serde_json::to_vec(value).unwrap();
        raw.push(b'\n');
        raw
    }
    #[test]
    fn guest_journal_page_requires_exact_identity_and_explicit_gap() {
        let page = decode(&frame(&fixture()), &request(0)).unwrap();
        assert_eq!(
            render(&page, 0).unwrap(),
            "[earlier log data no longer available]\n4 +50ms agent_initialized\n5 +60ms exec_replied\n"
        );
        for key in ["name", "owner_run_id", "generation", "attempt_id", "source"] {
            let mut bad = fixture();
            bad[key] = "foreign".into();
            assert!(decode(&frame(&bad), &request(0)).is_err());
        }
        let mut bad = fixture();
        bad["extra"] = true.into();
        assert!(decode(&frame(&bad), &request(0)).is_err());
    }
    #[test]
    fn guest_journal_page_refuses_unknown_event_sequence_clock_and_excess_extent() {
        for (field, value) in [
            ("kind", json!("untrusted freeform")),
            ("sequence", json!(7)),
            ("millis", json!(49)),
        ] {
            let mut bad = fixture();
            bad["events"][1][field] = value;
            assert!(decode(&frame(&bad), &request(0)).is_err());
        }
        let mut bad = fixture();
        bad["next"] = json!(200);
        assert!(decode(&frame(&bad), &request(0)).is_err());
        let mut raw = frame(&fixture());
        raw.push(b'\n');
        assert!(decode(&raw, &request(0)).is_err());
        assert!(decode(&vec![0; MAX_PAGE + 1], &request(0)).is_err());
    }
    #[test]
    fn guest_journal_nonzero_cursor_and_empty_end_page_follow_protocol() {
        let mut value = fixture();
        value["events"].as_array_mut().unwrap().remove(0);
        let page = decode(&frame(&value), &request(5)).unwrap();
        assert_eq!(render(&page, 5).unwrap(), "5 +60ms exec_replied\n");
        let mut value = fixture();
        value["events"] = json!([]);
        assert!(decode(&frame(&value), &request(6)).is_ok());
        assert!(decode(&frame(&value), &request(7)).is_err());
    }
}
