//! Navigation and request identity for the project dashboard.

use crate::application::project::{MachineKey, ProjectReport, ProjectScopeKey};
use std::{path::PathBuf, time::Instant};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Ticket {
    pub(super) manifest: PathBuf,
    epoch: u64,
    sequence: u64,
}

pub(super) type ReportResult = Result<ProjectReport, String>;

/// One completed metrics-lane fetch: a guest sample document, or the typed
/// reason / failure message the bottom line renders.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum MetricsOutcome {
    Sample(serde_json::Value),
    Reason(String),
}

/// The metrics lane's current request for the selected machine: its ticket
/// identity and, once it arrives, the outcome. Superseded like the rows
/// lane — selection changes and `r` drop the slot, and a late reply for a
/// superseded ticket can never render.
pub(super) struct MetricsSlot {
    pub(super) ticket: Ticket,
    pub(super) machine: MachineKey,
    pub(super) outcome: Option<MetricsOutcome>,
}

pub(super) struct View {
    pub(super) manifest: PathBuf,
    epoch: u64,
    sequence: u64,
    expected: Option<Ticket>,
    observed_scope: Option<ProjectScopeKey>,
    pub(super) snapshot: Option<(Instant, ReportResult)>,
    pub(super) selection: Option<MachineKey>,
    pub(super) show_metrics: bool,
    metrics_sequence: u64,
    pub(super) metrics: Option<MetricsSlot>,
}

impl View {
    pub(super) fn new(manifest: PathBuf) -> Self {
        Self {
            manifest,
            epoch: 0,
            sequence: 0,
            expected: None,
            observed_scope: None,
            snapshot: None,
            selection: None,
            show_metrics: false,
            metrics_sequence: 0,
            metrics: None,
        }
    }

    pub(super) fn start(&mut self) -> Option<Ticket> {
        self.sequence = self.sequence.checked_add(1)?;
        let ticket = Ticket {
            manifest: self.manifest.clone(),
            epoch: self.epoch,
            sequence: self.sequence,
        };
        self.expected = Some(ticket.clone());
        Some(ticket)
    }

    /// Issue a metrics ticket for one machine, superseding any earlier
    /// metrics request. Its sequence is independent of the rows lane's.
    pub(super) fn start_metrics(&mut self, machine: MachineKey) -> Option<Ticket> {
        self.metrics_sequence = self.metrics_sequence.checked_add(1)?;
        let ticket = Ticket {
            manifest: self.manifest.clone(),
            epoch: self.epoch,
            sequence: self.metrics_sequence,
        };
        self.metrics = Some(MetricsSlot {
            ticket: ticket.clone(),
            machine,
            outcome: None,
        });
        Some(ticket)
    }

    /// Apply a metrics reply only to the request that is still current.
    pub(super) fn finish_metrics(&mut self, ticket: &Ticket, outcome: MetricsOutcome) -> bool {
        let Some(slot) = &mut self.metrics else {
            return false;
        };
        if &slot.ticket != ticket {
            return false;
        }
        slot.outcome = Some(outcome);
        true
    }

    pub(super) fn invalidate_metrics(&mut self) {
        self.metrics = None;
    }

    /// The metrics slot while it still belongs to this machine.
    pub(super) fn metrics_for(&self, machine: &MachineKey) -> Option<&MetricsSlot> {
        self.metrics
            .as_ref()
            .filter(|slot| slot.machine == *machine)
    }

    pub(super) fn invalidate_rows(&mut self) {
        self.expected = None;
        self.observed_scope = None;
    }

    pub(super) fn selection_index(&self, report: &ProjectReport) -> Option<usize> {
        self.selection
            .as_ref()
            .and_then(|key| report.machines.iter().position(|row| row.key == *key))
    }

    pub(super) fn offset(&self, report: &ProjectReport, visible: usize) -> usize {
        self.selection_index(report)
            .unwrap_or_default()
            .saturating_sub(visible.saturating_sub(1))
    }

    pub(super) fn preview(
        &mut self,
        ticket: &Ticket,
        report: ProjectReport,
        started: Instant,
    ) -> bool {
        if self.expected.as_ref() != Some(ticket) || self.observed_scope.is_some() {
            return false;
        }
        self.observed_scope = Some(report.scope.clone());
        // Keep the last observation during an ordinary refresh of the same roster.
        // An actual scope/registry change displays only newly read rows.
        if self
            .snapshot
            .as_ref()
            .and_then(|(_, last)| last.as_ref().ok())
            .is_some_and(|last| {
                last.scope == report.scope
                    && last.machines.len() == report.machines.len()
                    && last
                        .machines
                        .iter()
                        .zip(&report.machines)
                        .all(|(before, after)| {
                            before.key == after.key
                                && before.phase == after.phase
                                && before.disk_id == after.disk_id
                                && before.operation_id == after.operation_id
                                && before.admitted == after.admitted
                        })
            })
        {
            return true;
        }
        self.sync_selection(&report);
        self.snapshot = Some((started, Ok(report)));
        true
    }

    pub(super) fn finish(
        &mut self,
        ticket: &Ticket,
        report: ReportResult,
        started: Instant,
    ) -> bool {
        if self.expected.as_ref() != Some(ticket) {
            return false;
        }
        if let Ok(report) = &report {
            if self.observed_scope.as_ref() != Some(&report.scope) {
                return false;
            }
            self.sync_selection(report);
        }
        self.invalidate_rows();
        self.snapshot = Some((started, report));
        true
    }

    fn sync_selection(&mut self, report: &ProjectReport) {
        match &self.selection {
            Some(key) if !report.machines.iter().any(|row| row.key == *key) => {
                self.selection = None;
            }
            None if self.snapshot.as_ref().is_none_or(|(_, last)| last.is_err()) => {
                self.selection = report.machines.first().map(|row| row.key.clone());
            }
            _ => {}
        }
    }

    pub(super) fn move_selection(&mut self, down: bool) -> bool {
        let Some((_, Ok(report))) = &self.snapshot else {
            return false;
        };
        let count = report.machines.len();
        if count == 0 {
            return false;
        }
        let index = self.selection_index(report);
        let next = match (index, down) {
            (Some(index), true) => (index + 1).min(count - 1),
            (Some(index), false) => index.saturating_sub(1),
            (None, _) => 0,
        };
        if index == Some(next) {
            return false;
        }
        self.selection = Some(report.machines[next].key.clone());
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_and_superseded_replies_cannot_replace_the_current_request() {
        let mut view = View::new("a.yaml".into());
        let before = view.start().unwrap();
        view.invalidate_rows();
        let current = view.start().unwrap();
        assert_ne!(before, current);
        assert!(!view.finish(&before, Err("stale".into()), Instant::now()));
        assert!(view.finish(&current, Err("current".into()), Instant::now()));
        // one ticket is answered exactly once
        assert!(!view.finish(&current, Err("duplicate".into()), Instant::now()));
    }

    /// The metrics lane is superseded like the rows lane: a reply for a
    /// superseded ticket cannot land, and a new request has no outcome yet.
    #[test]
    fn metrics_replies_follow_their_ticket_and_supersede_with_the_selection() {
        let mut view = View::new("a.yaml".into());
        let key = MachineKey {
            scope: ProjectScopeKey("a.yaml".into()),
            machine: "agent".into(),
        };
        let stale = view.start_metrics(key.clone()).unwrap();
        let current = view.start_metrics(key.clone()).unwrap();
        assert_ne!(stale, current);
        assert!(
            !view.finish_metrics(&stale, MetricsOutcome::Reason("stale".into()),),
            "a superseded metrics reply must be dropped"
        );
        let slot = view.metrics.as_ref().unwrap();
        assert_eq!(slot.machine, key);
        assert!(slot.outcome.is_none(), "the current request is in flight");
        assert!(view.finish_metrics(
            &current,
            MetricsOutcome::Sample(serde_json::json!({"status": "ok", "sample": null})),
        ));
        assert!(view.metrics_for(&key).unwrap().outcome.is_some());
        // A selection change drops the slot: nothing renders for the old
        // machine afterwards.
        view.invalidate_metrics();
        assert!(view.metrics_for(&key).is_none());
        assert!(!view.finish_metrics(&current, MetricsOutcome::Reason("late".into()),));
    }
}
