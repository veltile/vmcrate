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

pub(super) struct View {
    pub(super) manifest: PathBuf,
    epoch: u64,
    sequence: u64,
    expected: Option<Ticket>,
    observed_scope: Option<ProjectScopeKey>,
    pub(super) snapshot: Option<(Instant, ReportResult)>,
    pub(super) selection: Option<MachineKey>,
    pub(super) show_metrics: bool,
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
}
