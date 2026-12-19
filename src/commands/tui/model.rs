//! Navigation and request identity for the shared terminal shell.

use crate::{
    application::project::{MachineKey, ProjectReport, ProjectScopeKey},
    cli::{Cmd, MachineInventoryDriver, ProjectAction},
};
use std::{path::PathBuf, time::Instant};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Route {
    Machines,
    ProjectPicker,
    Project(PathBuf),
    Utm,
}

pub(in crate::commands) struct Request {
    pub(super) route: Route,
    pub(super) refresh: Option<u64>,
    pub(super) focus: Option<String>,
    pub(super) no_color: bool,
}

impl Request {
    pub(super) fn project(file: PathBuf) -> Self {
        Self {
            route: Route::Project(file),
            refresh: None,
            focus: None,
            no_color: false,
        }
    }

    pub(super) fn from_command(command: &Cmd) -> Option<Self> {
        match command {
            Cmd::Tui {
                driver,
                file,
                refresh,
                vm,
                no_color,
            } => Some(Self {
                route: match driver {
                    Some(MachineInventoryDriver::Utm) => Route::Utm,
                    None => file
                        .as_ref()
                        .map_or(Route::Machines, |path| Route::Project(path.clone())),
                },
                refresh: *refresh,
                focus: vm.clone(),
                no_color: *no_color,
            }),
            Cmd::Project {
                action: ProjectAction::Tui { file },
            } => Some(Self::project(file.into())),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Ticket {
    pub(super) manifest: PathBuf,
    epoch: u64,
    sequence: u64,
}

pub(super) type ReportResult = Result<ProjectReport, String>;

pub(super) struct View {
    pub(super) route: Route,
    previous_manifest: Option<PathBuf>,
    utm_origin: Option<Route>,
    epoch: u64,
    sequence: u64,
    expected: Option<Ticket>,
    observed_scope: Option<ProjectScopeKey>,
    pub(super) snapshot: Option<(Instant, ReportResult)>,
    pub(super) selection: Option<MachineKey>,
    pub(super) show_metrics: bool,
}

impl View {
    pub(super) fn new(route: Route) -> Self {
        let previous_manifest = match &route {
            Route::Project(path) => Some(path.clone()),
            _ => None,
        };
        Self {
            route,
            previous_manifest,
            utm_origin: None,
            epoch: 0,
            sequence: 0,
            expected: None,
            observed_scope: None,
            snapshot: None,
            selection: None,
            show_metrics: false,
        }
    }

    pub(super) fn other_tab(&self) -> Route {
        match &self.route {
            Route::Machines => self
                .previous_manifest
                .clone()
                .map_or(Route::ProjectPicker, Route::Project),
            Route::Project(_) | Route::ProjectPicker => Route::Machines,
            Route::Utm => self.utm_origin.clone().unwrap_or(Route::Machines),
        }
    }

    pub(super) fn toggle_utm(&mut self) {
        if self.route == Route::Utm {
            let origin = self.utm_origin.take().unwrap_or(Route::Machines);
            self.navigate(origin);
        } else {
            self.utm_origin = Some(self.route.clone());
            self.navigate(Route::Utm);
        }
    }

    pub(super) fn utm_epoch(&self) -> Option<u64> {
        (self.route == Route::Utm).then_some(self.epoch)
    }

    pub(super) fn navigate(&mut self, route: Route) {
        if self.route == route {
            return;
        }
        if let Route::Project(manifest) = &route {
            self.previous_manifest = Some(manifest.clone());
        }
        self.route = route;
        self.epoch += 1;
        self.invalidate_rows();
        self.snapshot = None;
        self.selection = None;
        self.show_metrics = false;
    }

    pub(super) fn start(&mut self) -> Option<Ticket> {
        let Route::Project(manifest) = &self.route else {
            return None;
        };
        self.sequence = self.sequence.checked_add(1)?;
        let ticket = Ticket {
            manifest: manifest.clone(),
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
    fn stale_same_path_reply_cannot_survive_tab_changes() {
        let project = Route::Project("a.yaml".into());
        let mut view = View::new(project.clone());
        let before = view.start().unwrap();
        view.navigate(Route::Machines);
        assert!(view.start().is_none());
        view.navigate(project);
        let current = view.start().unwrap();
        assert_ne!(before, current);
        assert!(!view.finish(&before, Err("stale".into()), Instant::now()));
        assert!(view.finish(&current, Err("current".into()), Instant::now()));
        assert!(!view.finish(&current, Err("duplicate".into()), Instant::now()));
    }

    #[test]
    fn explicit_utm_route_preserves_project_identity_and_invalidates_old_requests() {
        let project = Route::Project("a.yaml".into());
        let mut view = View::new(project.clone());
        let ticket = view.start().unwrap();
        view.toggle_utm();
        let first_utm = view.utm_epoch().unwrap();
        assert!(view.start().is_none());
        assert!(!view.finish(&ticket, Err("stale".into()), Instant::now()));
        view.toggle_utm();
        assert_eq!(view.route, project);
        assert_eq!(view.other_tab(), Route::Machines);
        view.toggle_utm();
        assert_ne!(view.utm_epoch(), Some(first_utm));
    }

    #[test]
    fn no_project_is_inferred_from_inventory() {
        let view = View::new(Route::Machines);
        assert_eq!(view.other_tab(), Route::ProjectPicker);
    }
}
