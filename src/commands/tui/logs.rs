//! A bounded, nonblocking projection of the CLI provider logs query.

use super::{model::View, shell::wrap_action_detail, truncate};
use crate::{
    application::project::{Binding, ProbeBudget},
    commands::project::lifecycle::{self, ProjectLogs},
    ctx::Ctx,
};
use std::{sync::mpsc, thread};

type LogResult = Result<ProjectLogs, String>;

#[derive(Default)]
pub(super) struct LogsPanel {
    title: Option<String>,
    scroll: usize,
    active: Option<(ProbeBudget, mpsc::Receiver<LogResult>)>,
    result: Option<LogResult>,
}

impl LogsPanel {
    pub(super) const fn showing(&self) -> bool {
        self.title.is_some()
    }

    pub(super) fn open(&mut self, ctx: &Ctx, view: &View) {
        self.close();
        self.title = Some("Project logs".into());
        let selection = view.snapshot.as_ref().and_then(|(_, report)| {
            let report = report.as_ref().ok()?;
            view.selection_index(report).map(|i| &report.machines[i])
        });
        let Some(row) = selection else {
            self.result = Some(Err("Select an admitted machine to read its logs".into()));
            return;
        };
        self.title = Some(format!("Project logs | {}", row.key.machine));
        if self.active.is_some() {
            self.result = Some(Err(
                "Previous log read is still finishing; reopen to retry".into()
            ));
            return;
        }
        let key = row.key.clone();
        let expected = match &row.binding {
            Binding::Verified(run) if run.machine == key => {
                Some((run.generation.clone(), run.attempt.clone()))
            }
            _ => None,
        };
        let budget = lifecycle::project_logs_budget();
        let read = Ctx {
            cfg: ctx.cfg.clone(),
            state: ctx.state.clone(),
        };
        let (send, receive) = mpsc::sync_channel(1);
        match thread::Builder::new()
            .name("vmcrate-tui-logs".into())
            .spawn(move || {
                let expected = expected
                    .as_ref()
                    .map(|(generation, attempt)| (generation.as_str(), attempt.as_str()));
                let result = lifecycle::tui_project_logs(&read, &key, expected, budget)
                    .map_err(|error| crate::secrets::redact(&format!("{error:#}")).into_owned());
                let _ = send.try_send(result);
            }) {
            Ok(_) => self.active = Some((budget, receive)),
            Err(error) => self.result = Some(Err(error.to_string())),
        }
    }

    pub(super) fn close(&mut self) {
        self.title = None;
        self.scroll = 0;
        self.result = None;
    }

    pub(super) fn poll(&mut self) -> bool {
        let Some((budget, receive)) = self.active.as_ref() else {
            return false;
        };
        let result = match receive.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Disconnected) => Err("Log worker stopped".into()),
            Err(mpsc::TryRecvError::Empty) if budget.remaining().is_zero() => {
                if self.showing() && self.result.is_none() {
                    self.result = Some(Err("Log read deadline elapsed; reopen to retry".into()));
                    return true;
                }
                return false;
            }
            Err(mpsc::TryRecvError::Empty) => return false,
        };
        self.active = None;
        if self.showing() && self.result.is_none() {
            self.result = Some(result);
            return true;
        }
        false
    }

    pub(super) const fn scroll(&mut self, down: bool) {
        self.scroll = if down {
            self.scroll.saturating_add(1)
        } else {
            self.scroll.saturating_sub(1)
        };
    }

    pub(super) fn lines(&self, (width, height): (u16, u16)) -> Vec<(usize, String)> {
        let width = usize::from(width).saturating_sub(1);
        let height = usize::from(height);
        let details = match &self.result {
            None => vec!["Reading provider logs…"],
            Some(Err(error)) => vec!["Cannot read provider logs:", error],
            Some(Ok(logs)) => {
                let mut details = vec![
                    "[provider]",
                    logs.provider.as_deref().unwrap_or("(no provider log yet)"),
                    "[boot] unavailable",
                ];
                if let Some(agent) = logs.agent.as_deref() {
                    details.extend(["[agent]", agent]);
                } else {
                    details.push("[agent] unavailable");
                }
                details
            }
        };
        let details: Vec<_> = details
            .iter()
            .flat_map(|text| wrap_action_detail(text, width))
            .collect();
        let offset = self
            .scroll
            .min(details.len().saturating_sub(height.saturating_sub(2)));
        [
            truncate(self.title.as_deref().unwrap_or("Project logs"), width),
            truncate("j/k scroll | l/Esc back | q quit", width),
        ]
        .into_iter()
        .chain(details.into_iter().skip(offset))
        .take(height)
        .enumerate()
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn expired_log_read_is_reported_and_late_reply_is_ignored() {
        let (send, receive) = mpsc::sync_channel(1);
        let mut panel = LogsPanel {
            title: Some("Project logs".into()),
            active: Some((
                ProbeBudget {
                    deadline: Instant::now().checked_sub(Duration::from_secs(1)).unwrap(),
                },
                receive,
            )),
            ..LogsPanel::default()
        };
        assert!(panel.poll());
        assert!(
            panel
                .result
                .as_ref()
                .unwrap()
                .as_ref()
                .err()
                .unwrap()
                .contains("deadline")
        );
        send.try_send(Ok(ProjectLogs {
            agent: None,
            provider: Some("late reply".into()),
        }))
        .unwrap();
        assert!(!panel.poll());
        assert!(panel.active.is_none());
        assert!(panel.result.as_ref().unwrap().is_err());
    }
}
