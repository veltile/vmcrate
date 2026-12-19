//! The one terminal guard and event loop of the project dashboard.

use super::{
    model::{ReportResult, Ticket, View},
    refresh_interval, truncate,
};
use crate::{
    application::project::{Binding, Condition, ProbeBudget, ProjectReport, RuntimePhase},
    commands::project::lifecycle::{self, TUI_PROBE_QUEUED, TuiViewport},
    ctx::Ctx,
};
use anyhow::{Context, Result};
use crossterm::{
    cursor::{Hide, MoveTo, Show},
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute, queue,
    terminal::{
        self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode,
        enable_raw_mode,
    },
};
use std::{
    io::{IsTerminal, Write, stdin, stdout},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

const PROJECT_ROWS_BUDGET: Duration = Duration::from_secs(4);
const STALE_AFTER: Duration = Duration::from_secs(6);

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode().context("cannot switch the terminal to raw mode")?;
        let guard = Self;
        execute!(stdout(), EnterAlternateScreen, Hide)
            .context("cannot enter the alternate screen")?;
        Ok(guard)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = execute!(stdout(), LeaveAlternateScreen, Show);
        let _ = disable_raw_mode();
    }
}

enum RowsUpdate {
    Preview(ProjectReport),
    Complete(ReportResult),
}

struct ActiveRows {
    ticket: Ticket,
    receiver: mpsc::Receiver<RowsUpdate>,
    cancel: Arc<AtomicBool>,
    started: Instant,
}

#[derive(Default)]
struct RowsLane {
    active: Option<ActiveRows>,
    pending: bool,
    started: Option<Instant>,
}

impl RowsLane {
    fn supersede(&mut self, view: &mut View) {
        view.invalidate_rows();
        if let Some(active) = &self.active {
            active.cancel.store(true, Ordering::Relaxed);
        }
        self.pending = true;
    }

    fn busy(&self) -> bool {
        self.pending || self.active.is_some()
    }

    fn tick(&mut self, view: &mut View, ctx: &Ctx, refresh: Duration, visible: usize) -> bool {
        let mut changed = false;
        while let Some(active) = &self.active {
            match active.receiver.try_recv() {
                Ok(RowsUpdate::Preview(report)) => {
                    changed |= view.preview(&active.ticket, report, active.started);
                }
                Ok(RowsUpdate::Complete(report)) => {
                    changed |= view.finish(&active.ticket, report, active.started);
                    self.active = None;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    changed |= view.finish(
                        &active.ticket,
                        Err("project observation worker stopped".into()),
                        active.started,
                    );
                    self.active = None;
                }
            }
        }
        if self
            .started
            .is_none_or(|started| started.elapsed() >= refresh)
        {
            self.pending = true;
        }
        if self.active.is_some() || !self.pending {
            return changed;
        }
        let Some(ticket) = view.start() else {
            return changed;
        };
        self.pending = false;
        let started = Instant::now();
        self.started = Some(started);
        // Exactly one preview and one final reply; neither worker nor key loop blocks.
        let (sender, receiver) = mpsc::sync_channel(2);
        let read = Ctx {
            cfg: ctx.cfg.clone(),
            state: ctx.state.clone(),
        };
        let manifest = ticket.manifest.clone();
        let offset = view
            .snapshot
            .as_ref()
            .and_then(|(_, result)| result.as_ref().ok())
            .map_or(0, |report| view.offset(report, visible));
        let viewport = TuiViewport {
            selected: view.selection.clone(),
            offset,
            rows: visible,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        match thread::Builder::new()
            .name("vmcrate-tui-project-rows".into())
            .spawn(move || {
                let answer = lifecycle::tui_report(
                    &read,
                    &manifest,
                    ProbeBudget {
                        deadline: started + PROJECT_ROWS_BUDGET,
                    },
                    viewport,
                    |preview| {
                        let _ = sender.try_send(RowsUpdate::Preview(preview));
                    },
                    || worker_cancel.load(Ordering::Relaxed),
                )
                .map_err(|error| format!("{error:#}"));
                let _ = sender.try_send(RowsUpdate::Complete(answer));
            }) {
            Ok(_) => {
                self.active = Some(ActiveRows {
                    ticket,
                    receiver,
                    cancel,
                    started,
                })
            }
            Err(error) => {
                view.finish(
                    &ticket,
                    Err(format!("cannot start project observation: {error}")),
                    started,
                );
            }
        }
        true
    }
}

/// Run the interactive project dashboard until the user quits.
pub(in crate::commands) fn run_dashboard(
    ctx: &Ctx,
    manifest: PathBuf,
    refresh: Option<u64>,
) -> Result<i32> {
    if !stdin().is_terminal() || !stdout().is_terminal() {
        anyhow::bail!("the interactive dashboard requires a terminal on stdin and stdout");
    }
    let refresh = refresh_interval(refresh);
    let mut view = View::new(manifest);
    let mut rows = RowsLane::default();
    let _guard = TerminalGuard::enter()?;
    let mut redraw = true;
    let mut stale = false;
    let mut size = terminal::size()?;
    loop {
        redraw |= rows.tick(&mut view, ctx, refresh, visible_rows(usize::from(size.1)));
        let now_stale = view
            .snapshot
            .as_ref()
            .is_some_and(|(at, report)| report.is_ok() && at.elapsed() > STALE_AFTER);
        redraw |= now_stale != stale;
        stale = now_stale;
        if redraw {
            draw_projects(&view, size, rows.busy())?;
            redraw = false;
        }
        if !event::poll(Duration::from_millis(100))? {
            continue;
        }
        match event::read()? {
            Event::Resize(width, height) => {
                size = (width, height);
                rows.supersede(&mut view);
                redraw = true;
            }
            Event::Key(key) if key.kind != KeyEventKind::Release => {
                let ctrl_c =
                    key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
                if ctrl_c || matches!(key.code, KeyCode::Esc | KeyCode::Char('q')) {
                    break;
                }
                match key.code {
                    KeyCode::Char('r') => rows.pending = true,
                    KeyCode::Char('m') => view.show_metrics = !view.show_metrics,
                    KeyCode::Down | KeyCode::Char('j') if view.move_selection(true) => {
                        rows.supersede(&mut view)
                    }
                    KeyCode::Up | KeyCode::Char('k') if view.move_selection(false) => {
                        rows.supersede(&mut view)
                    }
                    _ => {}
                }
                redraw = true;
            }
            _ => {}
        }
    }
    Ok(0)
}

fn visible_rows(height: usize) -> usize {
    height.saturating_sub(8).max(1)
}

fn draw_projects(view: &View, size: (u16, u16), busy: bool) -> Result<()> {
    let (width, height) = (usize::from(size.0), usize::from(size.1));
    draw_lines(project_lines(view, width, height, busy, Instant::now()))
}

fn draw_lines(lines: Vec<(usize, String)>) -> Result<()> {
    let mut out = stdout().lock();
    queue!(out, Hide, MoveTo(0, 0), Clear(ClearType::All))?;
    for (row, text) in lines {
        queue!(out, MoveTo(0, row as u16))?;
        write!(out, "{text}")?;
    }
    out.flush()?;
    Ok(())
}

fn project_lines(
    view: &View,
    width: usize,
    height: usize,
    busy: bool,
    now: Instant,
) -> Vec<(usize, String)> {
    let mut lines = Vec::new();
    let mut line = |row: usize, text: &str| {
        if row < height {
            let safe: String = text
                .chars()
                .filter(|character| !character.is_control())
                .collect();
            lines.push((row, truncate(&safe, width.saturating_sub(1))));
        }
    };
    line(0, "vmcrate Projects | Tab Machines | q quit");
    let scope = view
        .snapshot
        .as_ref()
        .and_then(|(_, report)| report.as_ref().ok())
        .map_or(view.manifest.as_path(), |report| report.scope.0.as_path());
    line(1, &scope.to_string_lossy());
    line(2, "j/k select | m metrics | r refresh | o open");
    match &view.snapshot {
        None => line(4, "Reading project…"),
        Some((_, Err(message))) => line(4, &format!("Cannot read project: {message}")),
        Some((started, Ok(report))) => {
            let stale = now.saturating_duration_since(*started) > STALE_AFTER;
            if report.machines.is_empty() {
                line(4, "No machines applied");
                return lines;
            }
            let visible = visible_rows(height);
            let offset = view.offset(report, visible);
            let end = offset.saturating_add(visible).min(report.machines.len());
            let selected = view.selection_index(report);
            let status = if stale {
                "stale"
            } else if busy {
                "refreshing"
            } else {
                "viewport only"
            };
            line(
                3,
                &format!(
                    "Rows {}-{end}/{} | {status}",
                    offset + 1,
                    report.machines.len()
                ),
            );
            let name_width = width.saturating_sub(32).clamp(5, 24);
            line(
                4,
                &format!(
                    "  {:<name_width$} {:<8} {:<8} PROBE",
                    "MACHINE", "RUNTIME", "BINDING"
                ),
            );
            for (index, row) in report.machines.iter().enumerate().take(end).skip(offset) {
                let runtime = row
                    .conditions
                    .iter()
                    .find_map(|condition| match condition {
                        Condition::Runtime(RuntimePhase::Running) => Some("running"),
                        Condition::Runtime(RuntimePhase::Stopped) => Some("stopped"),
                        _ => None,
                    })
                    .unwrap_or("unknown");
                let binding = match row.binding {
                    Binding::Verified(_) => "verified",
                    Binding::Missing => "missing",
                    Binding::Invalid(_) => "invalid",
                    Binding::Unknown(_) => "unknown",
                };
                let probe = if row
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.code == TUI_PROBE_QUEUED)
                {
                    "queued"
                } else if row
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.code == "runtime_observation_deadline")
                {
                    "timeout"
                } else if stale {
                    "stale"
                } else {
                    "read"
                };
                line(
                    5 + index - offset,
                    &format!(
                        "{} {:<name_width$} {runtime:<8} {binding:<8} {probe}",
                        if Some(index) == selected { ">" } else { " " },
                        truncate(&row.key.machine, name_width)
                    ),
                );
            }
            if view.show_metrics {
                let reason = match selected
                    .and_then(|index| report.machines.get(index))
                    .map(|row| &row.binding)
                {
                    Some(Binding::Verified(_)) => "metrics reader is not available in this view",
                    Some(_) => "exact current run is not verified",
                    None => "select a machine first",
                };
                line(
                    height.saturating_sub(2),
                    &format!("Guest metrics unavailable: {reason}"),
                );
            }
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::project::{
        Diagnostic, Freshness, MachineKey, MachineReport, ProjectScopeKey, RecordedPhase,
    };
    use std::time::SystemTime;

    fn report(path: &str) -> ProjectReport {
        let scope = ProjectScopeKey(path.into());
        let freshness = Freshness {
            observed_at: SystemTime::UNIX_EPOCH,
            source: "fixture",
        };
        let machines = ["agent", "batch-builder", "control"]
            .into_iter()
            .enumerate()
            .map(|(index, name)| {
                let binding = Binding::Unknown("unconfirmed".into());
                MachineReport {
                    key: MachineKey {
                        scope: scope.clone(),
                        machine: name.into(),
                    },
                    phase: RecordedPhase::Ready,
                    desired: None,
                    admitted: None,
                    disk_id: None,
                    operation_id: None,
                    freshness: freshness.clone(),
                    binding,
                    conditions: if index == 0 {
                        vec![Condition::Runtime(RuntimePhase::Running)]
                    } else {
                        Vec::new()
                    },
                    diagnostics: match index {
                        1 => vec![Diagnostic {
                            code: TUI_PROBE_QUEUED,
                            message: "fixture".into(),
                        }],
                        2 => vec![Diagnostic {
                            code: "runtime_observation_deadline",
                            message: "fixture".into(),
                        }],
                        _ => Vec::new(),
                    },
                }
            })
            .collect();
        ProjectReport {
            scope,
            machines,
            freshness,
        }
    }

    #[test]
    fn superseded_and_foreign_reports_do_not_replace_selection() {
        let now = Instant::now();
        let mut view = View::new("fixture.yaml".into());
        let old = view.start().unwrap();
        assert!(view.preview(&old, report("/fixture.yaml"), now));
        assert!(view.move_selection(true));
        view.invalidate_rows();
        let current = view.start().unwrap();
        assert!(!view.finish(&old, Ok(report("/fixture.yaml")), now));
        assert!(view.preview(&current, report("/fixture.yaml"), now));
        assert!(!view.finish(&current, Ok(report("/foreign.yaml")), now));
        assert!(view.finish(&current, Ok(report("/fixture.yaml")), now));
        assert_eq!(view.selection.unwrap().machine, "batch-builder");
    }

    #[test]
    fn monochrome_project_table_snapshots_fit_each_viewport() {
        let now = Instant::now();
        let mut view = View::new("fixture.yaml".into());
        let ticket = view.start().unwrap();
        assert!(view.preview(&ticket, report("/fixture.yaml"), now));
        assert!(view.finish(&ticket, Ok(report("/fixture.yaml")), now));
        assert!(view.move_selection(true));
        view.show_metrics = true;
        for (width, height, busy, snapshot) in [
            (
                40,
                12,
                true,
                include_str!("../../../tests/project_tui_fixtures/40x12.txt"),
            ),
            (
                80,
                24,
                false,
                include_str!("../../../tests/project_tui_fixtures/80x24.txt"),
            ),
            (
                120,
                30,
                false,
                include_str!("../../../tests/project_tui_fixtures/120x30.txt"),
            ),
        ] {
            let observed_at = if width == 80 {
                now + STALE_AFTER + Duration::from_secs(1)
            } else {
                now
            };
            let mut actual = String::new();
            for (row, text) in project_lines(&view, width, height, busy, observed_at) {
                assert!(row < height);
                assert!(text.chars().count() < width);
                assert!(!text.chars().any(char::is_control));
                use std::fmt::Write as _;
                writeln!(actual, "{row:02} {text}").unwrap();
            }
            assert_eq!(actual, snapshot, "snapshot {width}x{height}");
        }
    }
}
