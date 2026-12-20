//! The one terminal guard and event loop of the project dashboard.

use super::{
    guest_metrics_summary,
    model::{MetricsOutcome, ReportResult, Ticket, View},
    refresh_interval, truncate,
};
use crate::{
    application::project::{
        Binding, Condition, MachineKey, ProbeBudget, ProjectPlan, ProjectReport, RuntimePhase,
    },
    commands::project::lifecycle::{
        self, ProjectStopOutcome, ProjectStopPreview, TUI_PROBE_QUEUED, TuiViewport,
    },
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
const METRICS_BUDGET: Duration = Duration::from_secs(4);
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
    completed: bool,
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
                    self.completed = view.finish(&active.ticket, report, active.started);
                    changed |= self.completed;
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

struct MetricsRequest {
    ticket: Ticket,
    machine: MachineKey,
    generation: String,
    attempt: String,
}

struct ActiveMetrics {
    ticket: Ticket,
    receiver: mpsc::Receiver<MetricsOutcome>,
    cancel: Arc<AtomicBool>,
}

/// The metrics lane, modelled on the rows lane: one bounded background
/// fetch for the SELECTED machine's verified run, superseded by selection
/// changes and `r`. The render path never makes a provider call — the
/// bottom line reads only this lane's stored outcome and the report.
#[derive(Default)]
struct MetricsLane {
    active: Option<ActiveMetrics>,
    pending: Option<MetricsRequest>,
}

impl MetricsLane {
    fn cancel_active(&self) {
        if let Some(active) = &self.active {
            active.cancel.store(true, Ordering::Relaxed);
        }
    }

    /// Invalidate the displayed outcome now, but keep the worker occupied
    /// until its current synchronous provider call has returned.
    fn supersede(&mut self, view: &mut View) {
        self.cancel_active();
        self.pending = None;
        view.invalidate_metrics();
        if !view.show_metrics {
            return;
        }
        let Some((machine, generation, attempt)) = verified_selection(view) else {
            return;
        };
        let Some(ticket) =
            view.start_metrics(machine.clone(), (generation.clone(), attempt.clone()))
        else {
            return;
        };
        self.pending = Some(MetricsRequest {
            ticket,
            machine,
            generation,
            attempt,
        });
    }

    fn launch_pending(&mut self, view: &mut View, ctx: &Ctx) -> bool {
        if self.active.is_some() {
            return false;
        }
        let Some(MetricsRequest {
            ticket,
            machine,
            generation,
            attempt,
        }) = self.pending.take()
        else {
            return false;
        };
        let current =
            verified_selection(view).is_some_and(|(key, current_generation, current_attempt)| {
                key == machine && current_generation == generation && current_attempt == attempt
            });
        if !current {
            view.invalidate_metrics();
            return true;
        }
        let (sender, receiver) = mpsc::sync_channel(1);
        let read = Ctx {
            cfg: ctx.cfg.clone(),
            state: ctx.state.clone(),
        };
        let manifest = ticket.manifest.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let started = Instant::now();
        // Exactly one reply; neither worker nor key loop blocks. The budget
        // is the rows lane's pattern; the provider calls carry their own
        // timeouts and a superseded reply is dropped by ticket identity.
        match thread::Builder::new()
            .name("vmcrate-tui-project-metrics".into())
            .spawn(move || {
                let outcome = match lifecycle::tui_metrics(
                    &read,
                    &manifest,
                    &machine.machine,
                    &generation,
                    &attempt,
                    started + METRICS_BUDGET,
                    || worker_cancel.load(Ordering::Relaxed),
                ) {
                    Ok(document) => MetricsOutcome::Sample(document),
                    Err(reason) => MetricsOutcome::Reason(reason),
                };
                let _ = sender.try_send(outcome);
            }) {
            Ok(_) => {
                self.active = Some(ActiveMetrics {
                    ticket,
                    receiver,
                    cancel,
                })
            }
            Err(error) => {
                view.finish_metrics(
                    &ticket,
                    MetricsOutcome::Reason(format!("cannot start guest metrics: {error}")),
                );
            }
        }
        true
    }

    fn poll(&mut self, view: &mut View) -> bool {
        let mut changed = false;
        while let Some(active) = &self.active {
            match active.receiver.try_recv() {
                Ok(outcome) => {
                    changed |= view.finish_metrics(&active.ticket, outcome);
                    self.active = None;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    changed |= view.finish_metrics(
                        &active.ticket,
                        MetricsOutcome::Reason("guest metrics worker stopped".into()),
                    );
                    self.active = None;
                }
            }
        }
        changed
    }
}

impl Drop for MetricsLane {
    fn drop(&mut self) {
        self.cancel_active();
    }
}

/// The selected machine's verified run identity, if the current report
/// binds it exactly. Stored report state only — no provider call.
fn verified_selection(view: &View) -> Option<(MachineKey, String, String)> {
    let (_, Ok(report)) = view.snapshot.as_ref()? else {
        return None;
    };
    let index = view.selection_index(report)?;
    match &report.machines[index].binding {
        Binding::Verified(run) => Some((
            run.machine.clone(),
            run.generation.clone(),
            run.attempt.clone(),
        )),
        _ => None,
    }
}

type PlanResult = std::result::Result<ProjectPlan, String>;

#[derive(Default)]
struct PlanPanel {
    showing: bool,
    scroll: usize,
    active: Option<mpsc::Receiver<PlanResult>>,
    result: Option<PlanResult>,
}

impl PlanPanel {
    fn toggle(&mut self, ctx: &Ctx, manifest: PathBuf) {
        self.result = None;
        self.scroll = 0;
        self.showing = !self.showing;
        if !self.showing {
            return;
        }
        if self.active.is_some() {
            self.result = Some(Err(
                "Previous plan is still finishing; reopen to retry".into()
            ));
            return;
        }
        let read = Ctx {
            cfg: ctx.cfg.clone(),
            state: ctx.state.clone(),
        };
        let (send, receive) = mpsc::sync_channel(1);
        match thread::Builder::new()
            .name("vmcrate-tui-plan".into())
            .spawn(move || {
                let result =
                    lifecycle::project_plan(&read, &manifest).map_err(|error| format!("{error:#}"));
                let _ = send.try_send(result);
            }) {
            Ok(_) => self.active = Some(receive),
            Err(error) => self.result = Some(Err(error.to_string())),
        }
    }

    fn poll(&mut self) -> bool {
        let Some(active) = &self.active else {
            return false;
        };
        let result = match active.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return false,
            Err(mpsc::TryRecvError::Disconnected) => Err("Plan worker stopped".into()),
        };
        self.active = None;
        if self.showing && self.result.is_none() {
            self.result = Some(result);
            return true;
        }
        false
    }

    fn lines(&self, width: usize, height: usize) -> Vec<(usize, String)> {
        let mut header = vec![
            "Project plan | Read-only preview".to_owned(),
            "j/k or arrows scroll | p/Esc back | q quit".to_owned(),
        ];
        let mut details = Vec::new();
        match &self.result {
            None => details.push("Reading plan…".to_owned()),
            Some(Err(error)) => details.extend(error.lines().map(str::to_owned)),
            Some(Ok(plan)) => {
                details.push(plan.scope.0.to_string_lossy().into_owned());
                details.push(format!("Manifest: {}", plan.fingerprint));
                if plan.needs_runtime {
                    details.push("Some actions need live runtime evidence before execution".into());
                }
                if plan.rows.is_empty() {
                    details.push("No machine actions".into());
                }
                details.extend(
                    plan.rows
                        .iter()
                        .map(|row| format!("{}: {} [{}]", row.machine, row.action, row.profile)),
                );
            }
        }
        let offset = self.scroll.min(
            details
                .len()
                .saturating_sub(height.saturating_sub(header.len()).max(1)),
        );
        header.extend(details.into_iter().skip(offset));
        header
            .into_iter()
            .take(height)
            .enumerate()
            .map(|(i, text)| {
                let safe: String = text.chars().filter(|c| !c.is_control()).collect();
                (i, truncate(&safe, width.saturating_sub(1)))
            })
            .collect()
    }
}

enum StopUpdate {
    Preview(Result<ProjectStopPreview, String>),
    Complete(ProjectStopOutcome),
}

#[derive(Default)]
struct StopPanel {
    showing: bool,
    scroll: usize,
    active: Option<mpsc::Receiver<StopUpdate>>,
    preview: Option<ProjectStopPreview>,
    message: Vec<String>,
    // Join on terminal errors as well as ordinary completion: an accepted
    // stop must not be abandoned by returning from the dashboard.
    mutation: Option<thread::JoinHandle<()>>,
}

impl StopPanel {
    fn open(&mut self, ctx: &Ctx, manifest: PathBuf) {
        self.showing = true;
        self.scroll = 0;
        self.preview = None;
        self.message.clear();
        if self.active.is_some() {
            self.message
                .push("Previous preview is still finishing; reopen to retry".into());
            return;
        }
        let read = Ctx {
            cfg: ctx.cfg.clone(),
            state: ctx.state.clone(),
        };
        let (send, receive) = mpsc::sync_channel(1);
        match thread::Builder::new()
            .name("vmcrate-tui-stop-preview".into())
            .spawn(move || {
                let result = lifecycle::project_stop_preview(&read, &manifest)
                    .map_err(|error| format!("{error:#}"));
                let _ = send.try_send(StopUpdate::Preview(result));
            }) {
            Ok(_) => self.active = Some(receive),
            Err(error) => self.message.push(error.to_string()),
        }
    }

    fn close(&mut self) {
        self.showing = false;
        self.preview = None;
        self.message.clear();
    }

    fn confirm(&mut self, ctx: &Ctx, size: (u16, u16)) {
        if !self.can_confirm(size) {
            return;
        }
        let Some(preview) = self.preview.take() else {
            return;
        };
        let ctx = Ctx {
            cfg: ctx.cfg.clone(),
            state: ctx.state.clone(),
        };
        let (send, receive) = mpsc::sync_channel(1);
        self.scroll = 0;
        match thread::Builder::new()
            .name("vmcrate-tui-stop".into())
            .spawn(move || {
                let outcome = lifecycle::project_stop_confirm(&ctx, preview);
                let _ = send.try_send(StopUpdate::Complete(outcome));
            }) {
            Ok(worker) => {
                self.active = Some(receive);
                self.mutation = Some(worker);
            }
            Err(error) => self.message.push(error.to_string()),
        }
    }

    fn poll(&mut self) -> bool {
        let Some(active) = &self.active else {
            return false;
        };
        let result = match active.try_recv() {
            Ok(update) => Some(update),
            Err(mpsc::TryRecvError::Empty) => return false,
            Err(mpsc::TryRecvError::Disconnected) => None,
        };
        self.active = None;
        if let Some(worker) = self.mutation.take() {
            let _ = worker.join();
        }
        if !self.showing || !self.message.is_empty() {
            return false;
        }
        match result {
            Some(StopUpdate::Preview(Ok(preview))) => self.preview = Some(preview),
            Some(StopUpdate::Preview(Err(error))) => {
                self.message.push(format!("Cannot preview stop: {error}"));
            }
            Some(StopUpdate::Complete(outcome)) => {
                self.message.push(match outcome.result {
                    Ok(0) => "Stop completed".into(),
                    Ok(code) => {
                        format!("Stop did not complete cleanly (exit {code}); refresh status")
                    }
                    Err(error) => format!("Stop failed; refresh status: {error:#}"),
                });
                self.message.extend(outcome.rows);
            }
            None => self
                .message
                .push("Stop worker ended without a result; refresh status".into()),
        }
        true
    }

    fn can_confirm(&self, (width, height): (u16, u16)) -> bool {
        self.preview.as_ref().is_some_and(|preview| {
            width >= 53
                && height >= 5
                && preview
                    .targets
                    .iter()
                    .all(|name| name.len().saturating_add(2) < usize::from(width))
        })
    }

    fn lines(&self, (width, height): (u16, u16)) -> Vec<(usize, String)> {
        let mut details = Vec::new();
        let hint = if self.mutation.is_some() {
            details.push("Waiting for the stop result…".into());
            "Stop is in progress; exit is disabled"
        } else if let Some(preview) = &self.preview {
            details.push(format!("Manifest: {}", preview.scope.0.display()));
            details.push(format!("Machines in stop scope: {}", preview.targets.len()));
            details.extend(preview.targets.iter().map(|name| format!("  {name}")));
            if self.can_confirm((width, height)) {
                "y confirm | Esc cancel | j/k scroll | q quit"
            } else {
                "Enlarge terminal to confirm | Esc cancel"
            }
        } else {
            if self.message.is_empty() {
                details.push("Preparing a read-only stop preview…".into());
            } else {
                details.extend(self.message.iter().cloned());
            }
            "Esc back | j/k scroll | q quit"
        };
        let count = usize::from(height).saturating_sub(2);
        let offset = self.scroll.min(details.len().saturating_sub(count));
        ["Stop project machines".to_owned(), hint.to_owned()]
            .into_iter()
            .chain(details.into_iter().skip(offset))
            .take(usize::from(height))
            .enumerate()
            .map(|(i, text)| {
                let safe: String = text.chars().filter(|c| !c.is_control()).collect();
                (i, truncate(&safe, usize::from(width).saturating_sub(1)))
            })
            .collect()
    }
}

impl Drop for StopPanel {
    fn drop(&mut self) {
        if let Some(worker) = self.mutation.take() {
            let _ = worker.join();
        }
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
    let mut metrics = MetricsLane::default();
    let mut plan = PlanPanel::default();
    let mut stop = StopPanel::default();
    let _guard = TerminalGuard::enter()?;
    let mut redraw = true;
    let mut stale = false;
    let mut size = terminal::size()?;
    loop {
        redraw |= plan.poll();
        let was_stopping = stop.mutation.is_some();
        redraw |= stop.poll();
        if was_stopping && stop.mutation.is_none() {
            rows.supersede(&mut view);
        }
        if stop.mutation.is_none() {
            redraw |= rows.tick(&mut view, ctx, refresh, visible_rows(usize::from(size.1)));
        }
        let rows_completed = std::mem::take(&mut rows.completed);
        // Preview rows can lack bindings. Sample only after an accepted final
        // report and let a slower fetch finish if it still targets this run.
        if rows_completed && view.show_metrics {
            let same_run =
                verified_selection(&view).is_some_and(|(machine, generation, attempt)| {
                    view.metrics_for(&machine, (&generation, &attempt))
                        .is_some()
                });
            if !same_run || (metrics.active.is_none() && metrics.pending.is_none()) {
                metrics.supersede(&mut view);
            }
        }
        // A queued sample is selected from the settled rows, not an
        // intermediate viewport report. This also prevents a manual
        // refresh from sampling once before and again after its row read.
        redraw |= metrics.poll(&mut view);
        if stop.mutation.is_none() && (rows_completed || !rows.busy()) {
            redraw |= metrics.launch_pending(&mut view, ctx);
        }
        let now_stale = view
            .snapshot
            .as_ref()
            .is_some_and(|(at, report)| report.is_ok() && at.elapsed() > STALE_AFTER);
        redraw |= now_stale != stale;
        stale = now_stale;
        if redraw {
            if stop.showing {
                draw_lines(stop.lines(size))?;
            } else if plan.showing {
                draw_lines(plan.lines(usize::from(size.0), usize::from(size.1)))?;
            } else {
                draw_projects(&view, size, rows.busy())?;
            }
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
                if stop.mutation.is_some() {
                    continue;
                }
                if ctrl_c || key.code == KeyCode::Char('q') {
                    break;
                }
                if stop.showing {
                    match key.code {
                        KeyCode::Esc => stop.close(),
                        KeyCode::Char('y')
                            if key.kind == KeyEventKind::Press && key.modifiers.is_empty() =>
                        {
                            if stop.can_confirm(size) {
                                metrics.cancel_active();
                                rows.supersede(&mut view);
                                stop.confirm(ctx, size);
                            }
                        }
                        KeyCode::Char('j') | KeyCode::Down => {
                            stop.scroll = stop.scroll.saturating_add(1)
                        }
                        KeyCode::Char('k') | KeyCode::Up => {
                            stop.scroll = stop.scroll.saturating_sub(1)
                        }
                        _ => continue,
                    }
                    redraw = true;
                    continue;
                }
                if !plan.showing
                    && key.code == KeyCode::Char('s')
                    && key.kind == KeyEventKind::Press
                    && key.modifiers.is_empty()
                {
                    stop.open(ctx, view.manifest.clone());
                    redraw = true;
                    continue;
                }
                if key.code == KeyCode::Char('p') || (plan.showing && key.code == KeyCode::Esc) {
                    plan.toggle(ctx, view.manifest.clone());
                    redraw = true;
                    continue;
                }
                if key.code == KeyCode::Esc {
                    break;
                }
                if plan.showing {
                    match key.code {
                        KeyCode::Down | KeyCode::Char('j') => {
                            plan.scroll = plan.scroll.saturating_add(1)
                        }
                        KeyCode::Up | KeyCode::Char('k') => {
                            plan.scroll = plan.scroll.saturating_sub(1)
                        }
                        _ => {}
                    }
                    redraw = true;
                    continue;
                }
                match key.code {
                    KeyCode::Char('r') => {
                        rows.pending = true;
                        metrics.supersede(&mut view);
                    }
                    KeyCode::Char('m') => {
                        view.show_metrics = !view.show_metrics;
                        metrics.supersede(&mut view);
                    }
                    KeyCode::Down | KeyCode::Char('j') if view.move_selection(true) => {
                        rows.supersede(&mut view);
                        metrics.supersede(&mut view);
                    }
                    KeyCode::Up | KeyCode::Char('k') if view.move_selection(false) => {
                        rows.supersede(&mut view);
                        metrics.supersede(&mut view);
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

/// The bottom line: the real sample of the selected machine's verified run,
/// or the typed reason there is none. Every branch reads stored state —
/// the report's binding and the metrics lane's outcome — so the render
/// path never contacts a provider.
fn metrics_line(view: &View, report: &ProjectReport, selected: Option<usize>) -> String {
    let Some(index) = selected else {
        return "Guest metrics unavailable: select a machine first".into();
    };
    let identity = match &report.machines[index].binding {
        Binding::Verified(run) => run,
        _ => return "Guest metrics unavailable: exact current run is not verified".into(),
    };
    // The slot must belong to THIS verified run: after the machine's run was
    // replaced, the auto-refresh path renders the new row while the slot
    // still holds the old run — that sample must never show again, so the
    // slot reads as absent (the completed report triggers a refetch).
    let Some(slot) = view.metrics_for(&identity.machine, (&identity.generation, &identity.attempt))
    else {
        return "Guest metrics: sampling".into();
    };
    match &slot.outcome {
        Some(MetricsOutcome::Sample(document)) => format!(
            "Guest metrics: {}",
            guest_metrics_summary(document).unwrap_or_else(|| "unavailable".into())
        ),
        Some(MetricsOutcome::Reason(reason)) => {
            format!("Guest metrics unavailable: {reason}")
        }
        None => "Guest metrics: sampling".into(),
    }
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
    line(0, "vmcrate Projects | Project dashboard");
    let scope = view
        .snapshot
        .as_ref()
        .and_then(|(_, report)| report.as_ref().ok())
        .map_or(view.manifest.as_path(), |report| report.scope.0.as_path());
    line(1, &scope.to_string_lossy());
    line(
        2,
        if width < 75 {
            "↑/↓ select | p plan | s stop | q quit"
        } else {
            "j/k or arrows select | p plan | s stop | m metrics | r refresh | q quit"
        },
    );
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
                line(
                    height.saturating_sub(2),
                    &metrics_line(view, report, selected),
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
