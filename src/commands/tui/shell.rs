//! The one terminal guard and event loop shared by all views.

use super::{
    App,
    model::{ReportResult, Request, Route, Ticket, View},
    refresh_interval, truncate,
};
use crate::{
    application::machines::{
        ExternalProfileReport, ExternalUtmInventory, MachineReadFault, UTM_INVENTORY_BUDGET,
        UtmUuid,
    },
    application::project::{Binding, Condition, ProbeBudget, ProjectReport, RuntimePhase},
    commands::project::lifecycle::{self, TUI_PROBE_QUEUED, TuiViewport},
    ctx::Ctx,
};
use anyhow::{Context, Result, bail};
use crossterm::{
    cursor::{Hide, MoveTo, Show},
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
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
        self.pending = matches!(view.route, Route::Project(_));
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
        if !matches!(view.route, Route::Project(_)) {
            return changed;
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

type UtmReport = Result<ExternalUtmInventory, MachineReadFault>;
type ProfileReport = Result<ExternalProfileReport, MachineReadFault>;

#[derive(Clone, Copy)]
struct UtmReads {
    list: fn(Instant) -> UtmReport,
    profile: fn(UtmUuid, Instant) -> ProfileReport,
}

const UTM_READS: UtmReads = UtmReads {
    list: crate::api::discover_utm_machines,
    profile: crate::api::inspect_utm_profile_id,
};

enum UtmAnswer {
    Inventory(UtmReport),
    Profile(ProfileReport),
}

struct UtmDetail {
    uuid: UtmUuid,
    result: Option<ProfileReport>,
}

struct ActiveUtmQuery {
    epoch: u64,
    uuid: Option<UtmUuid>,
    receiver: mpsc::Receiver<UtmAnswer>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Drop for ActiveUtmQuery {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[derive(Default)]
struct UtmInventory {
    active: Option<ActiveUtmQuery>,
    snapshot: Option<UtmReport>,
    selected: usize,
    detail: Option<UtmDetail>,
}

impl UtmInventory {
    fn reset_view(&mut self) {
        // An obsolete worker still occupies the one slot until it completes.
        self.snapshot = None;
        self.selected = 0;
        self.detail = None;
    }

    fn request(&mut self, epoch: u64, list: impl FnOnce(Instant) -> UtmReport + Send + 'static) {
        if self.active.is_some() {
            return;
        }
        self.reset_view();
        self.spawn(epoch, None, |deadline| UtmAnswer::Inventory(list(deadline)));
    }

    fn inspect(
        &mut self,
        epoch: u64,
        read: impl FnOnce(UtmUuid, Instant) -> ProfileReport + Send + 'static,
    ) {
        if self.active.is_some() || self.detail.is_some() {
            return;
        }
        let Some(uuid) = self
            .snapshot
            .as_ref()
            .and_then(|report| report.as_ref().ok())
            .and_then(|inventory| inventory.uuid_at(self.selected))
            .cloned()
        else {
            return;
        };
        self.detail = Some(UtmDetail {
            uuid: uuid.clone(),
            result: None,
        });
        self.spawn(epoch, Some(uuid.clone()), move |deadline| {
            UtmAnswer::Profile(read(uuid, deadline))
        });
    }

    fn spawn(
        &mut self,
        epoch: u64,
        uuid: Option<UtmUuid>,
        read: impl FnOnce(Instant) -> UtmAnswer + Send + 'static,
    ) {
        let deadline = Instant::now() + UTM_INVENTORY_BUDGET;
        let (sender, receiver) = mpsc::sync_channel(1);
        match thread::Builder::new()
            .name("vmcrate-tui-utm-observation".into())
            .spawn(move || {
                let _ = sender.try_send(read(deadline));
            }) {
            Ok(worker) => {
                self.active = Some(ActiveUtmQuery {
                    epoch,
                    uuid,
                    receiver,
                    worker: Some(worker),
                });
            }
            Err(_) => {
                let result =
                    Self::worker_fault(uuid.is_some(), "cannot start UTM observation worker");
                self.deliver(uuid.as_ref(), result);
            }
        }
    }

    fn worker_fault(profile: bool, message: &'static str) -> UtmAnswer {
        let fault = MachineReadFault::Frontend(message);
        if profile {
            UtmAnswer::Profile(Err(fault))
        } else {
            UtmAnswer::Inventory(Err(fault))
        }
    }

    fn deliver(&mut self, uuid: Option<&UtmUuid>, answer: UtmAnswer) {
        match (uuid, answer) {
            (None, UtmAnswer::Inventory(report)) => self.snapshot = Some(report),
            (Some(uuid), UtmAnswer::Profile(report)) => {
                if let Some(detail) = &mut self.detail
                    && &detail.uuid == uuid
                {
                    detail.result = Some(match report {
                        Ok(report) if &report.uuid != uuid => Err(MachineReadFault::Frontend(
                            "UTM observation returned a different UUID",
                        )),
                        report => report,
                    });
                }
            }
            _ => {}
        }
    }

    fn tick(&mut self, epoch: Option<u64>) -> bool {
        let Some(active) = &self.active else {
            return false;
        };
        let result = match active.receiver.try_recv() {
            Ok(report) => report,
            Err(mpsc::TryRecvError::Empty) => return false,
            Err(mpsc::TryRecvError::Disconnected) => {
                Self::worker_fault(active.uuid.is_some(), "UTM observation worker stopped")
            }
        };
        let current = epoch == Some(active.epoch);
        let uuid = active.uuid.clone();
        self.active = None;
        if current {
            self.deliver(uuid.as_ref(), result);
        }
        epoch.is_some()
    }

    fn back(&mut self) -> bool {
        self.detail.take().is_some()
    }

    fn key(&mut self, epoch: u64, key: KeyEvent, reads: UtmReads) {
        if !key.modifiers.is_empty() {
            return;
        }
        match key.code {
            KeyCode::Char('b') if key.kind == KeyEventKind::Press => {
                self.back();
            }
            KeyCode::Char('r') if cfg!(target_os = "macos") && key.kind == KeyEventKind::Press => {
                self.request(epoch, reads.list);
            }
            KeyCode::Enter if cfg!(target_os = "macos") && key.kind == KeyEventKind::Press => {
                self.inspect(epoch, reads.profile);
            }
            KeyCode::Down | KeyCode::Char('j') => self.move_selection(true),
            KeyCode::Up | KeyCode::Char('k') => self.move_selection(false),
            _ => {}
        }
    }

    fn move_selection(&mut self, down: bool) {
        if self.detail.is_some() {
            return;
        }
        let count = self
            .snapshot
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .map_or(0, |report| report.utm_uuids().len());
        self.selected = if down {
            self.selected.saturating_add(1).min(count.saturating_sub(1))
        } else {
            self.selected.saturating_sub(1)
        };
    }

    fn visible(height: usize) -> usize {
        height.saturating_sub(4)
    }

    fn lines(
        &self,
        epoch: u64,
        width: usize,
        height: usize,
        external_only: bool,
    ) -> Vec<(usize, String)> {
        let mut lines = Vec::new();
        let mut line = |row: usize, text: &str| {
            if row < height {
                let safe: String = text.chars().filter(|c| !c.is_control()).collect();
                lines.push((row, truncate(&safe, width.saturating_sub(1))));
            }
        };
        let title = if self.detail.is_some() && external_only {
            "vmcrate UTM | external read-only | Esc back | q quit"
        } else if external_only {
            "vmcrate UTM | external read-only | Esc/q quit"
        } else {
            "vmcrate UTM | read-only | u/Tab back | q quit"
        };
        line(0, title);
        if let Some(detail) = &self.detail {
            line(1, "b/Esc back to UUIDs | r refresh UUIDs");
            line(3, &format!("Selected UUID: {}", detail.uuid.as_str()));
            match &detail.result {
                None => line(4, "Reading UTM profile…"),
                Some(Err(error)) => line(4, &format!("UTM profile unavailable: {error}")),
                Some(Ok(report)) => {
                    for (row, text) in crate::commands::info::utm_profile_lines(report)
                        .iter()
                        .enumerate()
                    {
                        line(4 + row, text);
                    }
                }
            }
            return lines;
        }
        line(1, "r query UUIDs | j/k select | Enter inspect");
        match &self.snapshot {
            _ if !cfg!(target_os = "macos") => line(3, "UTM inventory requires a macOS host."),
            _ => self.inventory_lines(epoch, height, &mut line),
        }
        lines
    }

    fn inventory_lines(&self, epoch: u64, height: usize, mut line: impl FnMut(usize, &str)) {
        match &self.snapshot {
            _ if self
                .active
                .as_ref()
                .is_some_and(|active| active.epoch != epoch) =>
            {
                line(3, "Previous query finishing; press r afterwards.");
            }
            _ if self
                .active
                .as_ref()
                .is_some_and(|active| active.uuid.is_some()) =>
            {
                line(3, "Previous profile query finishing; actions unavailable.")
            }
            _ if self.active.is_some() => line(3, "Querying UTM UUIDs…"),
            None => line(
                3,
                "Not queried. Press r; macOS may ask for Automation permission.",
            ),
            Some(Err(message)) => line(3, &format!("UTM inventory unavailable: {message}")),
            Some(Ok(report)) if report.utm_uuids().len() == 0 => {
                line(3, "No VM UUIDs visible to UTM scripting.");
            }
            Some(Ok(report)) => {
                let ids = report.utm_uuids();
                let len = ids.len();
                line(3, &format!("{len} UUIDs; VM state not queried."));
                let visible = Self::visible(height);
                for (row, id) in ids
                    .skip(self.selected.saturating_sub(visible.saturating_sub(1)))
                    .take(visible)
                    .enumerate()
                {
                    let index = self.selected.saturating_sub(visible.saturating_sub(1)) + row;
                    let marker = if index == self.selected { "> " } else { "  " };
                    line(4 + row, &format!("{marker}{id}"));
                }
            }
        }
    }
}

pub(in crate::commands) fn run_shell(ctx: &Ctx, request: Request) -> Result<i32> {
    if request.route == Route::Utm {
        bail!("external-only UTM dashboard must run before context initialization");
    }
    run_dashboard(Some(ctx), request, UTM_READS)
}

pub(super) fn run_external_utm() -> Result<i32> {
    external_utm_dashboard(UTM_READS)
}

fn external_utm_dashboard(reads: UtmReads) -> Result<i32> {
    run_dashboard(
        None,
        Request {
            route: Route::Utm,
            refresh: None,
            focus: None,
            no_color: true,
        },
        reads,
    )
}

fn run_dashboard(ctx: Option<&Ctx>, request: Request, reads: UtmReads) -> Result<i32> {
    if !stdin().is_terminal() || !stdout().is_terminal() {
        bail!("the interactive dashboard requires a terminal on stdin and stdout");
    }
    let refresh = refresh_interval(request.refresh);
    let no_color = request.no_color || std::env::var_os("NO_COLOR").is_some();
    let mut managed = ctx
        .map(|ctx| {
            App::new(ctx, request.refresh, request.focus, no_color)
                .map(|inventory| (ctx, inventory))
        })
        .transpose()?;
    let external_only = managed.is_none();
    let mut view = View::new(request.route);
    let mut rows = RowsLane::default();
    // Declare the worker owner before the guard: all returns restore the
    // terminal before waiting for the bounded UTM subprocess supervisor.
    let mut utm = UtmInventory::default();
    let mut project_file = String::new();
    let _guard = TerminalGuard::enter()?;
    if view.route == Route::Machines
        && let Some((ctx, inventory)) = &mut managed
    {
        inventory.refresh(ctx);
    }
    let mut redraw = true;
    let mut stale = false;
    let mut size = terminal::size()?;
    loop {
        redraw |= utm.tick(view.utm_epoch());
        if let Some((ctx, inventory)) = &mut managed {
            redraw |= rows.tick(&mut view, ctx, refresh, visible_rows(usize::from(size.1)));
            if view.route == Route::Machines {
                redraw |= inventory.tick(ctx);
            }
        }
        let now_stale = view
            .snapshot
            .as_ref()
            .is_some_and(|(at, report)| report.is_ok() && at.elapsed() > STALE_AFTER);
        redraw |= now_stale != stale;
        stale = now_stale;
        if redraw {
            match view.route {
                Route::Machines => {
                    let Some((_, inventory)) = &mut managed else {
                        bail!("external-only dashboard cannot enter the managed registry");
                    };
                    inventory.draw()?;
                }
                Route::Utm => draw_lines(utm.lines(
                    view.utm_epoch().expect("UTM route has an epoch"),
                    usize::from(size.0),
                    usize::from(size.1),
                    external_only,
                ))?,
                _ => draw_projects(&view, &project_file, size, rows.busy())?,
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
                if view.route == Route::Utm && key.code == KeyCode::Esc && utm.back() {
                    redraw = true;
                    continue;
                }
                let Some((ctx, inventory)) = &mut managed else {
                    if ctrl_c || matches!(key.code, KeyCode::Esc | KeyCode::Char('q')) {
                        break;
                    }
                    // u, Tab and command input cannot enter any other view.
                    utm.key(
                        view.utm_epoch().expect("external-only UTM route"),
                        key,
                        reads,
                    );
                    redraw = true;
                    continue;
                };
                let filter_open = view.route == Route::Machines && inventory.filter_input.is_some();
                let picker_open = view.route == Route::ProjectPicker;
                if is_utm_toggle(key, &view.route, filter_open) {
                    view.toggle_utm();
                    utm.reset_view();
                    rows.supersede(&mut view);
                    if view.route == Route::Machines {
                        inventory.refresh(ctx);
                    }
                } else if ctrl_c || key.code == KeyCode::Esc {
                    if view.route == Route::Utm && !ctrl_c {
                        continue;
                    }
                    if picker_open {
                        view.navigate(Route::Machines);
                        rows.supersede(&mut view);
                        inventory.refresh(ctx);
                    } else if filter_open {
                        inventory.filter_input = None;
                    } else {
                        break;
                    }
                } else if key.code == KeyCode::Char('q') && !picker_open && !filter_open {
                    break;
                } else if key.code == KeyCode::Tab && !filter_open && view.route != Route::Utm {
                    view.navigate(view.other_tab());
                    rows.supersede(&mut view);
                    if view.route == Route::Machines {
                        inventory.refresh(ctx);
                    }
                } else {
                    match view.route {
                        Route::Machines => inventory.key(ctx, key),
                        Route::Utm => {
                            utm.key(
                                view.utm_epoch().expect("UTM route has an epoch"),
                                key,
                                reads,
                            );
                        }
                        Route::ProjectPicker => {
                            if let Some(path) = path_input(&mut project_file, key) {
                                view.navigate(Route::Project(path));
                                rows.supersede(&mut view);
                            }
                        }
                        Route::Project(_) => match key.code {
                            KeyCode::Char('o') => {
                                view.navigate(Route::ProjectPicker);
                                rows.supersede(&mut view);
                            }
                            KeyCode::Char('r') => rows.pending = true,
                            KeyCode::Char('m') => view.show_metrics = !view.show_metrics,
                            KeyCode::Down | KeyCode::Char('j') if view.move_selection(true) => {
                                rows.supersede(&mut view)
                            }
                            KeyCode::Up | KeyCode::Char('k') if view.move_selection(false) => {
                                rows.supersede(&mut view)
                            }
                            _ => {}
                        },
                    }
                }
                redraw = true;
            }
            _ => {}
        }
    }
    Ok(0)
}

fn is_utm_toggle(key: KeyEvent, route: &Route, filter_open: bool) -> bool {
    if key.kind != KeyEventKind::Press || !key.modifiers.is_empty() {
        return false;
    }
    match key.code {
        KeyCode::Char('u') => !filter_open && *route != Route::ProjectPicker,
        KeyCode::Tab | KeyCode::Esc => *route == Route::Utm,
        _ => false,
    }
}

fn path_input(input: &mut String, key: KeyEvent) -> Option<PathBuf> {
    match key.code {
        KeyCode::Enter if !input.is_empty() => return Some(input.as_str().into()),
        KeyCode::Backspace => {
            input.pop();
        }
        KeyCode::Char(c) if !c.is_control() && input.len() < 4096 => input.push(c),
        _ => {}
    }
    None
}

fn visible_rows(height: usize) -> usize {
    height.saturating_sub(8).max(1)
}

fn draw_projects(view: &View, path_input: &str, size: (u16, u16), busy: bool) -> Result<()> {
    let (width, height) = (usize::from(size.0), usize::from(size.1));
    draw_lines(project_lines(
        view,
        path_input,
        width,
        height,
        busy,
        Instant::now(),
    ))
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
    path_input: &str,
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
    match &view.route {
        Route::Machines | Route::Utm => {}
        Route::ProjectPicker => {
            line(2, "Open a project manifest (Enter, Esc cancels)");
            line(3, &format!("> {path_input}_"));
        }
        Route::Project(path) => {
            let scope = view
                .snapshot
                .as_ref()
                .and_then(|(_, report)| report.as_ref().ok())
                .map_or(path.as_path(), |report| report.scope.0.as_path());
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
                            Some(Binding::Verified(_)) => {
                                "metrics reader is not available in this view"
                            }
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
        let mut view = View::new(Route::Project("fixture.yaml".into()));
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
        let mut view = View::new(Route::Project("fixture.yaml".into()));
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
            for (row, text) in project_lines(&view, "", width, height, busy, observed_at) {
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

#[cfg(test)]
mod utm_tests {
    use super::*;
    use crate::application::machines::{
        MachineInventory, MachineQueries, MachineReader, MachineScope, MachineService,
        MachineState, UtmUuid,
    };

    fn fake_report(ids: &[&str], deadline: Instant) -> UtmReport {
        struct Fake<'a>(&'a [&'a str]);
        impl MachineReader for Fake<'_> {
            fn list_utm(&self, _: Instant) -> Result<Vec<UtmUuid>, MachineReadFault> {
                Ok(self
                    .0
                    .iter()
                    .map(|id| UtmUuid::from_validated_provider_uuid((*id).into()))
                    .collect())
            }
            fn inspect_utm(
                &self,
                _: &UtmUuid,
                _: Instant,
            ) -> Result<MachineState, MachineReadFault> {
                panic!("inventory must not inspect any individual VM")
            }
        }
        match MachineService(Fake(ids)).list_machines(MachineScope::ExternalUtm { deadline })? {
            MachineInventory::ExternalUtm(report) => Ok(report),
            MachineInventory::Registered(_) => panic!("wrong source"),
        }
    }

    const UUID: &str = "00000000-0000-4000-8000-000000000001";

    fn poll_until_delivered(lane: &mut UtmInventory, epoch: u64) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while !lane.tick(Some(epoch)) {
            assert!(Instant::now() < deadline, "fake worker did not complete");
            thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn utm_navigation_does_not_steal_picker_or_filter_input() {
        let u = KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE);
        let tab = KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE);
        assert!(is_utm_toggle(u, &Route::Machines, false));
        assert!(!is_utm_toggle(u, &Route::Machines, true));
        assert!(!is_utm_toggle(u, &Route::ProjectPicker, false));
        assert!(!is_utm_toggle(tab, &Route::Machines, false));
        assert!(is_utm_toggle(tab, &Route::Utm, false));
    }

    #[test]
    fn stale_reply_is_discarded_without_starting_a_second_query() {
        let mut lane = UtmInventory::default();
        lane.request(1, |deadline| fake_report(&[UUID], deadline));
        lane.reset_view();
        let (ran, proof) = mpsc::channel();
        lane.request(3, move |deadline| {
            ran.send(()).unwrap();
            fake_report(&[], deadline)
        });
        poll_until_delivered(&mut lane, 3);
        assert!(proof.try_recv().is_err());
        assert!(lane.snapshot.is_none());

        lane.request(3, |deadline| fake_report(&[UUID], deadline));
        poll_until_delivered(&mut lane, 3);
        assert_eq!(
            lane.snapshot
                .unwrap()
                .unwrap()
                .utm_uuids()
                .collect::<Vec<_>>(),
            [UUID]
        );
    }

    #[test]
    fn exit_restores_terminal_before_joining_the_in_flight_query() {
        struct FakeTerminal(Option<mpsc::Sender<()>>);
        impl Drop for FakeTerminal {
            fn drop(&mut self) {
                let _ = self.0.take().unwrap().send(());
            }
        }

        let (started, entered) = mpsc::channel();
        let (restored, released) = mpsc::channel();
        let (finished, observed) = mpsc::channel();
        {
            // Same declaration order as run_shell. A separate timeout makes
            // the regression fail rather than hanging if the order changes.
            let mut lane = UtmInventory::default();
            let _terminal = FakeTerminal(Some(restored));
            lane.request(1, move |deadline| {
                started.send(()).unwrap();
                let restored = released.recv_timeout(Duration::from_secs(2)).is_ok();
                // This reply is produced only after simulated restoration.
                finished.send(restored).unwrap();
                fake_report(&[], deadline)
            });
            entered.recv_timeout(Duration::from_secs(2)).unwrap();
        }
        // A successful try_recv also proves the worker is joined, rather than
        // left for another process-exit race.
        assert!(observed.try_recv().unwrap());
    }

    #[test]
    fn failed_inventory_is_not_an_empty_registry() {
        let mut lane = UtmInventory::default();
        lane.request(1, |_| {
            Err(MachineReadFault::Unavailable("fake timeout".into()))
        });
        poll_until_delivered(&mut lane, 1);
        let mut lines = Vec::new();
        lane.inventory_lines(1, 12, |_, text| lines.push(text.to_owned()));
        assert_eq!(lines, ["UTM inventory unavailable: fake timeout"]);
        lane.request(1, |deadline| fake_report(&[], deadline));
        poll_until_delivered(&mut lane, 1);
        lines.clear();
        lane.inventory_lines(1, 12, |_, text| lines.push(text.to_owned()));
        assert_eq!(lines, ["No VM UUIDs visible to UTM scripting."]);
    }

    #[test]
    fn roster_scrolls_and_labels_unqueried_state() {
        let mut lane = UtmInventory {
            snapshot: Some(fake_report(
                &["id-1", "id-2", "id-3"],
                Instant::now() + UTM_INVENTORY_BUDGET,
            )),
            ..Default::default()
        };
        lane.move_selection(true);
        lane.move_selection(true);
        assert_eq!(lane.selected, 2);
        let mut lines = Vec::new();
        lane.inventory_lines(1, 6, |row, text| lines.push((row, text.to_owned())));
        assert_eq!(
            lines,
            [
                (3, "3 UUIDs; VM state not queried.".into()),
                (4, "  id-2".into()),
                (5, "> id-3".into()),
            ],
        );
    }
    #[test]
    fn back_and_route_change_discard_profile_and_hold_single_slot() {
        let mut lane = UtmInventory::default();
        for (reply_epoch, change_route) in [(1, false), (2, true)] {
            lane.request(1, |deadline| fake_report(&[UUID], deadline));
            poll_until_delivered(&mut lane, 1);
            let (release, released) = mpsc::channel();
            lane.inspect(1, move |uuid, _deadline| {
                assert_eq!(uuid.as_str(), UUID);
                released.recv_timeout(Duration::from_secs(2)).unwrap();
                Err(MachineReadFault::Frontend("stale result must not render"))
            });
            assert!(lane.detail.is_some());
            assert!(lane.back());
            if change_route {
                lane.reset_view();
            }
            lane.inspect(reply_epoch, |_, _| panic!("parallel profile request"));
            lane.request(reply_epoch, |_| panic!("parallel roster request"));
            release.send(()).unwrap();
            poll_until_delivered(&mut lane, reply_epoch);
            assert!(lane.detail.is_none());
            assert_eq!(lane.snapshot.is_none(), change_route);
        }
    }

    #[cfg(target_os = "macos")]
    mod profile_pty {
        use super::*;
        use crate::application::machines::{
            ExternalProfileSnapshot, MachineQueries, MachineReader, MachineService, MachineState,
            ProfileObservation, ProfileUnchecked,
        };
        use std::{
            fs::File,
            io::{ErrorKind, Read},
            os::fd::FromRawFd,
            process::{Command, Stdio},
            ptr,
            sync::atomic::AtomicUsize,
        };

        const SECOND: &str = "00000000-0000-4000-8000-000000000002";
        const CHILD: &str = "commands::tui::shell::utm_tests::profile_pty::fake_dashboard_child";
        static LISTS: AtomicUsize = AtomicUsize::new(0);
        static PROFILES: AtomicUsize = AtomicUsize::new(0);

        fn roster(deadline: Instant) -> UtmReport {
            LISTS.fetch_add(1, Ordering::SeqCst);
            fake_report(&[UUID, SECOND], deadline)
        }

        fn profile(id: UtmUuid, deadline: Instant) -> ProfileReport {
            struct Fake;
            impl MachineReader for Fake {
                fn list_utm(&self, _: Instant) -> Result<Vec<UtmUuid>, MachineReadFault> {
                    panic!("profile must not query the roster")
                }
                fn inspect_utm(
                    &self,
                    _: &UtmUuid,
                    _: Instant,
                ) -> Result<MachineState, MachineReadFault> {
                    panic!("profile must not query separate status")
                }
                fn read_utm_profile(
                    &self,
                    id: &UtmUuid,
                    deadline: Instant,
                ) -> Result<ExternalProfileSnapshot, MachineReadFault> {
                    assert_eq!(id.as_str(), SECOND);
                    assert!(deadline > Instant::now());
                    PROFILES.fetch_add(1, Ordering::SeqCst);
                    Ok(ExternalProfileSnapshot {
                        uuid: id.clone(),
                        state: MachineState::Running,
                        profile: ProfileObservation::NotChecked {
                            reason: ProfileUnchecked::NotStopped,
                        },
                    })
                }
            }
            MachineService(Fake).inspect_external_profile(id, deadline)
        }

        #[test]
        fn fake_dashboard_child() {
            if std::env::var_os("BW_TEST_FAKE_UTM_PTY").is_none() {
                return;
            }
            assert_eq!(
                external_utm_dashboard(UtmReads {
                    list: roster,
                    profile
                })
                .unwrap(),
                0
            );
            assert_eq!(LISTS.load(Ordering::SeqCst), 1);
            assert_eq!(PROFILES.load(Ordering::SeqCst), 1);
        }

        #[test]
        fn real_pty_selects_only_explicit_uuid_and_returns_to_roster() {
            use std::os::fd::AsRawFd;
            let (mut master, mut slave) = (-1, -1);
            let mut size = libc::winsize {
                ws_row: 20,
                ws_col: 120,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            // Writable outputs receive two newly owned, private terminal descriptors.
            assert_eq!(
                unsafe {
                    libc::openpty(
                        &mut master,
                        &mut slave,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        &mut size,
                    )
                },
                0
            );
            // Both descriptors were initialized and have distinct ownership.
            let (mut master, slave) =
                unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
            for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
                // Pass only the explicit standard I/O clones to the fake child.
                assert_eq!(
                    unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
                    0
                );
            }
            // This descriptor is private to the fixture; polls below are bounded.
            assert_eq!(
                unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
                0
            );
            struct ChildGuard(std::process::Child);
            impl Drop for ChildGuard {
                fn drop(&mut self) {
                    if self.0.try_wait().ok().flatten().is_none() {
                        let _ = self.0.kill();
                        let _ = self.0.wait();
                    }
                }
            }
            let mut child = ChildGuard(
                Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", CHILD, "--nocapture"])
                    .env_clear()
                    .env("BW_TEST_FAKE_UTM_PTY", "1")
                    .env("TERM", "xterm-256color")
                    .stdin(Stdio::from(slave.try_clone().unwrap()))
                    .stdout(Stdio::from(slave.try_clone().unwrap()))
                    .stderr(Stdio::from(slave.try_clone().unwrap()))
                    .spawn()
                    .unwrap(),
            );
            fn expect(master: &mut File, expected: &str) {
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut seen = Vec::new();
                let mut buf = [0; 4096];
                loop {
                    match master.read(&mut buf) {
                        Ok(n) => seen.extend_from_slice(&buf[..n]),
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                        Err(error) => panic!("PTY read: {error}"),
                    }
                    let output = String::from_utf8_lossy(&seen);
                    if output.contains(expected) {
                        return;
                    }
                    assert!(Instant::now() < deadline, "missing {expected:?}: {output}");
                    thread::sleep(Duration::from_millis(10));
                }
            }
            expect(&mut master, "Not queried");
            master.write_all(b"r").unwrap();
            expect(&mut master, &format!("> {UUID}"));
            master.write_all(b"j").unwrap();
            expect(&mut master, &format!("> {SECOND}"));
            master.write_all(b"\r").unwrap();
            expect(&mut master, "Custody: unverified");
            master.write_all(b"\x1b").unwrap();
            expect(&mut master, "VM state not queried");
            master.write_all(b"\x1b").unwrap();
            expect(&mut master, "\x1b[?1049l");
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Some(status) = child.0.try_wait().unwrap() {
                    assert!(status.success(), "{status}");
                    break;
                }
                assert!(Instant::now() < deadline, "fake dashboard did not exit");
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}
