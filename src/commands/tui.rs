//! `tui` — an interactive terminal dashboard over the CLI state.
//!
//! It renders a live list of VMs (state, backend, machine mode, IP, mounts)
//! beside the recent structured events, refreshing every few seconds. Keys: `q`/Esc quit,
//! `r` refresh, `j`/`k` (or arrows) move, `Enter` opens the selected VM's log
//! log, `m` samples guest metrics, `a` returns to events.

use crate::api;
use crate::application::machines::{RegisteredInventory, RegisteredMachine};
use crate::ctx::Ctx;
use anyhow::Result;
use crossterm::cursor::{Hide, MoveTo, Show};
use crossterm::event::{KeyCode, KeyEvent};
use crossterm::execute;
use crossterm::style::{Attribute, ResetColor, SetAttribute, SetForegroundColor};
use crossterm::terminal::{Clear, ClearType};
use std::io::{Write, stdout};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// Default refresh cadence; `--refresh` overrides it within 1-60 seconds.
mod model;
mod shell;

const DEFAULT_REFRESH_SECS: u64 = 3;
const BACKDROP: &str = include_str!("../../docs/assets/tui-bg.txt");
const BACKDROP_WIDTH: usize = 70;
const BACKDROP_HEIGHT: usize = 30;

/// Color constants used by the terminal dashboard.
pub mod theme {
    use crossterm::style::Color;
    /// Warm highlight color for active selections and running states.
    pub const ACCENT: Color = Color::Rgb {
        r: 217,
        g: 119,
        b: 87,
    };
    /// Primary foreground color.
    pub const TEXT: Color = Color::Rgb {
        r: 236,
        g: 230,
        b: 220,
    };
    /// Secondary foreground color.
    pub const MUTED: Color = Color::Rgb {
        r: 120,
        g: 113,
        b: 108,
    };
    /// Low emphasis foreground color.
    pub const DIM: Color = Color::Rgb {
        r: 95,
        g: 88,
        b: 82,
    };
}

/// Color used to distinguish running VMs from other states.
pub fn state_color(state: &str) -> crossterm::style::Color {
    if state.eq_ignore_ascii_case("running") {
        theme::ACCENT
    } else {
        theme::MUTED
    }
}
/// Prefix marker for the selected row.
pub fn selection_prefix(selected: bool) -> &'static str {
    if selected { "▸ " } else { "  " }
}
/// Width reserved for a separator after its content.
pub fn separator_width(content_width: usize) -> usize {
    content_width
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Width allocation for the dashboard's two panes.
pub struct PaneWidths {
    /// Width of the VM list pane.
    pub left: usize,
    /// Column position of the divider, when the layout has two panes.
    pub divider: Option<usize>,
    /// Width of the event or log pane.
    pub right: usize,
}

/// Divide a terminal width into VM and detail panes.
pub fn pane_widths(width: usize) -> PaneWidths {
    if width < 80 {
        return PaneWidths {
            left: width,
            divider: None,
            right: 0,
        };
    }
    let left = 58.min(width / 2).min(width.saturating_sub(40));
    PaneWidths {
        left,
        divider: Some(left),
        right: width.saturating_sub(left + 1),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Width allocation for columns in the VM list.
pub struct ColumnWidths {
    /// VM name column width.
    pub name: usize,
    /// State column width.
    pub state: usize,
    /// Backend column width.
    pub backend: usize,
    /// VM mode column width.
    pub mode: usize,
    /// IP address column width.
    pub ip: usize,
    /// Mount count column width.
    pub mounts: usize,
}

/// Fit VM list columns within the left pane width.
pub fn column_widths(left: usize) -> ColumnWidths {
    // Two marker cells and five separators are part of the pane budget.
    let mut room = left.saturating_sub(2 + 5 + 12);
    let mut take = |wanted: usize| {
        let n = wanted.min(room);
        room -= n;
        n
    };
    let state = take(9);
    let backend = take(8);
    let mode = take(6);
    let ip = take(15);
    let mounts = take(7);
    ColumnWidths {
        name: 12 + room,
        state,
        backend,
        mode,
        ip,
        mounts,
    }
}

/// Return a moving character window, wrapping the offset within the value.
pub fn sliding_window(value: &str, visible: usize, offset: usize) -> String {
    if visible == 0 {
        return String::new();
    }
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= visible {
        return value.to_string();
    }
    let max_offset = chars.len().saturating_sub(visible);
    let start = offset % max_offset.max(1);
    chars[start..start + visible].iter().collect()
}

/// Truncate text to a character width, using an ellipsis when needed.
pub fn truncate(value: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= width {
        return value.to_string();
    }
    if width == 1 {
        return "…".to_string();
    }
    chars[..width - 1].iter().collect::<String>() + "…"
}

/// Center the backdrop horizontally and within the dashboard body vertically.
pub fn backdrop_offset(width: usize, height: usize) -> (usize, usize) {
    if !backdrop_fits(height) {
        return (width.saturating_sub(BACKDROP_WIDTH) / 2, 3);
    }
    let body_height = height.saturating_sub(4);
    let y_start = 3 + body_height.saturating_sub(BACKDROP_HEIGHT) / 2;
    (width.saturating_sub(BACKDROP_WIDTH) / 2, y_start)
}

/// Whether the terminal is tall enough to show the full backdrop.
pub fn backdrop_fits(height: usize) -> bool {
    height >= BACKDROP_HEIGHT + 4
}

/// Normalize unknown state labels for display.
pub fn state_text(state: &str) -> &str {
    if state == "?" || state.eq_ignore_ascii_case("unknown") {
        "UNKNOWN"
    } else {
        state
    }
}

/// Whether the backdrop is visible without a selected VM log or active filter.
pub fn backdrop_visible(has_log: bool, filter: &str) -> bool {
    !has_log && filter.is_empty()
}

/// Whether the divider is visible at a terminal row.
pub fn divider_visible(log_open: bool, y: usize, height: usize) -> bool {
    log_open && y >= 3 && y < height.saturating_sub(1)
}

/// Whether the TUI was started inside tmux.
pub fn inside_tmux() -> bool {
    tmux_env_present(std::env::var_os("TMUX").as_deref())
}
/// Test the environment value used to detect tmux.
pub fn tmux_env_present(value: Option<&std::ffi::OsStr>) -> bool {
    value.is_some()
}

/// Keep only the most recent command output lines.
pub fn output_tail(output: &str) -> Vec<String> {
    let lines: Vec<_> = output.lines().map(str::to_owned).collect();
    let start = lines.len().saturating_sub(200);
    lines.into_iter().skip(start).collect()
}

/// Result of handling a key in the command prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandInputAction {
    /// Input text changed.
    Changed,
    /// Prompt was cancelled.
    Cancel,
    /// Command was submitted.
    Submit,
    /// Previous history entry selected.
    Previous,
    /// Next history entry selected.
    Next,
    /// Key had no effect.
    Ignored,
}

/// Apply a key to command input. History navigation updates the input in place.
pub fn command_input_key(
    input: &mut String,
    history: &[String],
    history_index: &mut Option<usize>,
    key: KeyCode,
) -> CommandInputAction {
    match key {
        KeyCode::Esc => CommandInputAction::Cancel,
        KeyCode::Enter => CommandInputAction::Submit,
        KeyCode::Backspace => {
            input.pop();
            *history_index = None;
            CommandInputAction::Changed
        }
        KeyCode::Up => {
            if history.is_empty() {
                return CommandInputAction::Ignored;
            }
            let i = history_index.map_or(history.len() - 1, |i| i.saturating_sub(1));
            *history_index = Some(i);
            *input = history[i].clone();
            CommandInputAction::Previous
        }
        KeyCode::Down => {
            if history.is_empty() {
                return CommandInputAction::Ignored;
            }
            match *history_index {
                Some(i) if i + 1 < history.len() => {
                    *history_index = Some(i + 1);
                    *input = history[i + 1].clone();
                }
                _ => {
                    *history_index = None;
                    input.clear();
                }
            }
            CommandInputAction::Next
        }
        KeyCode::Char(c) if !c.is_control() => {
            input.push(c);
            *history_index = None;
            CommandInputAction::Changed
        }
        _ => CommandInputAction::Ignored,
    }
}

/// Apply a key to the active filter and return the resulting action.
pub fn filter_key(filter: &mut String, key: KeyCode) -> FilterAction {
    match key {
        KeyCode::Esc => {
            filter.clear();
            FilterAction::Cancel
        }
        KeyCode::Enter => FilterAction::Apply,
        KeyCode::Backspace => {
            filter.pop();
            FilterAction::Changed
        }
        KeyCode::Char(c) if !c.is_control() => {
            filter.push(c);
            FilterAction::Changed
        }
        _ => FilterAction::Ignored,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Result of handling a key while editing the VM filter.
pub enum FilterAction {
    /// The filter text changed.
    Changed,
    /// Filtering was cancelled and the text cleared.
    Cancel,
    /// The current filter was submitted.
    Apply,
    /// The key did not affect filtering.
    Ignored,
}

fn refresh_interval(requested: Option<u64>) -> Duration {
    Duration::from_secs(requested.unwrap_or(DEFAULT_REFRESH_SECS).clamp(1, 60))
}

struct App {
    rows: Vec<RegisteredMachine>,
    events: Vec<String>,
    log_lines: Vec<String>,
    log_vm: Option<String>,
    selected: usize,
    refreshed: Instant,
    refresh: Duration,
    no_color: bool,
    filter: Option<String>,
    filter_input: Option<String>,
    metrics: Option<MetricsView>,
    metrics_worker: Option<MetricsWorker>,
    inventory_worker: Option<mpsc::Receiver<Result<RegisteredInventory>>>,
    inventory_notice: Option<String>,
    marquee: usize,
}

struct MetricsView {
    vm: String,
    sample: Option<(Instant, Vec<String>)>,
    message: &'static str,
}

struct MetricsWorker {
    vm: String,
    receiver: mpsc::Receiver<MetricsReply>,
}

enum MetricsReply {
    Sample(Vec<String>),
    Unavailable(&'static str),
}

impl MetricsView {
    fn accept(&mut self, vm: &str, reply: MetricsReply) -> bool {
        if vm != self.vm {
            return false;
        }
        match reply {
            MetricsReply::Sample(lines) => {
                self.sample = Some((Instant::now(), lines));
                self.message = "Latest guest sample";
            }
            MetricsReply::Unavailable(message) => {
                self.message = message;
            }
        }
        true
    }

    fn line(&self, index: usize) -> Option<String> {
        if index == 0 {
            return Some(match &self.sample {
                Some((time, _)) => format!(
                    "{} · sample age {}s",
                    self.message,
                    time.elapsed().as_secs()
                ),
                None => self.message.to_string(),
            });
        }
        self.sample.as_ref()?.1.get(index - 1).cloned()
    }
}

fn query_metrics(cfg: &crate::config::Config, vm: &str) -> MetricsReply {
    use crate::metrics::GuestStatsStatus;
    let Ok(stats) = api::vm_guest_stats(cfg, vm) else {
        return MetricsReply::Unavailable("Guest metrics query failed");
    };
    match stats.status {
        GuestStatsStatus::Ok => stats.sample.as_ref().map_or(
            MetricsReply::Unavailable("No guest counters returned"),
            |sample| MetricsReply::Sample(metric_lines(sample)),
        ),
        GuestStatsStatus::Unsupported => MetricsReply::Unavailable("Guest metrics unsupported"),
        GuestStatsStatus::Unreachable => MetricsReply::Unavailable("Guest agent unreachable"),
        GuestStatsStatus::Absent => MetricsReply::Unavailable("No running guest sample"),
        GuestStatsStatus::RecordError => {
            MetricsReply::Unavailable("Guest runtime record unavailable")
        }
    }
}

fn metric_lines(sample: &crate::metrics::GuestSample) -> Vec<String> {
    let metric = |label, value: Option<u64>, unit| match value {
        Some(value) => format!("{label}: {value} {unit}"),
        None => format!("{label}: unavailable"),
    };
    vec![
        metric("CPU busy", sample.cpu_busy_ticks, "ticks (total)"),
        metric("CPU elapsed", sample.cpu_total_ticks, "ticks (total)"),
        metric("RAM available", sample.mem_available_bytes, "bytes"),
        metric("RAM total", sample.mem_total_bytes, "bytes"),
        metric("Guest uptime", sample.uptime_ms, "ms"),
    ]
}

/// Whether this invocation enters an explicit project scope before opening state or logs.
pub fn is_project_route(cmd: &crate::cli::Cmd) -> bool {
    request(cmd).is_some_and(|request| matches!(request.route, model::Route::Project(_)))
}

/// Open an external-only UTM view without creating a managed context.
pub fn run_utm() -> Result<i32> {
    shell::run_external_utm()
}

pub(super) fn request(cmd: &crate::cli::Cmd) -> Option<model::Request> {
    model::Request::from_command(cmd)
}

pub(super) use shell::run_shell;

pub(super) fn run_project(ctx: &Ctx, path: &std::path::Path) -> Result<i32> {
    run_shell(ctx, model::Request::project(path.to_owned()))
}

/// Run the interactive machine inventory until the user quits.
pub fn run(ctx: &Ctx, refresh: Option<u64>, vm: Option<String>, no_color: bool) -> Result<i32> {
    run_shell(
        ctx,
        model::Request {
            route: model::Route::Machines,
            refresh,
            focus: vm,
            no_color,
        },
    )
}

impl App {
    fn new(ctx: &Ctx, refresh: Option<u64>, vm: Option<String>, no_color: bool) -> Result<Self> {
        let log_vm = vm
            .as_deref()
            .map(|name| ctx.normalize_name(name))
            .transpose()?;
        Ok(Self {
            rows: Vec::new(),
            events: Vec::new(),
            log_lines: Vec::new(),
            log_vm,
            selected: 0,
            refreshed: Instant::now(),
            refresh: refresh_interval(refresh),
            no_color,
            filter: None,
            filter_input: None,
            metrics: None,
            metrics_worker: None,
            inventory_worker: None,
            inventory_notice: None,
            marquee: 0,
        })
    }

    fn key(&mut self, ctx: &Ctx, key: KeyEvent) {
        if let Some(mut filter) = self.filter_input.take() {
            match filter_key(&mut filter, key.code) {
                FilterAction::Cancel => {}
                FilterAction::Apply => {
                    self.filter = Some(filter);
                    self.selected = 0;
                    self.close_metrics_on_selection_change();
                }
                FilterAction::Changed | FilterAction::Ignored => self.filter_input = Some(filter),
            }
            return;
        }
        match key.code {
            KeyCode::Char('r') => {
                self.refresh(ctx);
                if self.metrics.is_some() {
                    self.sample_selected(ctx);
                }
            }
            KeyCode::Char('m') => self.sample_selected(ctx),
            KeyCode::Char('/') => self.filter_input = Some(self.filter.clone().unwrap_or_default()),
            KeyCode::Char('j') | KeyCode::Down => {
                let count = self.filtered_rows().len();
                if count > 0 {
                    self.selected = (self.selected + 1).min(count - 1);
                }
                self.close_metrics_on_selection_change();
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.selected = self.selected.saturating_sub(1);
                self.close_metrics_on_selection_change();
            }
            KeyCode::Enter => {
                self.metrics = None;
                self.log_vm = self.selected_name().map(str::to_owned);
                self.refresh(ctx);
            }
            KeyCode::Char('a') => {
                self.metrics = None;
                self.log_vm = None;
                self.refresh(ctx);
            }
            _ => {}
        }
    }

    fn tick(&mut self, ctx: &Ctx) -> bool {
        let changed = self.poll_metrics() | self.poll_inventory();
        if self.refreshed.elapsed() >= self.refresh {
            self.refresh(ctx);
            return true;
        }
        changed
    }

    fn refresh(&mut self, ctx: &Ctx) {
        self.marquee = self.marquee.wrapping_add(1);
        // The inventory collects off the key loop: one in-flight worker, so
        // a slow backend can never block navigation (review §12), and a
        // stale answer can never overwrite a fresh one.
        if self.inventory_worker.is_none() {
            let like = Ctx {
                cfg: ctx.cfg.clone(),
                state: ctx.state.clone(),
            };
            let (sender, receiver) = mpsc::channel();
            let spawned = thread::Builder::new()
                .name("vmcrate-tui-inventory".into())
                .spawn(move || {
                    let _ = sender.send(api::registered_machine_inventory(&like));
                });
            if spawned.is_ok() {
                self.inventory_worker = Some(receiver);
            }
        }
        self.events = collect_events(ctx, 60);
        self.log_lines = match &self.log_vm {
            Some(vm) => read_log_tail(ctx, vm, 60),
            None => Vec::new(),
        };
        self.refreshed = Instant::now();
    }

    /// Takes a finished inventory snapshot, if any. Keeps the selection on
    /// the same VM across refreshes; reports whether the canvas changed.
    fn poll_inventory(&mut self) -> bool {
        let Some(receiver) = &self.inventory_worker else {
            return false;
        };
        let collected = match receiver.try_recv() {
            Ok(collected) => collected,
            Err(mpsc::TryRecvError::Empty) => return false,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.inventory_worker = None;
                return false;
            }
        };
        self.inventory_worker = None;
        match collected {
            Ok(report) => {
                let selected = self
                    .filtered_rows()
                    .get(self.selected)
                    .map(|row| row.id.clone());
                self.inventory_notice = report.notice();
                self.rows = report.rows;
                let filtered = self.filtered_rows();
                self.selected = selected
                    .and_then(|id| filtered.iter().position(|row| row.id == id))
                    .unwrap_or_else(|| self.selected.min(filtered.len().saturating_sub(1)));
                self.close_metrics_on_selection_change();
                true
            }
            Err(error) => {
                // A registry read failure is a visible notice, never a
                // silently empty list.
                self.inventory_notice = Some(format!("inventory error: {error}"));
                true
            }
        }
    }

    fn draw(&self) -> Result<()> {
        let (width, height) = crossterm::terminal::size()?;
        let width = width as usize;
        let height = height as usize;
        let panes = pane_widths(width);
        let left_width = panes.left;
        let right_width = panes.right;
        let split = panes.divider.is_some();
        let cols = column_widths(left_width);
        let mut out = stdout();
        execute!(out, Hide, MoveTo(0, 0), Clear(ClearType::All))?;

        if backdrop_fits(height)
            && backdrop_visible(
                self.log_vm.is_some() || self.metrics.is_some(),
                self.filter.as_deref().unwrap_or(""),
            )
        {
            let (x, top) = backdrop_offset(width, height);
            if !self.no_color {
                execute!(out, SetForegroundColor(theme::DIM))?;
            }
            for (i, line) in BACKDROP.lines().enumerate() {
                execute!(out, MoveTo(x as u16, (top + i) as u16))?;
                write!(out, "{line}")?;
            }
            if !self.no_color {
                execute!(out, ResetColor)?;
            }
        }

        execute!(out, MoveTo(0, 0), Clear(ClearType::CurrentLine))?;
        if !self.no_color {
            execute!(
                out,
                SetForegroundColor(theme::ACCENT),
                SetAttribute(Attribute::Bold)
            )?;
        }
        write!(out, "vmcrate Machines")?;
        if !self.no_color {
            execute!(
                out,
                SetAttribute(Attribute::Reset),
                SetForegroundColor(theme::MUTED)
            )?;
        }
        write!(out, " {} — ", env!("CARGO_PKG_VERSION"))?;
        let hints = [
            ("Tab", " Projects · "),
            ("u", " UTM · "),
            ("q", " quit · "),
            ("m", " metrics · "),
            ("r", " refresh · "),
            ("j/k", " move · "),
            ("Enter", " logs · "),
            ("a", " events · "),
            ("/", " filter"),
        ]
        .into_iter()
        .map(|(key, label)| format!("{key}{label}"))
        .collect::<String>();
        if !self.no_color {
            execute!(out, SetForegroundColor(theme::MUTED))?;
        }
        let prefix_width = 18 + 3 + env!("CARGO_PKG_VERSION").chars().count();
        write!(
            out,
            "{}",
            truncate(&hints, width.saturating_sub(prefix_width))
        )?;
        let right_title = if let Some(metrics) = &self.metrics {
            format!("METRICS {}", metrics.vm)
        } else {
            match &self.log_vm {
                Some(vm) => format!("LOGS {vm}"),
                None => "EVENTS".to_string(),
            }
        };
        execute!(out, MoveTo(0, 1), Clear(ClearType::CurrentLine))?;
        if !self.no_color {
            execute!(out, SetForegroundColor(theme::ACCENT))?;
        }
        if split {
            write!(
                out,
                "{}",
                truncate("NAME / STATE / BACKEND / MODE / IP / MOUNTS", left_width)
            )?;
            execute!(out, MoveTo((left_width + 1) as u16, 1))?;
            write!(out, "{}", truncate(&right_title, right_width))?;
        } else {
            write!(
                out,
                "{}",
                truncate("NAME / STATE / BACKEND / MODE / IP / MOUNTS", width)
            )?;
        }
        execute!(out, MoveTo(0, 2), Clear(ClearType::CurrentLine))?;
        if !self.no_color {
            execute!(out, SetForegroundColor(theme::MUTED))?;
        }
        write!(out, "{}", "─".repeat(separator_width(width)))?;
        if !self.no_color {
            execute!(out, ResetColor)?;
        }

        let body = height.saturating_sub(4);
        let stacked_rows = body / 2;
        for index in 0..body {
            execute!(out, MoveTo(0, (index + 3) as u16))?;
            let row_index = if split || index < stacked_rows {
                Some(index)
            } else {
                None
            };
            let row = row_index.and_then(|i| self.filtered_rows().get(i).copied());
            let right_index = if split {
                Some(index)
            } else if index >= stacked_rows {
                Some(index - stacked_rows)
            } else {
                None
            };
            let right = if self.log_vm.is_some() {
                right_index
                    .and_then(|i| self.log_lines.get(i))
                    .cloned()
                    .unwrap_or_default()
            } else {
                right_index
                    .and_then(|i| self.events.get(i))
                    .cloned()
                    .unwrap_or_default()
            };
            let right = if let Some(metrics) = &self.metrics {
                right_index
                    .and_then(|index| {
                        if !split && index == 0 {
                            Some(right_title.clone())
                        } else {
                            metrics.line(index - usize::from(!split))
                        }
                    })
                    .unwrap_or_default()
            } else {
                right
            };
            let selected = row.is_some() && row_index == Some(self.selected);
            let has_content = row.is_some() || !right.is_empty();
            if has_content {
                execute!(out, Clear(ClearType::CurrentLine))?;
            }
            if has_content {
                if let Some(row) = row {
                    let name_color = if selected { theme::ACCENT } else { theme::TEXT };
                    if !self.no_color {
                        execute!(out, SetForegroundColor(name_color))?;
                    }
                    let name = if selected {
                        sliding_window(row.id.as_str(), cols.name, self.marquee)
                    } else {
                        truncate(row.id.as_str(), cols.name)
                    };
                    write!(
                        out,
                        "{}{:<nw$}",
                        selection_prefix(selected),
                        name,
                        nw = cols.name
                    )?;
                    if !self.no_color {
                        execute!(out, SetForegroundColor(state_color(row.power.state())))?;
                    }
                    write!(
                        out,
                        " {:<sw$}",
                        truncate(state_text(row.power.state()), cols.state),
                        sw = cols.state
                    )?;
                    if !self.no_color {
                        execute!(out, SetForegroundColor(theme::MUTED))?;
                    }
                    write!(
                        out,
                        " {:<bw$} {:<mw$} {:<iw$} {:<mw2$}",
                        truncate(&row.driver, cols.backend),
                        truncate(&row.mode, cols.mode),
                        truncate(row.guest_ip.as_deref().unwrap_or(""), cols.ip),
                        row.mounts,
                        bw = cols.backend,
                        mw = cols.mode,
                        iw = cols.ip,
                        mw2 = cols.mounts
                    )?;
                    if divider_visible(
                        self.log_vm.is_some() || self.metrics.is_some(),
                        index + 3,
                        height,
                    ) {
                        execute!(out, MoveTo(left_width as u16, (index + 3) as u16))?;
                        write!(out, "│")?;
                    }
                } else if split || row_index.is_some() {
                    write!(out, "{}", " ".repeat(left_width))?;
                }
                if split {
                    execute!(out, MoveTo((left_width + 1) as u16, (index + 3) as u16))?;
                } else if row_index.is_some() {
                    write!(out, " ")?;
                }
                if let Some((timestamp, message)) = right.split_once(' ') {
                    if !self.no_color {
                        execute!(out, SetForegroundColor(theme::MUTED))?;
                    }
                    write!(out, "{timestamp} ")?;
                    if !self.no_color {
                        execute!(out, SetForegroundColor(theme::TEXT))?;
                    }
                    write!(
                        out,
                        "{}",
                        truncate(
                            message,
                            (if split { right_width } else { width })
                                .saturating_sub(timestamp.len() + 1)
                        )
                    )?;
                } else {
                    if !self.no_color {
                        execute!(out, SetForegroundColor(theme::TEXT))?;
                    }
                    write!(
                        out,
                        "{}",
                        truncate(&right, if split { right_width } else { width })
                    )?;
                }
                write!(out, "\r\n")?;
                if !self.no_color {
                    execute!(out, ResetColor)?;
                }
            } else {
                write!(out, "\r\n")?;
            }
            if divider_visible(
                self.log_vm.is_some() || self.metrics.is_some(),
                index + 3,
                height,
            ) {
                execute!(out, MoveTo(left_width as u16, (index + 3) as u16))?;
                write!(out, "│")?;
            }
        }

        let view = self.metrics.as_ref().map_or_else(
            || {
                self.log_vm
                    .as_deref()
                    .map(|vm| format!("logs {vm}"))
                    .unwrap_or_else(|| "events".to_string())
            },
            |metrics| format!("metrics {}", metrics.vm),
        );
        execute!(
            out,
            MoveTo(0, height.saturating_sub(1) as u16),
            Clear(ClearType::CurrentLine)
        )?;
        if !self.no_color {
            execute!(out, SetForegroundColor(theme::MUTED))?;
        }
        if let Some(notice) = &self.inventory_notice {
            let visible: String = notice.chars().filter(|c| !c.is_control()).collect();
            write!(out, "{}", truncate(&visible, width.saturating_sub(1)))?;
        } else {
            write!(out, "view: {view} · {} VM(s) · refreshed ", self.rows.len())?;
            if !self.no_color {
                execute!(out, SetForegroundColor(theme::TEXT))?;
            }
            write!(out, "{}", jiff::Zoned::now().strftime("%H:%M:%S"))?;
        }
        if let Some(filter) = &self.filter_input {
            execute!(
                out,
                MoveTo(0, height.saturating_sub(1) as u16),
                Clear(ClearType::CurrentLine)
            )?;
            if !self.no_color {
                execute!(out, SetForegroundColor(theme::ACCENT))?;
            }
            write!(out, "filter:")?;
            if !self.no_color {
                execute!(out, SetForegroundColor(theme::TEXT))?;
            }
            write!(out, " {filter}_")?;
            execute!(
                out,
                MoveTo(
                    (8 + filter.chars().count()) as u16,
                    height.saturating_sub(1) as u16
                ),
                Show
            )?;
        } else {
            execute!(out, Hide)?;
        }
        out.flush()?;
        Ok(())
    }

    fn selected_name(&self) -> Option<&str> {
        self.filtered_rows()
            .get(self.selected)
            .map(|row| row.id.as_str())
    }

    fn close_metrics_on_selection_change(&mut self) {
        if self
            .metrics
            .as_ref()
            .is_some_and(|view| Some(view.vm.as_str()) != self.selected_name())
        {
            self.metrics = None;
        }
    }

    fn sample_selected(&mut self, ctx: &Ctx) {
        let Some(name) = self.selected_name().map(str::to_owned) else {
            return;
        };
        let view = self.metrics.get_or_insert_with(|| MetricsView {
            vm: name.clone(),
            sample: None,
            message: "No guest sample yet",
        });
        if self.metrics_worker.is_some() {
            view.message = "Metrics request in progress; press m to try again";
            return;
        }
        view.message = "Querying guest metrics…";
        let cfg = ctx.cfg.clone();
        let (sender, receiver) = mpsc::sync_channel(1);
        let target = name.clone();
        let worker = thread::Builder::new()
            .name("vmcrate-tui-metrics".into())
            .spawn(move || {
                let _ = sender.send(query_metrics(&cfg, &target));
            });
        if worker.is_ok() {
            self.metrics_worker = Some(MetricsWorker { vm: name, receiver });
        } else {
            view.message = "Cannot start guest metrics query";
        }
    }

    fn poll_metrics(&mut self) -> bool {
        let Some(worker) = &self.metrics_worker else {
            return false;
        };
        let reply = match worker.receiver.try_recv() {
            Ok(reply) => reply,
            Err(mpsc::TryRecvError::Empty) => return false,
            Err(mpsc::TryRecvError::Disconnected) => {
                MetricsReply::Unavailable("Metrics worker stopped")
            }
        };
        let worker = self
            .metrics_worker
            .take()
            .expect("polled worker is still registered");
        self.metrics.as_mut().is_some_and(|view| {
            if view.vm != worker.vm {
                view.message = "No sample for this VM; press m to query";
                return true;
            }
            view.accept(&worker.vm, reply)
        })
    }

    fn filtered_rows(&self) -> Vec<&RegisteredMachine> {
        let Some(filter) = self.filter.as_deref().filter(|s| !s.is_empty()) else {
            return self.rows.iter().collect();
        };
        let filter = filter.to_lowercase();
        self.rows
            .iter()
            .filter(|row| row.id.as_str().to_lowercase().contains(&filter))
            .collect()
    }
}

fn collect_events(ctx: &Ctx, limit: usize) -> Vec<String> {
    const MAX_EVENT_BYTES: u64 = 256 * 1024;
    let path = ctx.state.dir.join("logs").join("events.jsonl");
    // Bounded tail read (review §12): a long journal costs a fixed byte
    // budget; a torn first line from a mid-line window degrades to a skip.
    let Ok(source) = crate::logging::read_tail(&path, MAX_EVENT_BYTES) else {
        return Vec::new();
    };
    let mut lines: Vec<String> = Vec::new();
    for line in source.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let kind = value
            .get("kind")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        let subject = value
            .get("subject")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        let ts = value
            .get("ts")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        let short = ts
            .split('T')
            .nth(1)
            .and_then(|rest| rest.get(..8))
            .unwrap_or(ts);
        lines.push(format!("{short} {kind} {subject}"));
    }
    let start = lines.len().saturating_sub(limit);
    lines.into_iter().skip(start).collect()
}

/// Tail of one VM's run log, for the `Enter` view.
fn read_log_tail(ctx: &Ctx, name: &str, limit: usize) -> Vec<String> {
    let path = ctx.state.log_file(name);
    let Ok(source) = crate::logging::read_tail(&path, 256 * 1024) else {
        return vec![format!("(no run log at {})", path.display())];
    };
    let lines: Vec<&str> = source.lines().collect();
    let start = lines.len().saturating_sub(limit);
    lines[start..]
        .iter()
        .map(|line| crate::ui::display_safe(line))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::truncate;
    use crate::backends::BackendKind;

    #[test]
    fn refresh_interval_is_clamped() {
        use super::refresh_interval;
        assert_eq!(refresh_interval(None).as_secs(), 3);
        assert_eq!(refresh_interval(Some(0)).as_secs(), 1);
        assert_eq!(refresh_interval(Some(10)).as_secs(), 10);
        assert_eq!(refresh_interval(Some(999)).as_secs(), 60);
    }

    #[test]
    fn truncate_respects_width_and_marks_cut_text() {
        assert_eq!(truncate("short", 10), "short");
        assert_eq!(truncate("0123456789", 5), "0123…");
        assert_eq!(truncate("abc", 0), "");
    }

    /// The dashboard row metadata comes from the persisted per-VM confs — no
    /// live backend needed (the state probe degrades to "unknown" for a missing
    /// binary, exactly as on screen).
    #[test]
    fn collect_rows_reads_backend_and_mode_from_the_persisted_metadata() {
        use crate::config::Config;
        use crate::ctx::Ctx;
        use crate::state::State;

        let dir =
            crate::testutil::TempDir::new(std::path::Path::new(&std::env::temp_dir()), "tui-rows");
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let conf = |name: &str, body: &str| {
            std::fs::write(state_dir.join(format!("{name}.conf")), body).unwrap();
        };
        conf("a-tart", "BACKEND=tart\nOS=macos\n");
        conf("b-micro-kind", "BACKEND=microvm\nOS=linux\n");
        conf("c-ovmm-conf", "BACKEND=openvmm\nOS=linux\n");
        conf("d-broken", "BACKEND=nonsense\nOS=linux\n");
        conf("e-hyphen-alias", "BACKEND=micro-vm\nOS=linux\n");
        conf("f-micro-mode", "BACKEND=micro\nMODE=micro\nOS=linux\n");
        conf("g-stale-mode", "BACKEND=tart\nMODE=garbage\nOS=macos\n");

        let cfg = Config {
            // a missing binary keeps the state probe fail-closed and cheap
            tart_bin: "/missing-vmcrate-test/tart".into(),
            vetu_bin: "vetu".into(),
            micro_bin: "vmicro".into(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: BackendKind::Tart,
            locale: crate::i18n::Locale::default(),
            vm_name_prefix: String::new(),
            image_macos: String::new(),
            image_linux: String::new(),
            default_os: "macos".into(),
            default_ssh_user: String::new(),
            default_ssh_password: String::new(),
            default_cpu: "4".into(),
            default_memory_mb: "4096".into(),
            default_disk_gb: "60".into(),
            allowed_mount_roots_raw: String::new(),
            allowed_mount_roots: vec![],
            ip_wait_seconds: 180,
            secret_patterns: vec![],
            secret_policy: crate::config::SecretPolicy::Deny,
            secret_scan_depth: 4,
            ssh_config_sync: false,
            state_dir: state_dir.clone(),
            oauth_raw: std::collections::BTreeMap::new(),
        };
        let ctx = Ctx {
            cfg,
            state: State::new(state_dir),
        };
        let rows = crate::api::registered_machine_inventory(&ctx).unwrap().rows;
        let row = |name: &str| rows.iter().find(|r| r.id.as_str() == name).unwrap();

        let tart = row("a-tart");
        assert_eq!(tart.driver, "tart");
        assert_eq!(tart.mode, "full");
        // M1.4: a persisted MODE=micro conf shows the micro mode...
        let micro = row("f-micro-mode");
        assert_eq!(micro.driver, "micro");
        assert_eq!(micro.mode, "micro");
        // ...and an unknown MODE spelling degrades to "?" instead of guessing
        assert_eq!(row("g-stale-mode").mode, "?");
        // confs naming a backend removed with the microVM runtime (R0.4c)
        // fail closed on read — the row degrades to "?" like any unreadable
        // conf instead of advertising a runtime this build cannot drive
        for name in ["b-micro-kind", "c-ovmm-conf", "e-hyphen-alias"] {
            let stale = row(name);
            assert_eq!(stale.driver, "?", "{name}");
            assert_eq!(stale.mode, "?", "{name}");
            assert_eq!(stale.power.state(), "unknown", "{name}");
        }
        // an unknown BACKEND conf degrades to "?" instead of guessing
        let broken = row("d-broken");
        assert_eq!(broken.driver, "?");
        assert_eq!(broken.mode, "?");
    }
}

#[cfg(test)]
mod metrics_panel_tests {
    use super::*;

    #[test]
    fn counters_use_actual_units_and_do_not_fill_missing_samples_with_zero() {
        let mut sample = crate::metrics::GuestSample {
            cpu_total_ticks: Some(123),
            cpu_busy_ticks: None,
            uptime_ms: Some(0),
            mem_total_bytes: Some(42),
            mem_available_bytes: None,
        };
        assert_eq!(
            metric_lines(&sample),
            [
                "CPU busy: unavailable",
                "CPU elapsed: 123 ticks (total)",
                "RAM available: unavailable",
                "RAM total: 42 bytes",
                "Guest uptime: 0 ms",
            ]
        );
        sample.cpu_busy_ticks = Some(10);
        assert_eq!(metric_lines(&sample)[0], "CPU busy: 10 ticks (total)");
    }

    #[test]
    fn metrics_view_ignores_other_vm_and_labels_last_sample_when_unreachable() {
        let mut view = MetricsView {
            vm: "selected".into(),
            sample: None,
            message: "No guest sample yet",
        };
        assert!(!view.accept("other", MetricsReply::Sample(vec!["other data".into()])));
        assert!(view.sample.is_none());
        assert!(view.accept("selected", MetricsReply::Sample(vec!["saved data".into()])));
        assert!(view.accept(
            "selected",
            MetricsReply::Unavailable("Guest agent unreachable")
        ));
        assert!(view.line(0).unwrap().starts_with("Guest agent unreachable"));
        assert_eq!(view.line(1).as_deref(), Some("saved data"));
    }
}
