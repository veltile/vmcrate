//! `project tui` — the interactive project dashboard.
//!
//! The dashboard is opened only through `project tui -f <manifest>`; it
//! renders the project's admitted machines with their live probe states and
//! guest metrics. Keys: `q`/Esc quit, `r` refresh, `j`/`k` (or arrows) move,
//! `m` toggles the metrics line. There is no machine-inventory, UTM or
//! driver view: those legacy modes were removed with the rc surface, and
//! the `:` command input never shells out to subcommands.

use crate::ctx::Ctx;
use anyhow::Result;
use crossterm::event::KeyCode;
use std::time::Duration;

/// Default refresh cadence; `project tui --refresh` overrides it within 1-60 seconds.
mod exec;
mod logs;
mod model;
mod shell;

const DEFAULT_REFRESH_SECS: u64 = 3;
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
#[must_use]
pub const fn state_color(state: &str) -> crossterm::style::Color {
    if state.eq_ignore_ascii_case("running") {
        theme::ACCENT
    } else {
        theme::MUTED
    }
}
/// Prefix marker for the selected row.
#[must_use]
pub const fn selection_prefix(selected: bool) -> &'static str {
    if selected { "▸ " } else { "  " }
}
/// Width reserved for a separator after its content.
#[must_use]
pub const fn separator_width(content_width: usize) -> usize {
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
#[must_use]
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
#[must_use]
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
#[must_use]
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
#[must_use]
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
#[must_use]
pub const fn backdrop_offset(width: usize, height: usize) -> (usize, usize) {
    if !backdrop_fits(height) {
        return (width.saturating_sub(BACKDROP_WIDTH) / 2, 3);
    }
    let body_height = height.saturating_sub(4);
    let y_start = 3 + body_height.saturating_sub(BACKDROP_HEIGHT) / 2;
    (width.saturating_sub(BACKDROP_WIDTH) / 2, y_start)
}

/// Whether the terminal is tall enough to show the full backdrop.
#[must_use]
pub const fn backdrop_fits(height: usize) -> bool {
    height >= BACKDROP_HEIGHT + 4
}

/// Normalize unknown state labels for display.
#[must_use]
pub fn state_text(state: &str) -> &str {
    if state == "?" || state.eq_ignore_ascii_case("unknown") {
        "UNKNOWN"
    } else {
        state
    }
}

/// Whether the backdrop is visible without a selected VM log or active filter.
#[must_use]
pub const fn backdrop_visible(has_log: bool, filter: &str) -> bool {
    !has_log && filter.is_empty()
}

/// Whether the divider is visible at a terminal row.
#[must_use]
pub const fn divider_visible(log_open: bool, y: usize, height: usize) -> bool {
    log_open && y >= 3 && y < height.saturating_sub(1)
}

/// Whether the TUI was started inside tmux.
#[must_use]
pub fn inside_tmux() -> bool {
    tmux_env_present(std::env::var_os("TMUX").as_deref())
}
/// Test the environment value used to detect tmux.
#[must_use]
pub const fn tmux_env_present(value: Option<&std::ffi::OsStr>) -> bool {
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
            input.clone_from(&history[i]);
            CommandInputAction::Previous
        }
        KeyCode::Down => {
            if history.is_empty() {
                return CommandInputAction::Ignored;
            }
            match *history_index {
                Some(i) if i + 1 < history.len() => {
                    *history_index = Some(i + 1);
                    input.clone_from(&history[i + 1]);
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

/// Open the project dashboard for one manifest path. The only supported
/// entry point — `project tui -f <manifest>` routes here through
/// `commands::project`.
pub(super) fn run_project(ctx: &Ctx, path: &std::path::Path, refresh: Option<u64>) -> Result<i32> {
    shell::run_dashboard(ctx, path.to_owned(), refresh)
}

/// One bounded guest-metrics fetch for the dashboard's background lane.
///
/// The lane reads the same observation and sample `project stats` reads,
/// pinned to the exact recorded run (`generation`, `attempt_id`) the report
/// verified. The render path never calls this — the shell runs it on the lane
/// only, and a reply for a superseded request is dropped by ticket identity.
/// `Ok` carries a guest document with a sample; `Err` carries the typed
/// reason (`select a machine first` and `exact current run is not verified`
/// are decided on the render path from stored report state, so the lane
/// itself answers `not ready`, `unreachable`, the document's own status word,
/// or a failure message). Public so the integration suite drives the fake
/// provider against the lane directly.
///
/// # Errors
///
/// Returns the typed failure reason described above (never a guest exit
/// status).
// Structural debt (r11-s4c inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
pub fn project_guest_metrics(
    ctx: &Ctx,
    manifest: &std::path::Path,
    machine: &str,
    generation: &str,
    attempt_id: &str,
    deadline: std::time::Instant,
) -> Result<serde_json::Value, String> {
    super::project::lifecycle::tui_metrics(
        ctx,
        manifest,
        machine,
        generation,
        attempt_id,
        deadline,
        || false,
    )
}

/// Compact one-line rendering of a guest sample document.
///
/// The rendering covers the cpu tick counters, uptime and memory the
/// `veltile.dev/stats/v1` observation carries, present fields only. `None`
/// when the document carries no sample.
pub fn guest_metrics_summary(document: &serde_json::Value) -> Option<String> {
    let sample = document.get("sample")?;
    let mut parts: Vec<String> = Vec::new();
    if let (Some(busy), Some(total)) = (
        sample
            .get("cpu_busy_ticks")
            .and_then(serde_json::Value::as_u64),
        sample
            .get("cpu_total_ticks")
            .and_then(serde_json::Value::as_u64),
    ) {
        parts.push(format!("cpu {busy}/{total} ticks"));
    }
    if let Some(ms) = sample.get("uptime_ms").and_then(serde_json::Value::as_u64) {
        parts.push(format!("up {}.{:03}s", ms / 1000, ms % 1000));
    }
    let total = sample
        .get("mem_total_bytes")
        .and_then(serde_json::Value::as_u64);
    let available = sample
        .get("mem_available_bytes")
        .and_then(serde_json::Value::as_u64);
    if let Some(total) = total {
        match available {
            Some(available) => parts.push(format!("mem {available}/{total}B")),
            None => parts.push(format!("mem {total}B")),
        }
    }
    (!parts.is_empty()).then(|| parts.join(" | "))
}

#[cfg(test)]
mod tests {
    use super::truncate;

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
}
