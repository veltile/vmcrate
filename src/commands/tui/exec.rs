//! Confirm and run a literal argv against the exact guest selected in the dashboard.

use super::truncate;
use crate::{
    application::{
        exec::{ExecResult, GuestExit},
        project::RunKey,
    },
    commands::project::lifecycle,
    ctx::Ctx,
};
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use std::{
    sync::mpsc::{self, Receiver, TryRecvError},
    thread::{self, JoinHandle},
};

const INPUT_LIMIT: usize = 4096;
const DISPLAY_LIMIT: usize = 4096;

#[derive(Default)]
pub(super) struct ExecPanel {
    state: State,
    scroll: usize,
}

#[derive(Default)]
enum State {
    #[default]
    Hidden,
    Edit {
        target: RunKey,
        text: String,
        error: Option<String>,
    },
    Confirm {
        target: RunKey,
        argv: Vec<String>,
    },
    Running {
        target: RunKey,
        reply: Receiver<Result<ExecResult, String>>,
        worker: JoinHandle<()>,
    },
    Result {
        target: Option<RunKey>,
        lines: Vec<String>,
    },
}

impl ExecPanel {
    pub(super) const fn showing(&self) -> bool {
        !matches!(self.state, State::Hidden)
    }

    pub(super) fn open(&mut self, target: Option<RunKey>) {
        self.scroll = 0;
        self.state = target.map_or_else(
            || State::Result {
                target: None,
                lines: vec!["Select a verified running guest first.".into()],
            },
            |target| State::Edit {
                target,
                text: String::new(),
                error: None,
            },
        );
    }

    pub(super) fn poll(&mut self) -> bool {
        let State::Running { target, reply, .. } = &self.state else {
            return false;
        };
        let result = match reply.try_recv() {
            Err(TryRecvError::Empty) => return false,
            Err(TryRecvError::Disconnected) => {
                Err("Exec worker disconnected; outcome unknown".into())
            }
            Ok(result) => result,
        };
        let lines = match result {
            Ok(result) => output_lines(&result),
            Err(error) => vec![format!(
                "Exec did not return a guest exit: {}",
                visible(&error)
            )],
        };
        self.state = State::Result {
            target: Some(target.clone()),
            lines,
        };
        self.scroll = 0;
        true
    }

    pub(super) fn paste(&mut self, pasted: &str) -> bool {
        let State::Edit { text, error, .. } = &mut self.state else {
            return false;
        };
        if text.len().saturating_add(pasted.len()) > INPUT_LIMIT {
            *error = Some("Pasted input is too long".into());
        } else if pasted
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            *error = Some("Pasted input contains unsupported control characters".into());
        } else {
            text.push_str(pasted);
            *error = None;
        }
        true
    }

    // Structural debt (r11-s4c inventory): long orchestration function; a behavior-preserving split needs its own reviewed brief.
    #[allow(clippy::too_many_lines)]
    pub(super) fn handle(&mut self, ctx: &Ctx, key: KeyEvent, size: (u16, u16)) -> bool {
        if matches!(self.state, State::Running { .. }) {
            return false;
        }
        if key.code == KeyCode::Esc
            || (key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL))
        {
            self.state = State::Hidden;
            return true;
        }
        if !(key.modifiers - KeyModifiers::SHIFT).is_empty() {
            return false;
        }
        match &mut self.state {
            State::Edit {
                target,
                text,
                error,
            } => match key.code {
                KeyCode::Enter if key.kind == KeyEventKind::Press => {
                    match parse_argv(text) {
                        Ok(argv) => {
                            self.state = State::Confirm {
                                target: target.clone(),
                                argv,
                            }
                        }
                        Err(reason) => *error = Some(reason.into()),
                    }
                    self.scroll = 0;
                }
                KeyCode::Backspace => {
                    text.pop();
                    *error = None;
                }
                KeyCode::Char(c) if !c.is_control() && text.len() + c.len_utf8() <= INPUT_LIMIT => {
                    text.push(c);
                    *error = None;
                }
                _ => return false,
            },
            State::Confirm { .. } | State::Result { .. } => match key.code {
                KeyCode::Up => self.scroll = self.scroll.saturating_sub(1),
                KeyCode::Down => {
                    self.scroll = self.scroll.saturating_add(1).min(self.max_scroll(size));
                }
                KeyCode::Enter
                    if key.kind == KeyEventKind::Press
                        && size.0 >= 32
                        && size.1 >= 10
                        && self.scroll >= self.max_scroll(size)
                        && matches!(self.state, State::Confirm { .. }) =>
                {
                    let State::Confirm { target, argv } = std::mem::take(&mut self.state) else {
                        unreachable!()
                    };
                    let ctx = Ctx {
                        cfg: ctx.cfg.clone(),
                        state: crate::state::State::new(ctx.state.dir.clone()),
                    };
                    let run = target.clone();
                    let (sender, reply) = mpsc::channel();
                    match thread::Builder::new()
                        .name("project-guest-exec".into())
                        .spawn(move || {
                            let result = lifecycle::tui_exec(&ctx, &run, argv)
                                .map_err(|error| format!("{error:#}"));
                            let _ = sender.send(result);
                        }) {
                        Ok(worker) => {
                            self.state = State::Running {
                                target,
                                reply,
                                worker,
                            }
                        }
                        Err(error) => {
                            self.state = State::Result {
                                target: Some(target),
                                lines: vec![format!("Cannot start Exec worker: {error}")],
                            }
                        }
                    }
                    self.scroll = 0;
                }
                _ => return false,
            },
            _ => return false,
        }
        true
    }

    fn body(&self, width: usize) -> Vec<String> {
        let text = match &self.state {
            State::Confirm { target, argv } => [
                format!(
                    "Project: {}",
                    visible(&target.machine.scope.0.to_string_lossy())
                ),
                format!("Generation: {}", visible(&target.generation)),
                format!("Attempt: {}", visible(&target.attempt)),
            ]
            .into_iter()
            .chain(argv.iter().enumerate().map(|(i, arg)| {
                format!(
                    "argv[{i}] = {}",
                    visible(&serde_json::to_string(arg).unwrap_or_default())
                )
            }))
            .collect(),
            State::Result { lines, .. } => lines.clone(),
            _ => Vec::new(),
        };
        text.iter()
            .flat_map(|line| {
                line.chars()
                    .collect::<Vec<_>>()
                    .chunks(width.max(1))
                    .map(|chunk| chunk.iter().collect::<String>())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn max_scroll(&self, (width, height): (u16, u16)) -> usize {
        self.body(usize::from(width).saturating_sub(1))
            .len()
            .saturating_sub(usize::from(height).saturating_sub(6))
    }

    // Structural debt (r11-s4c inventory): long orchestration function; a behavior-preserving split needs its own reviewed brief.
    #[allow(clippy::too_many_lines)]
    pub(super) fn lines(&self, size: (u16, u16)) -> Vec<(usize, String)> {
        let (width, height) = (usize::from(size.0).saturating_sub(1), usize::from(size.1));
        let mut lines = vec![(
            0,
            "Guest Exec | literal arguments, no implicit shell".into(),
        )];
        let target = match &self.state {
            State::Edit { target, .. }
            | State::Confirm { target, .. }
            | State::Running { target, .. } => Some(target),
            State::Result { target, .. } => target.as_ref(),
            State::Hidden => None,
        };
        if let Some(target) = target {
            lines.extend([
                (1, format!("Machine: {}", visible(&target.machine.machine))),
                (
                    2,
                    format!(
                        "Project: {}",
                        visible(&target.machine.scope.0.to_string_lossy())
                    ),
                ),
                (3, format!("Attempt: {}", visible(&target.attempt))),
            ]);
        }
        match &self.state {
            State::Edit { text, error, .. } => {
                lines.push((
                    4,
                    "Type a JSON array, e.g. [\"printf\", \"hello world\"]".into(),
                ));
                let rendered = visible(text);
                let tail: String = rendered
                    .chars()
                    .rev()
                    .take(width.saturating_sub(3))
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                lines.push((5, format!("> {tail}")));
                if let Some(error) = error {
                    lines.push((6, error.clone()));
                }
                lines.push((
                    height.saturating_sub(1),
                    "Enter: review | Esc: cancel".into(),
                ));
            }
            State::Running { .. } => lines.push((
                4,
                "Running guest command (15 s execution budget); wait for result…".into(),
            )),
            State::Confirm { .. } | State::Result { .. } => {
                let max_scroll = self.max_scroll(size);
                lines.extend(
                    self.body(width)
                        .into_iter()
                        .skip(self.scroll.min(max_scroll))
                        .take(height.saturating_sub(6))
                        .enumerate()
                        .map(|(i, line)| (5 + i, line)),
                );
                let hint = if matches!(self.state, State::Result { .. }) {
                    "↑↓ output | Esc: close"
                } else if size.0 < 32 || size.1 < 10 {
                    "Resize to review | Esc: cancel"
                } else if self.scroll < max_scroll {
                    "↓ review all arguments | Esc: cancel"
                } else {
                    "Enter: run on this guest | Esc: cancel"
                };
                lines.push((height.saturating_sub(1), hint.into()));
            }
            State::Hidden => {}
        }
        lines
            .into_iter()
            .filter(|(row, _)| *row < height)
            .map(|(row, text)| (row, truncate(&text, width)))
            .collect()
    }
}

impl Drop for ExecPanel {
    fn drop(&mut self) {
        if let State::Running { worker, .. } = std::mem::take(&mut self.state) {
            let _ = worker.join();
        }
    }
}

fn parse_argv(text: &str) -> Result<Vec<String>, &'static str> {
    if text.len() > INPUT_LIMIT {
        return Err("Command is too long");
    }
    let argv: Vec<String> =
        serde_json::from_str(text).map_err(|_| "Use a JSON array of strings")?;
    if argv.first().is_none_or(String::is_empty) || argv.iter().any(|arg| arg.contains('\0')) {
        return Err("A command is required; NUL is not allowed");
    }
    Ok(argv)
}

fn visible(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

fn output_lines(result: &ExecResult) -> Vec<String> {
    let mut lines = vec![match result.exit {
        GuestExit::Code(code) => format!("Guest exited with code {code}"),
        GuestExit::Signal(signal) => {
            format!("Guest terminated by signal {signal}")
        }
    }];
    for (label, bytes) in [("stdout", &result.stdout), ("stderr", &result.stderr)] {
        lines.push(format!("{label}:"));
        let display = &bytes[..bytes.len().min(DISPLAY_LIMIT)];
        if let Ok(contents) = std::str::from_utf8(display) {
            lines.extend(contents.lines().map(visible));
        } else {
            let escaped: String = display
                .iter()
                .flat_map(|byte| byte.escape_ascii().map(char::from))
                .collect();
            lines.push(escaped);
        }
        if bytes.len() > DISPLAY_LIMIT {
            lines.push(format!(
                "[{label} display truncated after {DISPLAY_LIMIT} bytes]"
            ));
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_literal_arguments_without_expansion_or_a_shell() {
        let input = r#"["printf","%s","a b",";/$HOME",""]"#;
        assert_eq!(
            parse_argv(input).unwrap(),
            ["printf", "%s", "a b", ";/$HOME", ""]
        );
        for invalid in [
            "[]",
            r#"[""]"#,
            r#"["printf","\u0000"]"#,
            "echo hi",
            "[123]",
        ] {
            assert!(parse_argv(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn renders_separate_output_status_and_escapes_controls() {
        let lines = output_lines(&ExecResult {
            exit: GuestExit::Code(17),
            stdout: vec![27, 91],
            stderr: vec![b'x'; DISPLAY_LIMIT + 1],
        });
        assert_eq!(
            &lines[..4],
            [
                "Guest exited with code 17",
                "stdout:",
                "\\u{1b}[",
                "stderr:"
            ]
        );
        assert!(lines.last().unwrap().contains("display truncated"));
    }
}
