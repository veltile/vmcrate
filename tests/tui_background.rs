//! TUI background rendering and layout helper tests.
use crossterm::event::KeyCode;
use crossterm::style::Color;
use vmcrate::commands::tui::{
    CommandInputAction, FilterAction, backdrop_fits, backdrop_offset, backdrop_visible,
    column_widths, command_input_key, divider_visible, filter_key, output_tail, pane_widths,
    selection_prefix, separator_width, sliding_window, state_color, state_text, theme,
    tmux_env_present, truncate,
};

#[test]
fn green_backdrop_is_centered() {
    assert_eq!(backdrop_offset(100, 60), (15, 16));
    assert_eq!(backdrop_offset(40, 34), (0, 3));
    assert_eq!(backdrop_offset(100, 34), (15, 3));
    assert_eq!(backdrop_offset(30, 34), (0, 3));
}

#[test]
fn green_backdrop_placement_keeps_all_lines_above_footer() {
    for height in [34, 35, 40, 60, 200] {
        let (_, y_start) = backdrop_offset(100, height);
        let y_end = y_start + 29;
        assert!(y_end <= height - 2, "height={height}, y={y_start}");
        assert!(y_end < height - 1);
    }
    assert_eq!(backdrop_offset(100, 200).1, 86);
}

#[test]
fn green_backdrop_skips_terminals_too_small_for_the_art() {
    for height in 0..34 {
        assert!(!backdrop_fits(height), "height={height}");
    }
    assert!(backdrop_fits(34));
}

#[test]
fn green_state_text_never_renders_a_question_mark() {
    for state in ["?", "unknown", "UNKNOWN"] {
        assert_eq!(state_text(state), "UNKNOWN");
        assert_eq!(state_color(state), theme::MUTED);
    }
    assert_eq!(state_text("stopped"), "stopped");
}

#[test]
fn green_backdrop_visibility_depends_on_log_and_filter_only() {
    assert!(backdrop_visible(false, ""));
    assert!(!backdrop_visible(true, ""));
    assert!(!backdrop_visible(false, "x"));
}

#[test]
fn green_filter_key_handles_text_backspace_escape_and_enter() {
    let mut filter = String::new();
    assert_eq!(
        filter_key(&mut filter, KeyCode::Char('A')),
        FilterAction::Changed
    );
    assert_eq!(
        filter_key(&mut filter, KeyCode::Char('b')),
        FilterAction::Changed
    );
    assert_eq!(filter, "Ab");
    assert_eq!(
        filter_key(&mut filter, KeyCode::Backspace),
        FilterAction::Changed
    );
    assert_eq!(filter, "A");
    assert_eq!(filter_key(&mut filter, KeyCode::Enter), FilterAction::Apply);
    assert_eq!(filter_key(&mut filter, KeyCode::Esc), FilterAction::Cancel);
    assert_eq!(filter, "");
}

#[test]
fn green_backdrop_asset_is_thirty_lines_of_braille_and_spaces() {
    let art = include_str!("../docs/assets/tui-bg.txt");
    let lines: Vec<_> = art.lines().collect();
    assert_eq!(lines.len(), 30);
    for line in lines {
        assert!(line.chars().count() <= 70);
        assert!(
            line.chars()
                .all(|c| c == ' ' || ('\u{2800}'..='\u{28ff}').contains(&c))
        );
        assert!(!line.chars().any(char::is_control));
    }
}

#[test]
fn green_palette_constants_match_design() {
    assert_eq!(
        theme::ACCENT,
        Color::Rgb {
            r: 217,
            g: 119,
            b: 87
        }
    );
    assert_eq!(
        theme::TEXT,
        Color::Rgb {
            r: 236,
            g: 230,
            b: 220
        }
    );
    assert_eq!(
        theme::MUTED,
        Color::Rgb {
            r: 120,
            g: 113,
            b: 108
        }
    );
    assert_eq!(
        theme::DIM,
        Color::Rgb {
            r: 95,
            g: 88,
            b: 82
        }
    );
}

#[test]
fn green_vm_states_map_to_accent_or_muted() {
    assert_eq!(state_color("RUNNING"), theme::ACCENT);
    assert_eq!(state_color("stopped"), theme::MUTED);
    assert_eq!(state_color("?"), theme::MUTED);
}

#[test]
fn green_selection_marker_format_is_stable() {
    assert_eq!(selection_prefix(true), "▸ ");
    assert_eq!(selection_prefix(false), "  ");
}

#[test]
fn green_separator_uses_content_width() {
    assert_eq!(separator_width(80), 80);
    assert_eq!(separator_width(0), 0);
}

#[test]
fn green_pane_widths_and_divider_follow_terminal_width() {
    for (width, left, right) in [(60, 60, 0), (100, 50, 49), (160, 58, 101)] {
        let panes = pane_widths(width);
        assert_eq!((panes.left, panes.right), (left, right));
        assert_eq!(panes.divider, (width >= 80).then_some(left));
    }
}

#[test]
fn green_pane_column_widths_reserve_a_name_window() {
    let cols = column_widths(58);
    assert_eq!(
        (cols.state, cols.backend, cols.mode, cols.ip, cols.mounts),
        (9, 8, 6, 15, 1)
    );
    assert!(cols.name >= 12);
    assert_eq!(column_widths(40).name, 12);
}

#[test]
fn green_sliding_window_is_character_safe_for_multibyte_names() {
    assert_eq!(sliding_window("абвгд", 3, 1), "бвг");
    assert_eq!(sliding_window("🙂猫犬鳥", 2, 1), "猫犬");
}

#[test]
fn green_truncation_adds_ellipsis_within_character_width() {
    assert_eq!(truncate("abcdefgh", 5), "abcd…");
    assert_eq!(truncate("абвгд", 3), "аб…");
    assert_eq!(truncate("anything", 1), "…");
}

#[test]
fn command_input_accepts_text_backspace_and_submission() {
    let mut input = String::new();
    let mut index = None;
    assert_eq!(
        command_input_key(&mut input, &[], &mut index, KeyCode::Char('p')),
        CommandInputAction::Changed
    );
    assert_eq!(
        command_input_key(&mut input, &[], &mut index, KeyCode::Backspace),
        CommandInputAction::Changed
    );
    assert_eq!(
        command_input_key(&mut input, &[], &mut index, KeyCode::Enter),
        CommandInputAction::Submit
    );
    assert_eq!(input, "");
}

#[test]
fn command_input_escape_cancels_and_history_cycles() {
    let history = vec!["ps".to_string(), "list".to_string()];
    let mut input = String::new();
    let mut index = None;
    assert_eq!(
        command_input_key(&mut input, &history, &mut index, KeyCode::Up),
        CommandInputAction::Previous
    );
    assert_eq!(input, "list");
    assert_eq!(
        command_input_key(&mut input, &history, &mut index, KeyCode::Up),
        CommandInputAction::Previous
    );
    assert_eq!(input, "ps");
    assert_eq!(
        command_input_key(&mut input, &history, &mut index, KeyCode::Down),
        CommandInputAction::Next
    );
    assert_eq!(input, "list");
    assert_eq!(
        command_input_key(&mut input, &history, &mut index, KeyCode::Down),
        CommandInputAction::Next
    );
    assert_eq!(input, "");
    assert_eq!(
        command_input_key(&mut input, &history, &mut index, KeyCode::Esc),
        CommandInputAction::Cancel
    );
}

#[test]
fn divider_only_appears_for_log_body_rows() {
    assert!(!divider_visible(false, 3, 24));
    assert!(!divider_visible(true, 0, 24));
    assert!(!divider_visible(true, 2, 24));
    assert!(divider_visible(true, 3, 24));
    assert!(!divider_visible(true, 23, 24));
}

#[test]
fn tmux_detection_uses_environment_presence() {
    assert!(tmux_env_present(Some(std::ffi::OsStr::new("session"))));
    assert!(!tmux_env_present(None));
}

#[test]
fn command_output_keeps_only_last_two_hundred_lines() {
    let text = (0..250)
        .map(|i| format!("{i}"))
        .collect::<Vec<_>>()
        .join("\n");
    let tail = output_tail(&text);
    assert_eq!(tail.len(), 200);
    assert_eq!(tail.first().unwrap(), "50");
    assert_eq!(tail.last().unwrap(), "249");
}

/// The fake-shaped stats document `tests/common/mod.rs`'s vmicro answers
/// (status ok, the sample values), rendered compactly for the bottom line.
#[test]
fn guest_metrics_summary_renders_the_fake_shaped_document_compactly() {
    let document = serde_json::json!({
        "status": "ok",
        "sample": {
            "cpu_total_ticks": 10,
            "cpu_busy_ticks": 4,
            "uptime_ms": 1000,
            "mem_total_bytes": 2048,
            "mem_available_bytes": null
        }
    });
    assert_eq!(
        vmcrate::commands::tui::guest_metrics_summary(&document).as_deref(),
        Some("cpu 4/10 ticks | up 1.000s | mem 2048B")
    );
    assert_eq!(
        vmcrate::commands::tui::guest_metrics_summary(
            &serde_json::json!({"status": "unreachable", "sample": null})
        ),
        None
    );
}

/// The dashboard's metrics lane against the fake vmicro: a verified,
/// running machine yields the fake's sample; a failure knob yields
/// `unreachable`; anything that is not the exact verified run yields the
/// typed reason without a provider call. The fetch runs in-process (the
/// same function the lane thread runs); the fake provider is a per-test
/// script whose paths are baked in, mirroring the stats knobs of
/// `tests/common/mod.rs` without touching process environment.
#[cfg(unix)]
mod project_metrics_lane {
    use sha2::Digest as _;
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };
    use vmcrate::commands::tui::{guest_metrics_summary, project_guest_metrics};
    use vmcrate::config::Config;
    use vmcrate::ctx::Ctx;
    use vmcrate::state::State;
    use vmcrate::{api::BackendKind, i18n::Locale};

    struct Env {
        root: PathBuf,
        ctx: Ctx,
        manifest: PathBuf,
        machine: String,
        generation: String,
        attempt: String,
        calls: PathBuf,
    }

    impl Drop for Env {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    /// The one-machine manifest the metrics lane reads; returns the manifest
    /// path and the owner id derived from it.
    fn write_manifest_and_owner(root: &std::path::Path) -> (PathBuf, String) {
        let manifest = root.join("veltile.yaml");
        fs::write(
            &manifest,
            "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: demo\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        )
        .unwrap();
        let owner = format!(
            "p{:x}",
            sha2::Sha256::digest(
                manifest
                    .canonicalize()
                    .unwrap()
                    .as_os_str()
                    .as_encoded_bytes()
            )
        );
        (manifest, owner)
    }

    /// The fake vmicro script: status answers the exact baked binding, stats
    /// answers the ok sample or the knob status. Every argv lands in the
    /// calls log the assertions read.
    fn write_fake_micro(
        fake: &std::path::Path,
        generation: &str,
        attempt: &str,
        owner: &str,
    ) -> PathBuf {
        fs::create_dir_all(fake).unwrap();
        let micro = fake.join("vmicro");
        fs::write(
            &micro,
            format!(
                r#"#!/bin/sh
FAKE="{fake_dir}"
LOG="$FAKE/vmicro-calls.log"
printf '%s\n' "$*" >> "$LOG"
cmd="$1"; shift
name="$2"
case "$cmd" in
  status)
    [ -f "$FAKE/state.demo" ] || {{ printf '{{"schema_version":2,"image":null,"name":"%s","pid":null,"state":"absent"}}\n' "$name"; exit 129; }}
    printf '{{"schema_version":2,"image":null,"name":"%s","pid":4242,"state":"%s","generation":"{generation}","attempt_id":"{attempt}","owner_run_id":"{owner}","agent":{{"peer":"v2","exec2":true,"flush":true}}}}\n' "$name" "$(cat "$FAKE/state.demo")"
    exit 0 ;;
  stats)
    if [ -f "$FAKE/stats-status" ]; then
      printf '{{"schema_version":1,"name":"%s","source":"guest","status":"%s","sample":null}}\n' "$name" "$(cat "$FAKE/stats-status")"
      exit 0
    fi
    printf '{{"schema_version":1,"name":"%s","source":"guest","status":"ok","sample":{{"cpu_total_ticks":10,"cpu_busy_ticks":4,"uptime_ms":1000,"mem_total_bytes":2048,"mem_available_bytes":null}}}}\n' "$name"
    exit 0 ;;
esac
echo "fake vmicro: unknown verb: $cmd" >&2
exit 2
"#,
                fake_dir = fake.display(),
                generation = generation,
                attempt = attempt,
                owner = owner,
            ),
        )
        .unwrap();
        fs::set_permissions(&micro, fs::Permissions::from_mode(0o755)).unwrap();
        micro
    }

    #[cfg(target_os = "linux")]
    fn create_linux_held_app_slot(
        scope: &std::path::Path,
        machine: &str,
        owner: &str,
    ) -> std::io::Result<()> {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::set_permissions(scope, fs::Permissions::from_mode(0o700))?;
        let slot = scope.join("micro-meta").join(machine);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&slot)?;
        let marker = slot.join("instance.conf");
        fs::write(&marker, format!("IMAGE=fixture\nOWNER_RUN_ID={owner}\n"))?;
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600))
    }

    impl Env {
        /// One admitted micro machine `demo` in phase `phase`, a registry
        /// the test writes directly, and a fake vmicro whose answers are
        /// baked paths; `stats_status` is the optional document status the
        /// fake answers instead of the ok sample (the `FAKE_MICRO_STATS_STATUS`
        /// knob of the shared fake).
        fn new(tag: &str, phase: &str, stats_status: Option<&str>) -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "bw-tui-metrics-{}-{}-{tag}-{n}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
            ));
            fs::create_dir_all(&root).unwrap();
            let machine = "demo".to_owned();
            let generation = "abababababababababababababababab".to_owned();
            let attempt = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd".to_owned();

            let (manifest, owner) = write_manifest_and_owner(&root);

            let state = root.join("state");
            let scope = state.join("p").join(&owner[..25]);
            fs::create_dir_all(&scope).unwrap();
            #[cfg(target_os = "linux")]
            create_linux_held_app_slot(&scope, &machine, &owner).unwrap();
            let registry = serde_json::json!({"owner": owner, "machines": {"demo": {
                "phase": phase, "generation": generation, "attempt_id": attempt,
                "desired": {"image": "fixture", "digest": "fixture", "cpu": 1, "memory": 384, "exec": false}
            }}});
            fs::write(scope.join("project.json"), registry.to_string()).unwrap();

            // The fake vmicro: status answers the exact baked binding,
            // stats answers the ok sample or the knob status. Every argv
            // lands in the calls log the assertions read.
            let fake = root.join("fake");
            let micro = write_fake_micro(&fake, &generation, &attempt, &owner);
            if let Some(status) = stats_status {
                fs::write(fake.join("stats-status"), status).unwrap();
            }

            let cfg = Config {
                tart_bin: "tart".to_owned(),
                micro_bin: micro.to_string_lossy().into_owned(),
                hyperv_powershell: String::new(),
                hyperv_vmconnect: String::new(),
                backend: BackendKind::Micro,
                locale: Locale::En,
                default_cpu: "1".to_owned(),
                default_memory_mb: "512".to_owned(),
                state_dir: state.clone(),
            };
            Self {
                ctx: Ctx {
                    cfg,
                    state: State::new(state),
                },
                manifest,
                machine,
                generation,
                attempt,
                calls: fake.join("vmicro-calls.log"),
                root,
            }
        }

        fn calls(&self) -> String {
            fs::read_to_string(&self.calls).unwrap_or_default()
        }

        fn fetch(&self) -> Result<serde_json::Value, String> {
            project_guest_metrics(
                &self.ctx,
                &self.manifest,
                &self.machine,
                &self.generation,
                &self.attempt,
                Instant::now() + Duration::from_secs(4),
            )
        }
    }

    #[test]
    fn a_verified_running_machine_yields_the_fake_sample() {
        let env = Env::new("verified", "ready", None);
        fs::write(env.root.join("fake/state.demo"), "running").unwrap();
        let document = env.fetch().unwrap();
        assert_eq!(document["status"], "ok");
        assert_eq!(document["sample"]["cpu_total_ticks"], 10);
        assert_eq!(document["sample"]["cpu_busy_ticks"], 4);
        assert_eq!(document["sample"]["uptime_ms"], 1000);
        assert_eq!(document["sample"]["mem_total_bytes"], 2048);
        // The same document the bottom line renders compactly.
        assert_eq!(
            guest_metrics_summary(&document).as_deref(),
            Some("cpu 4/10 ticks | up 1.000s | mem 2048B")
        );
        // The provider call is the same one `project stats` makes: one
        // observation, one stats fetch — nothing else.
        assert_eq!(
            env.calls(),
            format!(
                "status --name demo --read-only\nstats --name demo --owner p{:x} --attempt {}\n",
                sha2::Sha256::digest(
                    env.manifest
                        .canonicalize()
                        .unwrap()
                        .as_os_str()
                        .as_encoded_bytes()
                ),
                env.attempt
            )
        );
    }

    /// The failure knob: the provider answers a non-ok document, so the
    /// lane reports the typed `unreachable` instead of a sample.
    #[test]
    fn the_failure_knob_yields_unreachable() {
        let env = Env::new("knob", "ready", Some("unreachable"));
        fs::write(env.root.join("fake/state.demo"), "running").unwrap();
        assert_eq!(env.fetch().unwrap_err(), "unreachable");
        assert!(env.calls().contains("stats --name demo"), "{}", env.calls());
    }

    /// A request that is not the exact verified run refuses on the render
    /// path's own reason, before any provider call.
    #[test]
    fn a_not_verified_run_yields_the_typed_reason_without_a_provider_call() {
        let env = Env::new("unverified", "ready", None);
        fs::write(env.root.join("fake/state.demo"), "running").unwrap();
        let error = project_guest_metrics(
            &env.ctx,
            &env.manifest,
            &env.machine,
            "ffff",
            &env.attempt,
            Instant::now() + Duration::from_secs(4),
        )
        .unwrap_err();
        assert_eq!(error, "exact current run is not verified");
        assert_eq!(env.calls(), "", "no provider call may happen");
    }

    /// A machine that is not recorded Ready is `not ready` without any
    /// provider call: the phase gate is checked before the guest channel.
    #[test]
    fn a_not_ready_machine_yields_the_typed_reason_without_a_provider_call() {
        let env = Env::new("notready", "stopped", None);
        fs::write(env.root.join("fake/state.demo"), "running").unwrap();
        assert_eq!(env.fetch().unwrap_err(), "not ready");
        assert_eq!(env.calls(), "", "no provider call may happen");
    }
}
