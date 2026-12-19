//! Command implementations. Every command returns an exit code.

pub mod build;
pub mod cp;
pub mod create;
pub mod delegate;
pub mod docker;
pub mod doctor;
pub mod events;
pub mod info;
pub mod init;
pub mod lifecycle;
pub mod logs;
pub mod mount;
pub mod net;
pub mod oauth;
pub mod os;
pub mod policy;
pub mod project;
pub mod provider;
pub mod provision;
pub mod ps;
pub mod pull;
pub mod remote;
/// Restart a stopped or running VM.
pub mod restart;
pub mod run;
pub mod runs;
pub mod secret;
pub mod start;
pub mod stats;
pub mod sync;
pub mod tui;
pub mod utm;

use crate::cli::Cmd;
use crate::ctx::Ctx;
use crate::operation_journal::{Action as JournalAction, Intent as JournalIntent};
use crate::operation_lock::{AdmissionMode, OperationLocks};
use anyhow::Result;
use std::sync::atomic::{AtomicBool, Ordering::AcqRel};

/// Dedup flag for [`warn_deprecated_backend_alias`]: one notice per process
/// (M1.4). A single CLI invocation touches the backend axis at a couple of
/// dispatch sites (the journal intent, then the command itself); without the
/// dedup each would print the deprecation notice.
static WARNED_BACKEND_ALIAS: AtomicBool = AtomicBool::new(false);

/// M1.4: `--backend` is the deprecated alias of `--driver` — spell the flag
/// `--driver`; values are unchanged (tart, vetu, hyperv, micro). One notice
/// per process.
pub fn warn_deprecated_backend_alias() {
    if !WARNED_BACKEND_ALIAS.swap(true, AcqRel) {
        crate::ui::warn(
            "the --backend flag is deprecated; use --driver (same values: tart, vetu, hyperv, micro)",
        );
    }
}

/// Parse one `--driver`/`--backend` value (the create/init backend axis).
fn parse_driver_value(value: &str) -> Result<crate::backends::BackendKind> {
    // a backend removed with the microVM runtime (R0.4c) fails closed with
    // the specific removal message
    if let Some(message) = crate::backends::BackendKind::removed_backend_error(value) {
        anyhow::bail!("{message}");
    }
    crate::backends::BackendKind::parse(value).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown driver '{value}' (expected tart, vetu, hyperv, or micro; \
             avf and qemu are reserved)"
        )
    })
}

/// Resolve the create/init backend axis: `--driver` is the primary spelling,
/// `--backend` the deprecated alias (warns once per process). Passing both is
/// a clap conflict; the explicit check keeps non-CLI callers fail-closed.
/// `None` when neither flag was given (the process config decides).
pub fn resolve_driver_flag(
    driver: &Option<String>,
    backend: &Option<String>,
) -> Result<Option<crate::backends::BackendKind>> {
    match (driver, backend) {
        (Some(_), Some(_)) => {
            anyhow::bail!("--driver and --backend are the same option; pass only --driver")
        }
        (Some(value), None) => Ok(Some(parse_driver_value(value)?)),
        (None, Some(value)) => {
            warn_deprecated_backend_alias();
            Ok(Some(parse_driver_value(value)?))
        }
        (None, None) => Ok(None),
    }
}

/// Internal worker entry point used by the binary before normal CLI context
/// initialization. The worker validates its private runtime config directly.
#[doc(hidden)]
pub fn serve_sandbox_runtime(config_path: &std::path::Path) -> Result<i32> {
    runtime_breadcrumb("command_bridge.enter");
    crate::sandbox_runtime::serve(config_path)?;
    Ok(0)
}

/// Temporary startup breadcrumb used to verify which executable owns the
/// hidden worker process. It contains no config or guest data.
#[doc(hidden)]
pub fn runtime_breadcrumb(stage: &str) {
    use sha2::{Digest, Sha256};
    let executable = std::env::current_exe().ok();
    let identity = executable.as_ref().and_then(|path| {
        std::fs::read(path).ok().map(|bytes| {
            let hash = Sha256::digest(bytes);
            hash.iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        })
    });
    eprintln!(
        "VMCRATE_RUNTIME_BREADCRUMB stage={stage} pid={} ppid={} exe={} sha256={}",
        std::process::id(),
        parent_process_id(),
        executable
            .as_deref()
            .unwrap_or(std::path::Path::new("<unavailable>"))
            .display(),
        identity.as_deref().unwrap_or("unavailable")
    );
}

/// Parent pid for the breadcrumb above. std has no `getppid`, so non-Unix
/// hosts report `0` (= unknown); this is an observability value only, never
/// a gate.
#[cfg(unix)]
fn parent_process_id() -> u32 {
    // SAFETY: plain getpid-family query with no preconditions. Real parent
    // pids are non-negative, so the sign cast never loses information.
    unsafe { libc::getppid() as u32 }
}

#[cfg(not(unix))]
fn parent_process_id() -> u32 {
    0
}

/// Dispatch a CLI command through admission, locking, and journaling.
pub fn dispatch(ctx: &Ctx, cmd: Cmd) -> Result<i32> {
    if let Some(request) = tui::request(&cmd) {
        return tui::run_shell(ctx, request);
    }
    // The hidden worker is served by the binary before `Ctx` exists (see
    // `main::execute_command`); dispatching it here would run it after full
    // operator-plane initialization, which is the original bug this prevents.
    if matches!(&cmd, Cmd::SandboxRuntime { .. }) {
        anyhow::bail!(
            "the sandbox runtime worker must be served by the vmcrate binary before context initialization, not through commands::dispatch"
        );
    }
    if let Some((admission, names)) = operation_lock_plan(ctx, &cmd)? {
        let _locks = OperationLocks::acquire_from_env(&ctx.state, admission, &names)?;
        reject_incompatible_managed_vm_action(ctx, &cmd)?;
        dispatch_journaled(ctx, cmd)
    } else {
        reject_incompatible_managed_vm_action(ctx, &cmd)?;
        dispatch_journaled(ctx, cmd)
    }
}

fn reject_incompatible_managed_vm_action(ctx: &Ctx, cmd: &Cmd) -> Result<()> {
    use crate::cli::{DockerAction, MountAction, NetPairAction};
    let mut targets = Vec::<String>::new();
    let reason = match cmd {
        Cmd::Start { name, .. } | Cmd::Restart { name, .. } => {
            targets.push(name.clone());
            "start/restart would bypass the sandbox runtime's enforced network boundary"
        }
        Cmd::Ssh { name } | Cmd::Exec { name, .. } | Cmd::Keyinstall { name } => {
            targets.push(name.clone());
            "this command uses the ordinary SSH/IP path; use the sandbox Tart Guest Agent session path"
        }
        Cmd::Cp {
            source,
            destination,
        } => {
            if let Some((name, _)) = source.split_once(':') {
                targets.push(name.to_owned());
            }
            if let Some((name, _)) = destination.split_once(':') {
                targets.push(name.to_owned());
            }
            "file copy currently uses ordinary SSH/IP; use the sandbox-aware transfer path"
        }
        Cmd::Mount {
            name,
            action: Some(MountAction::Add { .. } | MountAction::Remove { .. }),
        } => {
            targets.push(name.clone());
            "mount changes are not admitted for managed agent sandboxes"
        }
        Cmd::Docker {
            action: DockerAction::Enable { vm },
        } => {
            targets.push(vm.clone());
            "host Docker authority is not admitted for managed agent sandboxes"
        }
        Cmd::Sync { name } => {
            targets.push(name.clone());
            "network synchronization is not admitted for managed agent sandboxes"
        }
        Cmd::Net {
            action: NetPairAction::Pair { a, b, .. } | NetPairAction::Unpair { a, b },
        } => {
            targets.extend([a.clone(), b.clone()]);
            "guest peer networking is not admitted for managed agent sandboxes"
        }
        _ => return Ok(()),
    };
    for raw in targets {
        let name = match ctx.normalize_name(&raw) {
            Ok(name) if ctx.state.conf_file(&name).is_file() => name,
            _ => continue,
        };
        let values = ctx.state.read_conf(&name)?;
        if values.contains_key("RUN_ID") {
            return Err(anyhow::anyhow!(
                "{reason}; managed sandbox '{name}' requires sandbox-aware control"
            ));
        }
    }
    Ok(())
}

fn dispatch_journaled(ctx: &Ctx, cmd: Cmd) -> Result<i32> {
    let Some(intent) = journal_intent(ctx, &cmd)? else {
        return dispatch_unlocked(ctx, cmd);
    };
    let record = crate::operation_journal::prepare(&ctx.state, intent)?;
    let result = dispatch_unlocked(ctx, cmd);
    let code = result.as_ref().ok().copied();
    record.finish(code).map_err(|error| {
        anyhow::anyhow!("operation journal finalization failed after command dispatch: {error:#}")
    })?;
    result
}

fn journal_intent(ctx: &Ctx, cmd: &Cmd) -> Result<Option<JournalIntent>> {
    use crate::cli::Cmd;
    let descriptor = match cmd {
        Cmd::Create {
            name,
            driver,
            backend,
            sandbox,
            ..
        } => {
            let name = ctx.normalize_name(name)?;
            let kind = if let Some(profile) = sandbox.as_deref() {
                crate::sandboxes::resolve(profile, &ctx.cfg)?.backend
            } else {
                resolve_driver_flag(driver, backend)?.unwrap_or(ctx.cfg.backend)
            };
            Some((JournalAction::Create, name, kind))
        }
        Cmd::Start { name, .. } => Some((
            JournalAction::Start,
            ctx.normalize_name(name)?,
            ctx.config_for_vm(&ctx.normalize_name(name)?)?.backend,
        )),
        Cmd::Stop { name } => Some((
            JournalAction::Stop,
            ctx.normalize_name(name)?,
            ctx.config_for_vm(&ctx.normalize_name(name)?)?.backend,
        )),
        Cmd::Restart { name, .. } => Some((
            JournalAction::Restart,
            ctx.normalize_name(name)?,
            ctx.config_for_vm(&ctx.normalize_name(name)?)?.backend,
        )),
        Cmd::Rm { name, .. } => Some((
            JournalAction::Remove,
            ctx.normalize_name(name)?,
            ctx.config_for_vm(&ctx.normalize_name(name)?)?.backend,
        )),
        _ => None,
    };
    Ok(descriptor.map(|(action, vm, backend)| JournalIntent::new(action, vm, backend)))
}

fn operation_lock_plan(ctx: &Ctx, cmd: &Cmd) -> Result<Option<(AdmissionMode, Vec<String>)>> {
    use crate::cli::{DockerAction, MountAction, NetPairAction};
    let per_vm = |raw: &str| -> Result<(AdmissionMode, Vec<String>)> {
        Ok((AdmissionMode::Shared, vec![ctx.normalize_name(raw)?]))
    };
    let exclusive = || (AdmissionMode::Exclusive, Vec::new());

    let plan = match cmd {
        // Creation and image building can mutate shared Tart/OCI image state
        // as well as VM metadata. Serialize these against all cooperating VM
        // operations until their complete write set has a narrower contract.
        Cmd::Create { name, .. } => {
            let mut plan = exclusive();
            plan.1.push(ctx.normalize_name(name)?);
            Some(plan)
        }
        Cmd::Build { .. } | Cmd::Pull { .. } => Some(exclusive()),

        Cmd::Start { name, .. }
        | Cmd::Stop { name }
        | Cmd::Restart { name, .. }
        | Cmd::Sync { name } => Some(per_vm(name)?),
        Cmd::Delegate { vm, .. } => Some(per_vm(vm)?),
        Cmd::Policy { action } => match action {
            crate::cli::PolicyAction::Allow { name, .. }
            | crate::cli::PolicyAction::Revoke { name, .. } => Some(per_vm(name)?),
            crate::cli::PolicyAction::Validate { .. }
            | crate::cli::PolicyAction::Explain { .. } => None,
        },
        Cmd::Rm { name, .. } => Some(per_vm(name)?),
        Cmd::Mount {
            name,
            action: Some(MountAction::Add { .. } | MountAction::Remove { .. }),
        } => Some(per_vm(name)?),
        Cmd::Docker { action } => {
            let name = match action {
                DockerAction::Enable { vm } | DockerAction::Disable { vm } => vm,
            };
            Some(per_vm(name)?)
        }
        Cmd::Net { action } => {
            let mut names = match action {
                NetPairAction::Pair { a, b, .. } | NetPairAction::Unpair { a, b } => {
                    vec![ctx.normalize_name(a)?, ctx.normalize_name(b)?]
                }
            };
            names.sort();
            names.dedup();
            Some((AdmissionMode::Shared, names))
        }
        _ => None,
    };
    Ok(plan)
}

fn dispatch_unlocked(ctx: &Ctx, cmd: Cmd) -> Result<i32> {
    match cmd {
        // Non-serving by design: `dispatch` rejects this variant before any
        // lock or journal work. Kept non-panicking so a future internal caller
        // cannot reintroduce the post-init worker.
        Cmd::SandboxRuntime { .. } => anyhow::bail!(
            "the sandbox runtime worker must be served by the vmcrate binary before context initialization"
        ),
        Cmd::Utm { .. } => anyhow::bail!("UTM observation must run before context initialization"),
        Cmd::Init { driver, backend } => {
            let selected = resolve_driver_flag(&driver, &backend)?;
            init::run(ctx, selected)
        }
        Cmd::Create {
            name,
            driver,
            backend,
            sandbox,
            image,
            os,
            user,
            pass,
            cpu,
            memory,
            disk,
            rosetta,
            gui,
            mounts,
        } => create::run(
            ctx,
            create::CreateOpts {
                name: Some(name),
                backend: resolve_driver_flag(&driver, &backend)?,
                sandbox,
                exact_name: false,
                image,
                os,
                user,
                pass,
                cpu,
                memory,
                disk,
                rosetta,
                gui,
                mounts,
            },
        ),
        Cmd::Start {
            name,
            gui,
            headless,
        } => start::run(ctx, &name, gui, headless),
        Cmd::Run {
            agent,
            kit,
            provider,
            workspace,
            name,
            reuse,
            detach,
            profile,
            policy,
            trusted,
            skills,
            plan: _,
            json: _,
        } => run::run(
            ctx,
            run::RunOpts {
                agent,
                kit,
                provider,
                workspace,
                name,
                reuse,
                detach,
                profile,
                policy,
                trusted,
                skills,
            },
        ),
        Cmd::Attach { name } => run::attach_named(ctx, &name),
        Cmd::Ssh { name } => remote::ssh(ctx, &name),
        Cmd::Exec {
            name,
            timeout,
            command,
        } => remote::exec(ctx, &name, timeout, command),
        Cmd::Keyinstall { name } => remote::keyinstall(ctx, &name),
        Cmd::Mount { name, action } => mount::run(ctx, &name, action),
        Cmd::Ip { name } => remote::ip_cmd(ctx, &name),
        Cmd::Stop { name } => lifecycle::stop(ctx, &name),
        Cmd::Delegate {
            vm,
            digest,
            image,
            cmd,
            cpu,
            memory,
            idem,
        } => delegate::run(
            ctx,
            &vm,
            &digest,
            image.as_deref(),
            &cmd,
            cpu,
            memory,
            &idem,
        ),
        Cmd::Restart {
            name,
            gui,
            headless,
        } => restart::run(ctx, &name, gui, headless),
        Cmd::Rm { name, force } => lifecycle::rm(ctx, Some(name), force),
        Cmd::Logs { name } => logs::run(ctx, &name),
        Cmd::Tui { .. } => unreachable!("routed before dispatch"),
        Cmd::Events {
            vm,
            kind,
            grep,
            since,
            limit,
            json,
        } => events::run(ctx, vm, kind, grep, since, limit, json),
        Cmd::Info {
            driver: None,
            name,
            json,
        } => info::run(ctx, &name, json),
        Cmd::Info {
            driver: Some(_), ..
        } => {
            anyhow::bail!("external inspection must run before context initialization")
        }
        Cmd::Stats {
            name,
            json,
            via_ssh,
        } => stats::run(ctx, &name, json, via_ssh),
        Cmd::Doctor { name } => doctor::run(ctx, &name),
        Cmd::Cp {
            source,
            destination,
        } => cp::run(ctx, &source, &destination),
        Cmd::Ps { driver: None, .. } => ps::run(ctx),
        Cmd::Ps {
            driver: Some(_), ..
        } => {
            anyhow::bail!("external discovery must run before context initialization")
        }
        Cmd::Sandboxes { json } => {
            let entries = crate::sandboxes::catalog(&ctx.cfg);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({"sandboxes": entries}))?
                );
            } else {
                println!(
                    // HOST is 17 wide: the widest label ("macOS/Linux") must
                    // not shift AVAILABLE off the header column.
                    "{:<22} {:<9} {:<7} {:<17} {:<9} CAPABILITIES",
                    "NAME", "BACKEND", "GUEST", "HOST", "AVAILABLE"
                );
                for e in entries {
                    let caps = [
                        ("gui", e.capabilities.gui),
                        ("rosetta", e.capabilities.rosetta),
                        ("host_mounts", e.capabilities.host_mounts),
                        ("docker_forward", e.capabilities.docker_forward),
                        ("managed_networking", e.capabilities.managed_networking),
                        ("nested_virt", e.capabilities.nested_virt),
                        ("snapshots", e.capabilities.snapshots),
                    ]
                    .into_iter()
                    .filter_map(|(name, value)| value.then_some(name))
                    .collect::<Vec<_>>()
                    .join(",");
                    println!(
                        "{:<22} {:<9} {:<7} {:<17} {:<9} {}",
                        e.name,
                        e.backend,
                        e.guest,
                        e.host,
                        if e.available { "yes" } else { "no" },
                        caps
                    );
                    if let Some(reason) = e.reason {
                        println!("  {reason}");
                    }
                }
            }
            Ok(0)
        }
        Cmd::Pull { image } => pull::run(ctx, image),
        Cmd::Provider { action } => provider::run(ctx, action),
        Cmd::Policy { action } => run::policy(ctx, action),
        Cmd::Project { action } => project::dispatch(ctx, action),
        Cmd::Docker { action } => match action {
            crate::cli::DockerAction::Enable { vm } => docker::run(ctx, &vm, true),
            crate::cli::DockerAction::Disable { vm } => docker::run(ctx, &vm, false),
        },
        Cmd::Sync { name } => sync::run(ctx, &name),
        Cmd::Os { action } => os::run(ctx, action),
        Cmd::Secret { name, action } => secret::run(ctx, &name, action),
        Cmd::Oauth { name, action } => oauth::run(ctx, &name, action),
        Cmd::Provision {
            name,
            scripts,
            force,
            only,
        } => provision::run(ctx, &name, &scripts, force, only.as_deref()),
        Cmd::Net { action } => net::run(ctx, action),
        Cmd::Build {
            file,
            tag,
            env_file,
        } => build::run(ctx, file.as_deref(), tag.as_deref(), env_file.as_deref()),
        Cmd::Skills { action } => {
            let skills = crate::skills::builtin_skills()?;
            match action {
                crate::cli::SkillsAction::List { json } => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&crate::skills::catalog_document(
                                &skills
                            ))?
                        );
                    } else {
                        println!("NAME\tVERSION\tFILES\tHASH\tDESCRIPTION");
                        for s in &skills {
                            println!(
                                "{}\t{}\t{}\t{}\t{}",
                                s.id, s.version, s.file_count, s.hash, s.description
                            );
                        }
                    }
                }
                crate::cli::SkillsAction::Show { name, json } => {
                    let skill = skills
                        .iter()
                        .find(|s| s.id == name)
                        .ok_or_else(|| anyhow::anyhow!("unknown built-in skill '{name}'"))?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&crate::skills::catalog_document(
                                std::slice::from_ref(skill)
                            ))?
                        );
                    } else {
                        println!(
                            "{} v{}\n{}\n{} ({} files)",
                            skill.id,
                            skill.version,
                            skill.description,
                            skill.hash,
                            skill.file_count
                        );
                    }
                }
            }
            Ok(0)
        }
        Cmd::Kits { action } => {
            let kits = crate::agent_kit::builtin_kits()?;
            match action {
                crate::cli::KitsAction::List { json } => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&crate::agent_kit::catalog_document(
                                &kits
                            ))?
                        );
                    } else {
                        println!("NAME\tVERSION\tAGENT\tIMAGE\tCAPABILITIES\tDESCRIPTION");
                        for kit in &kits {
                            println!(
                                "{}\t{}\t{}\t{}\t{}\t{}",
                                kit.id,
                                kit.version,
                                kit.agent,
                                kit.image_digest,
                                kit.required_capabilities.join(","),
                                kit.description
                            );
                        }
                    }
                }
                crate::cli::KitsAction::Show { name, json } => {
                    let kit = kits
                        .iter()
                        .find(|kit| kit.id == name)
                        .ok_or_else(|| anyhow::anyhow!("unknown built-in agent kit '{name}'"))?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&crate::agent_kit::catalog_document(
                                std::slice::from_ref(kit)
                            ))?
                        );
                    } else {
                        println!("NAME\tVERSION\tAGENT\tIMAGE\tCAPABILITIES\tDESCRIPTION");
                        println!(
                            "{}\t{}\t{}\t{}\t{}\t{}",
                            kit.id,
                            kit.version,
                            kit.agent,
                            kit.image_digest,
                            kit.required_capabilities.join(","),
                            kit.description
                        );
                    }
                }
            }
            Ok(0)
        }
        Cmd::Runs { action } => runs::run(ctx, action),
    }
}
