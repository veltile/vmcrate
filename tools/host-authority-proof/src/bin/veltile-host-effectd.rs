//! Native Linux ARM64 V3 host authority service.
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn main() -> anyhow::Result<()> {
    let mut args = std::env::args_os();
    let _program = args.next();
    let command = args.next();
    if args.next().is_some() {
        anyhow::bail!("host authority accepts one explicit administrative option");
    }
    match command.as_deref() {
        None => veltile_host_authority_proof::serve_effect_v3(),
        Some(arg) if arg == "--serve-v3" => veltile_host_authority_proof::serve_effect_v3(),
        Some(arg) if arg == "--initialize-v3" => {
            veltile_host_authority_proof::initialize_effect_v3()
        }
        #[cfg(feature = "legacy-v2-diagnostics")]
        Some(arg) if arg == "--serve-v2-diagnostic" => {
            veltile_host_authority_proof::serve_effect_v2()
        }
        _ => anyhow::bail!("unsupported host authority administrative option"),
    }
}
#[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("native host authority requires Linux ARM64")
}
