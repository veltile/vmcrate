//! Unshipped, non-authorizing native Linux root session broker v2.
#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    #[cfg(feature = "root-hold-qualification")]
    if std::env::args_os().len() == 2
        && std::env::args_os()
            .nth(1)
            .is_some_and(|a| a == "__qualify-initialize")
    {
        return veltile_host_authority_proof::fixture_initialize();
    }
    if std::env::args_os().len() != 1 {
        anyhow::bail!("host effect proof service accepts no options");
    }
    veltile_host_authority_proof::serve_effect_v2()
}
#[cfg(not(target_os = "linux"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("Linux host effect proof service only")
}
