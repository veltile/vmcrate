//! Unshipped, manually invoked private native inspection service.
#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    if std::env::args_os().len() != 1 {
        anyhow::bail!("inspection service accepts no options");
    }
    veltile_host_authority_proof::serve_inspection()
}
#[cfg(not(target_os = "linux"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("Linux inspection service only")
}
