//! Static diagnostic coordinator for the isolated root-HOLD qualification.
#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    vmcrate::root_hold_qualification()
}
#[cfg(not(target_os = "linux"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("Linux only")
}
