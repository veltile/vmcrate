//! Root broker private worker boundary. No dispatch, spawn or positive reply.
mod held;
mod wire;

use super::{boot_id, frame, now_ms, peer::RootParent};
use anyhow::{Context as _, Result, bail};
use serde::Serialize;
use std::{
    net::Shutdown,
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

pub(super) const FILE_COUNT: usize = wire::FILES;

#[derive(Debug, Default)]
struct Once(bool);

impl Once {
    fn consume(&mut self) -> Result<()> {
        if std::mem::replace(&mut self.0, true) {
            bail!("private worker channel already consumed");
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct Hold {
    status: &'static str,
    growth_authorized: bool,
    reason: &'static str,
    dispatch_id: wire::Digest,
    event_sha256: wire::Digest,
    target_sha256: wire::Digest,
}

/// The future entry point must take one inherited, root-owned endpoint
/// and independent installed-broker and durable-ledger enrollment. No
/// arbitrary environment, CLI operand or received wire digest can supply
/// either. The current broker has no native v3 transition verifier, so
/// there is intentionally no caller, and no Expected production constructor.
fn observe(
    stream: UnixStream,
    installed_broker_pin: [u8; 32],
    expected: Option<&wire::Expected>,
    fence: &mut Once,
) -> Result<()> {
    fence.consume()?;
    let expected = expected.context("native durable dispatch verifier unavailable")?;
    let parent = RootParent::authenticate(stream, installed_broker_pin)?;
    let boot = boot_id()?;
    let (raw, files) = frame::receive_worker(parent.stream())?;
    let open = now_ms()?;
    let envelope = wire::Envelope::parse(&raw, open)?;
    if envelope.boot_id != boot {
        bail!("worker host boot differs");
    }
    expected.require(&raw)?;
    let deadline = Instant::now() + Duration::from_millis(envelope.deadline_ms - open);
    let held = held::Held::open(&envelope, files)?;
    parent.revalidate()?;
    held.verify_bytes(&envelope, deadline)?;
    expected.require(&raw)?;
    held.revalidate(&envelope)?;
    parent.revalidate()?;
    if boot_id()? != boot || now_ms()? >= envelope.deadline_ms {
        bail!("worker binding expired");
    }
    // A valid observation is STILL HOLD. Native durable transition,
    // pinned provider worker dispatch and terminal reaping are absent.
    let reply = wire::canonical(&Hold {
        status: "hold",
        growth_authorized: false,
        reason: "native_worker_dispatch_not_implemented",
        dispatch_id: envelope.dispatch_id,
        event_sha256: envelope.event_sha256,
        target_sha256: envelope.target_sha256,
    })?;
    frame::send(parent.stream(), &reply)?;
    parent.stream().shutdown(Shutdown::Write)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_durable_transition_consumes_and_refuses_without_frame() -> Result<()> {
        let (_sender, receiver) = UnixStream::pair()?;
        let mut fence = Once::default();
        assert!(observe(receiver, [1; 32], None, &mut fence).is_err());
        assert!(fence.consume().is_err());
        Ok(())
    }
}
