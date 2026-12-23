//! Typed, read-only guest observations. These are not host resource measurements.

use anyhow::{Context as _, Result, ensure};
use serde::{Deserialize, Serialize};

/// Ordered milestones for one admitted project start attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[allow(missing_docs)]
#[serde(rename_all = "snake_case")]
pub enum LaunchStage {
    Admitted,
    ImageVerified,
    DiskAttached,
    ProviderStarted,
    BootObserved,
    AgentNegotiated,
    Ready,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[allow(missing_docs)]
#[serde(rename_all = "snake_case")]
pub enum LaunchErrorCategory {
    Host,
    Incompatible,
    Policy,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[allow(missing_docs)]
pub struct LaunchFailure {
    pub category: LaunchErrorCategory,
    pub error_code: String,
    pub retryable: bool,
    pub hint: String,
}

/// Persistable event timestamps are Unix milliseconds; absent events stay absent.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[allow(missing_docs)]
pub struct LaunchEvents {
    pub admitted_ms: Option<u64>,
    pub image_verified_ms: Option<u64>,
    pub disk_attached_ms: Option<u64>,
    pub provider_started_ms: Option<u64>,
    pub boot_observed_ms: Option<u64>,
    pub agent_negotiated_ms: Option<u64>,
    pub ready_ms: Option<u64>,
    pub failure: Option<LaunchFailure>,
}

#[derive(Debug, Clone, Serialize)]
#[allow(missing_docs)]
pub struct LaunchProgress {
    pub last_successful_stage: Option<LaunchStage>,
    pub age_ms: Option<u64>,
    pub error_code: Option<String>,
    pub retryable: Option<bool>,
    pub hint: Option<String>,
    pub category: Option<LaunchErrorCategory>,
}

/// Build a status view from recorded evidence. `now_ms` is Unix milliseconds.
#[must_use]
pub fn launch_progress(events: &LaunchEvents, now_ms: u64) -> LaunchProgress {
    let stages = [
        (LaunchStage::Admitted, events.admitted_ms),
        (LaunchStage::ImageVerified, events.image_verified_ms),
        (LaunchStage::DiskAttached, events.disk_attached_ms),
        (LaunchStage::ProviderStarted, events.provider_started_ms),
        (LaunchStage::BootObserved, events.boot_observed_ms),
        (LaunchStage::AgentNegotiated, events.agent_negotiated_ms),
        (LaunchStage::Ready, events.ready_ms),
    ];
    let latest = stages
        .iter()
        .filter_map(|(stage, at)| at.map(|at| (*stage, at)))
        .max_by_key(|(_, at)| *at);
    let failure = events.failure.as_ref();
    LaunchProgress {
        last_successful_stage: latest.map(|(stage, _)| stage),
        age_ms: latest.and_then(|(_, at)| now_ms.checked_sub(at)),
        error_code: failure.map(|f| f.error_code.clone()),
        retryable: failure.map(|f| f.retryable),
        hint: failure.map(|f| f.hint.clone()),
        category: failure.map(|f| f.category),
    }
}

/// Runtime observation verdict; a missing sample is not a zero-valued sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestStatsStatus {
    /// The guest returned a structurally valid sample.
    Ok,
    /// No supported collector on this runtime or guest.
    Unsupported,
    /// Guest control endpoint could not be reached.
    Unreachable,
    /// Runtime instance does not exist.
    Absent,
    /// Runtime instance state could not be read.
    RecordError,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Source {
    Guest,
}

/// A point-in-time sample; CPU ticks are counters, not a CPU percentage.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GuestSample {
    /// Cumulative CPU ticks.
    pub cpu_total_ticks: Option<u64>,
    /// Cumulative busy CPU ticks.
    pub cpu_busy_ticks: Option<u64>,
    /// Guest uptime in milliseconds.
    pub uptime_ms: Option<u64>,
    /// Kernel-reported usable RAM in bytes.
    pub mem_total_bytes: Option<u64>,
    /// Kernel estimate of available RAM in bytes.
    pub mem_available_bytes: Option<u64>,
}

/// Versioned guest stats observation from the selected backend.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GuestStats {
    schema_version: u8,
    name: String,
    source: Source,
    /// Explains whether a sample is available.
    pub status: GuestStatsStatus,
    /// Kernel measurements, absent if not available.
    pub sample: Option<GuestSample>,
}

/// A monotonic pair of guest counter observations for one run attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuCounterSample {
    /// Opaque identity of the VM run attempt.
    pub attempt: u128,
    /// Capture time from a monotonic host clock, in milliseconds.
    pub captured_monotonic_ms: u64,
    /// Cumulative guest CPU ticks.
    pub total_ticks: u64,
    /// Cumulative non-idle guest CPU ticks.
    pub busy_ticks: u64,
}

/// Result of calculating utilization from two guest counter samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuRate {
    /// Busy share in tenths of one percent; 1000 means 100%.
    PercentTenths(u16),
    /// Samples cannot safely be compared.
    Unknown,
    /// The newer sample exceeded the caller's freshness limit.
    Stale,
}

/// Compute guest CPU utilization only when two samples belong to the same
/// attempt and are fresh. Counter resets and impossible deltas stay unknown.
#[must_use]
pub fn guest_cpu_rate(
    before: CpuCounterSample,
    after: CpuCounterSample,
    now_monotonic_ms: u64,
    max_age_ms: u64,
) -> CpuRate {
    if after.attempt != before.attempt
        || after.captured_monotonic_ms <= before.captured_monotonic_ms
        || after.captured_monotonic_ms > now_monotonic_ms
    {
        return CpuRate::Unknown;
    }
    if now_monotonic_ms.saturating_sub(after.captured_monotonic_ms) > max_age_ms {
        return CpuRate::Stale;
    }
    let Some(total) = after.total_ticks.checked_sub(before.total_ticks) else {
        return CpuRate::Unknown;
    };
    let Some(busy) = after.busy_ticks.checked_sub(before.busy_ticks) else {
        return CpuRate::Unknown;
    };
    if total == 0 || busy > total {
        return CpuRate::Unknown;
    }
    // The guard above caps busy <= total, so the ratio is at most 1000 and
    // the u16 cast cannot truncate.
    #[allow(clippy::cast_possible_truncation)]
    CpuRate::PercentTenths((u128::from(busy) * 1000 / u128::from(total)) as u16)
}

pub(crate) const SSH_PROCFS_COMMAND: &str = "LC_ALL=C awk 'FILENAME==\"/proc/stat\" && $1==\"cpu\" {print; next} \
    FILENAME==\"/proc/meminfo\" && ($1==\"MemTotal:\" || $1==\"MemAvailable:\") {print; next} \
    FILENAME==\"/proc/uptime\" && FNR==1 {print \"uptime\", $1}' /proc/stat /proc/meminfo /proc/uptime";

impl GuestStats {
    // Structural debt (r11-s4c inventory): long orchestration function; a behavior-preserving split needs its own reviewed brief.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn parse_ssh(bytes: &[u8], name: &str) -> Result<Self> {
        ensure!(bytes.len() <= 4096, "SSH guest metrics output is too large");
        let text = std::str::from_utf8(bytes).context("invalid SSH guest metrics encoding")?;
        let mut sample = GuestSample {
            cpu_total_ticks: None,
            cpu_busy_ticks: None,
            uptime_ms: None,
            mem_total_bytes: None,
            mem_available_bytes: None,
        };
        for line in text.lines() {
            let (key, body) = line
                .split_once(' ')
                .context("invalid SSH guest metrics line")?;
            match key {
                "cpu" if sample.cpu_total_ticks.is_none() => {
                    let ticks: Vec<u64> = body
                        .split_ascii_whitespace()
                        .take(8)
                        .map(str::parse)
                        .collect::<Result<_, _>>()
                        .context("invalid CPU counters")?;
                    let idle = ticks
                        .get(3)
                        .copied()
                        .and_then(|n| n.checked_add(ticks.get(4).copied().unwrap_or(0)))
                        .context("invalid CPU idle counters")?;
                    let total = ticks
                        .into_iter()
                        .try_fold(0_u64, u64::checked_add)
                        .context("CPU counter overflow")?;
                    sample.cpu_total_ticks = Some(total);
                    sample.cpu_busy_ticks =
                        Some(total.checked_sub(idle).context("invalid CPU totals")?);
                }
                "MemTotal:" if sample.mem_total_bytes.is_none() => {
                    sample.mem_total_bytes = Some(parse_guest_kib(body)?);
                }
                "MemAvailable:" if sample.mem_available_bytes.is_none() => {
                    sample.mem_available_bytes = Some(parse_guest_kib(body)?);
                }
                "uptime" if sample.uptime_ms.is_none() => {
                    let (whole, frac) = body.split_once('.').context("invalid guest uptime")?;
                    ensure!(
                        !frac.is_empty() && frac.bytes().all(|b| b.is_ascii_digit()),
                        "invalid guest uptime"
                    );
                    let millis: u64 = frac
                        .bytes()
                        .take(3)
                        .zip([100, 10, 1])
                        .map(|(b, place)| u64::from(b - b'0') * place)
                        .sum();
                    sample.uptime_ms = Some(
                        whole
                            .parse::<u64>()
                            .context("invalid guest uptime")?
                            .checked_mul(1000)
                            .and_then(|s| s.checked_add(millis))
                            .context("guest uptime overflow")?,
                    );
                }
                _ => anyhow::bail!("unexpected or duplicate SSH guest metrics line"),
            }
        }
        ensure!(
            sample.cpu_total_ticks.is_some()
                || sample.mem_total_bytes.is_some()
                || sample.uptime_ms.is_some(),
            "no SSH guest metrics returned"
        );
        if let (Some(total), Some(available)) = (sample.mem_total_bytes, sample.mem_available_bytes)
        {
            ensure!(
                available <= total,
                "SSH guest available memory exceeds total memory"
            );
        }
        Ok(Self {
            schema_version: 1,
            name: name.to_owned(),
            source: Source::Guest,
            status: GuestStatsStatus::Ok,
            sample: Some(sample),
        })
    }

    pub(crate) fn unsupported(name: &str) -> Self {
        Self {
            schema_version: 1,
            source: Source::Guest,
            name: name.to_owned(),
            status: GuestStatsStatus::Unsupported,
            sample: None,
        }
    }

    pub(crate) fn parse(bytes: &[u8], name: &str) -> Result<Self> {
        let value: Self =
            serde_json::from_slice(bytes).context("invalid vmicro stats observation")?;
        ensure!(value.schema_version == 1, "unsupported vmicro stats schema");
        ensure!(
            value.name == name,
            "vmicro stats returned a different VM name"
        );
        ensure!(
            (value.status == GuestStatsStatus::Ok) == value.sample.is_some(),
            "vmicro stats status and sample disagree"
        );
        if let Some(sample) = &value.sample {
            if let (Some(total), Some(busy)) = (sample.cpu_total_ticks, sample.cpu_busy_ticks) {
                ensure!(
                    busy <= total,
                    "vmicro stats busy CPU ticks exceed total ticks"
                );
            }
            if let (Some(total), Some(available)) =
                (sample.mem_total_bytes, sample.mem_available_bytes)
            {
                ensure!(
                    available <= total,
                    "vmicro stats available memory exceeds total memory"
                );
            }
        }
        Ok(value)
    }
}

fn parse_guest_kib(raw: &str) -> Result<u64> {
    let mut pieces = raw.split_ascii_whitespace();
    let value = pieces
        .next()
        .context("missing guest memory value")?
        .parse::<u64>()
        .context("invalid guest memory value")?;
    ensure!(
        pieces.next() == Some("kB") && pieces.next().is_none(),
        "invalid guest memory units"
    );
    value
        .checked_mul(1024)
        .context("guest memory value overflow")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_progress_uses_only_recorded_events_and_preserves_unknown_age() {
        let events = LaunchEvents {
            admitted_ms: Some(100),
            provider_started_ms: Some(250),
            ..Default::default()
        };
        let progress = launch_progress(&events, 300);
        assert_eq!(
            progress.last_successful_stage,
            Some(LaunchStage::ProviderStarted)
        );
        assert_eq!(progress.age_ms, Some(50));
        assert_eq!(events.boot_observed_ms, None);
        assert_eq!(launch_progress(&LaunchEvents::default(), 300).age_ms, None);
    }

    #[test]
    fn guest_cpu_rate_is_attempt_bound_fresh_and_two_sampled() {
        let before = CpuCounterSample {
            attempt: 1,
            captured_monotonic_ms: 10,
            total_ticks: 10,
            busy_ticks: 4,
        };
        let after = CpuCounterSample {
            attempt: 1,
            captured_monotonic_ms: 20,
            total_ticks: 20,
            busy_ticks: 9,
        };
        assert_eq!(
            guest_cpu_rate(before, after, 25, 10),
            CpuRate::PercentTenths(500)
        );
        assert_eq!(guest_cpu_rate(before, after, 31, 10), CpuRate::Stale);
        assert_eq!(
            guest_cpu_rate(
                before,
                CpuCounterSample {
                    attempt: 2,
                    ..after
                },
                25,
                10
            ),
            CpuRate::Unknown
        );
        assert_eq!(
            guest_cpu_rate(
                before,
                CpuCounterSample {
                    total_ticks: 9,
                    ..after
                },
                25,
                10
            ),
            CpuRate::Unknown
        );
        assert_eq!(
            guest_cpu_rate(
                before,
                CpuCounterSample {
                    total_ticks: 10,
                    ..after
                },
                25,
                10
            ),
            CpuRate::Unknown
        );
    }

    #[test]
    fn validates_guest_observation_envelope() {
        let absent =
            r#"{"schema_version":1,"name":"vm","source":"guest","status":"absent","sample":null}"#;
        assert_eq!(
            GuestStats::parse(absent.as_bytes(), "vm").unwrap().status,
            GuestStatsStatus::Absent
        );
        assert!(GuestStats::parse(absent.as_bytes(), "other").is_err());
        assert!(GuestStats::parse(absent.replace("guest", "host").as_bytes(), "vm").is_err());
        assert!(GuestStats::parse(absent.replace(":1", ":2").as_bytes(), "vm").is_err());
        assert!(GuestStats::parse(absent.replace("absent", "ok").as_bytes(), "vm").is_err());
    }

    #[test]
    fn refuses_impossible_resource_counters() {
        let sample = r#"{"schema_version":1,"name":"vm","source":"guest","status":"ok","sample":{"cpu_total_ticks":10,"cpu_busy_ticks":11,"mem_total_bytes":null,"mem_available_bytes":null,"uptime_ms":0}}"#;
        assert!(GuestStats::parse(sample.as_bytes(), "vm").is_err());
        let ok = sample.replace(":11", ":10");
        assert!(GuestStats::parse(ok.as_bytes(), "vm").is_ok());
    }
}
