//! Sample byte counters on the RustPing host's default network interface.
use chrono::Local;
use serde::Serialize;
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};
#[cfg(any(target_os = "macos", target_os = "windows"))]
use tokio::process::Command;
use tokio::{sync::RwLock, time};

const SAMPLE_INTERVAL: Duration = Duration::from_secs(5);
const SAMPLE_LIMIT: usize = 60;

#[derive(Clone, Default, Serialize)]
pub struct TrafficHistory {
    pub interface: Option<String>,
    pub available: bool,
    pub samples: VecDeque<TrafficSample>,
}

#[derive(Clone, Serialize)]
pub struct TrafficSample {
    pub timestamp: String,
    pub ingress_mbps: f64,
    pub egress_mbps: f64,
}

struct Counters {
    interface: String,
    received: u64,
    sent: u64,
}

fn rates(previous: &Counters, current: &Counters, elapsed: Duration) -> Option<(f64, f64)> {
    if previous.interface != current.interface || elapsed.is_zero() {
        return None;
    }
    let to_mbps = |delta: u64| delta as f64 * 8.0 / elapsed.as_secs_f64() / 1_000_000.0;
    Some((
        to_mbps(current.received.checked_sub(previous.received)?),
        to_mbps(current.sent.checked_sub(previous.sent)?),
    ))
}

pub async fn sample_forever(history: std::sync::Arc<RwLock<TrafficHistory>>) {
    let mut interval = time::interval(SAMPLE_INTERVAL);
    interval.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let mut previous: Option<(Instant, Counters)> = None;

    loop {
        interval.tick().await;
        let current = time::timeout(SAMPLE_INTERVAL, read_counters())
            .await
            .ok()
            .flatten();
        let now = Instant::now();
        let mut history = history.write().await;
        history.available = false;
        if let Some(current) = current {
            if history.interface.as_deref() != Some(&current.interface) {
                history.samples.clear();
                history.interface = Some(current.interface.clone());
            }
            if let Some((sampled_at, counters)) = &previous {
                if let Some((ingress_mbps, egress_mbps)) =
                    rates(counters, &current, now.duration_since(*sampled_at))
                {
                    history.samples.push_back(TrafficSample {
                        timestamp: Local::now().to_rfc3339(),
                        ingress_mbps,
                        egress_mbps,
                    });
                    if history.samples.len() > SAMPLE_LIMIT {
                        history.samples.pop_front();
                    }
                    history.available = true;
                } else {
                    history.samples.clear();
                }
            }
            previous = Some((now, current));
        } else {
            history.samples.clear();
            previous = None;
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
async fn command_output(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program)
        .args(args)
        .kill_on_drop(true)
        .output()
        .await
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(target_os = "macos")]
fn mac_interface_bytes(output: &str, interface: &str) -> Option<(u64, u64)> {
    let mut lines = output.lines();
    let header: Vec<_> = lines
        .find(|line| line.split_whitespace().next() == Some("Name"))?
        .split_whitespace()
        .collect();
    let received = header.iter().position(|col| *col == "Ibytes")?;
    let sent = header.iter().position(|col| *col == "Obytes")?;
    lines.find_map(|line| {
        let columns: Vec<_> = line.split_whitespace().collect();
        if columns.first().copied() != Some(interface) || !columns.get(2)?.starts_with("<Link#") {
            return None;
        }
        Some((
            columns.get(received)?.parse().ok()?,
            columns.get(sent)?.parse().ok()?,
        ))
    })
}

#[cfg(target_os = "macos")]
async fn mac_default_interface() -> Option<String> {
    for family in ["-inet", "-inet6"] {
        if let Some(route) = command_output("/sbin/route", &["-n", "get", family, "default"]).await
        {
            if let Some(interface) = route.lines().find_map(|line| {
                let interface = line.trim().strip_prefix("interface:")?.trim();
                (!interface.is_empty()).then_some(interface)
            }) {
                return Some(interface.to_owned());
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
async fn read_counters() -> Option<Counters> {
    let interface = mac_default_interface().await?;
    let output = command_output("/usr/sbin/netstat", &["-ibn", "-I", &interface]).await?;
    let (received, sent) = mac_interface_bytes(&output, &interface)?;
    Some(Counters {
        interface,
        received,
        sent,
    })
}

#[cfg(target_os = "linux")]
async fn read_counters() -> Option<Counters> {
    let routes = tokio::fs::read_to_string("/proc/net/route").await.ok()?;
    let (interface, _) = routes
        .lines()
        .skip(1)
        .filter_map(|line| {
            let columns: Vec<_> = line.split_whitespace().collect();
            let flags = u32::from_str_radix(columns.get(3)?, 16).ok()?;
            if *columns.get(1)? != "00000000" || flags & 1 == 0 {
                return None;
            }
            Some((*columns.first()?, columns.get(6)?.parse::<u64>().ok()?))
        })
        .min_by_key(|(_, metric)| *metric)?;
    let stats = tokio::fs::read_to_string("/proc/net/dev").await.ok()?;
    let counters = stats
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim() == interface)?
        .1;
    let counters: Vec<_> = counters.split_whitespace().collect();
    Some(Counters {
        interface: interface.to_owned(),
        received: counters.first()?.parse().ok()?,
        sent: counters.get(8)?.parse().ok()?,
    })
}

#[cfg(target_os = "windows")]
async fn read_counters() -> Option<Counters> {
    let script = "$route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1; $stats = Get-NetAdapterStatistics -Name $route.InterfaceAlias -ErrorAction Stop; [Console]::WriteLine($stats.ReceivedBytes); [Console]::WriteLine($stats.SentBytes); [Console]::WriteLine($route.InterfaceAlias)";
    let output = command_output(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", script],
    )
    .await?;
    let mut lines = output.lines();
    Some(Counters {
        received: lines.next()?.trim().parse().ok()?,
        sent: lines.next()?.trim().parse().ok()?,
        interface: lines.next()?.trim().to_owned(),
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
async fn read_counters() -> Option<Counters> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measures_both_directions_and_discards_counter_resets() {
        let first = Counters {
            interface: "en0".into(),
            received: 1_000,
            sent: 2_000,
        };
        let second = Counters {
            interface: "en0".into(),
            received: 251_000,
            sent: 502_000,
        };
        assert_eq!(
            rates(&first, &second, Duration::from_secs(2)),
            Some((1.0, 2.0))
        );
        assert_eq!(
            rates(&second, &second, Duration::from_secs(2)),
            Some((0.0, 0.0))
        );
        assert_eq!(rates(&second, &first, Duration::from_secs(2)), None);
        let changed = Counters {
            interface: "en1".into(),
            ..second
        };
        assert_eq!(rates(&first, &changed, Duration::from_secs(2)), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn uses_link_row_without_counting_address_rows_twice() {
        let output = "\nName Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll\nen0 1500 <Link#4> a:b 1 0 100 2 0 200 0\nen0 1500 192.0.2 192.0.2.1 1 - 99 2 - 190 -";
        assert_eq!(mac_interface_bytes(output, "en0"), Some((100, 200)));
        assert_eq!(mac_interface_bytes(output, "en1"), None);
    }
}
