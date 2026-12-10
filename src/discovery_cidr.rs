// src/discovery_cidr.rs
//! Strict CIDR scope parsing, size enforcement, cancellation support, and
//! explicit IPv6 capability status for network discovery (P1-4).

use futures::StreamExt;
use serde::Serialize;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub const DEFAULT_MAX_CIDR_HOSTS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NormalizedCidrScope {
    pub requested: String,
    pub normalized_cidr: String,
    pub family: String,
    pub prefix_len: u8,
    pub total_hosts: usize,
    pub ipv4_targets: Vec<String>,
    pub autodetected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CidrError {
    pub status_code: u16,
    pub error_kind: &'static str,
    pub message: String,
    pub ipv6_supported: bool,
}

/// Parses an explicit CIDR input or autodetects only when the input is intentionally empty.
/// Rejects malformed CIDRs, oversized ranges (> `max_hosts`), and IPv6 scopes explicitly
/// rather than expanding or falling back to the local subnet.
pub fn parse_discovery_scope(
    raw_input: Option<&str>,
    autodetect_prefix: impl FnOnce() -> String,
    max_hosts: usize,
) -> Result<NormalizedCidrScope, CidrError> {
    let raw = raw_input.unwrap_or("").trim();
    if raw.is_empty() {
        let base_prefix = autodetect_prefix();
        let cidr = if base_prefix.contains('/') {
            base_prefix
        } else if base_prefix.ends_with('.') {
            format!("{base_prefix}0/24")
        } else {
            format!("{base_prefix}/24")
        };
        let mut parsed = parse_explicit_cidr(&cidr, max_hosts)?;
        parsed.requested = String::new();
        parsed.autodetected = true;
        return Ok(parsed);
    }
    parse_explicit_cidr(raw, max_hosts)
}

fn parse_explicit_cidr(raw: &str, max_hosts: usize) -> Result<NormalizedCidrScope, CidrError> {
    let (addr_str, prefix_opt) = match raw.split_once('/') {
        Some((a, p)) => (a.trim(), Some(p.trim())),
        None => (raw, None),
    };
    let ip: IpAddr = addr_str.parse().map_err(|_| CidrError {
        status_code: 400,
        error_kind: "invalid_cidr",
        message: format!("Invalid network target '{raw}': expected IPv4 CIDR (e.g. 192.0.2.8/30)"),
        ipv6_supported: false,
    })?;

    match ip {
        IpAddr::V6(v6) => {
            let prefix = match prefix_opt {
                Some(p_s) => p_s.parse::<u8>().ok().filter(|&p| p <= 128),
                None => Some(128),
            }
            .ok_or_else(|| CidrError {
                status_code: 400,
                error_kind: "invalid_cidr",
                message: format!("Invalid IPv6 prefix length in '{raw}'"),
                ipv6_supported: false,
            })?;
            let net_v6 = mask_v6(v6, prefix);
            Err(CidrError {
                status_code: 422,
                error_kind: "ipv6_unsupported",
                message: format!(
                    "IPv6 scope {net_v6}/{prefix} is recognized, but active ICMP/ARP discovery currently supports IPv4 CIDRs only."
                ),
                ipv6_supported: false,
            })
        }
        IpAddr::V4(v4) => {
            let prefix = match prefix_opt {
                Some(p_s) => p_s.parse::<u8>().ok().filter(|&p| p <= 32),
                None => Some(32),
            }
            .ok_or_else(|| CidrError {
                status_code: 400,
                error_kind: "invalid_cidr",
                message: format!("Invalid IPv4 prefix length in '{raw}' (must be 0..=32)"),
                ipv6_supported: false,
            })?;

            let mask: u32 = if prefix == 0 {
                0
            } else {
                !0u32 << (32 - prefix)
            };
            let ip_u32 = u32::from(v4);
            let network_u32 = ip_u32 & mask;
            let broadcast_u32 = network_u32 | !mask;
            let block_size: u64 = 1u64 << (32 - prefix);

            let (start_u32, end_u32, host_count_u64) = match prefix {
                32 => (ip_u32, ip_u32, 1u64),
                31 => (network_u32, broadcast_u32, 2u64),
                _ => (
                    network_u32.saturating_add(1),
                    broadcast_u32.saturating_sub(1),
                    block_size.saturating_sub(2),
                ),
            };

            let cap = max_hosts.max(1);
            if host_count_u64 > cap as u64 {
                let net_ip = Ipv4Addr::from(network_u32);
                return Err(CidrError {
                    status_code: 400,
                    error_kind: "cidr_too_large",
                    message: format!(
                        "CIDR {net_ip}/{prefix} expands to {host_count_u64} hosts, exceeding maximum discovery scope of {cap} hosts"
                    ),
                    ipv6_supported: false,
                });
            }

            let mut targets = Vec::with_capacity(host_count_u64 as usize);
            if host_count_u64 > 0 {
                let mut cur = start_u32;
                loop {
                    targets.push(Ipv4Addr::from(cur).to_string());
                    if cur == end_u32 {
                        break;
                    }
                    cur = cur.saturating_add(1);
                }
            }

            let normalized_cidr = format!("{}/{}", Ipv4Addr::from(network_u32), prefix);
            Ok(NormalizedCidrScope {
                requested: raw.to_string(),
                normalized_cidr,
                family: "ipv4".to_string(),
                prefix_len: prefix,
                total_hosts: targets.len(),
                ipv4_targets: targets,
                autodetected: false,
            })
        }
    }
}

fn mask_v6(ip: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    let val = u128::from(ip);
    let mask = if prefix == 0 {
        0u128
    } else {
        !0u128 << (128 - prefix)
    };
    Ipv6Addr::from(val & mask)
}

#[derive(Debug, Clone, Serialize)]
pub struct ScannedHostOutcome {
    pub ip: String,
    pub latency_ms: u128,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanExecutionResult {
    pub scope: NormalizedCidrScope,
    pub cancelled: bool,
    pub probed_count: usize,
    pub alive_hosts: Vec<ScannedHostOutcome>,
}

/// Runs scoped host checks via an injected async prober, supporting cooperative cancellation.
pub async fn scan_scope_with_prober<F, Fut>(
    scope: NormalizedCidrScope,
    concurrency: usize,
    cancel_flag: Option<Arc<AtomicBool>>,
    arp_macs: &HashMap<String, String>,
    prober: F,
) -> (ScanExecutionResult, Vec<(String, Option<String>, u128)>)
where
    F: Fn(String) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Option<u128>> + Send,
{
    let targets = scope.ipv4_targets.clone();
    let stream = futures::stream::iter(targets.into_iter().map(|ip| {
        let prober = prober.clone();
        let cancel = cancel_flag.clone();
        async move {
            if cancel.as_ref().is_some_and(|c| c.load(Ordering::SeqCst)) {
                return (ip, None, true);
            }
            let rtt = prober(ip.clone()).await;
            (ip, rtt, false)
        }
    }))
    .buffer_unordered(concurrency.clamp(1, 64));

    let items: Vec<(String, Option<u128>, bool)> = stream.collect().await;
    let mut probed_count = 0usize;
    let mut cancelled = cancel_flag.as_ref().is_some_and(|c| c.load(Ordering::SeqCst));
    let mut alive_hosts = Vec::new();
    let mut enriched = Vec::new();
    for (ip, rtt_opt, skipped) in items {
        if skipped {
            cancelled = true;
            continue;
        }
        probed_count += 1;
        if let Some(ms) = rtt_opt {
            alive_hosts.push(ScannedHostOutcome {
                ip: ip.clone(),
                latency_ms: ms,
            });
            enriched.push((ip.clone(), arp_macs.get(&ip).cloned(), ms));
        }
    }
    alive_hosts.sort_by(|a, b| a.ip.cmp(&b.ip));
    enriched.sort_by(|a, b| a.0.cmp(&b.0));
    (
        ScanExecutionResult {
            scope,
            cancelled,
            probed_count,
            alive_hosts,
        },
        enriched,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_ipv4_ranges_and_rejects_malformed_oversized_and_ipv6() {
        let autodetect = || -> String { "10.99.88.".into() };

        // /30: network 192.0.2.8 -> usable hosts 192.0.2.9, 192.0.2.10 only!
        let s30 = parse_discovery_scope(Some("192.0.2.8/30"), autodetect, 1024).unwrap();
        assert_eq!(s30.normalized_cidr, "192.0.2.8/30");
        assert_eq!(s30.ipv4_targets, vec!["192.0.2.9", "192.0.2.10"]);
        assert!(!s30.autodetected);

        // /32: single host
        let s32 = parse_discovery_scope(Some("192.0.2.15/32"), autodetect, 1024).unwrap();
        assert_eq!(s32.ipv4_targets, vec!["192.0.2.15"]);

        // /31: RFC 3021 point-to-point two hosts
        let s31 = parse_discovery_scope(Some("192.0.2.10/31"), autodetect, 1024).unwrap();
        assert_eq!(s31.ipv4_targets, vec!["192.0.2.10", "192.0.2.11"]);

        // Empty -> autodetect allowed ONLY when intentionally empty
        let empty = parse_discovery_scope(Some("   "), || "10.20.30.".into(), 1024).unwrap();
        assert!(empty.autodetected);
        assert_eq!(empty.normalized_cidr, "10.20.30.0/24");
        assert_eq!(empty.total_hosts, 254);

        // Malformed -> MUST NOT autodetect!
        let bad = parse_discovery_scope(Some("not-an-ip/30"), autodetect, 1024).unwrap_err();
        assert_eq!(bad.status_code, 400);
        assert_eq!(bad.error_kind, "invalid_cidr");

        // Oversized -> rejected before dispatch
        let huge = parse_discovery_scope(Some("10.0.0.0/16"), autodetect, 1024).unwrap_err();
        assert_eq!(huge.status_code, 400);
        assert_eq!(huge.error_kind, "cidr_too_large");

        // IPv6 -> explicit status instead of silent IPv4 fallback
        let v6 = parse_discovery_scope(Some("2001:db8::/126"), autodetect, 1024).unwrap_err();
        assert_eq!(v6.status_code, 422);
        assert_eq!(v6.error_kind, "ipv6_unsupported");
        assert!(!v6.ipv6_supported);
    }

    #[tokio::test]
    async fn injected_prober_enumerates_exact_scope_and_respects_cancellation() {
        let scope = parse_discovery_scope(Some("198.51.100.4/30"), || "127.0.0.".into(), 1024).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let (res, _) = scan_scope_with_prober(
            scope.clone(),
            4,
            Some(cancel.clone()),
            &HashMap::new(),
            |ip| async move { (ip == "198.51.100.6").then_some(3) },
        )
        .await;
        assert!(!res.cancelled);
        assert_eq!(res.probed_count, 2);
        assert_eq!(res.alive_hosts.len(), 1);
        assert_eq!(res.alive_hosts[0].ip, "198.51.100.6");

        let pre_cancel = Arc::new(AtomicBool::new(true));
        let (res2, _) = scan_scope_with_prober(
            scope,
            2,
            Some(pre_cancel),
            &HashMap::new(),
            |_ip| async move { Some(1) },
        )
        .await;
        assert!(res2.cancelled);
        assert_eq!(res2.probed_count, 0);
    }
}
