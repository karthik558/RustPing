// src/probe_agent.rs
//! Distributed Monitoring Remote Probe Agent & Central Execution Pipeline:
//! - Unified per-device execution across all 19 core sensors AND all 364 catalog probes
//! - Secure central-to-probe configuration sync (`GET /api/probes/<id>/config`)
//! - Result & channel telemetry ingestion (`POST /api/probes/<id>/results`)
//! - Standalone branch probe runner (`RustPing --probe --server ... --probe-id ... --probe-token ...`)

use crate::alerts::{classify_reading_status, parse_first_number};
use crate::models::{
    ChannelReadingReport, Device as ModelDevice, ProbeBatchAck, ProbeConfigSync, ProbeDeviceConfig,
    ProbeDeviceResult, ProbeResultsBatch, RemoteProbe, SensorSettings, SensorType,
    TrafficSampleReport,
};
use crate::sensor_lab::{run_sensor_probe, ProbeStatus, SensorRunRequest, SensorRuntimeStores};
use crate::sensors::{self, clean_hostname};
use crate::snmpv3::SnmpCredentials;
use chrono::{DateTime, Utc};
use futures::StreamExt;
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

/// Single source of truth for device monitoring ownership across central scheduler,
/// remote probe config pulls (`/api/probes/<id>/config`), and result ingestion
/// (`/api/probes/<id>/results`).
///
/// Precedence & Pinning Policy (`device.probe_policy`):
/// - `"pinned"`: NEVER falls back to central `"local"`; returns explicit `probe_id` or registered
///   matching group probe even when offline so overlapping branch subnets stay isolated.
/// - `"alternate_probe"`: if primary probe is offline, selects another online probe serving the
///   same `category` (deterministic `(name, id)` order), else stays pinned offline rather than central.
/// - `"allow_central_fallback"` (or legacy `None`): falls back to `"local"` while the probe is offline.
pub fn resolve_device_owner(device: &ModelDevice, probes: &[RemoteProbe]) -> String {
    let policy = device
        .probe_policy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("allow_central_fallback");

    if let Some(pid) = device.probe_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if pid.eq_ignore_ascii_case("local") {
            return "local".to_string();
        }
        if probes
            .iter()
            .any(|p| p.id == pid && p.status.eq_ignore_ascii_case("online"))
        {
            return pid.to_string();
        }
        return match policy {
            "pinned" => pid.to_string(),
            "alternate_probe" => probes
                .iter()
                .filter(|p| {
                    p.id != pid
                        && p.status.eq_ignore_ascii_case("online")
                        && p.assigned_groups
                            .iter()
                            .any(|g| device.in_group(g))
                })
                .min_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)))
                .map(|p| p.id.clone())
                .unwrap_or_else(|| pid.to_string()),
            _ => "local".to_string(),
        };
    }

    if let Some(online_grp) = probes
        .iter()
        .filter(|p| {
            p.status.eq_ignore_ascii_case("online")
                && p.assigned_groups
                    .iter()
                    .any(|g| device.in_group(g))
        })
        .min_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)))
    {
        return online_grp.id.clone();
    }

    if policy == "pinned" || policy == "alternate_probe" {
        if let Some(offline_grp) = probes
            .iter()
            .filter(|p| {
                p.assigned_groups
                    .iter()
                    .any(|g| device.in_group(g))
            })
            .min_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)))
        {
            return offline_grp.id.clone();
        }
    }

    "local".to_string()
}

/// If `owner` is a remote probe that is currently offline (not `"online"`), returns `Some(site_location)`.
pub fn owner_probe_offline_site(owner: &str, probes: &[RemoteProbe]) -> Option<String> {
    if owner == "local" || owner.trim().is_empty() {
        return None;
    }
    probes
        .iter()
        .find(|p| p.id == owner)
        .filter(|p| !p.status.eq_ignore_ascii_case("online"))
        .map(|p| {
            if p.location.trim().is_empty() {
                p.name.clone()
            } else {
                p.location.clone()
            }
        })
        .or_else(|| {
            // If explicitly pinned to a probe ID not online, still treat as offline site
            if !probes.iter().any(|p| p.id == owner && p.status.eq_ignore_ascii_case("online")) {
                Some(owner.to_string())
            } else {
                None
            }
        })
}

pub fn hash_probe_token(token: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"rustping-probe:");
    h.update(token.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn map_core_sensor_to_catalog_id(s: SensorType) -> &'static str {
    match s {
        SensorType::Ping => "ping",
        SensorType::Jitter => "ping_jitter_v2",
        SensorType::Http => "http",
        SensorType::Https | SensorType::HttpLatency => "http_v2",
        SensorType::SslCert => "ssl_tls_certificate",
        SensorType::Dns => "dns_v2",
        SensorType::Ntp => "sntp_v2",
        SensorType::Port => "port",
        SensorType::Ssh => "ssh_load_average_v2",
        SensorType::Smtp => "smtp",
        SensorType::Ftp => "ftp_v2",
        SensorType::Database => "postgresql",
        SensorType::Snmp | SensorType::Bandwidth => "snmp_traffic_v2",
        SensorType::CpuLoad => "ssh_load_average_v2",
        SensorType::DiskSpace => "ssh_disk_free_v2",
        SensorType::PacketLoss => "ping_jitter",
        SensorType::WebSocket => "http_content",
        SensorType::HostCpu | SensorType::HostMemory | SensorType::HostDisk | SensorType::HostThermal | SensorType::HostUptime => "native_host",
    }
}

pub fn device_to_probe_config(dev: &ModelDevice) -> ProbeDeviceConfig {
    ProbeDeviceConfig {
        id: dev.id.clone().unwrap_or_default(),
        name: dev.name.clone(),
        ip: dev.ip.clone(),
        category: dev.category.clone(),
        sensors: dev.sensors.clone(),
        prtg_sensors: dev.prtg_sensors.clone(),
        sensor_settings: dev.sensor_settings.clone(),
        paused: dev.paused,
        http_path: dev.http_path.clone(),
        ws_url: dev.ws_url.clone(),
        disk_path: dev.disk_path.clone(),
        port: dev.port,
        snmp_community: dev.snmp_community.clone(),
        snmp_version: dev.snmp_version.clone(),
        snmp_username: dev.snmp_username.clone(),
        snmp_security_level: dev.snmp_security_level.clone(),
        snmp_auth_protocol: dev.snmp_auth_protocol.clone(),
        snmp_auth_password: dev.snmp_auth_password.clone(),
        snmp_priv_protocol: dev.snmp_priv_protocol.clone(),
        snmp_priv_password: dev.snmp_priv_password.clone(),
        credential_username: dev.credential_username.clone(),
        credential_password: dev.credential_password.clone(),
        cloud_region: dev.cloud_region.clone(),
        insecure_tls: dev.insecure_tls,
        probe_policy: dev.probe_policy.clone(),
        sensor_instances: dev.effective_attachments(),
    }
}

pub fn build_snmp_creds_for(
    dev_ver: Option<&str>,
    dev_comm: Option<&str>,
    dev_user: Option<&str>,
    dev_sec: Option<&str>,
    dev_auth_p: Option<&str>,
    dev_auth_pw: Option<&str>,
    dev_priv_p: Option<&str>,
    dev_priv_pw: Option<&str>,
    settings: Option<&SensorSettings>,
) -> SnmpCredentials {
    SnmpCredentials::parse_from_fields(
        settings.and_then(|s| s.snmp_version.as_deref()).or(dev_ver),
        settings.and_then(|s| s.community.as_deref()).or(dev_comm),
        settings.and_then(|s| s.snmp_username.as_deref()).or(dev_user),
        settings.and_then(|s| s.snmp_security_level.as_deref()).or(dev_sec),
        settings.and_then(|s| s.snmp_auth_protocol.as_deref()).or(dev_auth_p),
        settings.and_then(|s| s.snmp_auth_password.as_deref()).or(dev_auth_pw),
        settings.and_then(|s| s.snmp_priv_protocol.as_deref()).or(dev_priv_p),
        settings.and_then(|s| s.snmp_priv_password.as_deref()).or(dev_priv_pw),
    )
}

pub(crate) fn parse_core_sensor_name(name: &str) -> Option<SensorType> {
    serde_json::from_value(serde_json::Value::String(name.to_string())).ok()
}

fn probe_status_str(st: &ProbeStatus) -> &'static str {
    match st {
        ProbeStatus::Up => "Up",
        ProbeStatus::Warning => "Warning",
        ProbeStatus::Down => "Down",
        ProbeStatus::Unreachable => "Unreachable",
        ProbeStatus::Blocked => "Blocked",
    }
}

pub async fn run_attached_catalog_sensors(
    cfg: &ProbeDeviceConfig,
    stores: &SensorRuntimeStores,
    total_devices: usize,
) -> (HashMap<String, String>, Vec<(String, f64, String)>) {
    let (r, c, _, _) = run_attached_catalog_sensors_detailed(cfg, stores, total_devices).await;
    (r, c)
}

pub async fn run_attached_catalog_sensors_full(
    cfg: &ProbeDeviceConfig,
    stores: &SensorRuntimeStores,
    total_devices: usize,
) -> (
    HashMap<String, String>,
    Vec<(String, f64, String)>,
    Vec<TrafficSampleReport>,
) {
    let (r, c, t, _) = run_attached_catalog_sensors_detailed(cfg, stores, total_devices).await;
    (r, c, t)
}

pub async fn run_attached_catalog_sensors_detailed(
    cfg: &ProbeDeviceConfig,
    stores: &SensorRuntimeStores,
    total_devices: usize,
) -> (
    HashMap<String, String>,
    Vec<(String, f64, String)>,
    Vec<TrafficSampleReport>,
    Vec<ChannelReadingReport>,
) {
    let mut readings = HashMap::new();
    let mut channel_vals = Vec::new();
    let mut channel_reports = Vec::new();
    let mut traffic_samples = Vec::new();
    for att in cfg
        .effective_attachments()
        .into_iter()
        .filter(|a| a.kind == "prtg")
    {
        let key = att.id.clone();
        let sid = att.sensor_id.clone();
        let settings = cfg.sensor_settings.get(&key);
        if settings.is_some_and(|s| s.paused) {
            continue;
        }
        let target = settings
            .and_then(|s| s.target.clone())
            .unwrap_or_else(|| {
                if sid.starts_with("http") || sid.contains("ssl") || sid.starts_with("rest") {
                    cfg.http_path.clone().unwrap_or_else(|| cfg.ip.clone())
                } else {
                    cfg.ip.clone()
                }
            });
        let req = SensorRunRequest {
            sensor_id: sid.clone(),
            target,
            port: settings.and_then(|s| s.port).or(cfg.port),
            param: settings.and_then(|s| s.param.clone()),
            community: settings
                .and_then(|s| s.community.clone())
                .or_else(|| cfg.snmp_community.clone()),
            username: settings
                .and_then(|s| s.username.clone())
                .or_else(|| cfg.credential_username.clone()),
            password: settings
                .and_then(|s| s.password.clone())
                .or_else(|| cfg.credential_password.clone()),
            snmp_version: settings
                .and_then(|s| s.snmp_version.clone())
                .or_else(|| cfg.snmp_version.clone()),
            snmp_username: settings
                .and_then(|s| s.snmp_username.clone())
                .or_else(|| cfg.snmp_username.clone()),
            snmp_security_level: settings
                .and_then(|s| s.snmp_security_level.clone())
                .or_else(|| cfg.snmp_security_level.clone()),
            snmp_auth_protocol: settings
                .and_then(|s| s.snmp_auth_protocol.clone())
                .or_else(|| cfg.snmp_auth_protocol.clone()),
            snmp_auth_password: settings
                .and_then(|s| s.snmp_auth_password.clone())
                .or_else(|| cfg.snmp_auth_password.clone()),
            snmp_priv_protocol: settings
                .and_then(|s| s.snmp_priv_protocol.clone())
                .or_else(|| cfg.snmp_priv_protocol.clone()),
            snmp_priv_password: settings
                .and_then(|s| s.snmp_priv_password.clone())
                .or_else(|| cfg.snmp_priv_password.clone()),
            region: settings
                .and_then(|s| s.region.clone())
                .or_else(|| cfg.cloud_region.clone()),
            insecure_tls: settings.is_some_and(|s| s.insecure_tls) || cfg.insecure_tls,
            allow_opt_in: true,
            ..Default::default()
        };
        let res = run_sensor_probe(&req, stores, total_devices).await;
        let obs_iso = Utc::now().to_rfc3339();
        let ch_prefix = settings
            .and_then(|s| s.label.as_deref())
            .filter(|l| !l.trim().is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| {
                if att.object_id.is_some() {
                    key.clone()
                } else {
                    sid.clone()
                }
            });
        let overall_st = probe_status_str(&res.status);
        let quality = match res.status {
            ProbeStatus::Up => "measured",
            ProbeStatus::Warning => "warning",
            ProbeStatus::Blocked => "blocked",
            ProbeStatus::Down | ProbeStatus::Unreachable => "degraded",
        };
        // Record ALL numeric channels from Up, Warning, and degraded states with independent channel identity & status (P0-3).
        if !matches!(res.status, ProbeStatus::Blocked) {
            for ch in &res.channels {
                let ch_st = probe_status_str(&ch.status);
                let stable_ch_id = format!("{}::{}", key, ch.name);
                let disp_name = format!("{ch_prefix}:{}", ch.name);
                if let Some(n) = ch.numeric_value.filter(|v| v.is_finite()) {
                    channel_vals.push((disp_name.clone(), n, ch.unit.clone()));
                    let raw_int = if ch.unit == "bytes"
                        || ch.unit == "octets"
                        || ch.name.to_ascii_lowercase().contains("octet")
                    {
                        Some(n.max(0.0).round() as u64)
                    } else {
                        None
                    };
                    channel_reports.push(ChannelReadingReport {
                        attachment_id: key.clone(),
                        channel_id: stable_ch_id,
                        channel_name: disp_name,
                        numeric_value: Some(n),
                        raw_counter: raw_int,
                        unit: ch.unit.clone(),
                        status: ch_st.to_string(),
                        quality: quality.to_string(),
                        observed_at_utc: obs_iso.clone(),
                    });

                    // Emit counter traffic sample for explicit byte/octet traffic counters
                    let cname_l = ch.name.to_ascii_lowercase();
                    let is_traffic_counter = (sid == "snmp_traffic_v2" || sid == "snmp_traffic")
                        && (cname_l.contains("oid") || cname_l.contains("octet") || ch.unit == "bytes" || ch.unit == "value");
                    if is_traffic_counter && n >= 0.0 && ch_st != "Down" {
                        traffic_samples.push(TrafficSampleReport {
                            sensor_key: key.clone(),
                            rate_mbps: None,
                            bytes_delta: None,
                            raw_counter_bytes: Some(n.round() as u64),
                            window_start_utc: None,
                            window_end_utc: Some(obs_iso.clone()),
                            interval_secs: 0.0,
                            accounting_mode: "measured_counter".into(),
                            is_estimated: false,
                        });
                    }
                }
            }
        }
        let text = match res.status {
            ProbeStatus::Up => res.summary.clone(),
            ProbeStatus::Warning => format!("WARN · {}", res.summary),
            ProbeStatus::Blocked => format!("Blocked · {}", res.summary),
            ProbeStatus::Down | ProbeStatus::Unreachable => {
                if overall_st == "Unreachable" {
                    format!("Unreachable · {}", res.summary)
                } else {
                    format!("Down · {}", res.summary)
                }
            }
        };
        readings.insert(key, text);
    }
    (readings, channel_vals, traffic_samples, channel_reports)
}

#[derive(Debug)]
pub(crate) struct CoreCheckOutcome {
    pub protocol_called: &'static str,
    pub reading_text: String,
    pub status: &'static str,
    pub ping_rtt_ms: Option<f64>,
    pub bandwidth_mbps: Option<f64>,
    pub traffic_sample: Option<TrafficSampleReport>,
    pub channels: Vec<ChannelReadingReport>,
}

/// Unified exhaustive core dispatcher shared by ordinary device-level checks and
/// object-scoped core instances (P0-2, P1-2, P1-3). Never silently falls back to Ping.
pub(crate) async fn execute_core_sensor_instance(
    cfg: &ProbeDeviceConfig,
    st: SensorType,
    att_id: &str,
    sset: Option<&SensorSettings>,
) -> CoreCheckOutcome {
    let obs_iso = Utc::now().to_rfc3339();
    let label = sset
        .and_then(|s| s.label.as_deref())
        .filter(|l| !l.trim().is_empty())
        .unwrap_or(att_id);
    let target = sset
        .and_then(|s| s.target.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(cfg.ip.as_str());
    let port = sset.and_then(|s| s.port).or(cfg.port);
    let snmp_creds = build_snmp_creds_for(
        cfg.snmp_version.as_deref(),
        cfg.snmp_community.as_deref(),
        cfg.snmp_username.as_deref(),
        cfg.snmp_security_level.as_deref(),
        cfg.snmp_auth_protocol.as_deref(),
        cfg.snmp_auth_password.as_deref(),
        cfg.snmp_priv_protocol.as_deref(),
        cfg.snmp_priv_password.as_deref(),
        sset,
    );

    let mk_chan = |cname: &str, val: Option<f64>, unit: &str, status: &str| ChannelReadingReport {
        attachment_id: att_id.to_string(),
        channel_id: format!("{att_id}::{cname}"),
        channel_name: if st.is_native_host() {
            sset.and_then(|s| s.label.as_deref()).unwrap_or(cname).to_string()
        } else if att_id.contains('@') {
            format!("{label}:{cname}")
        } else {
            cname.to_string()
        },
        numeric_value: val,
        raw_counter: None,
        unit: unit.to_string(),
        status: status.to_string(),
        quality: if val.is_some() { "measured".into() } else { "missing".into() },
        observed_at_utc: obs_iso.clone(),
    };

    if st.is_native_host() {
        let param = sset.and_then(|s| s.param.as_deref());
        let metric = if crate::host_probe::is_local_target(target).await {
            crate::host_probe::host_metric(crate::host_probe::collect_host_telemetry().await.as_ref(), st, param)
        } else {
            crate::host_probe::HostMetric::unavailable("Install or assign the RustPing probe on this host")
        };
        let status = metric.status();
        let channels = vec![mk_chan(metric.channel, metric.value, metric.unit, status)];
        return CoreCheckOutcome {
            protocol_called: "native_host",
            reading_text: metric.reading(),
            status,
            ping_rtt_ms: None,
            bandwidth_mbps: None,
            traffic_sample: None,
            channels,
        };
    }

    match st {
        SensorType::HostCpu | SensorType::HostMemory | SensorType::HostDisk
        | SensorType::HostThermal | SensorType::HostUptime => unreachable!("native sensors handled above"),
        SensorType::Ping => {
            let (ok, rtt) = sensors::monitor_ping_with_rtt(target).await;
            let status = if ok { "Up" } else { "Down" };
            let mut chans = Vec::new();
            if let Some(r) = rtt {
                chans.push(mk_chan("Ping RTT", Some(r), "ms", status));
            }
            CoreCheckOutcome {
                protocol_called: "icmp_ping",
                reading_text: status.to_string(),
                status,
                ping_rtt_ms: rtt,
                bandwidth_mbps: None,
                traffic_sample: None,
                channels: chans,
            }
        }
        SensorType::Port => {
            let (ok, text) = match port {
                Some(p) => {
                    let open = sensors::monitor_tcp_port(target, p).await;
                    (open, if open { "Up".to_string() } else { "Down".to_string() })
                }
                None => (false, "Down (port required)".to_string()),
            };
            let status = if ok { "Up" } else { "Down" };
            CoreCheckOutcome {
                protocol_called: "tcp_port",
                reading_text: text,
                status,
                ping_rtt_ms: None,
                bandwidth_mbps: None,
                traffic_sample: None,
                channels: vec![mk_chan("Port Availability", Some(if ok { 100.0 } else { 0.0 }), "%", status)],
            }
        }
        SensorType::Http | SensorType::Https => {
            let scheme = if matches!(st, SensorType::Https) { "https" } else { "http" };
            let raw = sset
                .and_then(|s| s.target.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or(cfg.http_path.as_deref())
                .unwrap_or(cfg.ip.as_str());
            let url = if raw.contains("://") {
                raw.to_string()
            } else if let Some(p) = port {
                format!("{scheme}://{}:{p}", clean_hostname(raw))
            } else {
                format!("{scheme}://{raw}")
            };
            let ok = sensors::monitor_http(&url).await;
            let status = if ok { "Up" } else { "Down" };
            CoreCheckOutcome {
                protocol_called: if matches!(st, SensorType::Https) { "https" } else { "http" },
                reading_text: status.to_string(),
                status,
                ping_rtt_ms: None,
                bandwidth_mbps: None,
                traffic_sample: None,
                channels: vec![mk_chan("HTTP Availability", Some(if ok { 100.0 } else { 0.0 }), "%", status)],
            }
        }
        SensorType::Bandwidth | SensorType::Snmp => {
            let if_idx = sset
                .and_then(|s| s.param.as_deref())
                .and_then(|pv| pv.rsplit('.').next())
                .and_then(|n| n.parse::<u32>().ok())
                .unwrap_or(1);
            let snmp_port = port.unwrap_or(161);
            let meas = sensors::monitor_snmp_bandwidth_creds_detailed(
                clean_hostname(target),
                snmp_port,
                &snmp_creds,
                if_idx,
            )
            .await;
            if let Some(m) = meas {
                let txt = format!("{:.2} Mbps", m.rate_mbps);
                let mut ch = mk_chan("Bandwidth", Some(m.rate_mbps), "Mbps", "Up");
                ch.raw_counter = Some(m.curr_counter_octets);
                CoreCheckOutcome {
                    protocol_called: if matches!(st, SensorType::Snmp) { "snmp" } else { "snmp_bandwidth" },
                    reading_text: txt,
                    status: "Up",
                    ping_rtt_ms: None,
                    bandwidth_mbps: Some(m.rate_mbps),
                    traffic_sample: Some(TrafficSampleReport {
                        sensor_key: att_id.to_string(),
                        rate_mbps: Some(m.rate_mbps),
                        bytes_delta: Some(m.window_bytes_delta as i64),
                        raw_counter_bytes: Some(m.curr_counter_octets),
                        window_start_utc: Some(m.window_start_utc),
                        window_end_utc: Some(m.window_end_utc),
                        interval_secs: m.elapsed_secs,
                        accounting_mode: "measured_counter".into(),
                        is_estimated: false,
                    }),
                    channels: vec![ch],
                }
            } else {
                CoreCheckOutcome {
                    protocol_called: if matches!(st, SensorType::Snmp) { "snmp" } else { "snmp_bandwidth" },
                    reading_text: "FAIL (SNMP unavailable)".into(),
                    status: "Down",
                    ping_rtt_ms: None,
                    bandwidth_mbps: None,
                    traffic_sample: None,
                    channels: vec![],
                }
            }
        }
        SensorType::SslCert => {
            let raw = sset
                .and_then(|s| s.target.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(cfg.ip.as_str());
            let tgt = if raw.contains("://") || port.is_none() {
                raw.to_string()
            } else {
                format!("{}:{}", clean_hostname(raw), port.unwrap())
            };
            let s = sensors::monitor_ssl_cert(&tgt).await;
            let status = classify_reading_status(&s);
            let days = parse_first_number(&s).map(|d| if s.contains("EXPIRED") { -d.abs() } else { d });
            CoreCheckOutcome {
                protocol_called: "tls_cert",
                reading_text: s,
                status,
                ping_rtt_ms: None,
                bandwidth_mbps: None,
                traffic_sample: None,
                channels: days.map(|d| vec![mk_chan("SSL Days Remaining", Some(d), "days", status)]).unwrap_or_default(),
            }
        }
        SensorType::Dns => {
            let s = sensors::monitor_dns_resolution(target).await;
            let status = classify_reading_status(&s);
            CoreCheckOutcome {
                protocol_called: "dns",
                reading_text: s,
                status,
                ping_rtt_ms: None,
                bandwidth_mbps: None,
                traffic_sample: None,
                channels: vec![mk_chan("DNS Availability", Some(if status == "Up" { 100.0 } else { 0.0 }), "%", status)],
            }
        }
        SensorType::Database => {
            let s = sensors::monitor_database_port(target, port.unwrap_or(5432)).await;
            let status = classify_reading_status(&s);
            CoreCheckOutcome {
                protocol_called: "database_tcp",
                reading_text: s,
                status,
                ping_rtt_ms: None,
                bandwidth_mbps: None,
                traffic_sample: None,
                channels: vec![mk_chan("Database Availability", Some(if status == "Up" { 100.0 } else { 0.0 }), "%", status)],
            }
        }
        SensorType::Ssh => {
            let s = sensors::monitor_ssh(target, port.unwrap_or(22)).await;
            let status = classify_reading_status(&s);
            CoreCheckOutcome {
                protocol_called: "ssh",
                reading_text: s,
                status,
                ping_rtt_ms: None,
                bandwidth_mbps: None,
                traffic_sample: None,
                channels: vec![],
            }
        }
        SensorType::Smtp => {
            let s = sensors::monitor_smtp(target, port.unwrap_or(25)).await;
            let status = classify_reading_status(&s);
            CoreCheckOutcome {
                protocol_called: "smtp",
                reading_text: s,
                status,
                ping_rtt_ms: None,
                bandwidth_mbps: None,
                traffic_sample: None,
                channels: vec![],
            }
        }
        SensorType::Ntp => {
            let s = sensors::monitor_ntp(target).await;
            let status = classify_reading_status(&s);
            CoreCheckOutcome {
                protocol_called: "ntp",
                reading_text: s,
                status,
                ping_rtt_ms: None,
                bandwidth_mbps: None,
                traffic_sample: None,
                channels: vec![],
            }
        }
        SensorType::Ftp => {
            let s = sensors::monitor_ftp(target, port.unwrap_or(21)).await;
            let status = classify_reading_status(&s);
            CoreCheckOutcome {
                protocol_called: "ftp",
                reading_text: s,
                status,
                ping_rtt_ms: None,
                bandwidth_mbps: None,
                traffic_sample: None,
                channels: vec![],
            }
        }
        SensorType::Jitter => {
            let s = sensors::monitor_jitter(target).await;
            let status = classify_reading_status(&s);
            let chans = parse_first_number(&s)
                .map(|n| vec![mk_chan("Ping Jitter", Some(n), "ms", status)])
                .unwrap_or_default();
            CoreCheckOutcome {
                protocol_called: "icmp_jitter",
                reading_text: s,
                status,
                ping_rtt_ms: None,
                bandwidth_mbps: None,
                traffic_sample: None,
                channels: chans,
            }
        }
        SensorType::HttpLatency => {
            let url_target = sset
                .and_then(|s| s.target.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or(cfg.http_path.as_deref())
                .unwrap_or(cfg.ip.as_str());
            let s = sensors::monitor_http_latency(url_target).await;
            let status = classify_reading_status(&s);
            let chans = parse_first_number(&s)
                .map(|n| vec![mk_chan("HTTP TTFB", Some(n), "ms", status)])
                .unwrap_or_default();
            CoreCheckOutcome {
                protocol_called: "http_ttfb",
                reading_text: s,
                status,
                ping_rtt_ms: None,
                bandwidth_mbps: None,
                traffic_sample: None,
                channels: chans,
            }
        }
        SensorType::PacketLoss => {
            let s = sensors::monitor_packet_loss(target).await;
            let status = classify_reading_status(&s);
            let chans = parse_first_number(&s)
                .map(|n| vec![mk_chan("Packet Loss", Some(n), "%", status)])
                .unwrap_or_default();
            CoreCheckOutcome {
                protocol_called: "icmp_packet_loss",
                reading_text: s,
                status,
                ping_rtt_ms: None,
                bandwidth_mbps: None,
                traffic_sample: None,
                channels: chans,
            }
        }
        SensorType::CpuLoad => {
            let mut s = sensors::monitor_cpu_load_with_creds(target, port.unwrap_or(161), &snmp_creds).await;
            let cpu = s.strip_prefix("CPU ").and_then(|value| value.split_once('%'))
                .and_then(|(value, _)| value.parse::<f64>().ok())
                .filter(|value| (0.0..=100.0).contains(value));
            if cpu.is_some_and(|value| value >= crate::host_probe::CPU_WARNING_PCT) {
                s = format!("Warning · {s}");
            }
            let status = classify_reading_status(&s);
            let chans = vec![mk_chan("CPU Load", cpu, "%", status)];
            CoreCheckOutcome {
                protocol_called: "cpu_load",
                reading_text: s,
                status,
                ping_rtt_ms: None,
                bandwidth_mbps: None,
                traffic_sample: None,
                channels: chans,
            }
        }
        SensorType::DiskSpace => {
            let requested_disk = sset
                .and_then(|s| s.param.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or(cfg.disk_path.as_deref());
            let mut s = sensors::monitor_disk_space_with_creds(
                target,
                port.unwrap_or(161),
                &snmp_creds,
                requested_disk,
            )
            .await;
            let free = s.split_once('%').and_then(|(value, _)| value.parse::<f64>().ok())
                .filter(|value| (0.0..=100.0).contains(value));
            if free.is_some_and(|value| 100.0 - value >= crate::host_probe::DISK_WARNING_PCT) {
                s = format!("Warning · {s}");
            }
            let status = classify_reading_status(&s);
            let chans = vec![mk_chan("Disk Free", free, "%", status)];
            CoreCheckOutcome {
                protocol_called: "disk_space",
                reading_text: s,
                status,
                ping_rtt_ms: None,
                bandwidth_mbps: None,
                traffic_sample: None,
                channels: chans,
            }
        }
        SensorType::WebSocket => {
            let ws_target = sset
                .and_then(|s| s.target.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or(cfg.ws_url.as_deref())
                .or(cfg.http_path.as_deref())
                .unwrap_or(cfg.ip.as_str());
            let insecure = sset.is_some_and(|s| s.insecure_tls) || cfg.insecure_tls;
            let s = sensors::monitor_websocket_with_tls(ws_target, insecure).await;
            let status = classify_reading_status(&s);
            CoreCheckOutcome {
                protocol_called: "websocket",
                reading_text: s,
                status,
                ping_rtt_ms: None,
                bandwidth_mbps: None,
                traffic_sample: None,
                channels: vec![mk_chan("WebSocket Handshake", Some(if status == "Up" { 100.0 } else { 0.0 }), "%", status)],
            }
        }
    }
}

pub async fn execute_probe_device_checks(
    cfg: &ProbeDeviceConfig,
    stores: &SensorRuntimeStores,
    total_devices: usize,
) -> ProbeDeviceResult {
    execute_probe_device_checks_with_interval(cfg, stores, total_devices, None).await
}

pub async fn execute_probe_device_checks_with_interval(
    cfg: &ProbeDeviceConfig,
    stores: &SensorRuntimeStores,
    total_devices: usize,
    sample_interval_secs: Option<f64>,
) -> ProbeDeviceResult {
    if cfg.paused {
        return ProbeDeviceResult {
            result_id: Some(Uuid::new_v4().to_string()),
            device_id: cfg.id.clone(),
            device_name: cfg.name.clone(),
            device_ip: cfg.ip.clone(),
            health_status: "Paused".into(),
            checked_at_utc: Utc::now().to_rfc3339(),
            sample_interval_secs,
            ..Default::default()
        };
    }

    let attachments = cfg.effective_attachments();
    let enabled = |st: SensorType| -> bool {
        let key = st.attachment_key();
        cfg.sensors.contains(&st)
            && (!st.is_native_host() || attachments.iter().any(|att| att.id == key))
            && !cfg.sensor_settings.get(&key).is_some_and(|s| s.paused)
    };

    let mut readings = HashMap::new();
    let mut channels: Vec<(String, f64, String)> = Vec::new();
    let mut channel_readings: Vec<ChannelReadingReport> = Vec::new();
    let mut traffic_samples: Vec<TrafficSampleReport> = Vec::new();

    let mut ping_status = None;
    let mut ping_rtt_ms = None;
    let mut port_status = None;
    let mut http_status = None;
    let mut bandwidth_usage = None;
    let mut ssl_status = None;
    let mut dns_status = None;
    let mut db_status = None;
    let mut ssh_status = None;
    let mut smtp_status = None;
    let mut ntp_status = None;
    let mut ftp_status = None;
    let mut jitter_status = None;
    let mut http_latency = None;
    let mut packet_loss = None;
    let mut cpu_load = None;
    let mut disk_space = None;
    let mut ws_status = None;

    for st in [
        SensorType::Ping,
        SensorType::Port,
        SensorType::Http,
        SensorType::Https,
        SensorType::Bandwidth,
        SensorType::Snmp,
        SensorType::SslCert,
        SensorType::Dns,
        SensorType::Database,
        SensorType::Ssh,
        SensorType::Smtp,
        SensorType::Ntp,
        SensorType::Ftp,
        SensorType::Jitter,
        SensorType::HttpLatency,
        SensorType::PacketLoss,
        SensorType::CpuLoad,
        SensorType::DiskSpace,
        SensorType::WebSocket,
        SensorType::HostCpu,
        SensorType::HostMemory,
        SensorType::HostDisk,
        SensorType::HostThermal,
        SensorType::HostUptime,
    ] {
        if !enabled(st) {
            continue;
        }
        let att_key = st.attachment_key();
        let sset = cfg.sensor_settings.get(&att_key);
        let outcome = execute_core_sensor_instance(cfg, st, &att_key, sset).await;
        for ch in &outcome.channels {
            if let Some(n) = ch.numeric_value.filter(|v| v.is_finite()) {
                channels.push((ch.channel_name.clone(), n, ch.unit.clone()));
            }
        }
        channel_readings.extend(outcome.channels);
        if let Some(ts) = outcome.traffic_sample {
            traffic_samples.push(ts);
        }
        if bandwidth_usage.is_none() {
            bandwidth_usage = outcome.bandwidth_mbps;
        }
        readings.insert(att_key, outcome.reading_text.clone());

        match st {
            SensorType::Ping => {
                ping_status = Some(outcome.reading_text);
                ping_rtt_ms = outcome.ping_rtt_ms;
            }
            SensorType::Port => port_status = Some(outcome.reading_text),
            SensorType::Http | SensorType::Https => http_status = Some(outcome.reading_text),
            SensorType::SslCert => ssl_status = Some(outcome.reading_text),
            SensorType::Dns => dns_status = Some(outcome.reading_text),
            SensorType::Database => db_status = Some(outcome.reading_text),
            SensorType::Ssh => ssh_status = Some(outcome.reading_text),
            SensorType::Smtp => smtp_status = Some(outcome.reading_text),
            SensorType::Ntp => ntp_status = Some(outcome.reading_text),
            SensorType::Ftp => ftp_status = Some(outcome.reading_text),
            SensorType::Jitter => jitter_status = Some(outcome.reading_text),
            SensorType::HttpLatency => http_latency = Some(outcome.reading_text),
            SensorType::PacketLoss => packet_loss = Some(outcome.reading_text),
            SensorType::CpuLoad => cpu_load = Some(outcome.reading_text),
            SensorType::DiskSpace => disk_space = Some(outcome.reading_text),
            SensorType::WebSocket => ws_status = Some(outcome.reading_text),
            SensorType::Bandwidth | SensorType::Snmp | SensorType::HostCpu | SensorType::HostMemory
            | SensorType::HostDisk | SensorType::HostThermal | SensorType::HostUptime => {}
        }
    }

    let (prtg_readings, prtg_chans, prtg_traffic, prtg_reports) =
        run_attached_catalog_sensors_detailed(cfg, stores, total_devices).await;
    readings.extend(prtg_readings);
    channels.extend(prtg_chans);
    traffic_samples.extend(prtg_traffic);
    channel_readings.extend(prtg_reports);

    // Execute every object-scoped core attachment through the exact same exhaustive core dispatcher (P0-2).
    for att in attachments
        .into_iter()
        .filter(|a| a.kind == "core" && a.object_id.is_some())
    {
        let sset = cfg.sensor_settings.get(&att.id);
        if sset.is_some_and(|s| s.paused) {
            continue;
        }
        let Some(st) = parse_core_sensor_name(&att.sensor_id) else {
            readings.insert(
                att.id.clone(),
                format!("Down · Unsupported core sensor '{}'", att.sensor_id),
            );
            continue;
        };
        let outcome = execute_core_sensor_instance(cfg, st, &att.id, sset).await;
        for ch in &outcome.channels {
            if let Some(n) = ch.numeric_value.filter(|v| v.is_finite()) {
                channels.push((ch.channel_name.clone(), n, ch.unit.clone()));
            }
        }
        channel_readings.extend(outcome.channels);
        if let Some(ts) = outcome.traffic_sample {
            traffic_samples.push(ts);
        }
        if bandwidth_usage.is_none() {
            bandwidth_usage = outcome.bandwidth_mbps;
        }
        readings.insert(att.id.clone(), outcome.reading_text);
    }

    let mut health = "Checking";
    for item in [
        ping_status.as_deref(),
        port_status.as_deref(),
        http_status.as_deref(),
        ssl_status.as_deref(),
        dns_status.as_deref(),
        db_status.as_deref(),
        ssh_status.as_deref(),
        smtp_status.as_deref(),
        ntp_status.as_deref(),
        ftp_status.as_deref(),
        jitter_status.as_deref(),
        http_latency.as_deref(),
        packet_loss.as_deref(),
        cpu_load.as_deref(),
        disk_space.as_deref(),
        ws_status.as_deref(),
    ]
    .into_iter()
    .flatten()
    .chain(readings.values().map(String::as_str))
    {
        match classify_reading_status(item) {
            "Down" => {
                health = "Down";
                break;
            }
            "Warning" => {
                health = "Warning";
            }
            "Up" if health == "Checking" => {
                health = "Up";
            }
            _ => {}
        }
    }

    ProbeDeviceResult {
        result_id: Some(Uuid::new_v4().to_string()),
        device_id: cfg.id.clone(),
        device_name: cfg.name.clone(),
        device_ip: cfg.ip.clone(),
        health_status: health.to_string(),
        ping_status,
        port_status,
        ping_rtt_ms,
        http_status,
        bandwidth_usage,
        ssl_status,
        dns_status,
        db_status,
        ssh_status,
        smtp_status,
        ntp_status,
        ftp_status,
        jitter_status,
        http_latency,
        packet_loss,
        cpu_load,
        disk_space,
        ws_status,
        sensor_readings: readings,
        channel_values: channels,
        channel_readings,
        checked_at_utc: Utc::now().to_rfc3339(),
        sample_interval_secs,
        traffic_samples,
    }
}

#[derive(Debug, Clone, Default)]
pub struct SpoolMetrics {
    pub queue_depth: u64,
    pub discarded_count: u64,
    pub oldest_queued_age_secs: u64,
    pub next_sequence: u64,
}

#[derive(Debug, Clone)]
pub struct QueuedSpoolBatch {
    pub seq: u64,
    pub attempts: u32,
    pub batch: ProbeResultsBatch,
}

/// Persistent SQLite-backed branch spool surviving probe restarts and central outages (P1-6).
/// Protects cached config secrets at rest using a stream key + HMAC-SHA256 derived from
/// `(probe_id, probe_token)` so no plaintext passwords sit in SQLite files.
pub struct ProbeSpool {
    conn: std::sync::Mutex<Connection>,
    max_batches: usize,
    max_age_secs: i64,
}

impl ProbeSpool {
    pub fn default_path_for_probe(probe_id: &str) -> PathBuf {
        let dir = std::env::var("RUSTPING_PROBE_SPOOL_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let safe: String = probe_id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        dir.join(format!("probe_spool_{safe}.db"))
    }

    pub fn open(path: &Path, max_batches: usize, max_age_secs: i64) -> Result<Self, String> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS cached_config (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 cipher_blob TEXT NOT NULL,
                 saved_at_utc TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS spool_batches (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 batch_id TEXT UNIQUE NOT NULL,
                 payload_json TEXT NOT NULL,
                 created_at_utc TEXT NOT NULL,
                 attempts INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS spool_meta (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             INSERT OR IGNORE INTO spool_meta (key, value) VALUES ('discarded_count', '0');",
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            conn: std::sync::Mutex::new(conn),
            max_batches: max_batches.max(1),
            max_age_secs: max_age_secs.max(10),
        })
    }

    fn derive_key(probe_id: &str, probe_token: &str) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"rustping-probe-spool-enc-v1:");
        h.update(probe_id.as_bytes());
        h.update(b":");
        h.update(probe_token.as_bytes());
        h.finalize().into()
    }

    fn encrypt_with_token(plaintext: &[u8], probe_id: &str, probe_token: &str) -> String {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let key = Self::derive_key(probe_id, probe_token);
        let nonce: [u8; 16] = *Uuid::new_v4().as_bytes();
        let mut out = Vec::with_capacity(16 + plaintext.len() + 32);
        out.extend_from_slice(&nonce);
        let mut ctr = 0u64;
        for chunk in plaintext.chunks(32) {
            let mut h = Sha256::new();
            h.update(&key);
            h.update(&nonce);
            h.update(&ctr.to_be_bytes());
            let stream = h.finalize();
            for (b, s) in chunk.iter().zip(stream.iter()) {
                out.push(b ^ s);
            }
            ctr += 1;
        }
        // Append SHA-256 authentication tag over (key || ciphertext_with_nonce)
        let mut tag_h = Sha256::new();
        tag_h.update(&key);
        tag_h.update(&out);
        let tag = tag_h.finalize();
        out.extend_from_slice(&tag);
        STANDARD.encode(out)
    }

    fn decrypt_with_token(encoded: &str, probe_id: &str, probe_token: &str) -> Option<Vec<u8>> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let raw = STANDARD.decode(encoded.trim()).ok()?;
        if raw.len() < 16 + 32 {
            return None;
        }
        let key = Self::derive_key(probe_id, probe_token);
        let body = &raw[..raw.len() - 32];
        let tag = &raw[raw.len() - 32..];
        let mut tag_h = Sha256::new();
        tag_h.update(&key);
        tag_h.update(body);
        let expected = tag_h.finalize();
        let mut diff = 0u8;
        for (a, b) in tag.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return None;
        }
        let nonce = &body[..16];
        let cipher = &body[16..];
        let mut plain = Vec::with_capacity(cipher.len());
        let mut ctr = 0u64;
        for chunk in cipher.chunks(32) {
            let mut h = Sha256::new();
            h.update(&key);
            h.update(nonce);
            h.update(&ctr.to_be_bytes());
            let stream = h.finalize();
            for (b, s) in chunk.iter().zip(stream.iter()) {
                plain.push(b ^ s);
            }
            ctr += 1;
        }
        Some(plain)
    }

    pub fn save_cached_config(
        &self,
        sync: &ProbeConfigSync,
        probe_id: &str,
        probe_token: &str,
    ) -> Result<(), String> {
        let json = serde_json::to_vec(sync).map_err(|e| e.to_string())?;
        let blob = Self::encrypt_with_token(&json, probe_id, probe_token);
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO cached_config (id, cipher_blob, saved_at_utc) VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET cipher_blob=excluded.cipher_blob, saved_at_utc=excluded.saved_at_utc",
            params![blob, now],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn load_cached_config(&self, probe_id: &str, probe_token: &str) -> Option<ProbeConfigSync> {
        let conn = self.conn.lock().unwrap();
        let blob: String = conn
            .query_row("SELECT cipher_blob FROM cached_config WHERE id=1", [], |r| r.get(0))
            .ok()?;
        let plain = Self::decrypt_with_token(&blob, probe_id, probe_token)?;
        serde_json::from_slice(&plain).ok()
    }

    fn prune_locked(conn: &Connection, max_batches: usize, max_age_secs: i64, now: DateTime<Utc>) -> u64 {
        let mut discarded = 0u64;
        let expiry = (now - chrono::Duration::seconds(max_age_secs)).to_rfc3339();
        if let Ok(n) = conn.execute(
            "DELETE FROM spool_batches WHERE created_at_utc < ?1",
            params![expiry],
        ) {
            discarded += n as u64;
        }
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM spool_batches", [], |r| r.get(0))
            .unwrap_or(0);
        if count as usize > max_batches {
            let excess = count as usize - max_batches;
            if let Ok(n) = conn.execute(
                "DELETE FROM spool_batches WHERE seq IN (SELECT seq FROM spool_batches ORDER BY seq ASC LIMIT ?1)",
                params![excess as i64],
            ) {
                discarded += n as u64;
            }
        }
        if discarded > 0 {
            let prev: u64 = conn
                .query_row("SELECT value FROM spool_meta WHERE key='discarded_count'", [], |r| r.get::<_, String>(0))
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let _ = conn.execute(
                "INSERT OR REPLACE INTO spool_meta (key, value) VALUES ('discarded_count', ?1)",
                params![(prev + discarded).to_string()],
            );
        }
        discarded
    }

    pub fn metrics(&self, now: DateTime<Utc>) -> SpoolMetrics {
        let conn = self.conn.lock().unwrap();
        let queue_depth = conn
            .query_row("SELECT COUNT(*) FROM spool_batches", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0)
            .max(0) as u64;
        let discarded_count = conn
            .query_row("SELECT value FROM spool_meta WHERE key='discarded_count'", [], |r| r.get::<_, String>(0))
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let oldest_iso: Option<String> = conn
            .query_row(
                "SELECT created_at_utc FROM spool_batches ORDER BY seq ASC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .ok();
        let oldest_queued_age_secs = oldest_iso
            .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
            .map(|d| (now - d.with_timezone(&Utc)).num_seconds().max(0) as u64)
            .unwrap_or(0);
        let max_seq: i64 = conn
            .query_row("SELECT COALESCE(MAX(seq), 0) FROM spool_batches", [], |r| r.get(0))
            .unwrap_or(0);
        SpoolMetrics {
            queue_depth,
            discarded_count,
            oldest_queued_age_secs,
            next_sequence: (max_seq.max(0) as u64) + 1,
        }
    }

    pub fn enqueue_batch(&self, mut batch: ProbeResultsBatch, now: DateTime<Utc>) -> Result<u64, String> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let bid = batch
            .batch_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        batch.batch_id = Some(bid.clone());
        let created = if batch.reported_at_utc.is_empty() {
            now.to_rfc3339()
        } else {
            batch.reported_at_utc.clone()
        };
        let payload = serde_json::to_string(&batch).map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO spool_batches (batch_id, payload_json, created_at_utc, attempts) VALUES (?1, ?2, ?3, 0)",
            params![bid, payload, created],
        )
        .map_err(|e| e.to_string())?;
        let seq = tx.last_insert_rowid().max(1) as u64;
        batch.sequence = seq;
        let updated_payload = serde_json::to_string(&batch).map_err(|e| e.to_string())?;
        let _ = tx.execute(
            "UPDATE spool_batches SET payload_json=?1 WHERE seq=?2",
            params![updated_payload, seq as i64],
        );
        Self::prune_locked(&tx, self.max_batches, self.max_age_secs, now);
        tx.commit().map_err(|e| e.to_string())?;
        Ok(seq)
    }

    pub fn peek_oldest_batch(&self, now: DateTime<Utc>) -> Option<QueuedSpoolBatch> {
        let conn = self.conn.lock().unwrap();
        Self::prune_locked(&conn, self.max_batches, self.max_age_secs, now);
        let row: (i64, String, i64) = conn
            .query_row(
                "SELECT seq, payload_json, attempts FROM spool_batches ORDER BY seq ASC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .ok()?;
        let mut batch: ProbeResultsBatch = serde_json::from_str(&row.1).ok()?;
        batch.sequence = row.0.max(1) as u64;
        Some(QueuedSpoolBatch {
            seq: row.0.max(1) as u64,
            attempts: row.2.max(0) as u32,
            batch,
        })
    }

    /// Consumes server `ProbeBatchAck`: removes batch cleanly if all items succeeded or were
    /// duplicates; if partial failure (`!ack.failed_ids.is_empty()`), shrinks the batch to ONLY
    /// the failed result IDs for bounded retry without re-sending accepted ones!
    pub fn apply_ack_and_update(&self, seq: u64, ack: Option<&ProbeBatchAck>) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let Some(ack) = ack else {
            conn.execute("DELETE FROM spool_batches WHERE seq=?1", params![seq as i64])
                .map_err(|e| e.to_string())?;
            return Ok(());
        };
        if ack.failed_ids.is_empty() {
            conn.execute("DELETE FROM spool_batches WHERE seq=?1", params![seq as i64])
                .map_err(|e| e.to_string())?;
            return Ok(());
        }
        // Partial ack: retain only unaccepted/failed results inside this spooled batch
        let failed_set: HashSet<&str> = ack.failed_ids.iter().map(String::as_str).collect();
        if let Ok(raw) = conn.query_row(
            "SELECT payload_json FROM spool_batches WHERE seq=?1",
            params![seq as i64],
            |r| r.get::<_, String>(0),
        ) {
            if let Ok(mut batch) = serde_json::from_str::<ProbeResultsBatch>(&raw) {
                batch.results.retain(|r| {
                    r.result_id
                        .as_deref()
                        .is_none_or(|rid| failed_set.contains(rid))
                });
                if batch.results.is_empty() {
                    let _ = conn.execute("DELETE FROM spool_batches WHERE seq=?1", params![seq as i64]);
                } else {
                    let payload = serde_json::to_string(&batch).unwrap_or(raw);
                    let _ = conn.execute(
                        "UPDATE spool_batches SET payload_json=?1, attempts=attempts+1 WHERE seq=?2",
                        params![payload, seq as i64],
                    );
                }
            }
        }
        Ok(())
    }

    pub fn record_attempt(&self, seq: u64) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "UPDATE spool_batches SET attempts=attempts+1 WHERE seq=?1",
            params![seq as i64],
        );
    }
}

/// Standalone remote branch probe daemon launched via:
/// `RustPing --probe --server http://central:8000 --probe-id <id> --probe-token <tok> [--location "Branch"]`
pub async fn run_remote_probe_daemon(
    server_url: String,
    probe_id: String,
    probe_token: String,
    probe_name: String,
    location: String,
) {
    let base = server_url.trim_end_matches('/').to_string();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("probe HTTP client");
    let stores = SensorRuntimeStores::new();
    let spool_path = ProbeSpool::default_path_for_probe(&probe_id);
    let spool = Arc::new(
        ProbeSpool::open(&spool_path, 500, 7 * 86400).expect("probe SQLite spool initialization"),
    );
    let cached_config: Arc<AsyncMutex<Option<ProbeConfigSync>>> = Arc::new(AsyncMutex::new(
        spool.load_cached_config(&probe_id, &probe_token),
    ));
    let last_rtt_ms = Arc::new(std::sync::atomic::AtomicU64::new(1));

    log::info!(
        "RustPing Remote Probe '{}' ({}) connecting to central server {} (spool: {})",
        probe_name,
        probe_id,
        base,
        spool_path.display()
    );

    // 1. Independent Heartbeat Task (decoupled from polling and batch upload latency)
    {
        let hb_client = client.clone();
        let hb_base = base.clone();
        let hb_pid = probe_id.clone();
        let hb_tok = probe_token.clone();
        let hb_name = probe_name.clone();
        let hb_loc = location.clone();
        let hb_spool = spool.clone();
        let hb_rtt = last_rtt_ms.clone();
        let (inventory_tx, mut inventory_rx) = tokio::sync::watch::channel(None);
        tokio::spawn(async move {
            loop {
                let snapshot = crate::host_probe::collect_host_inventory().await;
                if inventory_tx.send(Some(snapshot)).is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });
        tokio::spawn(async move {
            let mut pending_inventory = None;
            loop {
                let m = hb_spool.metrics(Utc::now());
                let rtt = hb_rtt.load(std::sync::atomic::Ordering::Relaxed);
                let mut hb = serde_json::json!({
                    "id": hb_pid,
                    "name": hb_name,
                    "location": hb_loc,
                    "status": "online",
                    "latency_ms": rtt,
                    "queue_depth": m.queue_depth,
                    "discarded_count": m.discarded_count,
                    "oldest_queued_age_secs": m.oldest_queued_age_secs,
                    "version": "2.0.0",
                });
                if inventory_rx.has_changed().unwrap_or(false) {
                    pending_inventory = inventory_rx.borrow_and_update().clone();
                }
                if let Some(inventory) = &pending_inventory {
                    hb["host_inventory"] = serde_json::json!(inventory);
                }
                let response = hb_client
                    .post(format!("{hb_base}/api/probes/heartbeat"))
                    .header("X-Probe-Id", &hb_pid)
                    .header("X-Probe-Token", &hb_tok)
                    .json(&hb)
                    .send()
                    .await;
                if response.is_ok_and(|r| r.status().is_success()) {
                    pending_inventory = None;
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        });
    }

    // 2. Independent Spool Flush Task (decoupled from polling cadence)
    {
        let fl_client = client.clone();
        let fl_base = base.clone();
        let fl_pid = probe_id.clone();
        let fl_tok = probe_token.clone();
        let fl_spool = spool.clone();
        tokio::spawn(async move {
            let res_url = format!("{fl_base}/api/probes/{fl_pid}/results");
            loop {
                let mut uploaded_any = false;
                while let Some(mut item) = fl_spool.peek_oldest_batch(Utc::now()) {
                    let m = fl_spool.metrics(Utc::now());
                    item.batch.queue_depth = m.queue_depth;
                    item.batch.discarded_count = m.discarded_count;
                    item.batch.oldest_queued_age_secs = m.oldest_queued_age_secs;
                    match fl_client
                        .post(&res_url)
                        .header("X-Probe-Id", &fl_pid)
                        .header("X-Probe-Token", &fl_tok)
                        .json(&item.batch)
                        .send()
                        .await
                    {
                        Ok(r) if r.status().is_success() => {
                            let ack = r.json::<ProbeBatchAck>().await.ok();
                            let had_failures = ack.as_ref().is_some_and(|a| !a.failed_ids.is_empty());
                            let _ = fl_spool.apply_ack_and_update(item.seq, ack.as_ref());
                            uploaded_any = true;
                            if had_failures {
                                break;
                            }
                        }
                        _ => {
                            fl_spool.record_attempt(item.seq);
                            break;
                        }
                    }
                }
                let sleep_ms = if uploaded_any { 400 } else { 2000 };
                tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
            }
        });
    }

    // 3. Config Sync & Device Polling Loop
    loop {
        let loop_start = Instant::now();
        let config_url = format!("{base}/api/probes/{probe_id}/config");
        if let Ok(resp) = client
            .get(&config_url)
            .header("X-Probe-Id", &probe_id)
            .header("X-Probe-Token", &probe_token)
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(sync) = resp.json::<ProbeConfigSync>().await {
                    let _ = spool.save_cached_config(&sync, &probe_id, &probe_token);
                    *cached_config.lock().await = Some(sync);
                }
            }
        }

        let rtt_ms = loop_start.elapsed().as_millis().max(1) as u64;
        last_rtt_ms.store(rtt_ms, std::sync::atomic::Ordering::Relaxed);

        let sync_snapshot = cached_config.lock().await.clone();
        if let Some(ref sync) = sync_snapshot {
            let total = sync.devices.len();
            let interval = Some(sync.poll_interval_secs.max(1) as f64);
            let results: Vec<ProbeDeviceResult> = futures::stream::iter(sync.devices.clone())
                .map(|cfg| {
                    let st = &stores;
                    async move {
                        execute_probe_device_checks_with_interval(&cfg, st, total, interval).await
                    }
                })
                .buffer_unordered(16)
                .collect()
                .await;

            let m = spool.metrics(Utc::now());
            let batch = ProbeResultsBatch {
                batch_id: Some(Uuid::new_v4().to_string()),
                sequence: m.next_sequence,
                probe_id: probe_id.clone(),
                latency_ms: rtt_ms,
                queue_depth: m.queue_depth,
                discarded_count: m.discarded_count,
                oldest_queued_age_secs: m.oldest_queued_age_secs,
                version: "2.0.0".into(),
                reported_at_utc: Utc::now().to_rfc3339(),
                results,
            };
            let _ = spool.enqueue_batch(batch, Utc::now());
        }

        let wait_secs = sync_snapshot
            .as_ref()
            .map(|c| c.poll_interval_secs.clamp(3, 60))
            .unwrap_or(5);
        tokio::time::sleep(Duration::from_secs(wait_secs)).await;
    }
}
