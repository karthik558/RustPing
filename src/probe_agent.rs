// src/probe_agent.rs
//! Distributed Monitoring Remote Probe Agent & Central Execution Pipeline:
//! - Unified per-device execution across all 19 core sensors AND all 364 catalog probes
//! - Secure central-to-probe configuration sync (`GET /api/probes/<id>/config`)
//! - Result & channel telemetry ingestion (`POST /api/probes/<id>/results`)
//! - Standalone branch probe runner (`RustPing --probe --server ... --probe-id ... --probe-token ...`)

use crate::alerts::{classify_reading_status, parse_first_number};
use crate::models::{
    Device as ModelDevice, ProbeConfigSync, ProbeDeviceConfig, ProbeDeviceResult,
    ProbeResultsBatch, RemoteProbe, SensorSettings, SensorType, TrafficSampleReport,
};
use crate::sensor_lab::{run_sensor_probe, ProbeStatus, SensorRunRequest, SensorRuntimeStores};
use crate::sensors::{self, clean_hostname};
use crate::snmpv3::SnmpCredentials;
use chrono::Utc;
use futures::StreamExt;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Single source of truth for device monitoring ownership across central scheduler,
/// remote probe config pulls (`/api/probes/<id>/config`), and result ingestion
/// (`/api/probes/<id>/results`).
///
/// Precedence:
/// 1. Explicit `device.probe_id == Some("local")`: always `"local"`.
/// 2. Explicit `device.probe_id == Some(pid)`: `"pid"` if that probe exists and `status == "online"`,
///    otherwise falls back to `"local"` until the probe recovers.
/// 3. Unassigned explicit probe: deterministically selects at most one online probe whose
///    `assigned_groups` matches `device.category` (ordered by `(created_at, id)`), else `"local"`.
pub fn resolve_device_owner(device: &ModelDevice, probes: &[RemoteProbe]) -> String {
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
        return "local".to_string();
    }

    probes
        .iter()
        .filter(|p| {
            p.status.eq_ignore_ascii_case("online")
                && p.assigned_groups
                    .iter()
                    .any(|g| g.trim().eq_ignore_ascii_case(device.category.trim()))
        })
        .min_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)))
        .map(|p| p.id.clone())
        .unwrap_or_else(|| "local".to_string())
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

fn parse_core_sensor_name(name: &str) -> Option<SensorType> {
    match name {
        "Ping" => Some(SensorType::Ping),
        "Http" => Some(SensorType::Http),
        "Https" => Some(SensorType::Https),
        "Bandwidth" => Some(SensorType::Bandwidth),
        "Port" => Some(SensorType::Port),
        "Snmp" => Some(SensorType::Snmp),
        "SslCert" => Some(SensorType::SslCert),
        "Dns" => Some(SensorType::Dns),
        "Database" => Some(SensorType::Database),
        "Ssh" => Some(SensorType::Ssh),
        "Smtp" => Some(SensorType::Smtp),
        "Ntp" => Some(SensorType::Ntp),
        "Ftp" => Some(SensorType::Ftp),
        "Jitter" => Some(SensorType::Jitter),
        "HttpLatency" => Some(SensorType::HttpLatency),
        "PacketLoss" => Some(SensorType::PacketLoss),
        "CpuLoad" => Some(SensorType::CpuLoad),
        "DiskSpace" => Some(SensorType::DiskSpace),
        "WebSocket" => Some(SensorType::WebSocket),
        _ => None,
    }
}

pub async fn run_attached_catalog_sensors(
    cfg: &ProbeDeviceConfig,
    stores: &SensorRuntimeStores,
    total_devices: usize,
) -> (HashMap<String, String>, Vec<(String, f64, String)>) {
    let (r, c, _) = run_attached_catalog_sensors_full(cfg, stores, total_devices).await;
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
    let mut readings = HashMap::new();
    let mut channel_vals = Vec::new();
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
        let text = match res.status {
            ProbeStatus::Up => {
                if let Some(ch) = res.channels.first() {
                    if let Some(n) = ch.numeric_value {
                        channel_vals.push((
                            format!("{ch_prefix}:{}", ch.name),
                            n,
                            ch.unit.clone(),
                        ));
                        if sid == "snmp_traffic_v2" && n.is_finite() && n >= 0.0 {
                            traffic_samples.push(TrafficSampleReport {
                                sensor_key: key.clone(),
                                rate_mbps: None,
                                bytes_delta: None,
                                raw_counter_bytes: Some(n as u64),
                                window_start_utc: None,
                                window_end_utc: Some(Utc::now().to_rfc3339()),
                                interval_secs: 0.0,
                                accounting_mode: "measured_counter".into(),
                                is_estimated: false,
                            });
                        }
                    }
                }
                res.summary.clone()
            }
            ProbeStatus::Warning => format!("WARN · {}", res.summary),
            ProbeStatus::Blocked => format!("Blocked · {}", res.summary),
            ProbeStatus::Down | ProbeStatus::Unreachable => format!("Down · {}", res.summary),
        };
        readings.insert(key, text);
    }
    (readings, channel_vals, traffic_samples)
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

    let enabled = |st: SensorType| -> bool {
        cfg.sensors.contains(&st)
            && !cfg
                .sensor_settings
                .get(&st.attachment_key())
                .is_some_and(|s| s.paused)
    };
    let starget = |st: SensorType, def: &str| -> String {
        cfg.sensor_settings
            .get(&st.attachment_key())
            .and_then(|s| s.target.clone())
            .unwrap_or_else(|| def.to_string())
    };
    let sport = |st: SensorType| -> Option<u16> {
        cfg.sensor_settings
            .get(&st.attachment_key())
            .and_then(|s| s.port)
            .or(cfg.port)
    };

    let mut readings = HashMap::new();
    let mut channels = Vec::new();

    let (ping_status, ping_rtt_ms) = if enabled(SensorType::Ping) {
        let (ok, rtt) = sensors::monitor_ping_with_rtt(&starget(SensorType::Ping, &cfg.ip)).await;
        if let Some(r) = rtt {
            channels.push(("Ping RTT".into(), r, "ms".into()));
        }
        (Some(if ok { "Up".to_string() } else { "Down".to_string() }), rtt)
    } else {
        (None, None)
    };

    let port_status = if enabled(SensorType::Port) {
        let ok = match sport(SensorType::Port) {
            Some(p) => sensors::monitor_tcp_port(&starget(SensorType::Port, &cfg.ip), p).await,
            None => false,
        };
        Some(if ok { "Up".to_string() } else { "Down".to_string() })
    } else {
        None
    };

    for (sensor, scheme) in [(SensorType::Http, "http"), (SensorType::Https, "https")] {
        if enabled(sensor) {
            let def = cfg.http_path.as_deref().unwrap_or(&cfg.ip);
            let raw = starget(sensor, def);
            let url = if raw.contains("://") {
                raw
            } else {
                format!("{scheme}://{raw}")
            };
            let ok = sensors::monitor_http(&url).await;
            readings.insert(
                sensor.attachment_key(),
                if ok { "Up" } else { "Down" }.to_string(),
            );
        }
    }
    let http_status = readings
        .get("core:Http")
        .or_else(|| readings.get("core:Https"))
        .cloned();

    let mut bandwidth_usage = None;
    let mut traffic_samples: Vec<TrafficSampleReport> = Vec::new();
    for sensor in [SensorType::Snmp, SensorType::Bandwidth] {
        if enabled(sensor) {
            let sset = cfg.sensor_settings.get(&sensor.attachment_key());
            let creds = build_snmp_creds_for(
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
            let if_idx = sset
                .and_then(|s| s.param.as_deref())
                .and_then(|p| p.rsplit('.').next())
                .and_then(|n| n.parse::<u32>().ok())
                .unwrap_or(1);
            let port = sport(sensor).unwrap_or(161);
            let meas = sensors::monitor_snmp_bandwidth_creds_detailed(
                clean_hostname(&starget(sensor, &cfg.ip)),
                port,
                &creds,
                if_idx,
            )
            .await;
            let text = meas.as_ref().map_or_else(
                || "FAIL (SNMP unavailable)".into(),
                |m| format!("{:.2} Mbps", m.rate_mbps),
            );
            let skey = sensor.attachment_key();
            readings.insert(skey.clone(), text);
            if let Some(m) = meas {
                channels.push(("Bandwidth".into(), m.rate_mbps, "Mbps".into()));
                bandwidth_usage = Some(m.rate_mbps);
                traffic_samples.push(TrafficSampleReport {
                    sensor_key: skey,
                    rate_mbps: Some(m.rate_mbps),
                    bytes_delta: Some(m.window_bytes_delta as i64),
                    raw_counter_bytes: Some(m.curr_counter_octets),
                    window_start_utc: Some(m.window_start_utc),
                    window_end_utc: Some(m.window_end_utc),
                    interval_secs: m.elapsed_secs,
                    accounting_mode: "measured_counter".into(),
                    is_estimated: false,
                });
            }
        }
    }

    let ssl_status = if enabled(SensorType::SslCert) {
        Some(sensors::monitor_ssl_cert(&starget(SensorType::SslCert, &cfg.ip)).await)
    } else {
        None
    };
    let dns_status = if enabled(SensorType::Dns) {
        Some(sensors::monitor_dns_resolution(&starget(SensorType::Dns, &cfg.ip)).await)
    } else {
        None
    };
    let db_status = if enabled(SensorType::Database) {
        Some(sensors::monitor_database_port(&starget(SensorType::Database, &cfg.ip), sport(SensorType::Database).unwrap_or(5432)).await)
    } else {
        None
    };
    let ssh_status = if enabled(SensorType::Ssh) {
        Some(sensors::monitor_ssh(&starget(SensorType::Ssh, &cfg.ip), sport(SensorType::Ssh).unwrap_or(22)).await)
    } else {
        None
    };
    let smtp_status = if enabled(SensorType::Smtp) {
        Some(sensors::monitor_smtp(&starget(SensorType::Smtp, &cfg.ip), sport(SensorType::Smtp).unwrap_or(25)).await)
    } else {
        None
    };
    let ntp_status = if enabled(SensorType::Ntp) {
        Some(sensors::monitor_ntp(&starget(SensorType::Ntp, &cfg.ip)).await)
    } else {
        None
    };
    let ftp_status = if enabled(SensorType::Ftp) {
        Some(sensors::monitor_ftp(&starget(SensorType::Ftp, &cfg.ip), sport(SensorType::Ftp).unwrap_or(21)).await)
    } else {
        None
    };
    let jitter_status = if enabled(SensorType::Jitter) {
        let s = sensors::monitor_jitter(&starget(SensorType::Jitter, &cfg.ip)).await;
        if let Some(n) = parse_first_number(&s) {
            channels.push(("Ping Jitter".into(), n, "ms".into()));
        }
        Some(s)
    } else {
        None
    };
    let http_latency = if enabled(SensorType::HttpLatency) {
        let s = sensors::monitor_http_latency(&starget(SensorType::HttpLatency, cfg.http_path.as_deref().unwrap_or(&cfg.ip))).await;
        if let Some(n) = parse_first_number(&s) {
            channels.push(("HTTP TTFB".into(), n, "ms".into()));
        }
        Some(s)
    } else {
        None
    };
    let packet_loss = if enabled(SensorType::PacketLoss) {
        Some(sensors::monitor_packet_loss(&starget(SensorType::PacketLoss, &cfg.ip)).await)
    } else {
        None
    };
    let cpu_load = if enabled(SensorType::CpuLoad) {
        Some(sensors::monitor_cpu_load(&starget(SensorType::CpuLoad, &cfg.ip)).await)
    } else {
        None
    };
    let disk_space = if enabled(SensorType::DiskSpace) {
        Some(sensors::monitor_disk_space(&starget(SensorType::DiskSpace, &cfg.ip)).await)
    } else {
        None
    };
    let ws_status = if enabled(SensorType::WebSocket) {
        Some(sensors::monitor_websocket(&starget(SensorType::WebSocket, cfg.http_path.as_deref().unwrap_or(&cfg.ip))).await)
    } else {
        None
    };

    let (prtg_readings, prtg_chans, prtg_traffic) =
        run_attached_catalog_sensors_full(cfg, stores, total_devices).await;
    readings.extend(prtg_readings);
    channels.extend(prtg_chans);
    traffic_samples.extend(prtg_traffic);

    // Also poll object-scoped core instances individually (e.g. multiple discovered Ports / Bandwidth interfaces)
    for att in cfg
        .effective_attachments()
        .into_iter()
        .filter(|a| a.kind == "core" && a.object_id.is_some())
    {
        let sset = cfg.sensor_settings.get(&att.id);
        if sset.is_some_and(|s| s.paused) {
            continue;
        }
        let Some(st) = parse_core_sensor_name(&att.sensor_id) else {
            continue;
        };
        let t = sset
            .and_then(|s| s.target.as_deref())
            .unwrap_or(&cfg.ip);
        let p = sset.and_then(|s| s.port).or(cfg.port);
        let label = sset
            .and_then(|s| s.label.as_deref())
            .filter(|l| !l.trim().is_empty())
            .unwrap_or(&att.id);

        match st {
            SensorType::Bandwidth | SensorType::Snmp => {
                let creds = build_snmp_creds_for(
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
                let if_idx = sset
                    .and_then(|s| s.param.as_deref())
                    .and_then(|pv| pv.rsplit('.').next())
                    .and_then(|n| n.parse::<u32>().ok())
                    .unwrap_or(1);
                let meas = sensors::monitor_snmp_bandwidth_creds_detailed(
                    clean_hostname(t),
                    p.unwrap_or(161),
                    &creds,
                    if_idx,
                )
                .await;
                let text = meas.as_ref().map_or_else(
                    || "FAIL (SNMP unavailable)".into(),
                    |m| format!("{:.2} Mbps", m.rate_mbps),
                );
                readings.insert(att.id.clone(), text);
                if let Some(m) = meas {
                    channels.push((format!("{label}:Bandwidth"), m.rate_mbps, "Mbps".into()));
                    if bandwidth_usage.is_none() {
                        bandwidth_usage = Some(m.rate_mbps);
                    }
                    traffic_samples.push(TrafficSampleReport {
                        sensor_key: att.id.clone(),
                        rate_mbps: Some(m.rate_mbps),
                        bytes_delta: Some(m.window_bytes_delta as i64),
                        raw_counter_bytes: Some(m.curr_counter_octets),
                        window_start_utc: Some(m.window_start_utc),
                        window_end_utc: Some(m.window_end_utc),
                        interval_secs: m.elapsed_secs,
                        accounting_mode: "measured_counter".into(),
                        is_estimated: false,
                    });
                }
            }
            SensorType::Port => {
                let ok = match p {
                    Some(port) => sensors::monitor_tcp_port(t, port).await,
                    None => false,
                };
                readings.insert(att.id.clone(), if ok { "Up" } else { "Down" }.to_string());
            }
            SensorType::Http | SensorType::Https => {
                let scheme = if matches!(st, SensorType::Https) { "https" } else { "http" };
                let url = if t.contains("://") { t.to_string() } else { format!("{scheme}://{t}") };
                let ok = sensors::monitor_http(&url).await;
                readings.insert(att.id.clone(), if ok { "Up" } else { "Down" }.to_string());
            }
            SensorType::DiskSpace => {
                let s = sensors::monitor_disk_space(t).await;
                readings.insert(att.id.clone(), s);
            }
            _ => {
                let ok = sensors::monitor_ping(t).await;
                readings.insert(att.id.clone(), if ok { "Up" } else { "Down" }.to_string());
            }
        }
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
            _ if health == "Checking" => {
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
        checked_at_utc: Utc::now().to_rfc3339(),
        sample_interval_secs,
        traffic_samples,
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
    let mut pending_queue: VecDeque<ProbeResultsBatch> = VecDeque::new();
    let mut cached_config: Option<ProbeConfigSync> = None;

    log::info!(
        "RustPing Remote Probe '{}' ({}) connecting to central server {}",
        probe_name,
        probe_id,
        base
    );

    loop {
        let loop_start = Instant::now();
        // 1. Pull latest device configuration assigned to this probe from central server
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
                    cached_config = Some(sync);
                }
            }
        }

        let rtt_ms = loop_start.elapsed().as_millis().max(1) as u64;
        if let Some(ref sync) = cached_config {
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

            let batch = ProbeResultsBatch {
                probe_id: probe_id.clone(),
                latency_ms: rtt_ms,
                queue_depth: pending_queue.len() as u64,
                version: "2.0.0".into(),
                reported_at_utc: Utc::now().to_rfc3339(),
                results,
            };
            if pending_queue.len() >= 100 {
                pending_queue.pop_front();
            }
            pending_queue.push_back(batch);
        }

        // Flush queued batches back to central server
        let res_url = format!("{base}/api/probes/{probe_id}/results");
        while let Some(front) = pending_queue.front().cloned() {
            match client
                .post(&res_url)
                .header("X-Probe-Id", &probe_id)
                .header("X-Probe-Token", &probe_token)
                .json(&front)
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => {
                    pending_queue.pop_front();
                }
                _ => break,
            }
        }

        // Also send heartbeat even if zero devices are assigned yet
        if cached_config.as_ref().is_none_or(|c| c.devices.is_empty()) {
            let hb = serde_json::json!({
                "id": probe_id,
                "name": probe_name,
                "location": location,
                "status": "online",
                "latency_ms": rtt_ms,
                "queue_depth": pending_queue.len(),
            });
            let _ = client
                .post(format!("{base}/api/probes/heartbeat"))
                .header("X-Probe-Id", &probe_id)
                .header("X-Probe-Token", &probe_token)
                .json(&hb)
                .send()
                .await;
        }

        let wait_secs = cached_config
            .as_ref()
            .map(|c| c.poll_interval_secs.clamp(3, 60))
            .unwrap_or(5);
        tokio::time::sleep(Duration::from_secs(wait_secs)).await;
    }
}
