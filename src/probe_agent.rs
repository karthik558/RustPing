// src/probe_agent.rs
//! Distributed Monitoring Remote Probe Agent & Central Execution Pipeline:
//! - Unified per-device execution across all 19 core sensors AND all 364 catalog probes
//! - Secure central-to-probe configuration sync (`GET /api/probes/<id>/config`)
//! - Result & channel telemetry ingestion (`POST /api/probes/<id>/results`)
//! - Standalone branch probe runner (`RustPing --probe --server ... --probe-id ... --probe-token ...`)

use crate::alerts::{classify_reading_status, parse_first_number};
use crate::models::{
    Device as ModelDevice, ProbeConfigSync, ProbeDeviceConfig, ProbeDeviceResult,
    ProbeResultsBatch, SensorSettings, SensorType,
};
use crate::sensor_lab::{run_sensor_probe, ProbeStatus, SensorRunRequest, SensorRuntimeStores};
use crate::sensors::{self, clean_hostname};
use crate::snmpv3::SnmpCredentials;
use chrono::Utc;
use futures::StreamExt;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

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

pub async fn run_attached_catalog_sensors(
    cfg: &ProbeDeviceConfig,
    stores: &SensorRuntimeStores,
    total_devices: usize,
) -> (HashMap<String, String>, Vec<(String, f64, String)>) {
    let mut readings = HashMap::new();
    let mut channel_vals = Vec::new();
    for sid in &cfg.prtg_sensors {
        let key = format!("prtg:{sid}");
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
        let text = match res.status {
            ProbeStatus::Up => {
                if let Some(ch) = res.channels.first() {
                    if let Some(n) = ch.numeric_value {
                        channel_vals.push((format!("{sid}:{}", ch.name), n, ch.unit.clone()));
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
    (readings, channel_vals)
}

pub async fn execute_probe_device_checks(
    cfg: &ProbeDeviceConfig,
    stores: &SensorRuntimeStores,
    total_devices: usize,
) -> ProbeDeviceResult {
    if cfg.paused {
        return ProbeDeviceResult {
            device_id: cfg.id.clone(),
            device_name: cfg.name.clone(),
            device_ip: cfg.ip.clone(),
            health_status: "Paused".into(),
            checked_at_utc: Utc::now().to_rfc3339(),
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
            let bw = sensors::monitor_snmp_bandwidth_creds(
                clean_hostname(&starget(sensor, &cfg.ip)),
                port,
                &creds,
                if_idx,
            )
            .await;
            let text = bw.map_or_else(
                || "FAIL (SNMP unavailable)".into(),
                |v| format!("{v:.2} Mbps"),
            );
            readings.insert(sensor.attachment_key(), text);
            if let Some(v) = bw {
                channels.push(("Bandwidth".into(), v, "Mbps".into()));
                bandwidth_usage = Some(v);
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

    let (prtg_readings, prtg_chans) =
        run_attached_catalog_sensors(cfg, stores, total_devices).await;
    readings.extend(prtg_readings);
    channels.extend(prtg_chans);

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
            let results: Vec<ProbeDeviceResult> = futures::stream::iter(sync.devices.clone())
                .map(|cfg| {
                    let st = &stores;
                    async move { execute_probe_device_checks(&cfg, st, total).await }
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
