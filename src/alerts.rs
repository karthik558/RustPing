// src/alerts.rs
//! Advanced alert rule evaluation engine: per-sensor thresholds, sustained
//! duration/consecutive-breach gating, traffic rate (Mbps), and rolling
//! transferred-volume (MB) triggers.

use crate::db::Database;
use crate::models::{AlertRule, AlertRuleState, Device as ModelDevice};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct DeviceTelemetrySnapshot {
    pub ping_rtt_ms: Option<f64>,
    pub http_ttfb_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub packet_loss_pct: Option<f64>,
    pub bandwidth_mbps: Option<f64>,
    pub ssl_days_left: Option<f64>,
    pub cpu_pct: Option<f64>,
    pub disk_used_pct: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct AlertTransition {
    pub rule: AlertRule,
    pub device_id: String,
    pub device_name: String,
    pub device_ip: String,
    pub target_key: String,
    pub measured_value: String,
    pub recovered: bool,
}

pub fn parse_first_number(text: &str) -> Option<f64> {
    let mut num = String::new();
    let mut started = false;
    for ch in text.chars() {
        if !started && (ch == '-' || ch.is_ascii_digit()) {
            started = true;
            num.push(ch);
        } else if started && (ch.is_ascii_digit() || ch == '.') {
            num.push(ch);
        } else if started {
            break;
        }
    }
    if num.is_empty() || num == "-" {
        None
    } else {
        num.parse::<f64>().ok()
    }
}

pub fn extract_snapshot(dev: &ModelDevice, ping_rtt_ms: Option<f64>) -> DeviceTelemetrySnapshot {
    let ssl_days_left = dev.ssl_status.as_deref().and_then(|s| {
        let d = parse_first_number(s)?;
        if s.contains("EXPIRED") {
            Some(-d.abs())
        } else {
            Some(d)
        }
    });
    let packet_loss_pct = dev
        .packet_loss
        .as_deref()
        .and_then(parse_first_number);
    let http_ttfb_ms = dev
        .http_latency
        .as_deref()
        .and_then(parse_first_number);
    let jitter_ms = dev
        .jitter_status
        .as_deref()
        .and_then(parse_first_number);
    let cpu_pct = dev
        .cpu_load
        .as_deref()
        .and_then(parse_first_number);
    let disk_used_pct = dev.disk_space.as_deref().and_then(|s| {
        if let Some(n) = parse_first_number(s) {
            if s.to_ascii_lowercase().contains("free") {
                Some((100.0 - n).max(0.0))
            } else {
                Some(n)
            }
        } else {
            None
        }
    });

    DeviceTelemetrySnapshot {
        ping_rtt_ms,
        http_ttfb_ms,
        jitter_ms,
        packet_loss_pct,
        bandwidth_mbps: dev.bandwidth_usage,
        ssl_days_left,
        cpu_pct,
        disk_used_pct,
    }
}

pub fn classify_reading_status(reading: &str) -> &'static str {
    let upper = reading.to_ascii_uppercase();
    if upper.starts_with("DOWN")
        || upper.starts_with("FAIL")
        || upper.starts_with("TIMEOUT")
        || upper.starts_with("OFFLINE")
        || upper.starts_with("EXPIRED")
        || upper.starts_with("UNREACHABLE")
        || reading
            .strip_suffix("% packet loss")
            .and_then(|v| v.parse::<f64>().ok())
            == Some(100.0)
    {
        "Down"
    } else if upper.starts_with("WARN")
        || upper.starts_with("EXPIRING")
        || upper.starts_with("BLOCKED")
        || upper.contains("UNAVAILABLE")
        || upper.starts_with("AGENT")
    {
        "Warning"
    } else {
        "Up"
    }
}

fn compare_numeric(val: f64, op: &str, threshold: f64) -> bool {
    match op.trim().to_ascii_lowercase().as_str() {
        "gt" | ">" => val > threshold,
        "gte" | ">=" => val >= threshold,
        "lt" | "<" => val < threshold,
        "lte" | "<=" => val <= threshold,
        "eq" | "==" | "=" => (val - threshold).abs() < 0.0001,
        "ne" | "!=" => (val - threshold).abs() >= 0.0001,
        _ => val > threshold,
    }
}

pub fn evaluate_alert_rules(
    db: &Database,
    devices: &[ModelDevice],
    rtt_by_device_id: &HashMap<String, f64>,
    suppressed: bool,
    now_utc: DateTime<Utc>,
) -> Vec<AlertTransition> {
    if suppressed {
        return Vec::new();
    }
    let Ok(rules) = db.get_alert_rules() else {
        return Vec::new();
    };
    if rules.is_empty() {
        return Vec::new();
    }
    let existing_states: HashMap<(String, String), AlertRuleState> = db
        .get_alert_rule_states()
        .unwrap_or_default()
        .into_iter()
        .map(|s| ((s.rule_id.clone(), s.target_key.clone()), s))
        .collect();

    let mut transitions = Vec::new();
    let now_iso = now_utc.to_rfc3339();

    for rule in rules {
        if !rule.enabled {
            continue;
        }
        for dev in devices {
            if dev.paused {
                continue;
            }
            let Some(ref dev_id) = dev.id else {
                continue;
            };
            if let Some(ref target_id) = rule.device_id {
                if !target_id.trim().is_empty() && target_id != dev_id && target_id != &dev.name {
                    continue;
                }
            }
            if let Some(ref cat) = rule.device_category {
                if !cat.trim().is_empty()
                    && !cat.eq_ignore_ascii_case("all")
                    && !dev.category.eq_ignore_ascii_case(cat)
                {
                    continue;
                }
            }

            let rtt = rtt_by_device_id.get(dev_id).copied();
            let snap = extract_snapshot(dev, rtt);
            let sensor_filter = rule
                .sensor_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "any");

            let eval: Option<(bool, f64, String)> = match rule.metric.as_str() {
                "sensor_status" => {
                    let expected = rule
                        .threshold_text
                        .as_deref()
                        .unwrap_or("Down")
                        .trim();
                    let status_opt = if let Some(skey) = sensor_filter {
                        dev.sensor_readings
                            .get(skey)
                            .map(|r| classify_reading_status(r))
                            .or_else(|| match skey {
                                "core:Ping" => dev.ping_status.as_deref().map(classify_reading_status),
                                "core:Port" => dev.port_status.as_deref().map(classify_reading_status),
                                "core:SslCert" => dev.ssl_status.as_deref().map(classify_reading_status),
                                "core:Dns" => dev.dns_status.as_deref().map(classify_reading_status),
                                "core:Database" => dev.db_status.as_deref().map(classify_reading_status),
                                "core:Ssh" => dev.ssh_status.as_deref().map(classify_reading_status),
                                "core:CpuLoad" => dev.cpu_load.as_deref().map(classify_reading_status),
                                "core:DiskSpace" => dev.disk_space.as_deref().map(classify_reading_status),
                                _ => None,
                            })
                    } else {
                        dev.health_status.as_deref().map(classify_reading_status)
                    };
                    status_opt.map(|actual| {
                        let matched = if rule.operator.eq_ignore_ascii_case("ne") {
                            !actual.eq_ignore_ascii_case(expected)
                        } else {
                            actual.eq_ignore_ascii_case(expected)
                        };
                        (matched, if actual == "Up" { 1.0 } else { 0.0 }, actual.to_string())
                    })
                }
                "latency_ms" => {
                    let val = sensor_filter
                        .and_then(|k| dev.sensor_readings.get(k))
                        .and_then(|s| parse_first_number(s))
                        .or(snap.ping_rtt_ms)
                        .or(snap.http_ttfb_ms)
                        .or(snap.jitter_ms);
                    val.map(|v| {
                        (
                            compare_numeric(v, &rule.operator, rule.threshold_value),
                            v,
                            format!("{v:.2} ms"),
                        )
                    })
                }
                "packet_loss_pct" => snap.packet_loss_pct.map(|v| {
                    (
                        compare_numeric(v, &rule.operator, rule.threshold_value),
                        v,
                        format!("{v:.1}%"),
                    )
                }),
                "cpu_pct" => snap.cpu_pct.map(|v| {
                    (
                        compare_numeric(v, &rule.operator, rule.threshold_value),
                        v,
                        format!("{v:.1}%"),
                    )
                }),
                "disk_used_pct" => snap.disk_used_pct.map(|v| {
                    (
                        compare_numeric(v, &rule.operator, rule.threshold_value),
                        v,
                        format!("{v:.1}% used"),
                    )
                }),
                "ssl_days_remaining" => snap.ssl_days_left.map(|v| {
                    (
                        compare_numeric(v, &rule.operator, rule.threshold_value),
                        v,
                        format!("{v:.0} days"),
                    )
                }),
                "traffic_rate_mbps" => snap.bandwidth_mbps.map(|v| {
                    (
                        compare_numeric(v, &rule.operator, rule.threshold_value),
                        v,
                        format!("{v:.2} Mbps"),
                    )
                }),
                "transferred_volume_mb" => {
                    let since = (now_utc - ChronoDuration::minutes(rule.window_minutes.max(1) as i64))
                        .to_rfc3339();
                    let until = (now_utc + ChronoDuration::milliseconds(1)).to_rfc3339();
                    db.sum_traffic_volume_mb_at(dev_id, &since, &until)
                        .ok()
                        .and_then(|(mb, _, cnt)| {
                            (cnt > 0).then(|| {
                                (
                                    compare_numeric(mb, &rule.operator, rule.threshold_value),
                                    (mb * 100.0).round() / 100.0,
                                    format!("{mb:.2} MB / {}m", rule.window_minutes.max(1)),
                                )
                            })
                        })
                }
                _ => {
                    // Numeric extraction from explicit custom/prtg sensor reading string
                    sensor_filter
                        .and_then(|k| dev.sensor_readings.get(k))
                        .and_then(|s| parse_first_number(s))
                        .map(|v| {
                            (
                                compare_numeric(v, &rule.operator, rule.threshold_value),
                                v,
                                format!("{v:.2}"),
                            )
                        })
                }
            };

            let Some((breached, numeric_val, disp_val)) = eval else {
                continue;
            };

            let target_key = format!(
                "{}:{}",
                dev_id,
                sensor_filter.unwrap_or("device")
            );
            let mut st = existing_states
                .get(&(rule.id.clone(), target_key.clone()))
                .cloned()
                .unwrap_or_else(|| AlertRuleState {
                    rule_id: rule.id.clone(),
                    target_key: target_key.clone(),
                    device_id: dev_id.clone(),
                    device_name: dev.name.clone(),
                    ..Default::default()
                });
            st.device_name = dev.name.clone();
            st.last_value = numeric_val;
            st.last_message = disp_val.clone();

            if breached {
                if st.first_breach_at.is_none() {
                    st.first_breach_at = Some(now_iso.clone());
                }
                st.breach_count = st.breach_count.saturating_add(1);
                let elapsed_secs = st
                    .first_breach_at
                    .as_deref()
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| (now_utc - dt.with_timezone(&Utc)).num_seconds().max(0) as u32)
                    .unwrap_or(0);

                if st.breach_count >= rule.consecutive_breaches.max(1)
                    && elapsed_secs >= rule.sustained_seconds
                {
                    let cooldown_ok = if !st.active_alert {
                        true
                    } else if rule.cooldown_minutes == 0 {
                        false
                    } else {
                        st.last_triggered_at
                            .as_deref()
                            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                            .map(|dt| {
                                (now_utc - dt.with_timezone(&Utc)).num_minutes()
                                    >= rule.cooldown_minutes as i64
                            })
                            .unwrap_or(true)
                    };
                    if cooldown_ok {
                        st.active_alert = true;
                        st.last_triggered_at = Some(now_iso.clone());
                        transitions.push(AlertTransition {
                            rule: rule.clone(),
                            device_id: dev_id.clone(),
                            device_name: dev.name.clone(),
                            device_ip: dev.ip.clone(),
                            target_key: target_key.clone(),
                            measured_value: disp_val,
                            recovered: false,
                        });
                    }
                }
            } else {
                if st.active_alert {
                    transitions.push(AlertTransition {
                        rule: rule.clone(),
                        device_id: dev_id.clone(),
                        device_name: dev.name.clone(),
                        device_ip: dev.ip.clone(),
                        target_key: target_key.clone(),
                        measured_value: disp_val,
                        recovered: true,
                    });
                }
                st.first_breach_at = None;
                st.breach_count = 0;
                st.active_alert = false;
            }

            let _ = db.upsert_alert_rule_state(&st);
        }
    }

    transitions
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Device, SensorType};

    #[test]
    fn sustained_breaches_and_transferred_volume_rules_trigger_and_recover() {
        let db = Database::new(":memory:").unwrap();
        let dev = Device {
            id: Some("dev-1".into()),
            name: "WAN-Edge".into(),
            ip: "10.0.0.1".into(),
            category: "Network".into(),
            sensors: vec![SensorType::Ping, SensorType::Bandwidth],
            prtg_sensors: vec![],
            sensor_settings: HashMap::new(),
            sensor_readings: HashMap::from([("core:Bandwidth".into(), "120.50 Mbps".into())]),
            paused: false,
            http_path: None,
            port: None,
            snmp_community: None,
            snmp_version: None,
            snmp_username: None,
            snmp_security_level: None,
            snmp_auth_protocol: None,
            snmp_auth_password: None,
            snmp_priv_protocol: None,
            snmp_priv_password: None,
            credential_username: None,
            credential_password: None,
            cloud_region: None,
            insecure_tls: false,
            probe_id: None,
            parent_device: None,
            ping_status: Some("Up".into()),
            port_status: None,
            health_status: Some("Up".into()),
            http_status: None,
            bandwidth_usage: Some(120.5),
            ssl_status: None,
            dns_status: None,
            db_status: None,
            ssh_status: None,
            smtp_status: None,
            ntp_status: None,
            ftp_status: None,
            jitter_status: None,
            http_latency: None,
            packet_loss: None,
            cpu_load: None,
            disk_space: None,
            ws_status: None,
            sensor_instances: Vec::new(),
        };

        // 1. Sustained latency rule requiring 2 consecutive breaches and >= 10s sustained
        let _r1 = db
            .save_alert_rule(&AlertRule {
                name: "High Latency WAN".into(),
                enabled: true,
                device_id: Some("dev-1".into()),
                sensor_key: Some("core:Ping".into()),
                metric: "latency_ms".into(),
                operator: "gt".into(),
                threshold_value: 80.0,
                sustained_seconds: 10,
                consecutive_breaches: 2,
                cooldown_minutes: 0,
                severity: "critical".into(),
                ..Default::default()
            })
            .unwrap();

        // 2. Transferred volume rule (> 50 MB in last 60m)
        let _r2 = db
            .save_alert_rule(&AlertRule {
                name: "Data Cap Exceeded".into(),
                enabled: true,
                device_id: Some("dev-1".into()),
                metric: "transferred_volume_mb".into(),
                operator: "gt".into(),
                threshold_value: 50.0,
                window_minutes: 60,
                sustained_seconds: 0,
                consecutive_breaches: 1,
                severity: "warning".into(),
                ..Default::default()
            })
            .unwrap();

        let t0 = Utc::now();
        db.record_traffic_volume("dev-1", "WAN-Edge", "core:Bandwidth", 120.5, 60 * 1_048_576, &t0.to_rfc3339())
            .unwrap();

        let mut rtts = HashMap::from([("dev-1".into(), 95.0)]);
        // Tick 1 (t0): volume fires immediately (60 MB > 50 MB), latency does NOT yet fire (needs 2 breaches + 10s)
        let ev1 = evaluate_alert_rules(&db, &[dev.clone()], &rtts, false, t0);
        assert_eq!(ev1.len(), 1);
        assert_eq!(ev1[0].rule.name, "Data Cap Exceeded");
        assert!(!ev1[0].recovered);

        // Tick 2 (t0 + 4s): still < 10s sustained for latency
        let ev2 = evaluate_alert_rules(&db, &[dev.clone()], &rtts, false, t0 + ChronoDuration::seconds(4));
        assert!(ev2.is_empty());

        // Tick 3 (t0 + 12s): >= 10s sustained & >= 2 breaches -> High Latency fires!
        let ev3 = evaluate_alert_rules(&db, &[dev.clone()], &rtts, false, t0 + ChronoDuration::seconds(12));
        assert_eq!(ev3.len(), 1);
        assert_eq!(ev3[0].rule.name, "High Latency WAN");
        assert!(!ev3[0].recovered);

        // Tick 4 (t0 + 20s): RTT recovers to 20ms -> Recovery transition fires!
        rtts.insert("dev-1".into(), 20.0);
        let ev4 = evaluate_alert_rules(&db, &[dev], &rtts, false, t0 + ChronoDuration::seconds(20));
        assert_eq!(ev4.len(), 1);
        assert!(ev4[0].recovered);
    }
}
