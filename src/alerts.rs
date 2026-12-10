// src/alerts.rs
//! Advanced alert rule evaluation engine: per-sensor thresholds, sustained
//! duration/consecutive-breach gating, traffic rate (Mbps), and rolling
//! transferred-volume (MB) triggers.

use crate::db::Database;
use crate::models::{AlertRule, AlertRuleState, ChannelReadingReport, Device as ModelDevice};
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

pub fn covered_by_device_incident(rule: &AlertRule) -> bool {
    match rule.metric.as_str() {
        "device_down" => compare_numeric(1.0, &rule.operator, rule.threshold_value)
            && !compare_numeric(0.0, &rule.operator, rule.threshold_value),
        "sensor_status" if !rule.operator.eq_ignore_ascii_case("ne") => {
            let expected = rule.threshold_text.as_deref().unwrap_or("Down").trim();
            ["Down", "Warning", "Warning or Down", "Blocked"]
                .iter().any(|status| expected.eq_ignore_ascii_case(status))
        }
        _ => false,
    }
}

pub fn classify_reading_status(reading: &str) -> &'static str {
    let trimmed = reading.trim();
    if trimmed.is_empty() {
        return "Unknown";
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper == "PAUSED (DEPENDENCY)" || upper.starts_with("PAUSED (DEPENDENCY") {
        return "Paused (Dependency)";
    }
    if upper == "PAUSED" || upper.starts_with("PAUSED ") || upper.starts_with("PAUSED·") {
        return "Paused";
    }
    if upper == "CHECKING" || upper.starts_with("CHECKING ") || upper.starts_with("PENDING") {
        return "Checking";
    }
    if upper.starts_with("BLOCKED") {
        return "Blocked";
    }
    if upper == "UNKNOWN"
        || upper == "N/A"
        || upper == "NO DATA"
        || upper == "MISSING"
        || upper.starts_with("NO SAMPLES")
        || upper.starts_with("INSUFFICIENT")
    {
        return "Unknown";
    }
    if upper.starts_with("DOWN")
        || upper.starts_with("FAIL")
        || upper.starts_with("TIMEOUT")
        || upper.starts_with("OFFLINE")
        || upper.starts_with("EXPIRED")
        || upper.starts_with("UNREACHABLE")
        || trimmed
            .strip_suffix("% packet loss")
            .and_then(|v| v.parse::<f64>().ok())
            == Some(100.0)
    {
        return "Down";
    }
    if upper.starts_with("WARN")
        || upper.starts_with("EXPIRING")
        || upper.starts_with("STALE")
        || upper.contains("UNAVAILABLE")
        || upper.starts_with("AGENT")
    {
        return "Warning";
    }
    // Positive observed health states (explicit tokens or finite numeric measurements like "12.4 ms" / "80% free")
    if upper == "UP"
        || upper == "OK"
        || upper.starts_with("UP ")
        || upper.starts_with("OK ")
        || upper.starts_with("OPEN")
        || upper.starts_with("VALID")
        || upper.starts_with("RESOLVED")
        || upper.starts_with("SYNCED")
        || upper.starts_with("REACHABLE")
        || upper.starts_with("CONNECTED")
        || upper.starts_with("HEALTHY")
        || upper.starts_with("NORMAL")
        || upper.starts_with("ACTIVE")
        || upper.starts_with("HTTP ")
        || upper.starts_with("HTTPS ")
        || upper.starts_with("SNMP")
        || upper.starts_with("FILE ")
        || upper.starts_with("FOLDER ")
        || upper.starts_with("CPU ")
        || trimmed.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        "Up"
    } else {
        "Unknown"
    }
}

fn is_eligible_for_healthy_recovery(state: &str) -> bool {
    matches!(state, "Up")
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
    let empty_channels: HashMap<String, Vec<ChannelReadingReport>> = HashMap::new();
    evaluate_alert_rules_with_channels(db, devices, rtt_by_device_id, &empty_channels, suppressed, now_utc)
}

#[derive(Default)]
pub struct StartupAlerts(std::sync::Mutex<StartupAlertState>);

#[derive(Default)]
struct StartupAlertState {
    until: Option<std::time::Instant>,
    held: std::collections::HashSet<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StartupDisposition {
    Normal,
    Hold,
    Recovered,
}

impl StartupAlerts {
    pub fn begin(&self, duration: std::time::Duration) {
        let mut state = self.0.lock().unwrap();
        state.until = Some(std::time::Instant::now() + duration);
        state.held.clear();
    }

    pub fn remaining_seconds(&self) -> u64 {
        self.0.lock().unwrap().until.map_or(0, |until| {
            let remaining = until.saturating_duration_since(std::time::Instant::now());
            remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0)
        })
    }

    pub fn observe(&self, key: &str, breached: bool, healthy: bool) -> StartupDisposition {
        let mut state = self.0.lock().unwrap();
        let warming = state.until.is_some_and(|until| until > std::time::Instant::now());
        if warming {
            if breached {
                state.held.insert(key.to_owned());
            }
            StartupDisposition::Hold
        } else if state.held.contains(key) {
            if healthy {
                StartupDisposition::Recovered
            } else {
                StartupDisposition::Hold
            }
        } else {
            StartupDisposition::Normal
        }
    }

    pub fn complete(&self, key: &str) {
        self.0.lock().unwrap().held.remove(key);
    }

    #[cfg(test)]
    pub fn end_grace(&self) {
        self.0.lock().unwrap().until = Some(std::time::Instant::now());
    }

    pub fn is_held(&self, key: &str) -> bool {
        self.0.lock().unwrap().held.contains(key)
    }
}

pub fn evaluate_alert_rules_with_channels(
    db: &Database,
    devices: &[ModelDevice],
    rtt_by_device_id: &HashMap<String, f64>,
    channels_by_device_id: &HashMap<String, Vec<ChannelReadingReport>>,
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

    let windows = db.get_maintenance_windows().unwrap_or_default();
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
            if windows
                .iter()
                .any(|w| crate::sla::maintenance_window_active_at(w, Some(dev), now_utc))
            {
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
                    && !dev.in_group(cat)
                {
                    continue;
                }
            }

            let rtt = rtt_by_device_id.get(dev_id).copied();
            let snap = extract_snapshot(dev, rtt);
            let typed_chans = channels_by_device_id.get(dev_id).map(Vec::as_slice).unwrap_or(&[]);
            let sensor_filter = rule
                .sensor_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "any");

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

            // Helper: look up typed channel numeric measurement for a specific sensor attachment/channel key.
            let typed_val_for = |skey: &str| -> Option<f64> {
                typed_chans
                    .iter()
                    .find(|c| {
                        (c.attachment_id == skey || c.channel_id == skey || c.channel_name == skey)
                            && c.quality != "missing"
                            && c.status != "Unknown"
                    })
                    .and_then(|c| c.numeric_value.filter(|v| v.is_finite()))
            };

            enum EvalOutcome {
                Evaluated {
                    breached: bool,
                    recovered_eligible: bool,
                    numeric_val: f64,
                    disp_val: String,
                },
                MissingData(&'static str),
            }

            let outcome = match rule.metric.as_str() {
                "device_down" => match dev.health_status.as_deref().map(classify_reading_status) {
                    Some(status @ ("Down" | "Up" | "Warning")) => {
                        let value = if status == "Down" { 1.0 } else { 0.0 };
                        EvalOutcome::Evaluated {
                            breached: compare_numeric(value, &rule.operator, rule.threshold_value),
                            recovered_eligible: status == "Up",
                            numeric_val: value,
                            disp_val: status.into(),
                        }
                    }
                    _ => EvalOutcome::MissingData("Device status is unavailable"),
                },
                "sensor_status" => {
                    let expected = rule
                        .threshold_text
                        .as_deref()
                        .unwrap_or("Down")
                        .trim();
                    let status_opt: Option<&str> = if let Some(skey) = sensor_filter {
                        typed_chans
                            .iter()
                            .find(|c| c.attachment_id == skey || c.channel_id == skey)
                            .map(|c| classify_reading_status(&c.status))
                            .or_else(|| dev.sensor_readings.get(skey).map(|r| classify_reading_status(r)))
                            .or_else(|| match skey {
                                "core:Ping" => dev.ping_status.as_deref().map(classify_reading_status),
                                "core:Port" => dev.port_status.as_deref().map(classify_reading_status),
                                "core:Http" | "core:Https" => dev.http_status.as_deref().map(classify_reading_status),
                                "core:SslCert" => dev.ssl_status.as_deref().map(classify_reading_status),
                                "core:Dns" => dev.dns_status.as_deref().map(classify_reading_status),
                                "core:Database" => dev.db_status.as_deref().map(classify_reading_status),
                                "core:Ssh" => dev.ssh_status.as_deref().map(classify_reading_status),
                                "core:CpuLoad" => dev.cpu_load.as_deref().map(classify_reading_status),
                                "core:DiskSpace" => dev.disk_space.as_deref().map(classify_reading_status),
                                "core:WebSocket" => dev.ws_status.as_deref().map(classify_reading_status),
                                _ => None,
                            })
                    } else {
                        dev.health_status.as_deref().map(classify_reading_status)
                    };
                    match status_opt {
                        None => EvalOutcome::MissingData("Missing status"),
                        Some(actual) => {
                            let explicitly_targeted = if expected.eq_ignore_ascii_case("Warning or Down") {
                                matches!(actual, "Warning" | "Down")
                            } else {
                                actual.eq_ignore_ascii_case(expected)
                            };
                            let matched = if rule.operator.eq_ignore_ascii_case("ne") {
                                !explicitly_targeted
                            } else {
                                explicitly_targeted
                            };
                            let eligible = is_eligible_for_healthy_recovery(actual)
                                || (rule.operator.eq_ignore_ascii_case("ne") && !matches!(actual, "Unknown" | "Checking" | "Paused" | "Paused (Dependency)" | "Blocked"));
                            if matches!(actual, "Unknown" | "Checking" | "Paused" | "Paused (Dependency)" | "Blocked") && !explicitly_targeted {
                                EvalOutcome::MissingData("Ineligible non-terminal state")
                            } else {
                                EvalOutcome::Evaluated {
                                    breached: matched,
                                    recovered_eligible: eligible,
                                    numeric_val: if actual == "Up" { 1.0 } else { 0.0 },
                                    disp_val: actual.to_string(),
                                }
                            }
                        }
                    }
                }
                "latency_ms" => {
                    let val = if let Some(skey) = sensor_filter {
                        typed_val_for(skey).or_else(|| match skey {
                            "core:Ping" => snap.ping_rtt_ms,
                            "core:HttpLatency" => snap.http_ttfb_ms.or_else(|| dev.sensor_readings.get(skey).and_then(|s| parse_first_number(s))),
                            "core:Jitter" => snap.jitter_ms.or_else(|| dev.sensor_readings.get(skey).and_then(|s| parse_first_number(s))),
                            "core:Http" | "core:Https" => snap.http_ttfb_ms.or_else(|| dev.sensor_readings.get(skey).and_then(|s| parse_first_number(s))),
                            other => dev.sensor_readings.get(other).and_then(|s| parse_first_number(s)),
                        })
                    } else {
                        snap.ping_rtt_ms.or(snap.http_ttfb_ms).or(snap.jitter_ms)
                    };
                    match val {
                        Some(v) => EvalOutcome::Evaluated {
                            breached: compare_numeric(v, &rule.operator, rule.threshold_value),
                            recovered_eligible: true,
                            numeric_val: v,
                            disp_val: format!("{v:.2} ms"),
                        },
                        None => EvalOutcome::MissingData("Missing latency data"),
                    }
                }
                "packet_loss_pct" => match sensor_filter.and_then(typed_val_for).or(snap.packet_loss_pct) {
                    Some(v) => EvalOutcome::Evaluated {
                        breached: compare_numeric(v, &rule.operator, rule.threshold_value),
                        recovered_eligible: true,
                        numeric_val: v,
                        disp_val: format!("{v:.1}%"),
                    },
                    None => EvalOutcome::MissingData("Missing packet loss data"),
                },
                "cpu_pct" => match sensor_filter.and_then(typed_val_for).or(snap.cpu_pct) {
                    Some(v) => EvalOutcome::Evaluated {
                        breached: compare_numeric(v, &rule.operator, rule.threshold_value),
                        recovered_eligible: true,
                        numeric_val: v,
                        disp_val: format!("{v:.1}%"),
                    },
                    None => EvalOutcome::MissingData("Missing CPU data"),
                },
                "disk_used_pct" => match snap.disk_used_pct {
                    Some(v) => EvalOutcome::Evaluated {
                        breached: compare_numeric(v, &rule.operator, rule.threshold_value),
                        recovered_eligible: true,
                        numeric_val: v,
                        disp_val: format!("{v:.1}% used"),
                    },
                    None => EvalOutcome::MissingData("Missing disk usage data"),
                },
                "ssl_days_remaining" => match snap.ssl_days_left {
                    Some(v) => EvalOutcome::Evaluated {
                        breached: compare_numeric(v, &rule.operator, rule.threshold_value),
                        recovered_eligible: true,
                        numeric_val: v,
                        disp_val: format!("{v:.0} days"),
                    },
                    None => EvalOutcome::MissingData("Missing SSL days data"),
                },
                "traffic_rate_mbps" => match sensor_filter.and_then(typed_val_for).or(snap.bandwidth_mbps) {
                    Some(v) => EvalOutcome::Evaluated {
                        breached: compare_numeric(v, &rule.operator, rule.threshold_value),
                        recovered_eligible: true,
                        numeric_val: v,
                        disp_val: format!("{v:.2} Mbps"),
                    },
                    None => EvalOutcome::MissingData("Missing bandwidth rate"),
                },
                "transferred_volume_mb" => {
                    let since = (now_utc - ChronoDuration::minutes(rule.window_minutes.max(1) as i64))
                        .to_rfc3339();
                    let until = (now_utc + ChronoDuration::milliseconds(1)).to_rfc3339();
                    match db
                        .sum_traffic_volume_mb_at(dev_id, &since, &until)
                        .ok()
                        .and_then(|(mb, _, cnt)| {
                            (cnt > 0).then(|| EvalOutcome::Evaluated {
                                breached: compare_numeric(mb, &rule.operator, rule.threshold_value),
                                recovered_eligible: true,
                                numeric_val: (mb * 100.0).round() / 100.0,
                                disp_val: format!("{mb:.2} MB / {}m", rule.window_minutes.max(1)),
                            })
                        }) {
                        Some(ev) => ev,
                        None => EvalOutcome::MissingData("Missing transferred volume samples"),
                    }
                }
                _ => {
                    let v_opt = sensor_filter.and_then(|k| {
                        typed_val_for(k)
                            .or_else(|| dev.sensor_readings.get(k).and_then(|s| parse_first_number(s)))
                    });
                    match v_opt {
                        Some(v) => EvalOutcome::Evaluated {
                            breached: compare_numeric(v, &rule.operator, rule.threshold_value),
                            recovered_eligible: true,
                            numeric_val: v,
                            disp_val: format!("{v:.2}"),
                        },
                        None => EvalOutcome::MissingData("Missing sensor numeric data"),
                    }
                }
            };

            let (breached, recovered_eligible, numeric_val, disp_val) = match outcome {
                EvalOutcome::MissingData(reason) => {
                    // Retain current active_alert/incident disposition on missing or ineligible states; NEVER false-recover!
                    st.last_message = reason.to_string();
                    let _ = db.upsert_alert_rule_state(&st);
                    continue;
                }
                EvalOutcome::Evaluated {
                    breached,
                    recovered_eligible,
                    numeric_val,
                    disp_val,
                } => (breached, recovered_eligible, numeric_val, disp_val),
            };
            let startup_key = format!("rule:{}:{target_key}:", rule.id);
            let startup_healthy = !breached && recovered_eligible
                && matches!(dev.health_status.as_deref(), Some("Up" | "Warning" | "Down"));
            let startup = db.startup_alerts.observe(&startup_key, breached, startup_healthy);
            if startup == StartupDisposition::Hold {
                if db.startup_alerts.is_held(&startup_key) {
                    let _ = db.supersede_rule_startup_failures(&startup_key);
                }
                continue;
            }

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
            } else if recovered_eligible {
                if st.active_alert || startup == StartupDisposition::Recovered {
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

            if db.upsert_alert_rule_state(&st).is_ok() && startup == StartupDisposition::Recovered {
                db.startup_alerts.complete(&startup_key);
            }
        }
    }

    transitions
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Device, SensorType};

    #[test]
    fn reboot_holds_a_sensor_breach_until_a_fresh_recovery() {
        let db = Database::new(":memory:").unwrap();
        let mut dev = Device {
            id: Some("reboot-host".into()),
            name: "Reboot host".into(),
            health_status: Some("Up".into()),
            ..Default::default()
        };
        db.save_alert_rule(&AlertRule {
            name: "CPU health".into(),
            enabled: true,
            sensor_key: Some("core:HostCpu".into()),
            metric: "sensor_status".into(),
            threshold_text: Some("Warning or Down".into()),
            consecutive_breaches: 1,
            ..Default::default()
        }).unwrap();
        db.startup_alerts.begin(std::time::Duration::from_secs(60));
        let now = Utc::now();
        for (tick, reading, recovery) in [
            (0, "Warning · high CPU", None),
            (1, "Up · CPU normal", None),
            (2, "Down · CPU check failed", None),
            (3, "Up · CPU normal", Some(true)),
            (4, "Warning · high CPU", Some(false)),
        ] {
            if tick == 2 {
                db.startup_alerts.end_grace();
            }
            dev.sensor_readings.insert("core:HostCpu".into(), reading.into());
            let events = evaluate_alert_rules(
                &db, std::slice::from_ref(&dev), &HashMap::new(), false,
                now + ChronoDuration::minutes(tick * 30),
            );
            assert_eq!(events.len(), usize::from(recovery.is_some()), "{reading}");
            assert_eq!(events.first().map(|event| event.recovered), recovery, "{reading}");
        }
    }

    #[test]
    fn sensor_attention_rule_fires_once_and_recovers_on_healthy_reading() {
        let db = Database::new(":memory:").unwrap();
        let key = "core:HostCpu@native_cpu";
        let mut dev = Device {
            id: Some("host-id".into()),
            name: "Host".into(),
            ip: "192.0.2.20".into(),
            health_status: Some("Up".into()),
            ..Default::default()
        };
        db.save_alert_rule(&AlertRule {
            name: "CPU alert".into(),
            enabled: true,
            device_id: dev.id.clone(),
            sensor_key: Some(key.into()),
            metric: "sensor_status".into(),
            operator: "eq".into(),
            threshold_text: Some("Warning or Down".into()),
            consecutive_breaches: 1,
            ..Default::default()
        }).unwrap();

        let start = Utc::now();
        for (tick, reading, expected) in [
            (0, "Warning · CPU utilization 92.0%", Some(false)),
            (1, "Down · Collection failed", None),
            (2, "Paused", None),
            (3, "Up · CPU utilization 50.0%", Some(true)),
            (4, "Down · Collection failed", Some(false)),
        ] {
            dev.sensor_readings.insert(key.into(), reading.into());
            let events = evaluate_alert_rules(
                &db, std::slice::from_ref(&dev), &HashMap::new(), false,
                start + ChronoDuration::minutes(tick * 30),
            );
            assert_eq!(events.len(), usize::from(expected.is_some()), "{reading}");
            assert_eq!(events.first().map(|event| event.recovered), expected, "{reading}");
        }
    }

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
            ..Default::default()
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

    #[test]
    fn checking_paused_unknown_and_missing_https_do_not_trigger_healthy_recovery() {
        assert_eq!(classify_reading_status("Checking"), "Checking");
        assert_eq!(classify_reading_status("Paused (Dependency)"), "Paused (Dependency)");
        assert_eq!(classify_reading_status("Unknown"), "Unknown");
        assert_eq!(classify_reading_status("Missing"), "Unknown");
        assert_eq!(classify_reading_status("WARN · 450 ms"), "Warning");
        assert_eq!(classify_reading_status("Up"), "Up");

        let db = Database::new(":memory:").unwrap();
        let mut dev = Device {
            id: Some("d-http".into()),
            name: "WebApp".into(),
            ip: "10.0.1.5".into(),
            category: "Servers".into(),
            sensors: vec![SensorType::Ping, SensorType::HttpLatency],
            health_status: Some("Up".into()),
            ping_status: Some("Up".into()),
            http_latency: Some("420 ms".into()),
            ..Default::default()
        };
        let _r_lat = db
            .save_alert_rule(&AlertRule {
                name: "HTTPS Latency".into(),
                enabled: true,
                device_id: Some("d-http".into()),
                sensor_key: Some("core:HttpLatency".into()),
                metric: "latency_ms".into(),
                operator: "gt".into(),
                threshold_value: 200.0,
                consecutive_breaches: 1,
                severity: "warning".into(),
                ..Default::default()
            })
            .unwrap();
        let _r_stat = db
            .save_alert_rule(&AlertRule {
                name: "Device Status".into(),
                enabled: true,
                device_id: Some("d-http".into()),
                metric: "sensor_status".into(),
                operator: "eq".into(),
                threshold_text: Some("Down".into()),
                consecutive_breaches: 1,
                severity: "critical".into(),
                ..Default::default()
            })
            .unwrap();

        let t0 = Utc::now();
        // Fast ping (4ms) is present, HTTPS latency breaches (420ms > 200ms) -> alert fires!
        let rtts = HashMap::from([("d-http".into(), 4.0)]);
        let ev1 = evaluate_alert_rules(&db, &[dev.clone()], &rtts, false, t0);
        assert_eq!(ev1.len(), 1);
        assert_eq!(ev1[0].rule.name, "HTTPS Latency");

        // Now HTTPS latency is missing, while ping RTT is STILL fast (4ms)!
        // Must NOT fall back to ping RTT or fire recovery!
        dev.http_latency = None;
        dev.health_status = Some("Down".into());
        let ev2 = evaluate_alert_rules(&db, &[dev.clone()], &rtts, false, t0 + ChronoDuration::seconds(5));
        assert_eq!(ev2.len(), 1);
        assert_eq!(ev2[0].rule.name, "Device Status");
        assert!(!ev2[0].recovered);

        // Parent dependency suppresses device -> Paused (Dependency) must NOT clear Down alert!
        dev.health_status = Some("Paused (Dependency)".into());
        let ev3 = evaluate_alert_rules(&db, &[dev.clone()], &rtts, false, t0 + ChronoDuration::seconds(10));
        assert!(ev3.is_empty());

        // True recovery when health returns Up and HTTPS latency is below threshold
        dev.health_status = Some("Up".into());
        dev.http_latency = Some("35 ms".into());
        let ev4 = evaluate_alert_rules(&db, &[dev], &rtts, false, t0 + ChronoDuration::seconds(15));
        assert_eq!(ev4.len(), 2);
        assert!(ev4.iter().all(|e| e.recovered));
    }
}
