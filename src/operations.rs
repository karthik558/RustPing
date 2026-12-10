use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

use crate::models::ProbeDeviceResult;

const CONFIRM_CHECKS: u8 = 2;
const DEVICE_CHECK: &str = "device";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IncidentCheck {
    pub key: String,
    pub reading: String,
    pub status: String,
    pub last_checked_utc: String,
    pub last_success_utc: Option<String>,
    pub failed_since_utc: Option<String>,
    pub confirmed: bool,
    #[serde(default)]
    pub confirmed_status: String,
    failures: u8,
    successes: u8,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct IncidentTracking {
    pub active_id: Option<String>,
    #[serde(default)]
    healthy_checks: u8,
    pub last_success_utc: Option<String>,
    checks: BTreeMap<String, IncidentCheck>,
}

#[derive(Debug, Serialize)]
pub struct MonitoringIncident {
    pub id: String,
    pub device_id: String,
    pub device_name: String,
    pub device_ip: String,
    pub severity: String,
    pub opened_at_utc: String,
    pub resolved_at_utc: Option<String>,
    pub last_success_utc: Option<String>,
    pub affected_checks: Vec<IncidentCheck>,
    pub notification_status: String,
}

#[derive(Debug, Serialize)]
pub struct ChannelDelivery {
    pub channel: String,
    pub status: String,
    pub detail: String,
    pub attempted_at_utc: String,
}

#[derive(Debug, Serialize)]
pub struct DeliveryHistory {
    pub id: String,
    pub device_id: String,
    pub title: String,
    pub status: String,
    pub attempts: u32,
    pub created_at_utc: String,
    pub sent_at_utc: Option<String>,
    pub channels: Vec<ChannelDelivery>,
}

fn observed_status(reading: &str) -> Option<&'static str> {
    match crate::alerts::classify_reading_status(reading) {
        "Up" => Some("Up"),
        "Down" | "Unreachable" => Some("Down"),
        "Warning" | "Blocked" => Some("Warning"),
        _ => None,
    }
}

impl IncidentTracking {
    pub fn observe(&mut self, result: &ProbeDeviceResult, attached: &HashSet<String>, at: &str) {
        self.checks
            .retain(|key, _| key == DEVICE_CHECK || attached.contains(key));
        if result.health_status == "Up" {
            self.last_success_utc = Some(at.into());
            self.healthy_checks = self.healthy_checks.saturating_add(1);
        } else {
            self.healthy_checks = 0;
        }
        let mut readings = BTreeMap::new();
        if matches!(result.health_status.as_str(), "Up" | "Down" | "Warning") {
            for (key, reading) in &result.sensor_readings {
                if attached.contains(key) && observed_status(reading).is_some() {
                    readings.insert(key.as_str(), reading.as_str());
                }
            }
            for channel in &result.channel_readings {
                if attached.contains(&channel.attachment_id)
                    && observed_status(&channel.status).is_some()
                {
                    readings
                        .entry(channel.attachment_id.as_str())
                        .or_insert(channel.status.as_str());
                }
            }
            let device_status = match result.health_status.as_str() {
                "Down"
                    if readings
                        .values()
                        .any(|reading| observed_status(reading) == Some("Down")) =>
                {
                    "Up"
                }
                "Warning"
                    if readings
                        .values()
                        .any(|reading| observed_status(reading) == Some("Warning")) =>
                {
                    "Up"
                }
                health => health,
            };
            readings.insert(DEVICE_CHECK, device_status);
        }

        for check in self.checks.values_mut() {
            if !readings.contains_key(check.key.as_str()) {
                check.failures = 0;
                check.successes = 0;
                if !check.confirmed {
                    check.failed_since_utc = None;
                }
            }
        }
        for (key, reading) in readings {
            let Some(status) = observed_status(reading) else {
                continue;
            };
            let check = self
                .checks
                .entry(key.into())
                .or_insert_with(|| IncidentCheck {
                    key: key.into(),
                    ..Default::default()
                });
            check.status = status.into();
            check.reading = reading.chars().take(300).collect();
            check.last_checked_utc = at.into();
            if status == "Up" {
                check.last_success_utc = Some(at.into());
                check.failures = 0;
                check.successes = check.successes.saturating_add(1);
                if !check.confirmed || check.successes >= CONFIRM_CHECKS {
                    check.confirmed = false;
                    check.confirmed_status.clear();
                    check.failed_since_utc = None;
                }
            } else {
                check.successes = 0;
                check.failures = check.failures.saturating_add(1);
                check.failed_since_utc.get_or_insert_with(|| at.into());
                if check.failures >= CONFIRM_CHECKS {
                    check.confirmed = true;
                    check.confirmed_status = status.into();
                }
            }
        }
    }

    pub fn healthy_confirmed(&self) -> bool {
        self.healthy_checks >= CONFIRM_CHECKS
    }

    pub fn affected(&self) -> Vec<IncidentCheck> {
        self.checks
            .values()
            .filter(|check| check.confirmed)
            .cloned()
            .collect()
    }
}
