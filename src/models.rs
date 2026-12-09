// src/models.rs
use serde::{Deserialize, Serialize, Serializer};
use std::collections::HashMap;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum SensorType {
    Ping,
    Http,
    Https,
    Bandwidth,
    Port,
    Snmp,
    SslCert,
    Dns,
    Database,
    Ssh,
    Smtp,
    Ntp,
    Ftp,
    Jitter,
    HttpLatency,
    PacketLoss,
    CpuLoad,
    DiskSpace,
    WebSocket,
}

// The attachment key includes its kind so a catalog sensor cannot overwrite a core sensor.
impl SensorType {
    pub fn attachment_key(self) -> String {
        format!("core:{self:?}")
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SensorSettings {
    pub label: Option<String>,
    pub target: Option<String>,
    pub port: Option<u16>,
    pub param: Option<String>,
    pub community: Option<String>,
    pub paused: bool,
}

fn serialize_sensor_settings<S: Serializer>(
    settings: &HashMap<String, SensorSettings>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let settings = settings
        .iter()
        .map(|(key, value)| {
            let mut public = value.clone();
            public.community = None;
            (key, public)
        })
        .collect::<HashMap<_, _>>();
    settings.serialize(serializer)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub id: Option<String>,
    pub name: String,
    pub ip: String,
    pub category: String,
    pub sensors: Vec<SensorType>,
    #[serde(default)]
    pub prtg_sensors: Vec<String>,
    #[serde(default, serialize_with = "serialize_sensor_settings")]
    pub sensor_settings: HashMap<String, SensorSettings>,
    #[serde(default)]
    pub sensor_readings: HashMap<String, String>,
    #[serde(default)]
    pub paused: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing)]
    pub snmp_community: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ping_status: Option<String>,
    pub port_status: Option<String>,
    pub health_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bandwidth_usage: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssl_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub db_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smtp_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ntp_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ftp_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jitter_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_latency: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packet_loss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_load: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_space: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ws_status: Option<String>,
}

impl Device {
    pub fn has_sensor(&self, key: &str) -> bool {
        self.sensors
            .iter()
            .any(|sensor| sensor.attachment_key() == key)
            || key
                .strip_prefix("prtg:")
                .is_some_and(|key| self.prtg_sensors.iter().any(|sensor| sensor == key))
    }

    pub fn sensor_enabled(&self, sensor: SensorType) -> bool {
        self.sensors.contains(&sensor)
            && !self
                .sensor_settings
                .get(&sensor.attachment_key())
                .is_some_and(|settings| settings.paused)
    }

    pub fn sensor_target<'a>(&'a self, sensor: SensorType, default: &'a str) -> &'a str {
        self.sensor_settings
            .get(&sensor.attachment_key())
            .and_then(|settings| settings.target.as_deref())
            .unwrap_or(default)
    }

    pub fn sensor_port(&self, sensor: SensorType) -> Option<u16> {
        self.sensor_settings
            .get(&sensor.attachment_key())
            .and_then(|settings| settings.port)
            .or(self.port)
    }

    pub fn same_monitor_config(&self, other: &Self) -> bool {
        self.name == other.name
            && self.ip == other.ip
            && self.sensors == other.sensors
            && self.sensor_settings == other.sensor_settings
            && self.http_path == other.http_path
            && self.port == other.port
            && self.snmp_community == other.snmp_community
            && self.parent_device == other.parent_device
            && self.paused == other.paused
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum UserRole {
    Owner,
    Admin,
    Operator,
    Viewer,
}

impl UserRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            UserRole::Owner => "Owner",
            UserRole::Admin => "Admin",
            UserRole::Operator => "Operator",
            UserRole::Viewer => "Viewer",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "owner" => UserRole::Owner,
            "admin" => UserRole::Admin,
            "operator" => UserRole::Operator,
            _ => UserRole::Viewer,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct UserPermissions {
    pub manage_devices: bool,
    pub view_logs: bool,
    pub manage_settings: bool,
    pub manage_users: bool,
}

impl Default for UserPermissions {
    fn default() -> Self {
        Self {
            manage_devices: true,
            view_logs: true,
            manage_settings: true,
            manage_users: true,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct User {
    pub id: String,
    pub org_id: String,
    pub username: String,
    pub email: String,
    #[serde(skip_serializing)]
    #[allow(dead_code)]
    pub password_hash: String,
    pub role: UserRole,
    pub permissions: UserPermissions,
    pub created_at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SiteSettings {
    pub graph_style: String,
    pub density: String,
    pub refresh_rate: u32,
    pub time_format: String,
    pub site_name: String,
    pub alert_emails_enabled: bool,
    #[serde(default)]
    pub webhook_url: Option<String>,
    #[serde(default)]
    pub escalation_minutes: u32,
}

impl Default for SiteSettings {
    fn default() -> Self {
        Self {
            graph_style: "Bar".to_string(),
            density: "Comfortable".to_string(),
            refresh_rate: 5000,
            time_format: "24h".to_string(),
            site_name: "RustPing Console".to_string(),
            alert_emails_enabled: true,
            webhook_url: None,
            escalation_minutes: 0,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DeviceTemplate {
    pub id: String,
    pub name: String,
    pub category: String,
    pub sensors: Vec<SensorType>,
    #[serde(default)]
    pub prtg_sensors: Vec<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub http_path: Option<String>,
    #[serde(default)]
    pub match_ports: Vec<u16>,
    pub created_at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct IncidentTicket {
    pub id: String,
    pub device_name: String,
    pub device_ip: String,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub status: String,
    pub assignee: Option<String>,
    pub notes: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RemoteProbe {
    pub id: String,
    pub name: String,
    pub location: String,
    pub status: String,
    pub latency_ms: u64,
    pub queue_depth: u64,
    pub last_seen_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DeviceGroup {
    pub id: String,
    pub name: String,
    pub description: String,
    pub parent_group: Option<String>,
    pub created_at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Organization {
    pub id: String,
    pub name: String,
    pub created_at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Workspace {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub slug: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct StatusPage {
    pub id: String,
    pub workspace_id: String,
    pub slug: String,
    pub title: String,
    pub description: String,
    pub is_public: bool,
    pub device_ids: Vec<String>,
    pub custom_domain: Option<String>,
    pub created_at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MaintenanceWindow {
    pub id: String,
    pub workspace_id: String,
    pub title: String,
    pub start_time: String,
    pub end_time: String,
    pub suppress_alerts: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AuditLog {
    pub id: String,
    pub org_id: String,
    pub user_email: String,
    pub action: String,
    pub details: String,
    pub timestamp: String,
}
