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
pub struct SensorAttachment {
    pub id: String,
    pub kind: String,
    pub sensor_id: String,
    pub object_id: Option<String>,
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
    pub snmp_version: Option<String>,
    pub snmp_username: Option<String>,
    pub snmp_security_level: Option<String>,
    pub snmp_auth_protocol: Option<String>,
    pub snmp_auth_password: Option<String>,
    pub snmp_priv_protocol: Option<String>,
    pub snmp_priv_password: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub region: Option<String>,
    pub insecure_tls: bool,
}

impl ProbeDeviceConfig {
    pub fn effective_attachments(&self) -> Vec<SensorAttachment> {
        Device::effective_attachments_from(&self.sensors, &self.prtg_sensors, &self.sensor_instances)
    }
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
            public.snmp_auth_password = None;
            public.snmp_priv_password = None;
            public.password = None;
            (key, public)
        })
        .collect::<HashMap<_, _>>();
    settings.serialize(serializer)
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Device {
    pub id: Option<String>,
    pub name: String,
    pub ip: String,
    pub category: String,
    pub sensors: Vec<SensorType>,
    #[serde(default)]
    pub prtg_sensors: Vec<String>,
    #[serde(default)]
    pub sensor_instances: Vec<SensorAttachment>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snmp_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snmp_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snmp_security_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snmp_auth_protocol: Option<String>,
    #[serde(default, skip_serializing)]
    pub snmp_auth_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snmp_priv_protocol: Option<String>,
    #[serde(default, skip_serializing)]
    pub snmp_priv_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_username: Option<String>,
    #[serde(default, skip_serializing)]
    pub credential_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_region: Option<String>,
    #[serde(default)]
    pub insecure_tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_id: Option<String>,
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
        self.sensor_instances.iter().any(|att| att.id == key)
            || self
                .sensors
                .iter()
                .any(|sensor| sensor.attachment_key() == key)
            || key
                .strip_prefix("prtg:")
                .is_some_and(|key| self.prtg_sensors.iter().any(|sensor| sensor == key))
    }

    pub fn effective_attachments_from(
        sensors: &[SensorType],
        prtg_sensors: &[String],
        sensor_instances: &[SensorAttachment],
    ) -> Vec<SensorAttachment> {
        let mut out = sensor_instances.to_vec();
        let has_key = |k: &str, list: &[SensorAttachment]| list.iter().any(|a| a.id == k);
        for s in sensors {
            let k = s.attachment_key();
            let sname = format!("{s:?}");
            if !has_key(&k, &out)
                && !out
                    .iter()
                    .any(|a| a.kind == "core" && a.sensor_id == sname)
            {
                out.push(SensorAttachment {
                    id: k,
                    kind: "core".into(),
                    sensor_id: sname,
                    object_id: None,
                });
            }
        }
        for sid in prtg_sensors {
            let k = format!("prtg:{sid}");
            if !has_key(&k, &out)
                && !out
                    .iter()
                    .any(|a| a.kind == "prtg" && a.sensor_id == *sid)
            {
                out.push(SensorAttachment {
                    id: k,
                    kind: "prtg".into(),
                    sensor_id: sid.clone(),
                    object_id: None,
                });
            }
        }
        out
    }

    pub fn effective_attachments(&self) -> Vec<SensorAttachment> {
        Self::effective_attachments_from(&self.sensors, &self.prtg_sensors, &self.sensor_instances)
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
            && self.prtg_sensors == other.prtg_sensors
            && self.sensor_instances == other.sensor_instances
            && self.sensor_settings == other.sensor_settings
            && self.http_path == other.http_path
            && self.port == other.port
            && self.snmp_community == other.snmp_community
            && self.snmp_version == other.snmp_version
            && self.snmp_username == other.snmp_username
            && self.snmp_security_level == other.snmp_security_level
            && self.snmp_auth_protocol == other.snmp_auth_protocol
            && self.snmp_auth_password == other.snmp_auth_password
            && self.snmp_priv_protocol == other.snmp_priv_protocol
            && self.snmp_priv_password == other.snmp_priv_password
            && self.credential_username == other.credential_username
            && self.credential_password == other.credential_password
            && self.cloud_region == other.cloud_region
            && self.insecure_tls == other.insecure_tls
            && self.probe_id == other.probe_id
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
    #[serde(default)]
    pub device_id: Option<String>,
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

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct RemoteProbe {
    pub id: String,
    pub name: String,
    pub location: String,
    pub status: String,
    pub latency_ms: u64,
    pub queue_depth: u64,
    pub last_seen_utc: String,
    pub version: String,
    pub capabilities: Vec<String>,
    pub assigned_groups: Vec<String>,
    pub config_version: u64,
    #[serde(skip_serializing)]
    pub token_hash: Option<String>,
    pub token_configured: bool,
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

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct AlertRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub device_id: Option<String>,
    pub device_category: Option<String>,
    pub sensor_key: Option<String>,
    pub metric: String,
    pub operator: String,
    pub threshold_value: f64,
    pub threshold_text: Option<String>,
    pub window_minutes: u32,
    pub sustained_seconds: u32,
    pub consecutive_breaches: u32,
    pub cooldown_minutes: u32,
    pub severity: String,
    pub notify_email: bool,
    pub notify_webhook: bool,
    pub create_ticket: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct AlertRuleState {
    pub rule_id: String,
    pub target_key: String,
    pub device_id: String,
    pub device_name: String,
    pub first_breach_at: Option<String>,
    pub breach_count: u32,
    pub active_alert: bool,
    pub last_triggered_at: Option<String>,
    pub last_value: f64,
    pub last_message: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct DashboardWidget {
    pub id: String,
    pub widget_type: String,
    pub title: String,
    pub col_span: u8,
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub device_id: Option<String>,
    pub category: Option<String>,
    pub sensor_key: Option<String>,
    pub channel_name: Option<String>,
    pub chart_style: Option<String>,
    pub external_url: Option<String>,
    pub image_url: Option<String>,
    pub notes: Option<String>,
    pub object_kind: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct MapConnection {
    pub id: String,
    pub from_widget_id: String,
    pub to_widget_id: String,
    pub label: String,
    pub style: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct CustomDashboard {
    pub id: String,
    pub title: String,
    pub slug: String,
    pub description: String,
    pub kind: String,
    pub is_public: bool,
    pub refresh_seconds: u32,
    pub background_url: Option<String>,
    pub widgets: Vec<DashboardWidget>,
    pub connections: Vec<MapConnection>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ReportTemplate {
    pub id: String,
    pub name: String,
    pub team: String,
    pub description: String,
    pub include_sections: Vec<String>,
    pub categories: Vec<String>,
    pub device_ids: Vec<String>,
    pub sla_target_pct: f64,
    pub format: String,
    pub header_note: String,
    pub footer_note: String,
    pub created_at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct DeviceAlertState {
    pub device_id: String,
    pub last_health: String,
    pub alerted_down: bool,
    pub last_checked_utc: String,
    pub last_source: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct TrafficSampleReport {
    pub sensor_key: String,
    pub rate_mbps: Option<f64>,
    pub bytes_delta: Option<i64>,
    pub raw_counter_bytes: Option<u64>,
    pub window_start_utc: Option<String>,
    pub window_end_utc: Option<String>,
    pub interval_secs: f64,
    pub accounting_mode: String,
    pub is_estimated: bool,
}

fn default_report_tz() -> String {
    "UTC".to_string()
}

fn default_max_retries() -> u32 {
    3
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ReportSchedule {
    pub id: String,
    pub name: String,
    pub template_id: String,
    pub team: String,
    pub frequency: String,
    pub period_days: u32,
    pub recipients: String,
    pub deliver_email: bool,
    pub deliver_webhook: bool,
    pub enabled: bool,
    #[serde(default = "default_report_tz")]
    pub timezone: String,
    pub last_run_at: Option<String>,
    pub next_run_at: String,
    pub last_delivery_status: Option<String>,
    pub last_delivery_error: Option<String>,
    pub retry_count: u32,
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    pub last_claimed_slot: Option<String>,
    pub created_at: String,
}

impl ReportSchedule {
    pub fn redacted_for_viewer(&self) -> Self {
        let mut out = self.clone();
        if !out.recipients.trim().is_empty() {
            out.recipients = "Restricted".to_string();
        }
        out.last_delivery_error = None;
        out
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct GeneratedReport {
    pub id: String,
    pub schedule_id: Option<String>,
    pub template_id: String,
    pub template_name: String,
    pub team: String,
    pub period_start: String,
    pub period_end: String,
    pub format: String,
    pub summary_json: serde_json::Value,
    pub rendered_html: String,
    pub rendered_csv: String,
    pub sla_met: bool,
    pub recipients_notified: String,
    pub email_status: String,
    pub email_error: Option<String>,
    pub email_attempted_at: Option<String>,
    pub webhook_status: String,
    pub webhook_error: Option<String>,
    pub webhook_attempted_at: Option<String>,
    pub delivery_attempts: u32,
    pub delivery_state: String,
    pub generated_at: String,
}

impl GeneratedReport {
    pub fn redacted_for_viewer(&self) -> Self {
        let mut out = self.clone();
        if !out.recipients_notified.trim().is_empty() {
            out.recipients_notified = "Restricted".to_string();
        }
        if out.email_error.is_some() {
            out.email_error = Some("Delivery error details require settings permission".into());
        }
        if out.webhook_error.is_some() {
            out.webhook_error = Some("Delivery error details require settings permission".into());
        }
        out
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct ClusterSettings {
    pub enabled: bool,
    pub cluster_id: String,
    pub node_id: String,
    pub node_name: String,
    pub role_mode: String,
    pub priority: u32,
    pub advertise_url: String,
    pub peers: Vec<String>,
    #[serde(skip_serializing)]
    pub shared_secret: Option<String>,
    pub secret_configured: bool,
    pub heartbeat_interval_secs: u64,
    pub failover_timeout_secs: u64,
}

impl Default for ClusterSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            cluster_id: "rustping-ha-cluster".to_string(),
            node_id: "node-primary-01".to_string(),
            node_name: "RustPing Primary Node".to_string(),
            role_mode: "auto".to_string(),
            priority: 10,
            advertise_url: "http://127.0.0.1:8000".to_string(),
            peers: Vec::new(),
            shared_secret: None,
            secret_configured: false,
            heartbeat_interval_secs: 3,
            failover_timeout_secs: 10,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ClusterNode {
    pub node_id: String,
    pub node_name: String,
    pub advertise_url: String,
    pub role: String,
    pub priority: u32,
    pub status: String,
    pub term: u64,
    pub devices_count: usize,
    pub config_version: u64,
    pub lease_expires_utc: String,
    pub last_heartbeat_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ClusterEvent {
    pub id: String,
    pub term: u64,
    pub event_type: String,
    pub from_node: Option<String>,
    pub to_node: Option<String>,
    pub reason: String,
    pub timestamp_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct DiscoveredObject {
    pub object_id: String,
    pub kind: String,
    pub name: String,
    pub status: String,
    pub detail: String,
    pub metric_hint: String,
    pub recommended_sensor_kind: String,
    pub recommended_sensor_id: String,
    pub port: Option<u16>,
    pub target: String,
    pub param: Option<String>,
    pub selected: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct DeepDiscoveryResult {
    pub target: String,
    pub hostname: String,
    pub os_info: String,
    pub sys_descr: String,
    pub snmp_version_used: String,
    pub protocols_detected: Vec<String>,
    pub objects: Vec<DiscoveredObject>,
    pub suggested_templates: Vec<String>,
    pub discovered_at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ProbeDeviceConfig {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub category: String,
    pub sensors: Vec<SensorType>,
    pub prtg_sensors: Vec<String>,
    pub sensor_instances: Vec<SensorAttachment>,
    pub sensor_settings: HashMap<String, SensorSettings>,
    pub paused: bool,
    pub http_path: Option<String>,
    pub port: Option<u16>,
    pub snmp_community: Option<String>,
    pub snmp_version: Option<String>,
    pub snmp_username: Option<String>,
    pub snmp_security_level: Option<String>,
    pub snmp_auth_protocol: Option<String>,
    pub snmp_auth_password: Option<String>,
    pub snmp_priv_protocol: Option<String>,
    pub snmp_priv_password: Option<String>,
    pub credential_username: Option<String>,
    pub credential_password: Option<String>,
    pub cloud_region: Option<String>,
    pub insecure_tls: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ProbeConfigSync {
    pub probe_id: String,
    pub probe_name: String,
    pub config_version: u64,
    pub poll_interval_secs: u64,
    pub alerts_suppressed: bool,
    pub server_time_utc: String,
    pub devices: Vec<ProbeDeviceConfig>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ProbeDeviceResult {
    pub device_id: String,
    pub device_name: String,
    pub device_ip: String,
    pub health_status: String,
    pub ping_status: Option<String>,
    pub port_status: Option<String>,
    pub ping_rtt_ms: Option<f64>,
    pub http_status: Option<String>,
    pub bandwidth_usage: Option<f64>,
    pub ssl_status: Option<String>,
    pub dns_status: Option<String>,
    pub db_status: Option<String>,
    pub ssh_status: Option<String>,
    pub smtp_status: Option<String>,
    pub ntp_status: Option<String>,
    pub ftp_status: Option<String>,
    pub jitter_status: Option<String>,
    pub http_latency: Option<String>,
    pub packet_loss: Option<String>,
    pub cpu_load: Option<String>,
    pub disk_space: Option<String>,
    pub ws_status: Option<String>,
    pub sensor_readings: HashMap<String, String>,
    pub channel_values: Vec<(String, f64, String)>,
    pub result_id: Option<String>,
    pub sample_interval_secs: Option<f64>,
    pub traffic_samples: Vec<TrafficSampleReport>,
    pub checked_at_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ProbeResultsBatch {
    pub probe_id: String,
    pub latency_ms: u64,
    pub queue_depth: u64,
    pub version: String,
    pub reported_at_utc: String,
    pub results: Vec<ProbeDeviceResult>,
}
