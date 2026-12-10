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
    HostCpu,
    HostMemory,
    HostDisk,
    HostThermal,
    HostUptime,
}

// The attachment key includes its kind so a catalog sensor cannot overwrite a core sensor.
impl SensorType {
    pub fn is_native_host(self) -> bool {
        matches!(self, Self::HostCpu | Self::HostMemory | Self::HostDisk | Self::HostThermal | Self::HostUptime)
    }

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
    #[serde(default)]
    pub groups: Vec<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_path: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_policy: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_observing_probe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observing_site: Option<String>,
}

impl Device {
    pub fn normalize_groups_list(primary_category: &str, raw_groups: &[String]) -> (String, Vec<String>) {
        let mut ordered = Vec::new();
        let cat = primary_category.trim();
        if !cat.is_empty() {
            ordered.push(cat.to_string());
        }
        for g in raw_groups {
            let trimmed = g.trim();
            if !trimmed.is_empty() && !ordered.iter().any(|x| x.eq_ignore_ascii_case(trimmed)) {
                ordered.push(trimmed.to_string());
            }
        }
        if ordered.is_empty() {
            ordered.push("Network".to_string());
        }
        let primary = ordered[0].clone();
        (primary, ordered)
    }

    pub fn effective_groups(&self) -> Vec<String> {
        Self::normalize_groups_list(&self.category, &self.groups).1
    }

    pub fn in_group(&self, group: &str) -> bool {
        let target = group.trim();
        if target.is_empty() {
            return false;
        }
        self.effective_groups()
            .iter()
            .any(|g| g.eq_ignore_ascii_case(target))
    }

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
            && self.ws_url == other.ws_url
            && self.disk_path == other.disk_path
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
            && self.probe_policy == other.probe_policy
            && self.parent_device == other.parent_device
            && self.paused == other.paused
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub enum UserRole {
    Owner,
    Admin,
    Operator,
    #[default]
    Viewer,
}

impl UserRole {
    pub fn is_admin(&self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }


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
    /// None preserves role-based navigation. A list restricts access to the named pages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pages: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manage_alerts: Option<bool>,
}

impl Default for UserPermissions {
    fn default() -> Self {
        Self {
            manage_devices: true,
            view_logs: true,
            manage_settings: true,
            manage_users: true,
            pages: None,
            manage_alerts: None,
        }
    }
}

impl UserPermissions {
    pub fn can_manage_alerts(&self) -> bool {
        self.manage_alerts.unwrap_or(self.manage_settings)
    }


    pub fn for_role(role: &UserRole) -> Self {
        match role {
            UserRole::Owner | UserRole::Admin => Self::default(),
            UserRole::Operator => Self {
                manage_devices: true,
                view_logs: true,
                manage_settings: false,
                manage_users: false,
                pages: None,
                manage_alerts: None,
            },
            UserRole::Viewer => Self {
                manage_devices: false,
                view_logs: true,
                manage_settings: false,
                manage_users: false,
                pages: None,
                manage_alerts: None,
            },
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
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
    pub allowed_sites: Vec<String>,
    pub sso_provider: Option<String>,
    pub sso_subject: Option<String>,
    pub created_at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SiteSettings {
    #[serde(default = "default_theme")]
    pub theme: String,
    pub graph_style: String,
    pub density: String,
    pub refresh_rate: u32,
    pub time_format: String,
    #[serde(default = "default_nav_layout")]
    pub nav_layout: String,
    #[serde(default = "default_accent_color")]
    pub accent_color: String,
    #[serde(default = "default_bg_style")]
    pub bg_style: String,
    pub site_name: String,
    pub alert_emails_enabled: bool,
    #[serde(default)]
    pub webhook_url: Option<String>,
    #[serde(default)]
    pub escalation_minutes: u32,
}

fn default_theme() -> String {
    "light".to_string()
}

fn default_nav_layout() -> String {
    "Sidebar".to_string()
}

fn default_accent_color() -> String {
    "emerald".to_string()
}

fn default_bg_style() -> String {
    "midnight".to_string()
}

impl Default for SiteSettings {
    fn default() -> Self {
        Self {
            theme: default_theme(),
            graph_style: "Bar".to_string(),
            density: "Comfortable".to_string(),
            refresh_rate: 5000,
            time_format: "24h".to_string(),
            nav_layout: default_nav_layout(),
            accent_color: default_accent_color(),
            bg_style: default_bg_style(),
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

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct IncidentTicket {
    pub id: String,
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
    pub acknowledged_by: Option<String>,
    pub acknowledged_at: Option<String>,
    pub escalation_level: u32,
    pub escalated_at: Option<String>,
    pub escalation_target: Option<String>,
    pub resolved_at: Option<String>,
    pub site_id: Option<String>,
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
    pub discarded_count: u64,
    pub oldest_queued_age_secs: u64,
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

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct MaintenanceWindow {
    pub id: String,
    pub workspace_id: String,
    pub title: String,
    pub start_time: String,
    pub end_time: String,
    pub suppress_alerts: bool,
    pub scope_type: String, // "global" | "device" | "category" | "site" | "probe"
    pub scope_value: Option<String>,
    pub recurrence_rule: Option<String>, // None | "daily" | "weekly" | "weekly:mon,wed" | "monthly"
    pub timezone: String,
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
    pub ws_url: Option<String>,
    pub disk_path: Option<String>,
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
    pub probe_policy: Option<String>,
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
pub struct ChannelReadingReport {
    pub attachment_id: String,
    pub channel_id: String,
    pub channel_name: String,
    pub numeric_value: Option<f64>,
    pub raw_counter: Option<u64>,
    pub unit: String,
    pub status: String,
    pub quality: String,
    pub observed_at_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct NotificationOutboxItem {
    pub id: String,
    pub device_id: String,
    pub title: String,
    pub message: String,
    pub severity: String,
    pub payload_json: String,
    pub status: String,
    pub attempts: u32,
    pub created_at_utc: String,
    pub sent_at_utc: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ProbeBatchAck {
    pub status: String,
    pub applied: usize,
    pub accepted_ids: Vec<String>,
    pub duplicate_ids: Vec<String>,
    pub failed_ids: Vec<String>,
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
    pub channel_readings: Vec<ChannelReadingReport>,
    pub result_id: Option<String>,
    pub sample_interval_secs: Option<f64>,
    pub traffic_samples: Vec<TrafficSampleReport>,
    pub checked_at_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ProbeResultsBatch {
    pub batch_id: Option<String>,
    pub sequence: u64,
    pub probe_id: String,
    pub latency_ms: u64,
    pub queue_depth: u64,
    pub discarded_count: u64,
    pub oldest_queued_age_secs: u64,
    pub version: String,
    pub reported_at_utc: String,
    pub results: Vec<ProbeDeviceResult>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct SchedulerHealth {
    pub poll_due_utc: String,
    pub last_tick_started_utc: Option<String>,
    pub last_tick_finished_utc: Option<String>,
    pub last_poll_duration_ms: u64,
    pub scheduler_lag_ms: i64,
    pub in_flight_polls: usize,
    pub queued_ingest_items: usize,
    pub writer_failures: u64,
    pub last_writer_error: Option<String>,
    pub last_success_utc: Option<String>,
    pub slow_targets_isolated: u64,
    pub slow_target_budget_ms: u64,
    pub last_report_tick_utc: Option<String>,
    pub report_scheduler_lag_ms: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct RetentionPolicy {
    pub raw_channel_days: u64,
    pub raw_logs_days: u64,
    pub raw_traffic_days: u64,
    pub rollup_days: u64,
    pub probe_dedupe_days: u64,
    pub batch_delete_size: usize,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            raw_channel_days: 7,
            raw_logs_days: 14,
            raw_traffic_days: 30,
            rollup_days: 365,
            probe_dedupe_days: 7,
            batch_delete_size: 2000,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct RetentionSummary {
    pub channel_rollups_5m_written: usize,
    pub channel_rollups_1h_written: usize,
    pub traffic_rollups_written: usize,
    pub raw_channels_pruned: usize,
    pub raw_logs_pruned: usize,
    pub raw_traffic_pruned: usize,
    pub dedupe_receipts_pruned: usize,
    pub rollups_pruned: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ChannelRollupPoint {
    pub timestamp_utc: String,
    pub source: String, // "raw" | "rollup_5m" | "rollup_1h"
    pub bucket_secs: u64,
    pub avg_val: f64,
    pub min_val: f64,
    pub max_val: f64,
    pub sum_val: f64,
    pub sample_count: u64,
    pub status: String,
    pub unit: String,
    pub probe_id: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct SeriesCoverageReport {
    pub device_id: String,
    pub channel_name: String,
    pub unit: String,
    pub start_utc: String,
    pub end_utc: String,
    pub expected_buckets: u64,
    pub observed_buckets: u64,
    pub coverage_pct: f64,
    pub raw_samples: u64,
    pub rollup_buckets: u64,
    pub min_val: Option<f64>,
    pub max_val: Option<f64>,
    pub sum_val: Option<f64>,
    pub points: Vec<ChannelRollupPoint>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct NetworkInterface {
    pub interface_id: String,
    pub device_id: String,
    pub stable_key: String,
    pub if_index: u32,
    pub if_name: String,
    pub if_descr: String,
    pub if_alias: String,
    pub mac_address: String,
    pub admin_status: String,
    pub oper_status: String,
    pub speed_mbps: Option<f64>,
    pub last_in_octets: Option<u64>,
    pub last_out_octets: Option<u64>,
    pub last_in_errors: u64,
    pub last_out_errors: u64,
    pub last_in_discards: u64,
    pub last_out_discards: u64,
    pub in_bps: Option<f64>,
    pub out_bps: Option<f64>,
    pub in_util_pct: Option<f64>,
    pub out_util_pct: Option<f64>,
    pub discontinuity_ts: Option<String>,
    pub discontinuity_detected: bool,
    pub flap_count: u64,
    pub sys_uptime_ticks: Option<u64>,
    pub last_polled_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct InterfaceSample {
    pub id: String,
    pub interface_id: String,
    pub device_id: String,
    pub timestamp_utc: String,
    pub if_index: u32,
    pub admin_status: String,
    pub oper_status: String,
    pub speed_mbps: Option<f64>,
    pub in_bps: Option<f64>,
    pub out_bps: Option<f64>,
    pub in_util_pct: Option<f64>,
    pub out_util_pct: Option<f64>,
    pub in_errors_delta: u64,
    pub out_errors_delta: u64,
    pub in_discards_delta: u64,
    pub out_discards_delta: u64,
    pub discontinuity: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct LldpLink {
    pub link_id: String,
    pub local_device_id: String,
    pub local_device_name: String,
    pub local_interface_id: Option<String>,
    pub local_port_name: String,
    pub remote_device_id: Option<String>,
    pub remote_sys_name: String,
    pub remote_chassis_id: String,
    pub remote_port_id: String,
    pub remote_port_desc: String,
    pub evidence_source: String,
    pub link_state: String,
    pub confidence: String,
    pub last_observed_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct DependencyEdgeView {
    pub child_id: String,
    pub child_name: String,
    pub parent_ref: String,
    pub resolved_parent_id: Option<String>,
    pub resolved_parent_name: Option<String>,
    pub site_key: String,
    pub suppressed: bool,
    pub suppressed_by: Option<String>,
    pub dependency_chain: Vec<String>,
    pub cycle_detected: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct DependencyGraphResponse {
    pub edges: Vec<DependencyEdgeView>,
    pub suppressed_device_ids: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct StoredNetworkEvent {
    pub id: String,
    pub source_kind: String, // "syslog" | "snmp_trap"
    pub exporter_ip: String,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub facility: Option<u8>,
    pub severity_num: u8,
    pub severity_label: String,
    pub hostname: String,
    pub app_name: String,
    pub trap_oid: Option<String>,
    pub raw_length: usize,
    pub message: String,
    pub observed_at_utc: String,
    pub matched_rule_id: Option<String>,
    pub matched_rule_name: Option<String>,
    pub linked_ticket_id: Option<String>,
    pub linked_outbox_id: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct DeviceSlaReport {
    pub device_id: String,
    pub device_name: String,
    pub device_ip: String,
    pub up_secs: u64,
    pub down_secs: u64,
    pub maintenance_secs: u64,
    pub unknown_secs: u64,
    pub observed_secs: u64,
    pub total_window_secs: u64,
    pub time_weighted_availability_pct: Option<f64>,
    pub strict_availability_pct: Option<f64>,
    pub coverage_pct: f64,
    pub insufficient_data: bool,
    pub sample_count: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct SlaSummaryResponse {
    pub window_start_utc: String,
    pub window_end_utc: String,
    pub policy: String,
    pub max_stale_secs: i64,
    pub total_up_secs: u64,
    pub total_down_secs: u64,
    pub total_maintenance_secs: u64,
    pub total_unknown_secs: u64,
    pub overall_availability_pct: Option<f64>,
    pub overall_coverage_pct: f64,
    pub insufficient_data: bool,
    pub devices: Vec<DeviceSlaReport>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct IncidentTimelineEvent {
    pub id: String,
    pub ticket_id: String,
    pub event_type: String,
    pub actor: String,
    pub detail: String,
    pub created_at_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ServicePathHop {
    pub hop_ttl: u8,
    pub hop_ip: Option<String>,
    pub hostname: Option<String>,
    pub rtt_ms: Option<f64>,
    pub status: String, // "ok" | "timeout" | "dest"
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ServicePathTrace {
    pub id: String,
    pub device_id: Option<String>,
    pub target_host: String,
    pub source_probe_id: String,
    pub protocol: String,
    pub target_port: Option<u16>,
    pub observed_at_utc: String,
    pub total_hops: u8,
    pub reached_destination: bool,
    pub total_rtt_ms: Option<f64>,
    pub packet_loss_pct: f64,
    pub path_changed_from_prev: bool,
    pub hops: Vec<ServicePathHop>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ServicePathHopDiff {
    pub hop_ttl: u8,
    pub left_ip: Option<String>,
    pub right_ip: Option<String>,
    pub left_rtt_ms: Option<f64>,
    pub right_rtt_ms: Option<f64>,
    pub delta_rtt_ms: Option<f64>,
    pub changed: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ServicePathCompareResponse {
    pub left: ServicePathTrace,
    pub right: ServicePathTrace,
    pub hops_changed: usize,
    pub hop_diffs: Vec<ServicePathHopDiff>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ArubaConnector {
    pub id: String,
    pub name: String,
    pub vendor: String, // "aruba_central" | "tplink_omada" | "unifi" | "cisco_meraki" | "cisco_wlc" | "ruckus" | "juniper_mist" | "generic_json"
    pub base_url: String,
    pub api_version: String,
    pub controller_site_id: String,
    pub auth_header_name: String,
    pub insecure_tls: bool,
    pub custom_aps_path: String,
    pub custom_clients_path: String,
    pub custom_sites_path: String,
    pub client_id: String,
    pub oauth_token_url: String,
    pub enabled: bool,
    pub client_secret_configured: bool,
    pub refresh_token_configured: bool,
    pub access_token_configured: bool,
    pub token_expires_at: Option<String>,
    pub last_sync_utc: Option<String>,
    pub last_status: String, // "idle" | "ok" | "auth_expired" | "rate_limited" | "telemetry_unavailable" | "error"
    pub last_error: Option<String>,
    pub last_rate_limit_retry_after_secs: Option<u64>,
}

#[derive(Clone, Debug, Default)]
pub struct ArubaConnectorSecrets {
    pub connector: ArubaConnector,
    pub client_secret: String,
    pub refresh_token: String,
    pub access_token: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct WirelessSite {
    pub site_id: String,
    pub connector_id: String,
    pub site_name: String,
    pub total_aps: u64,
    pub down_aps: u64,
    pub connected_clients: u64,
    pub failed_clients: u64,
    pub status: String, // "healthy" | "degraded" | "down" | "telemetry_unavailable"
    pub updated_at_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct WirelessAp {
    pub serial: String,
    pub connector_id: String,
    pub site_name: String,
    pub ap_name: String,
    pub mac_address: String,
    pub ip_address: String,
    pub model: String,
    pub status: String, // "Up" | "Down" | "telemetry_unavailable"
    pub cpu_pct: Option<f64>,
    pub mem_free_pct: Option<f64>,
    pub client_count: u64,
    pub updated_at_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct WirelessRadio {
    pub radio_id: String,
    pub ap_serial: String,
    pub connector_id: String,
    pub site_name: String,
    pub band: String, // "2.4GHz" | "5GHz" | "6GHz"
    pub channel: Option<u32>,
    pub tx_power_dbm: Option<i32>,
    pub utilization_pct: Option<f64>,
    pub noise_floor_dbm: Option<i32>,
    pub client_count: u64,
    pub status: String, // "Up" | "Down" | "telemetry_unavailable"
    pub updated_at_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct WirelessClient {
    pub client_key: String, // "{connector_id}|{mac_address}|{site_name}|{ssid}"
    pub connector_id: String,
    pub site_name: String,
    pub mac_address: String,
    pub username: String,
    pub ip_address: String,
    pub ap_serial: String,
    pub ap_name: String,
    pub ssid: String,
    pub band: String,
    pub rssi_dbm: Option<i32>,
    pub snr_db: Option<i32>,
    pub auth_state: String,
    pub association_state: String,
    pub dhcp_state: String,
    pub dns_state: String,
    pub failure_stage: Option<String>, // None | "association" | "auth" | "dhcp" | "dns"
    pub telemetry_state: String,       // "ok" | "stage_failure" | "telemetry_unavailable" | "expired_auth"
    pub last_seen_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct WirelessClientEvent {
    pub id: String,
    pub connector_id: String,
    pub client_key: String,
    pub mac_address: String,
    pub site_name: String,
    pub ap_serial: String,
    pub ap_name: String,
    pub event_type: String, // "joined" | "roamed" | "stage_failure" | "recovered"
    pub stage: Option<String>,
    pub detail: String,
    pub occurred_at_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct WirelessOverviewResponse {
    pub connectors: Vec<ArubaConnector>,
    pub sites: Vec<WirelessSite>,
    pub aps: Vec<WirelessAp>,
    pub radios: Vec<WirelessRadio>,
    pub total_clients: usize,
    pub stage_failure_clients: usize,
    pub telemetry_unavailable_count: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct WirelessClientSearchResponse {
    pub clients: Vec<WirelessClient>,
    pub ambiguous: bool,
    pub ambiguous_reason: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct IpamSubnet {
    pub id: String,
    pub cidr: String,
    pub name: String,
    pub site_name: String,
    pub vlan_id: Option<u32>,
    pub gateway_ip: Option<String>,
    pub description: String,
    pub total_usable_hosts: u64,
    pub assigned_count: u64,
    pub churn_count: u64,
    pub utilization_pct: f64,
    pub created_at_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct IpamLease {
    pub id: String,
    pub subnet_id: String,
    pub ip_address: String,
    pub mac_address: String,
    pub hostname: String,
    pub device_id: Option<String>,
    pub state: String, // "assigned" | "reserved" | "dhcp_active" | "dhcp_churn" | "expired"
    pub evidence_source: String,
    pub confidence: String, // "high" | "medium" | "low"
    pub dhcp_churn_count: u64,
    pub mac_history: Vec<String>,
    pub lease_expires_at: Option<String>,
    pub first_seen_utc: String,
    pub last_seen_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct SwitchPortMapping {
    pub id: String,
    pub switch_device_id: String,
    pub switch_device_name: String,
    pub if_index: u32,
    pub port_name: String,
    pub vlan_id: Option<u32>,
    pub mac_address: String,
    pub resolved_ip: Option<String>,
    pub resolved_hostname: Option<String>,
    pub resolved_device_id: Option<String>,
    pub evidence_source: String,
    pub confidence: String, // "exact_mac" | "arp_correlated" | "uplink_multi_mac" | "mac_only"
    pub is_uplink: bool,
    pub observed_at_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct DeviceConfigRevision {
    pub id: String,
    pub device_id: String,
    pub device_name: String,
    pub retrieved_via: String, // "ssh" | "manual" | "api_snapshot"
    pub status: String,        // "ok" | "empty_config" | "backup_unavailable"
    pub content_redacted: String,
    pub content_sha256: String,
    pub line_count: usize,
    pub secret_redactions_count: usize,
    pub retrieved_by: String,
    pub error_detail: Option<String>,
    pub retrieved_at_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ConfigDiffLine {
    pub kind: String, // "ctx" | "add" | "del"
    pub left_line: Option<usize>,
    pub right_line: Option<usize>,
    pub text: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ConfigDiffResponse {
    pub left_id: String,
    pub right_id: String,
    pub left_status: String,
    pub right_status: String,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub unchanged_lines: usize,
    pub lines: Vec<ConfigDiffLine>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct EndpointConnectorConfig {
    pub id: String,
    pub provider: String, // "intune" | "mecm"
    pub name: String,
    pub base_url: String,
    pub consent_confirmed: bool,
    pub enabled: bool,
    pub client_id: String,
    pub token_configured: bool,
    pub last_sync_utc: Option<String>,
    pub sync_age_secs: Option<i64>,
    pub last_status: String,
    pub last_error: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct EndpointLink {
    pub id: String,
    pub connector_id: String,
    pub provider: String,
    pub external_device_id: String,
    pub device_name: String,
    pub serial_number: String,
    pub mac_address: String,
    pub os_version: String,
    pub compliance_state: String,
    pub user_principal: String,
    pub linked_device_id: Option<String>,
    pub match_confidence: String, // "exact_serial" | "mac" | "ambiguous" | "unmatched"
    pub last_sync_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct OidcProviderConfig {
    pub id: String,
    pub name: String,
    pub issuer_url: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub client_id: String,
    pub client_secret_configured: bool,
    pub scopes: String,
    pub group_claim: String,
    pub group_role_map: HashMap<String, String>,
    pub allowed_sites_map: HashMap<String, Vec<String>>,
    pub enabled: bool,
    pub created_at_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ServiceIdentity {
    pub id: String,
    pub name: String,
    pub role: UserRole,
    pub permissions: UserPermissions,
    pub allowed_sites: Vec<String>,
    pub token_prefix: String,
    pub enabled: bool,
    pub expires_at_utc: Option<String>,
    pub last_used_utc: Option<String>,
    pub created_by: String,
    pub created_at_utc: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ServiceIdentityCreatedResponse {
    pub identity: ServiceIdentity,
    pub token: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct BenchmarkMetrics {
    pub device_count: usize,
    pub cycles: usize,
    pub total_observations: usize,
    pub p50_ingest_lag_ms: f64,
    pub p95_ingest_lag_ms: f64,
    pub p99_ingest_lag_ms: f64,
    pub missed_deadlines: usize,
    pub max_oldest_queued_age_secs: u64,
    pub report_generation_ms: f64,
    pub sqlite_db_bytes: u64,
    pub sqlite_wal_bytes: u64,
    pub total_disk_bytes: u64,
    pub rss_bytes: u64,
}
