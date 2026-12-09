// src/main.rs
extern crate rocket;

mod alerts;
mod cluster;
mod db;
mod discovery;
mod email;
mod enterprise_protocols;
mod models;
mod probe_agent;
mod reports_engine;
mod sensor_lab;
mod sensors;
mod snmpv3;
mod traffic;

use db::Database;
use log::{debug, error, info};
use models::{
    AlertRule, AuditLog, ClusterNode, CustomDashboard, Device as ModelDevice, DeviceGroup,
    DeviceTemplate, DiscoveredObject, GeneratedReport, IncidentTicket, MaintenanceWindow,
    ProbeConfigSync, ProbeDeviceResult, ProbeResultsBatch, RemoteProbe, ReportSchedule,
    ReportTemplate, SensorSettings, SensorType, StatusPage, User, UserPermissions, UserRole,
};
use rocket::fs::{relative, FileServer, NamedFile};
use rocket::serde::json::Json;
use rocket::{catch, catchers, delete, get, post, put, routes, State};
use serde_json::{self, json};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::Path;
use tokio::time::Duration;

use chrono::{Local, NaiveDate};
use email::EmailService;
use rocket::http::{Cookie, CookieJar, Status};
use rocket::outcome::Outcome;
use rocket::request::{self, FromRequest, Request};
use rocket::response::content::RawText;
use rocket::serde::Serialize;
use rocket::shield::{Permission, Shield};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::sync::Mutex;
type SharedDevices = Arc<Mutex<Vec<ModelDevice>>>;
static LOG_FILE: &str = "rustPing_running.log";

#[derive(Serialize, Clone)]
struct SystemLogEntry {
    id: u64,
    timestamp: String,
    level: String,
    target: String,
    message: String,
}

static SYSTEM_LOG_BUFFER: OnceLock<std::sync::Mutex<VecDeque<SystemLogEntry>>> = OnceLock::new();
static SYSTEM_LOG_SEQ: AtomicU64 = AtomicU64::new(1);

fn system_log_buffer() -> &'static std::sync::Mutex<VecDeque<SystemLogEntry>> {
    SYSTEM_LOG_BUFFER.get_or_init(|| std::sync::Mutex::new(VecDeque::with_capacity(500)))
}

fn record_system_log(level: &str, target: &str, message: String) {
    let entry = SystemLogEntry {
        id: SYSTEM_LOG_SEQ.fetch_add(1, Ordering::Relaxed),
        timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        level: level.to_string(),
        target: target.to_string(),
        message,
    };
    if std::env::var("RUSTPING_LOG_STDERR").ok().as_deref() == Some("1") {
        eprintln!("[{} {} {}] {}", entry.timestamp, entry.level, entry.target, entry.message);
    }
    if let Ok(mut buf) = system_log_buffer().lock() {
        if buf.len() >= 500 {
            buf.pop_front();
        }
        buf.push_back(entry);
    }
}

struct WebLogSink;

impl log::Log for WebLogSink {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Info
    }

    fn log(&self, record: &log::Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        // Keep third-party crates quiet below Warn, while capturing all RustPing info/warn/error events.
        if record.level() > log::Level::Warn && !record.target().starts_with("RustPing") {
            return;
        }
        record_system_log(
            &record.level().to_string(),
            record.target(),
            record.args().to_string(),
        );
    }

    fn flush(&self) {}
}

static WEB_LOGGER: WebLogSink = WebLogSink;

fn init_web_logger() {
    let _ = log::set_logger(&WEB_LOGGER);
    log::set_max_level(log::LevelFilter::Info);
}

#[get("/api/system-logs")]
async fn get_system_logs(_auth: ViewLogs) -> Json<Vec<SystemLogEntry>> {
    let entries = system_log_buffer()
        .lock()
        .map(|buf| buf.iter().rev().cloned().collect())
        .unwrap_or_default();
    Json(entries)
}

#[delete("/api/system-logs")]
async fn clear_system_logs(_auth: ManageSettings) -> Status {
    if let Ok(mut buf) = system_log_buffer().lock() {
        buf.clear();
    }
    Status::NoContent
}

#[get("/")]
async fn index() -> Option<NamedFile> {
    NamedFile::open(Path::new("static/app/index.html"))
        .await
        .ok()
}

#[get("/login")]
async fn login_page() -> Option<NamedFile> {
    NamedFile::open(Path::new("static/app/index.html"))
        .await
        .ok()
}

// API to get the list of devices from persistent database
#[get("/devices")]
async fn get_devices(_auth: Auth, db: &State<Database>) -> Result<Json<Vec<ModelDevice>>, Status> {
    db.get_devices().map(Json).map_err(|e| {
        error!("Failed to fetch devices from database: {}", e);
        Status::InternalServerError
    })
}

fn csv_field(value: &str) -> String {
    let escaped = value.replace('"', "\"\"");
    let prefix = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        "'"
    } else {
        ""
    };
    format!("\"{prefix}{escaped}\"")
}

/// Export logs filtered by date range and device names
#[get("/export_log?<devices>&<start_date>&<end_date>&<format>")]
async fn export_log(
    _auth: ViewLogs,
    devices: Option<&str>,
    start_date: Option<&str>,
    end_date: Option<&str>,
    format: Option<&str>,
) -> RawText<String> {
    let mut file_content = String::new();
    if let Ok(mut file) = OpenOptions::new().read(true).open(LOG_FILE) {
        if let Err(e) = file.read_to_string(&mut file_content) {
            error!("Failed to read log file: {}", e);
            return RawText("Failed to read log file".to_string());
        }
    } else {
        return RawText("Log file not found".to_string());
    }

    let start_date_parsed = start_date.and_then(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok());
    let end_date_parsed = end_date.and_then(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok());
    let device_filters = devices.map(|d| {
        d.split(',')
            .map(|f| f.trim().to_lowercase())
            .collect::<Vec<_>>()
    });
    let csv = format.is_some_and(|fmt| fmt.eq_ignore_ascii_case("csv"));
    let mut lines = Vec::new();
    if csv {
        lines.push("Timestamp,Device Name,IP Address,Ping,HTTP,Bandwidth".to_string());
    }
    for line in file_content.lines() {
        let Some((timestamp, rest)) = line.split_once(" - ") else {
            continue;
        };
        let Some((device, readings)) = rest.rsplit_once("): Ping: ") else {
            continue;
        };
        let Some((name, ip)) = device.rsplit_once(" (") else {
            continue;
        };
        let Some((ping, readings)) = readings.split_once(", HTTP: ") else {
            continue;
        };
        let Some((http, bandwidth)) = readings.split_once(", Bandwidth: ") else {
            continue;
        };
        let Some(date) = timestamp
            .get(..10)
            .and_then(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok())
        else {
            continue;
        };
        if start_date_parsed.is_some_and(|d| date < d) || end_date_parsed.is_some_and(|d| date > d)
        {
            continue;
        }
        if device_filters.as_ref().is_some_and(|filters| {
            !filters
                .iter()
                .any(|f| name.to_lowercase().contains(f) || ip.to_lowercase().contains(f))
        }) {
            continue;
        }
        if csv {
            lines.push(
                [timestamp, name, ip, ping, http, bandwidth]
                    .map(csv_field)
                    .join(","),
            );
        } else {
            lines.push(line.to_string());
        }
    }
    let output = lines.join("\n");
    RawText(output)
}

#[get("/logs_json")]
async fn logs_json(_auth: ViewLogs, db: &State<Database>) -> Json<serde_json::Value> {
    if let Ok(db_logs) = db.get_sensor_logs(500) {
        if !db_logs.is_empty() {
            return Json(json!(db_logs));
        }
    }

    let mut file_content = String::new();
    if let Ok(mut file) = OpenOptions::new().read(true).open(LOG_FILE) {
        if let Err(e) = file.read_to_string(&mut file_content) {
            error!("Failed to read log file: {}", e);
            return Json(json!({"error": "Failed to read log file"}));
        }
    } else {
        return Json(json!([]));
    }
    let lines: Vec<&str> = file_content.lines().collect();
    let mut entries = Vec::new();
    for line in lines {
        if line.starts_with("//") || line.trim().is_empty() {
            continue;
        }
        if let Some((timestamp, rest)) = line.split_once(" - ") {
            let parts: Vec<&str> = rest.splitn(2, ": ").collect();
            if parts.len() < 2 {
                continue;
            }
            let device = parts[0].trim();
            let statuses = parts[1];
            let mut ping = "";
            let mut http = "";
            let mut bandwidth = "";
            for status in statuses.split(", ") {
                if status.starts_with("Ping:") {
                    ping = status.trim_start_matches("Ping:").trim();
                } else if status.starts_with("HTTP:") {
                    http = status.trim_start_matches("HTTP:").trim();
                } else if status.starts_with("Bandwidth:") {
                    bandwidth = status.trim_start_matches("Bandwidth:").trim();
                }
            }
            let down = ping.to_lowercase() == "fail";
            let ts_parts: Vec<&str> = timestamp.split(' ').collect();
            let date = ts_parts.get(0).unwrap_or(&"").to_string();
            let time = ts_parts.get(1).unwrap_or(&"").to_string();
            entries.push(json!({
                "timestamp": timestamp,
                "date": date,
                "time": time,
                "device": device,
                "ping": ping,
                "http": http,
                "bandwidth": bandwidth,
                "down": down
            }));
        }
    }
    Json(json!(entries))
}

#[delete("/logs")]
async fn delete_logs(_auth: ManageSettings, db: &State<Database>) -> Result<String, Status> {
    db.clear_sensor_logs()
        .map_err(|_| Status::InternalServerError)?;
    if let Err(e) = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(LOG_FILE)
    {
        error!("Failed to clear log file: {}", e);
        return Err(Status::InternalServerError);
    }
    let _ = db.log_audit(
        &_auth.0.email,
        "DELETE_LOGS",
        "System logs cleared by administrator",
    );
    Ok("Logs cleared".to_string())
}

/// GET /api/report?start_date=YYYY-MM-DD&end_date=YYYY-MM-DD&category=...&device=...
#[get("/api/report?<start_date>&<end_date>&<category>&<device>")]
async fn get_report(
    _auth: ViewLogs,
    start_date: Option<&str>,
    end_date: Option<&str>,
    category: Option<&str>,
    device: Option<&str>,
    db: &State<Database>,
) -> Result<Json<serde_json::Value>, Status> {
    let start_clean = start_date.map(|s| s.trim()).filter(|s| !s.is_empty());
    let end_clean = end_date.map(|s| s.trim()).filter(|s| !s.is_empty());
    let cat_clean = category
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "all");
    let dev_clean = device
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "all");

    let parse_date =
        |s: &str| NaiveDate::parse_from_str(s, "%Y-%m-%d").map_err(|_| Status::BadRequest);
    if let (Some(start), Some(end)) = (
        start_clean.map(parse_date).transpose()?,
        end_clean.map(parse_date).transpose()?,
    ) {
        if start > end {
            return Err(Status::BadRequest);
        }
    }
    let all_devices = db.get_devices().map_err(|_| Status::InternalServerError)?;
    let filtered_devices: Vec<ModelDevice> = all_devices
        .into_iter()
        .filter(|d| {
            let cat_ok = cat_clean.map_or(true, |c| d.category.eq_ignore_ascii_case(c));
            let dev_ok = dev_clean.map_or(true, |n| {
                d.name.eq_ignore_ascii_case(n) || d.ip == n || d.id.as_deref() == Some(n)
            });
            cat_ok && dev_ok
        })
        .collect();

    let by_legacy_identity: HashMap<_, _> = filtered_devices
        .iter()
        .filter_map(|d| Some(((d.name.to_lowercase(), d.ip.as_str()), d.id.as_deref()?)))
        .collect();
    let allowed_ids: std::collections::HashSet<&str> = filtered_devices
        .iter()
        .filter_map(|d| d.id.as_deref())
        .collect();

    #[derive(Default)]
    struct Agg {
        total: usize,
        passed: usize,
        failed: usize,
        bw_sum: f64,
        bw_count: usize,
        bw_peak: Option<f64>,
        last_checked: String,
    }

    let mut per_device: HashMap<String, Agg> = HashMap::new();
    let mut total_checks = 0usize;
    let mut passed_checks = 0usize;
    let mut failed_checks = 0usize;
    let mut global_bw_sum = 0.0f64;
    let mut global_bw_count = 0usize;

    let mut daily = BTreeMap::<NaiveDate, Agg>::new();
    let mut recent_logs = Vec::new();
    db.visit_sensor_logs_by_date_range(start_clean, end_clean, |log| {
        let device_name = log["device_name"].as_str().unwrap_or("");
        let device_ip = log["device_ip"].as_str().unwrap_or("");
        let recorded_id = log["device_id"].as_str();
        let id = recorded_id.or_else(|| {
            by_legacy_identity
                .get(&(device_name.to_lowercase(), device_ip))
                .copied()
        });
        if cat_clean.is_some() || dev_clean.is_some() {
            let matches_legacy_target = recorded_id.is_none()
                && cat_clean.is_none()
                && dev_clean.is_some_and(|d| device_name.eq_ignore_ascii_case(d) || device_ip == d);
            if !id.is_some_and(|id| allowed_ids.contains(id)) && !matches_legacy_target {
                return;
            }
        }
        let down = log["down"].as_bool().unwrap_or(false);
        let ts = log["timestamp"].as_str().unwrap_or("").to_string();
        let bw_str = log["bandwidth"].as_str().unwrap_or("N/A");
        let bw_val = bw_str
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0);

        total_checks += 1;
        if down {
            failed_checks += 1;
        } else {
            passed_checks += 1;
        }

        if let Some(b) = bw_val {
            global_bw_sum += b;
            global_bw_count += 1;
        }

        if let Some(day) = ts.get(..10).and_then(|date| NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()) {
            let stats = daily.entry(day).or_default();
            stats.total += 1;
            stats.failed += usize::from(down);
            if let Some(bw) = bw_val {
                stats.bw_count += 1;
                stats.bw_sum += bw;
                stats.bw_peak = Some(stats.bw_peak.map_or(bw, |peak| peak.max(bw)));
            }
        }

        if let Some(id) = id {
            let agg = per_device.entry(id.to_owned()).or_default();
            agg.total += 1;
            if down {
                agg.failed += 1;
            } else {
                agg.passed += 1;
            }
            if let Some(b) = bw_val {
                agg.bw_sum += b;
                agg.bw_count += 1;
                agg.bw_peak = Some(agg.bw_peak.map_or(b, |peak| peak.max(b)));
            }
            if agg.last_checked.is_empty() {
                agg.last_checked = ts;
            }
        }
        if recent_logs.len() < 200 {
            recent_logs.push(log);
        }
    })
    .map_err(|_| Status::InternalServerError)?;

    let device_rows: Vec<serde_json::Value> = filtered_devices
        .iter()
        .map(|d| {
            let agg = d.id.as_deref().and_then(|id| per_device.get(id));
            let total = agg.map_or(0, |a| a.total);
            let passed = agg.map_or(0, |a| a.passed);
            let failed = agg.map_or(0, |a| a.failed);
            let uptime_pct = (total > 0).then(|| ((passed as f64 / total as f64) * 1000.0).round() / 10.0);
            let avg_bw = agg.filter(|a| a.bw_count > 0).map(|a| ((a.bw_sum / a.bw_count as f64) * 100.0).round() / 100.0);

            json!({
                "name": d.name,
                "ip": d.ip,
                "category": d.category,
                "sensors": d.sensors,
                "current_status": if d.paused { "Paused" } else { d.health_status.as_deref().unwrap_or("Checking") },
                "http_status": d.http_status.clone().unwrap_or_else(|| "N/A".to_string()),
                "total_checks": total,
                "passed_checks": passed,
                "failed_checks": failed,
                "uptime_pct": uptime_pct,
                "avg_bandwidth_mbps": avg_bw,
                "peak_bandwidth_mbps": agg.and_then(|a| a.bw_peak),
                "bandwidth_samples": agg.map_or(0, |a| a.bw_count),
                "last_checked": agg.map(|a| a.last_checked.clone()).filter(|s| !s.is_empty()).unwrap_or_else(|| "—".to_string())
            })
        })
        .collect();

    let overall_uptime = (total_checks > 0)
        .then(|| ((passed_checks as f64 / total_checks as f64) * 1000.0).round() / 10.0);

    let online_count = filtered_devices
        .iter()
        .filter(|d| !d.paused && d.health_status.as_deref() == Some("Up"))
        .count();
    let offline_count = filtered_devices
        .iter()
        .filter(|d| !d.paused && d.health_status.as_deref() == Some("Down"))
        .count();
    let avg_bw = (global_bw_count > 0)
        .then(|| ((global_bw_sum / global_bw_count as f64) * 100.0).round() / 100.0);

    let daily: Vec<_> = daily.into_iter().map(|(date, stats)| json!({
        "date": date.to_string(),
        "total_checks": stats.total,
        "failed_checks": stats.failed,
        "uptime_pct": ((stats.total - stats.failed) as f64 / stats.total as f64 * 1000.0).round() / 10.0,
        "avg_bandwidth_mbps": (stats.bw_count > 0).then(|| (stats.bw_sum / stats.bw_count as f64 * 100.0).round() / 100.0),
        "peak_bandwidth_mbps": stats.bw_peak,
        "bandwidth_samples": stats.bw_count
    })).collect();

    Ok(Json(json!({
        "summary": {
            "start_date": start_clean.unwrap_or("All"),
            "end_date": end_clean.unwrap_or("All"),
            "device_count": filtered_devices.len(),
            "online_count": online_count,
            "offline_count": offline_count,
            "total_checks": total_checks,
            "passed_checks": passed_checks,
            "failed_checks": failed_checks,
            "uptime_pct": overall_uptime,
            "avg_bandwidth_mbps": avg_bw
        },
        "devices": device_rows,
        "daily": daily,
        "logs": recent_logs
    })))
}

struct Auth(User);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for Auth {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> request::Outcome<Self, Self::Error> {
        let Some(cookie) = request.cookies().get("auth") else {
            return Outcome::Error((Status::Unauthorized, ()));
        };
        let db = request
            .rocket()
            .state::<Database>()
            .expect("managed database");
        match db.session_user(cookie.value()) {
            Ok(Some(user)) => Outcome::Success(Auth(user)),
            Ok(None) => Outcome::Error((Status::Unauthorized, ())),
            Err(_) => Outcome::Error((Status::InternalServerError, ())),
        }
    }
}

macro_rules! permission_guard {
    ($name:ident, $permission:ident) => {
        struct $name(User);
        #[rocket::async_trait]
        impl<'r> FromRequest<'r> for $name {
            type Error = ();
            async fn from_request(request: &'r Request<'_>) -> request::Outcome<Self, ()> {
                request.guard::<Auth>().await.and_then(|Auth(user)| {
                    if user.permissions.$permission {
                        Outcome::Success($name(user))
                    } else {
                        Outcome::Error((Status::Forbidden, ()))
                    }
                })
            }
        }
    };
}
permission_guard!(ManageUsers, manage_users);
permission_guard!(ManageSettings, manage_settings);
permission_guard!(ManageDevices, manage_devices);
permission_guard!(ViewLogs, view_logs);

async fn check_user_or_fallback(request: &Request<'_>, perm: fn(&User) -> bool) -> Result<bool, Status> {
    match request.guard::<Auth>().await {
        Outcome::Success(Auth(u)) => {
            if perm(&u) {
                Ok(true)
            } else {
                Err(Status::Forbidden)
            }
        }
        Outcome::Error((status, _)) if status == Status::InternalServerError => {
            Err(Status::InternalServerError)
        }
        _ => Ok(false),
    }
}

struct ProbeHeartbeatAuth {
    via_probe_id: Option<String>,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ProbeHeartbeatAuth {
    type Error = ();
    async fn from_request(request: &'r Request<'_>) -> request::Outcome<Self, ()> {
        match check_user_or_fallback(request, |u| u.permissions.manage_devices).await {
            Ok(true) => return Outcome::Success(ProbeHeartbeatAuth { via_probe_id: None }),
            Err(status) => return Outcome::Error((status, ())),
            Ok(false) => {}
        }
        let db = request
            .rocket()
            .state::<Database>()
            .expect("managed database");
        if let (Some(pid), Some(raw_tok)) = (
            request.headers().get_one("X-Probe-Id"),
            request.headers().get_one("X-Probe-Token"),
        ) {
            let h = probe_agent::hash_probe_token(raw_tok);
            if db.verify_remote_probe_token(pid, &h).unwrap_or(false) {
                return Outcome::Success(ProbeHeartbeatAuth {
                    via_probe_id: Some(pid.to_string()),
                });
            }
        }
        Outcome::Error((Status::Unauthorized, ()))
    }
}

struct ProbePathAuth;

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ProbePathAuth {
    type Error = ();
    async fn from_request(request: &'r Request<'_>) -> request::Outcome<Self, ()> {
        match check_user_or_fallback(request, |u| u.permissions.manage_devices).await {
            Ok(true) => return Outcome::Success(ProbePathAuth),
            Err(status) => return Outcome::Error((status, ())),
            Ok(false) => {}
        }
        let db = request
            .rocket()
            .state::<Database>()
            .expect("managed database");
        let Some(probe_id) = request.uri().path().segments().get(2) else {
            return Outcome::Error((Status::Unauthorized, ()));
        };
        if let Some(raw_tok) = request.headers().get_one("X-Probe-Token") {
            let h = probe_agent::hash_probe_token(raw_tok);
            if db.verify_remote_probe_token(probe_id, &h).unwrap_or(false) {
                return Outcome::Success(ProbePathAuth);
            }
        }
        Outcome::Error((Status::Unauthorized, ()))
    }
}

struct ClusterAuth;

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ClusterAuth {
    type Error = ();
    async fn from_request(request: &'r Request<'_>) -> request::Outcome<Self, ()> {
        match check_user_or_fallback(request, |u| u.permissions.manage_settings).await {
            Ok(true) => return Outcome::Success(ClusterAuth),
            Err(status) => return Outcome::Error((status, ())),
            Ok(false) => {}
        }
        let db = request
            .rocket()
            .state::<Database>()
            .expect("managed database");
        let cfg = db.get_cluster_settings().unwrap_or_default();
        let secret = request.headers().get_one("X-Cluster-Secret");
        if cluster::verify_cluster_secret(&cfg, secret) {
            return Outcome::Success(ClusterAuth);
        }
        Outcome::Error((Status::Unauthorized, ()))
    }
}

fn build_auth_cookie(token: String) -> Cookie<'static> {
    Cookie::build(("auth", token))
        .path("/")
        .http_only(true)
        .same_site(rocket::http::SameSite::Strict)
        .max_age(rocket::time::Duration::days(365))
        .build()
}

#[get("/api/session")]
fn current_session(jar: &CookieJar<'_>, auth: Auth) -> Json<User> {
    if let Some(cookie) = jar.get("auth") {
        jar.add(build_auth_cookie(cookie.value().to_string()));
    }
    Json(auth.0)
}

#[post("/api/logout")]
fn logout(jar: &CookieJar<'_>, db: &State<Database>) -> Result<Status, Status> {
    if let Some(cookie) = jar.get("auth") {
        db.end_session(cookie.value())
            .map_err(|_| Status::InternalServerError)?;
    }
    jar.remove(Cookie::build("auth").path("/"));
    Ok(Status::NoContent)
}

#[catch(401)]
fn unauthorized() -> (Status, &'static str) {
    (Status::Unauthorized, "Unauthorized")
}

#[derive(Serialize, Deserialize, Clone)]
struct WebDevice {
    name: String,
    ip: String,
    category: String,
    sensors: Vec<SensorType>,
    #[serde(default)]
    prtg_sensors: Vec<String>,
    #[serde(default)]
    paused: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snmp_community: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snmp_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snmp_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snmp_security_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snmp_auth_protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snmp_auth_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snmp_priv_protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snmp_priv_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    credential_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    credential_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cloud_region: Option<String>,
    #[serde(default)]
    insecure_tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    probe_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_device: Option<String>,
}

impl From<WebDevice> for ModelDevice {
    fn from(web_device: WebDevice) -> Self {
        ModelDevice {
            id: None,
            name: web_device.name,
            ip: web_device.ip,
            category: web_device.category,
            sensors: web_device.sensors,
            prtg_sensors: web_device.prtg_sensors,
            sensor_settings: HashMap::new(),
            sensor_readings: HashMap::new(),
            paused: web_device.paused,
            http_path: web_device.http_path,
            port: web_device.port,
            snmp_community: web_device.snmp_community,
            snmp_version: web_device.snmp_version,
            snmp_username: web_device.snmp_username,
            snmp_security_level: web_device.snmp_security_level,
            snmp_auth_protocol: web_device.snmp_auth_protocol,
            snmp_auth_password: web_device.snmp_auth_password,
            snmp_priv_protocol: web_device.snmp_priv_protocol,
            snmp_priv_password: web_device.snmp_priv_password,
            credential_username: web_device.credential_username,
            credential_password: web_device.credential_password,
            cloud_region: web_device.cloud_region,
            insecure_tls: web_device.insecure_tls,
            probe_id: web_device.probe_id.filter(|p| !p.trim().is_empty()),
            parent_device: web_device.parent_device,
            ping_status: None,
            port_status: None,
            health_status: None,
            http_status: None,
            bandwidth_usage: None,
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
        }
    }
}

#[post("/devices", data = "<device>")]
async fn add_web_device(
    _auth: ManageDevices,
    device: &str,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Status {
    let new_web_device: WebDevice = match serde_json::from_str(device) {
        Ok(dev) => dev,
        Err(e) => {
            error!("Failed to parse device JSON: {}", e);
            return Status::BadRequest;
        }
    };
    if new_web_device.name.trim().is_empty()
        || new_web_device.ip.trim().is_empty()
        || (new_web_device.sensors.is_empty() && new_web_device.prtg_sensors.is_empty())
        || new_web_device.port == Some(0)
    {
        return Status::BadRequest;
    }

    let model_dev = ModelDevice::from(new_web_device);
    let mut devices_locked = devices.lock().await;
    if devices_locked.iter().any(|dev| dev.name == model_dev.name) {
        return Status::Conflict;
    }
    match db.save_device(&model_dev) {
        Ok(id) => {
            let mut dev_with_id = model_dev.clone();
            dev_with_id.id = Some(id);
            devices_locked.push(dev_with_id);
            let _ = db.log_audit(
                &_auth.0.email,
                "CREATE_DEVICE",
                &format!("Created device {}", model_dev.name),
            );
            Status::Ok
        }
        Err(e) => {
            error!("Failed to save device in DB: {}", e);
            Status::InternalServerError
        }
    }
}

#[delete("/devices/<id>")]
async fn delete_web_device(
    _auth: ManageDevices,
    id: &str,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Status {
    let mut devices_locked = devices.lock().await;
    let Some(index) = devices_locked
        .iter()
        .position(|dev| dev.id.as_deref() == Some(id))
    else {
        return Status::NotFound;
    };
    if db.delete_device_by_id(id).is_err() {
        return Status::InternalServerError;
    }
    let dev = devices_locked.remove(index);
    let _ = db.log_audit(
        &_auth.0.email,
        "DELETE_DEVICE",
        &format!("Deleted device {}", dev.name),
    );
    Status::Ok
}

#[put("/devices/<id>", data = "<device>")]
async fn update_device(
    _auth: ManageDevices,
    id: &str,
    device: &str,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Status {
    let updated_web_device: WebDevice = match serde_json::from_str(device) {
        Ok(dev) => dev,
        Err(e) => {
            error!("Failed to parse device JSON: {}", e);
            return Status::BadRequest;
        }
    };
    if updated_web_device.name.trim().is_empty()
        || updated_web_device.ip.trim().is_empty()
        || updated_web_device.port == Some(0)
    {
        return Status::BadRequest;
    }

    let mut devices_locked = devices.lock().await;
    let Some(index) = devices_locked
        .iter()
        .position(|dev| dev.id.as_deref() == Some(id))
    else {
        return Status::NotFound;
    };

    let mut model_dev = ModelDevice::from(updated_web_device);
    if devices_locked
        .iter()
        .enumerate()
        .any(|(i, dev)| i != index && dev.name == model_dev.name)
    {
        return Status::Conflict;
    }
    model_dev.id = devices_locked[index].id.clone();
    model_dev.sensor_settings = devices_locked[index]
        .sensor_settings
        .iter()
        .filter(|(key, _)| model_dev.has_sensor(key))
        .map(|(key, settings)| (key.clone(), settings.clone()))
        .collect();
    if model_dev.snmp_community.is_none() {
        model_dev.snmp_community = devices_locked[index].snmp_community.clone();
    }
    if model_dev.snmp_auth_password.is_none() {
        model_dev.snmp_auth_password = devices_locked[index].snmp_auth_password.clone();
    }
    if model_dev.snmp_priv_password.is_none() {
        model_dev.snmp_priv_password = devices_locked[index].snmp_priv_password.clone();
    }
    if model_dev.credential_password.is_none() {
        model_dev.credential_password = devices_locked[index].credential_password.clone();
    }

    if let Err(e) = db.save_device(&model_dev) {
        error!("Failed to update device in database: {}", e);
        return Status::InternalServerError;
    }

    devices_locked[index] = model_dev.clone();
    let _ = db.log_audit(
        &_auth.0.email,
        "UPDATE_DEVICE",
        &format!("Updated device {}", model_dev.name),
    );
    Status::Ok
}

#[put("/devices/<id>/sensors/<key>", data = "<input>")]
async fn update_device_sensor(
    auth: ManageDevices,
    id: &str,
    key: &str,
    input: Json<SensorSettings>,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Status, Status> {
    let mut input = input.into_inner();
    for value in [
        &mut input.label,
        &mut input.target,
        &mut input.param,
        &mut input.community,
        &mut input.snmp_version,
        &mut input.snmp_username,
        &mut input.snmp_security_level,
        &mut input.snmp_auth_protocol,
        &mut input.snmp_auth_password,
        &mut input.snmp_priv_protocol,
        &mut input.snmp_priv_password,
        &mut input.username,
        &mut input.password,
        &mut input.region,
    ] {
        *value = value.take().map(|value| value.trim().to_owned());
    }
    if input.port == Some(0)
        || input
            .target
            .as_deref()
            .is_some_and(|target| target.starts_with('-') || sensors::clean_hostname(target).starts_with('-'))
        || [
            &input.label,
            &input.target,
            &input.param,
            &input.community,
            &input.snmp_username,
            &input.snmp_auth_password,
            &input.snmp_priv_password,
            &input.username,
            &input.password,
            &input.region,
        ]
        .into_iter()
        .flatten()
        .any(|value| value.chars().any(char::is_control))
    {
        return Err(Status::BadRequest);
    }
    change_device_sensor(auth, id, key, Some(input), db, devices).await
}

#[delete("/devices/<id>/sensors/<key>")]
async fn remove_device_sensor(
    auth: ManageDevices,
    id: &str,
    key: &str,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Status, Status> {
    change_device_sensor(auth, id, key, None, db, devices).await
}

async fn change_device_sensor(
    auth: ManageDevices,
    id: &str,
    key: &str,
    input: Option<SensorSettings>,
    db: &Database,
    devices: &SharedDevices,
) -> Result<Status, Status> {
    let mut devices = devices.lock().await;
    let device = devices
        .iter_mut()
        .find(|device| device.id.as_deref() == Some(id))
        .ok_or(Status::NotFound)?;
    if !device.has_sensor(key) {
        return Err(Status::NotFound);
    }
    let mut updated = device.clone();
    let action = match input {
        Some(mut input) => {
            input.community = input
                .community
                .or_else(|| device.sensor_settings.get(key)?.community.clone())
                .filter(|value| !value.is_empty());
            input.snmp_auth_password = input
                .snmp_auth_password
                .or_else(|| device.sensor_settings.get(key)?.snmp_auth_password.clone())
                .filter(|value| !value.is_empty());
            input.snmp_priv_password = input
                .snmp_priv_password
                .or_else(|| device.sensor_settings.get(key)?.snmp_priv_password.clone())
                .filter(|value| !value.is_empty());
            input.password = input
                .password
                .or_else(|| device.sensor_settings.get(key)?.password.clone())
                .filter(|value| !value.is_empty());
            input.label = input.label.filter(|value| !value.is_empty());
            input.target = input.target.filter(|value| !value.is_empty());
            input.param = input.param.filter(|value| !value.is_empty());
            input.snmp_version = input.snmp_version.filter(|value| !value.is_empty());
            input.snmp_username = input.snmp_username.filter(|value| !value.is_empty());
            input.snmp_security_level = input.snmp_security_level.filter(|value| !value.is_empty());
            input.snmp_auth_protocol = input.snmp_auth_protocol.filter(|value| !value.is_empty());
            input.snmp_priv_protocol = input.snmp_priv_protocol.filter(|value| !value.is_empty());
            input.username = input.username.filter(|value| !value.is_empty());
            input.region = input.region.filter(|value| !value.is_empty());
            if input == SensorSettings::default() {
                updated.sensor_settings.remove(key);
            } else {
                updated.sensor_settings.insert(key.to_owned(), input);
            }
            "UPDATE_SENSOR"
        }
        None => {
            if let Some(catalog_id) = key.strip_prefix("prtg:") {
                updated.prtg_sensors.retain(|sensor| sensor != catalog_id);
            } else {
                updated
                    .sensors
                    .retain(|sensor| sensor.attachment_key() != key);
            }
            updated.sensor_settings.remove(key);
            "REMOVE_SENSOR"
        }
    };
    db.save_device(&updated).map_err(|error| {
        error!("Failed to save sensor settings: {error}");
        Status::InternalServerError
    })?;
    updated.health_status = None;
    updated.sensor_readings.clear();
    *device = updated;
    let _ = db.log_audit(&auth.0.email, action, &format!("{key} on {}", device.name));
    Ok(Status::Ok)
}

// Authentication & User RBAC Management Endpoints
#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password_hash: String,
}

#[post("/api/login", data = "<login_req>")]
async fn login_user(
    jar: &CookieJar<'_>,
    login_req: Json<LoginReq>,
    db: &State<Database>,
) -> Result<Json<User>, Status> {
    match db.authenticate_user(&login_req.username, &login_req.password_hash) {
        Ok(Some(user)) => {
            let token = db
                .start_session(&user.id)
                .map_err(|_| Status::InternalServerError)?;
            jar.add(build_auth_cookie(token));
            let _ = db.log_audit(
                &user.email,
                "LOGIN_SUCCESS",
                &format!("User {} logged in", user.username),
            );
            Ok(Json(user))
        }
        _ => Err(Status::Unauthorized),
    }
}

#[get("/favicon.ico")]
async fn favicon_ico() -> Option<NamedFile> {
    NamedFile::open(relative!("favicon.ico")).await.ok()
}

#[get("/favicon.png")]
async fn favicon_png() -> Option<NamedFile> {
    NamedFile::open(relative!("static/app/favicon.png"))
        .await
        .ok()
}

#[get("/apple-touch-icon.png")]
async fn apple_touch_icon() -> Option<NamedFile> {
    NamedFile::open(relative!("static/app/favicon.png"))
        .await
        .ok()
}

#[get("/apple-touch-icon-precomposed.png")]
async fn apple_touch_icon_precomposed() -> Option<NamedFile> {
    NamedFile::open(relative!("static/app/favicon.png"))
        .await
        .ok()
}

#[derive(Deserialize)]
struct ChangePasswordReq {
    username: String,
    old_password_hash: String,
    new_password_hash: String,
}

#[post("/api/user/change-password", data = "<req>")]
async fn change_password(
    _auth: Auth,
    req: Json<ChangePasswordReq>,
    db: &State<Database>,
) -> Status {
    if _auth.0.username != req.username {
        return Status::Forbidden;
    }
    info!("Password change request for user: {}", req.username);
    match db.authenticate_user(&req.username, &req.old_password_hash) {
        Ok(Some(_user)) => {
            if let Ok(true) = db.update_user_password(&req.username, &req.new_password_hash) {
                let _ = db.log_audit(
                    &req.username,
                    "CHANGE_PASSWORD",
                    &format!("Password updated for user {}", req.username),
                );
                info!("Password successfully updated for user {}", req.username);
                Status::Ok
            } else {
                error!(
                    "Failed to update user password in database for {}",
                    req.username
                );
                Status::InternalServerError
            }
        }
        Ok(None) => {
            error!(
                "Authentication failed for password change (old password mismatch) for user {}",
                req.username
            );
            Status::Unauthorized
        }
        Err(e) => {
            error!("Database error during password change: {}", e);
            Status::InternalServerError
        }
    }
}

#[get("/api/users")]
async fn get_users(_auth: ManageUsers, db: &State<Database>) -> Json<Vec<User>> {
    match db.get_users() {
        Ok(users) => Json(users),
        Err(_) => Json(vec![]),
    }
}

#[derive(Deserialize)]
struct CreateUserReq {
    username: String,
    email: String,
    password_hash: String,
    role: String,
    permissions: UserPermissions,
}

#[post("/api/users", data = "<user_req>")]
async fn create_user(
    _auth: ManageUsers,
    user_req: Json<CreateUserReq>,
    db: &State<Database>,
) -> Result<Json<User>, Status> {
    let role = UserRole::from_str(&user_req.role);
    match db.add_user(
        &user_req.username,
        &user_req.email,
        &user_req.password_hash,
        role,
        &user_req.permissions,
    ) {
        Ok(user) => {
            let _ = db.log_audit(
                &_auth.0.email,
                "CREATE_USER",
                &format!(
                    "Created operator {} with role {}",
                    user.username,
                    user.role.as_str()
                ),
            );
            Ok(Json(user))
        }
        Err(e) => {
            error!("Failed to create user: {}", e);
            Err(Status::InternalServerError)
        }
    }
}

#[delete("/api/users/<username>")]
async fn delete_user(_auth: ManageUsers, username: &str, db: &State<Database>) -> Status {
    if username == _auth.0.username {
        return Status::Conflict;
    }
    match db.delete_user(username) {
        Ok(_) => {
            let _ = db.log_audit(
                &_auth.0.email,
                "DELETE_USER",
                &format!("Deleted user {}", username),
            );
            Status::Ok
        }
        Err(_) => Status::InternalServerError,
    }
}

#[get("/api/settings")]
fn get_settings(db: &State<Database>) -> Result<Json<serde_json::Value>, Status> {
    let settings = db
        .get_site_settings()
        .map_err(|_| Status::InternalServerError)?;
    Ok(Json(json!({
        "graph_style": settings.graph_style,
        "density": settings.density,
        "refresh_rate": settings.refresh_rate,
        "time_format": settings.time_format,
        "site_name": settings.site_name
    })))
}

#[get("/api/settings/integrations")]
fn get_integration_settings(
    _auth: ManageSettings,
    db: &State<Database>,
) -> Result<Json<serde_json::Value>, Status> {
    let settings = db
        .get_site_settings()
        .map_err(|_| Status::InternalServerError)?;
    Ok(Json(json!({
        "alert_emails_enabled": settings.alert_emails_enabled,
        "escalation_minutes": settings.escalation_minutes,
        "webhook_configured": settings.webhook_url.is_some()
    })))
}

#[derive(Deserialize)]
struct SiteSettingsUpdate {
    graph_style: Option<String>,
    density: Option<String>,
    refresh_rate: Option<u32>,
    time_format: Option<String>,
    site_name: Option<String>,
    alert_emails_enabled: Option<bool>,
    escalation_minutes: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_webhook")]
    webhook_url: Option<Option<String>>,
}

fn deserialize_webhook<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(deserializer).map(Some)
}

#[post("/api/settings", data = "<settings>")]
fn save_settings(
    _auth: ManageSettings,
    settings: Json<SiteSettingsUpdate>,
    db: &State<Database>,
) -> Status {
    let settings = settings.into_inner();
    let webhook = settings
        .webhook_url
        .map(|value| value.unwrap_or_default().trim().to_owned());
    if webhook.as_ref().is_some_and(|value| {
        !value.is_empty()
            && !reqwest::Url::parse(value)
                .is_ok_and(|url| matches!(url.scheme(), "http" | "https") && url.host().is_some())
    }) || settings.refresh_rate == Some(0)
    {
        return Status::BadRequest;
    }
    let updates = [
        ("graph_style", settings.graph_style),
        ("density", settings.density),
        ("refresh_rate", settings.refresh_rate.map(|v| v.to_string())),
        ("time_format", settings.time_format),
        ("site_name", settings.site_name),
        (
            "alert_emails_enabled",
            settings.alert_emails_enabled.map(|v| v.to_string()),
        ),
        (
            "escalation_minutes",
            settings.escalation_minutes.map(|v| v.to_string()),
        ),
        ("webhook_url", webhook),
    ];
    if db.save_site_settings(updates).is_err() {
        return Status::InternalServerError;
    }
    let _ = db.log_audit(
        &_auth.0.email,
        "UPDATE_SETTINGS",
        "Site configuration updated",
    );
    Status::Ok
}

#[get("/api/audit-logs")]
async fn get_audit_logs(_auth: ViewLogs, db: &State<Database>) -> Json<Vec<AuditLog>> {
    match db.get_audit_logs() {
        Ok(logs) => Json(logs),
        Err(_) => Json(vec![]),
    }
}

#[get("/api/notifications")]
async fn get_notifications(_auth: Auth, db: &State<Database>) -> Json<Vec<serde_json::Value>> {
    match db.get_notifications(100) {
        Ok(items) => Json(items),
        Err(_) => Json(vec![]),
    }
}

#[delete("/api/notifications/<id>")]
async fn delete_notification(_auth: Auth, id: &str, db: &State<Database>) -> Status {
    match db.delete_notification(id) {
        Ok(_) => Status::Ok,
        Err(_) => Status::InternalServerError,
    }
}

#[delete("/api/notifications")]
async fn clear_notifications(_auth: ManageSettings, db: &State<Database>) -> Status {
    match db.clear_notifications() {
        Ok(_) => Status::Ok,
        Err(_) => Status::InternalServerError,
    }
}

// Status page administration
#[get("/api/status-pages")]
fn get_status_pages(
    _auth: ManageSettings,
    db: &State<Database>,
) -> Result<Json<Vec<StatusPage>>, Status> {
    db.get_status_pages()
        .map(Json)
        .map_err(|_| Status::InternalServerError)
}

#[derive(Deserialize)]
struct StatusPageInput {
    title: String,
    slug: String,
    description: String,
    is_public: bool,
    #[serde(default)]
    device_ids: Vec<String>,
}

#[post("/api/status-pages", data = "<input>")]
fn create_status_page(
    auth: ManageSettings,
    input: Json<StatusPageInput>,
    db: &State<Database>,
) -> Result<Json<StatusPage>, Status> {
    save_status_page(None, auth, input.into_inner(), db)
}

#[put("/api/status-pages/<id>", data = "<input>")]
fn update_status_page(
    id: &str,
    auth: ManageSettings,
    input: Json<StatusPageInput>,
    db: &State<Database>,
) -> Result<Json<StatusPage>, Status> {
    save_status_page(Some(id), auth, input.into_inner(), db)
}

fn save_status_page(
    id: Option<&str>,
    auth: ManageSettings,
    mut input: StatusPageInput,
    db: &Database,
) -> Result<Json<StatusPage>, Status> {
    if input.title.trim().is_empty()
        || input.slug.is_empty()
        || !input
            .slug
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(Status::BadRequest);
    }
    input.device_ids.sort_unstable();
    input.device_ids.dedup();
    let devices = db.get_devices().map_err(|_| Status::InternalServerError)?;
    if input
        .device_ids
        .iter()
        .any(|id| !devices.iter().any(|dev| dev.id.as_ref() == Some(id)))
    {
        return Err(Status::BadRequest);
    }
    let page = db.save_status_page(id, &input).map_err(|err| match err {
        rusqlite::Error::QueryReturnedNoRows => Status::NotFound,
        rusqlite::Error::SqliteFailure(code, _)
            if code.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            Status::Conflict
        }
        _ => Status::InternalServerError,
    })?;
    let _ = db.log_audit(
        &auth.0.email,
        "SAVE_STATUS_PAGE",
        &format!("Saved status page {}", page.title),
    );
    Ok(Json(page))
}

#[derive(rocket::Responder)]
struct StatusHtml {
    body: rocket::response::content::RawHtml<String>,
    cache: rocket::http::Header<'static>,
}

#[get("/status/<slug>")]
fn render_public_status(
    slug: &str,
    auth: Option<Auth>,
    db: &State<Database>,
) -> Result<StatusHtml, Status> {
    let page = db
        .get_status_pages()
        .map_err(|_| Status::InternalServerError)?
        .into_iter()
        .find(|p| {
            p.slug == slug
                && (p.is_public
                    || auth
                        .as_ref()
                        .is_some_and(|a| a.0.permissions.manage_settings))
        })
        .ok_or(Status::NotFound)?;
    let title = email::html_escape(&page.title);
    let description = email::html_escape(&page.description);
    let mut services = String::new();
    for device in db.get_devices().map_err(|_| Status::InternalServerError)? {
        if !device
            .id
            .as_ref()
            .is_some_and(|id| page.device_ids.contains(id))
        {
            continue;
        }
        let status = match (device.paused, device.health_status.as_deref()) {
            (true, _) | (_, Some("Paused" | "Paused (Dependency)")) => "Monitoring paused",
            (_, Some("Up")) => "Operational",
            (_, Some("Down")) => "Service disruption",
            (_, Some("Warning")) => "Degraded",
            _ => "Awaiting check",
        };
        services.push_str(&format!(
            "<li>{} — {status}</li>",
            email::html_escape(&device.name)
        ));
    }
    let services = if services.is_empty() {
        "<p>No services configured.</p>".into()
    } else {
        format!("<ul>{services}</ul>")
    };
    Ok(StatusHtml {
        cache: rocket::http::Header::new("Cache-Control", "no-store"),
        body: rocket::response::content::RawHtml(format!(
            r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{title}</title><main><h1>{title}</h1><p>{description}</p><h2>Service status</h2>{services}</main></html>"#
        )),
    })
}

// Maintenance Window Management Endpoints
#[get("/api/maintenance")]
async fn get_maintenance_windows(
    _auth: Auth,
    db: &State<Database>,
) -> Json<Vec<MaintenanceWindow>> {
    match db.get_maintenance_windows() {
        Ok(windows) => Json(windows),
        Err(_) => Json(vec![]),
    }
}

#[derive(Deserialize)]
struct CreateMaintenanceReq {
    title: String,
    start_time: String,
    end_time: String,
}

#[post("/api/maintenance", data = "<m_req>")]
async fn create_maintenance_window(
    _auth: ManageSettings,
    m_req: Json<CreateMaintenanceReq>,
    db: &State<Database>,
) -> Result<Json<MaintenanceWindow>, Status> {
    match db.add_maintenance_window(&m_req.title, &m_req.start_time, &m_req.end_time) {
        Ok(win) => {
            let _ = db.log_audit(
                &_auth.0.email,
                "CREATE_MAINTENANCE",
                &format!("Scheduled maintenance: {}", win.title),
            );
            Ok(Json(win))
        }
        Err(e) => {
            error!("Failed to create maintenance window: {}", e);
            Err(Status::InternalServerError)
        }
    }
}

// Email configuration REST APIs
#[derive(Deserialize)]
struct EmailConfigInput {
    smtp_server: String,
    #[serde(default)]
    smtp_port: serde_json::Value,
    #[serde(default)]
    smtp_username: Option<String>,
    #[serde(default)]
    smtp_password: Option<String>,
    #[serde(default)]
    from_email: Option<String>,
    #[serde(default)]
    to_email: Option<String>,
    #[serde(default)]
    sender_email: Option<String>,
    #[serde(default)]
    sender_password: Option<String>,
    #[serde(default)]
    recipients: Option<Vec<String>>,
    #[serde(default)]
    email_subject: Option<String>,
    #[serde(default)]
    email_body: Option<String>,
}

#[derive(Deserialize, Default)]
struct TestEmailInput {
    #[serde(default)]
    test_email: Option<String>,
}

fn parse_email_input(input: EmailConfigInput, existing: &email::EmailConfig) -> email::EmailConfig {
    let port: u16 = match &input.smtp_port {
        serde_json::Value::Number(n) => n.as_u64().unwrap_or(587) as u16,
        serde_json::Value::String(s) => s.trim().parse().unwrap_or(587),
        _ => 587,
    };
    let sender_email = input
        .from_email
        .filter(|s| !s.trim().is_empty())
        .or_else(|| input.sender_email.filter(|s| !s.trim().is_empty()))
        .or_else(|| input.smtp_username.clone().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| existing.sender_email.clone());
    let smtp_username = input
        .smtp_username
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| sender_email.clone());
    let sender_password = input
        .smtp_password
        .filter(|s| !s.is_empty())
        .or_else(|| input.sender_password.filter(|s| !s.is_empty()))
        .unwrap_or_else(|| existing.sender_password.clone());
    let recipients = if let Some(recs) = input.recipients.filter(|r| !r.is_empty()) {
        recs
    } else if let Some(to) = input.to_email.filter(|s| !s.trim().is_empty()) {
        to.split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        existing.recipients.clone()
    };

    email::EmailConfig {
        smtp_server: input.smtp_server.trim().to_string(),
        smtp_port: port,
        smtp_username,
        sender_email,
        sender_password,
        recipients,
        email_subject: input
            .email_subject
            .unwrap_or_else(|| existing.email_subject.clone()),
        email_body: input
            .email_body
            .unwrap_or_else(|| existing.email_body.clone()),
    }
}

#[get("/api/email/config")]
async fn get_email_config(
    _auth: ManageSettings,
    email_service: &State<EmailService>,
) -> Json<serde_json::Value> {
    let config = email_service.get_config().await;
    let username = if config.smtp_username.is_empty() {
        config.sender_email.clone()
    } else {
        config.smtp_username.clone()
    };
    Json(json!({
        "smtp_server": config.smtp_server,
        "smtp_port": config.smtp_port.to_string(),
        "smtp_username": username,
        "password_configured": !config.sender_password.is_empty(),
        "from_email": config.sender_email,
        "to_email": config.recipients.join(", "),
        "sender_email": config.sender_email,
        "recipients": config.recipients,
        "email_subject": config.email_subject,
        "email_body": config.email_body
    }))
}

#[post("/api/email/config", data = "<config>")]
async fn update_email_config_post(
    _auth: ManageSettings,
    config: Json<EmailConfigInput>,
    email_service: &State<EmailService>,
) -> (Status, Json<serde_json::Value>) {
    let existing = email_service.get_config().await;
    let parsed = parse_email_input(config.into_inner(), &existing);
    match email_service.update_config(parsed).await {
        Ok(_) => (
            Status::Ok,
            Json(json!({ "ok": true, "message": "Email configuration saved" })),
        ),
        Err(e) => {
            error!("Failed to update email config: {}", e);
            (
                Status::BadRequest,
                Json(json!({ "ok": false, "error": e.to_string() })),
            )
        }
    }
}

#[put("/api/email/config", data = "<config>")]
async fn update_email_config_put(
    _auth: ManageSettings,
    config: Json<EmailConfigInput>,
    email_service: &State<EmailService>,
) -> (Status, Json<serde_json::Value>) {
    let existing = email_service.get_config().await;
    let parsed = parse_email_input(config.into_inner(), &existing);
    match email_service.update_config(parsed).await {
        Ok(_) => (
            Status::Ok,
            Json(json!({ "ok": true, "message": "Email configuration saved" })),
        ),
        Err(e) => {
            error!("Failed to update email config: {}", e);
            (
                Status::BadRequest,
                Json(json!({ "ok": false, "error": e.to_string() })),
            )
        }
    }
}

#[post("/api/email/config/test", data = "<req>")]
async fn send_test_email(
    _auth: ManageSettings,
    req: Option<Json<TestEmailInput>>,
    email_service: &State<EmailService>,
) -> (Status, Json<serde_json::Value>) {
    let cfg = email_service.get_config().await;
    let requested = req
        .and_then(|r| r.into_inner().test_email)
        .unwrap_or_default();
    let test_addr = if !requested.trim().is_empty() {
        requested.trim().to_string()
    } else {
        cfg.recipients.first().cloned().unwrap_or_default()
    };
    match email_service.send_test_email(&test_addr).await {
        Ok(_) => (
            Status::Ok,
            Json(json!({ "ok": true, "message": format!("Test email sent to {}", test_addr) })),
        ),
        Err(e) => {
            error!("Failed to send test email: {}", e);
            (
                Status::BadRequest,
                Json(json!({ "ok": false, "error": e.to_string() })),
            )
        }
    }
}

/// GET /system_info — returns real OS-level hardware telemetry
#[get("/system_info")]
async fn get_system_info(_auth: Auth) -> Json<serde_json::Value> {
    use tokio::process::Command;

    // --- Hostname ---
    let hostname = Command::new("hostname")
        .output()
        .await
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .unwrap_or_default()
        .trim()
        .to_string();

    // --- OS Name & Version ---
    let (os_name, os_version, os_type) = if cfg!(target_os = "macos") {
        let name = Command::new("sw_vers")
            .arg("-productName")
            .output()
            .await
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .unwrap_or("macOS".to_string())
            .trim()
            .to_string();
        let version = Command::new("sw_vers")
            .arg("-productVersion")
            .output()
            .await
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .unwrap_or_default()
            .trim()
            .to_string();
        (name, version, "macOS".to_string())
    } else if cfg!(target_os = "linux") {
        let mut name = "Linux".to_string();
        let mut version = String::new();
        if let Ok(content) = std::fs::read_to_string("/etc/os-release") {
            for line in content.lines() {
                if line.starts_with("PRETTY_NAME=") {
                    name = line
                        .trim_start_matches("PRETTY_NAME=")
                        .trim_matches('"')
                        .to_string();
                }
                if line.starts_with("VERSION_ID=") {
                    version = line
                        .trim_start_matches("VERSION_ID=")
                        .trim_matches('"')
                        .to_string();
                }
            }
        }
        (name, version, "Linux".to_string())
    } else {
        (
            "Windows".to_string(),
            "10+".to_string(),
            "Windows".to_string(),
        )
    };

    // --- CPU info ---
    let (cpu_brand, cpu_cores, cpu_percent) = if cfg!(target_os = "macos") {
        let brand = Command::new("sysctl")
            .arg("-n")
            .arg("machdep.cpu.brand_string")
            .output()
            .await
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .unwrap_or_default()
            .trim()
            .to_string();
        let cores_str = Command::new("sysctl")
            .arg("-n")
            .arg("hw.logicalcpu")
            .output()
            .await
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .unwrap_or("4".to_string())
            .trim()
            .to_string();
        let cores: u32 = cores_str.parse().unwrap_or(4);
        // macOS CPU usage via top
        let usage_out = Command::new("sh")
            .arg("-c")
            .arg("top -l 1 -s 0 | grep 'CPU usage' | awk '{print $3}' | tr -d '%'")
            .output()
            .await;
        let cpu_pct: f64 = usage_out
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0.0);
        (brand, cores, cpu_pct)
    } else {
        let brand = Command::new("sh")
            .arg("-c")
            .arg("grep 'model name' /proc/cpuinfo | head -1 | cut -d: -f2")
            .output()
            .await
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .unwrap_or_default()
            .trim()
            .to_string();
        let cores_str = Command::new("nproc")
            .output()
            .await
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .unwrap_or("4".to_string())
            .trim()
            .to_string();
        let cores: u32 = cores_str.parse().unwrap_or(4);
        let usage_out = Command::new("sh")
            .arg("-c")
            .arg("top -bn1 | grep 'Cpu(s)' | awk '{print $2}' | tr -d '%us,'")
            .output()
            .await;
        let cpu_pct: f64 = usage_out
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0.0);
        (brand, cores, cpu_pct)
    };

    // --- RAM ---
    let (ram_total_mb, ram_used_mb) = if cfg!(target_os = "macos") {
        let total_bytes_str = Command::new("sysctl")
            .arg("-n")
            .arg("hw.memsize")
            .output()
            .await
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .unwrap_or("0".to_string())
            .trim()
            .to_string();
        let total_mb = total_bytes_str.parse::<u64>().unwrap_or(0) / 1024 / 1024;
        // Get used via vm_stat
        let vm_out = Command::new("vm_stat").output().await;
        let used_mb = if let Ok(out) = vm_out {
            let s = String::from_utf8_lossy(&out.stdout);
            let mut pages_active: u64 = 0;
            let mut pages_wired: u64 = 0;
            let mut pages_compressed: u64 = 0;
            for line in s.lines() {
                if line.contains("Pages active") {
                    pages_active = line
                        .split(':')
                        .nth(1)
                        .and_then(|v| v.trim().trim_end_matches('.').parse().ok())
                        .unwrap_or(0);
                } else if line.contains("Pages wired down") {
                    pages_wired = line
                        .split(':')
                        .nth(1)
                        .and_then(|v| v.trim().trim_end_matches('.').parse().ok())
                        .unwrap_or(0);
                } else if line.contains("Pages occupied by compressor") {
                    pages_compressed = line
                        .split(':')
                        .nth(1)
                        .and_then(|v| v.trim().trim_end_matches('.').parse().ok())
                        .unwrap_or(0);
                }
            }
            (pages_active + pages_wired + pages_compressed) * 4096 / 1024 / 1024
        } else {
            0
        };
        (total_mb, used_mb)
    } else {
        let mem_out = Command::new("free").arg("-m").output().await;
        let (total_mb, used_mb) = if let Ok(out) = mem_out {
            let s = String::from_utf8_lossy(&out.stdout);
            let mem_line = s.lines().nth(1).unwrap_or("");
            let parts: Vec<&str> = mem_line.split_whitespace().collect();
            let total = parts.get(1).and_then(|v| v.parse().ok()).unwrap_or(0u64);
            let used = parts.get(2).and_then(|v| v.parse().ok()).unwrap_or(0u64);
            (total, used)
        } else {
            (8192, 4096)
        };
        (total_mb, used_mb)
    };

    let ram_total_gb = (ram_total_mb as f64) / 1024.0;
    let ram_used_gb = (ram_used_mb as f64) / 1024.0;
    let ram_percent = if ram_total_mb > 0 {
        (ram_used_mb as f64 / ram_total_mb as f64 * 100.0).round()
    } else {
        0.0
    };

    // --- Disk ---
    let df_out = Command::new("df").arg("-H").output().await;
    let mut disks: Vec<serde_json::Value> = vec![];
    if let Ok(out) = df_out {
        let s = String::from_utf8_lossy(&out.stdout);
        for line in s.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 6 {
                let fs = parts[0];
                let total = parts[1];
                let used = parts[2];
                let mount = parts[parts.len() - 1];
                if fs.starts_with('/') || mount.starts_with('/') {
                    let pct_str = parts.get(4).unwrap_or(&"0%").trim_end_matches('%');
                    let pct: f64 = pct_str.parse().unwrap_or(0.0);
                    disks.push(json!({
                        "mount": mount,
                        "label": format!("{} ({})", mount, fs.split('/').last().unwrap_or(fs)),
                        "total": total,
                        "used": used,
                        "percent": pct
                    }));
                }
            }
        }
    }

    // --- Thermal (no sudo ever) ---
    // macOS: try `osx-cpu-temp` (brew install osx-cpu-temp) or `istats` (gem install iStats), else N/A
    // Linux: read /sys/class/thermal directly (no root needed)
    let thermal_celsius: f64 = if cfg!(target_os = "macos") {
        // Try `osx-cpu-temp` (requires: brew install osx-cpu-temp)
        let osx_temp = Command::new("osx-cpu-temp").output().await;
        if let Ok(out) = osx_temp {
            let s = String::from_utf8_lossy(&out.stdout);
            // Output is like "60.2°C" or "60.2 C"
            s.trim()
                .trim_end_matches('C')
                .trim_end_matches('°')
                .trim()
                .parse()
                .unwrap_or(0.0)
        } else {
            // Try `istats` (requires: sudo gem install iStats)
            let istats = Command::new("sh").arg("-c")
                .arg("istats cpu --no-graphs 2>/dev/null | grep 'CPU' | awk '{print $3}' | tr -d '°C'")
                .output().await;
            if let Ok(out) = istats {
                let s = String::from_utf8_lossy(&out.stdout);
                s.trim().parse().unwrap_or(0.0)
            } else {
                // No thermal tool available without root — return 0 (shown as N/A in UI)
                0.0
            }
        }
    } else {
        // Linux: /sys/class/thermal is readable without root
        Command::new("sh")
            .arg("-c")
            .arg("cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null")
            .output()
            .await
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.trim().parse::<f64>().ok())
            .map(|v| v / 1000.0)
            .unwrap_or(0.0)
    };
    let thermal_status = if thermal_celsius == 0.0 {
        "N/A (install osx-cpu-temp)".to_string()
    } else if thermal_celsius < 50.0 {
        "Optimal".to_string()
    } else if thermal_celsius < 80.0 {
        "Warm".to_string()
    } else {
        "Hot".to_string()
    };

    // --- Network Interfaces ---
    let mut ifaces: Vec<serde_json::Value> = vec![];
    if cfg!(target_os = "macos") {
        let if_out = Command::new("ifconfig").output().await;
        if let Ok(out) = if_out {
            let s = String::from_utf8_lossy(&out.stdout);
            let mut current_if = String::new();
            let mut current_ip = String::new();
            let mut current_mac = String::new();
            for line in s.lines() {
                if !line.starts_with('\t') && !line.starts_with(' ') && line.contains(':') {
                    if !current_if.is_empty() && (!current_ip.is_empty() || !current_mac.is_empty())
                    {
                        ifaces.push(json!({"name": current_if, "ip": current_ip, "mac": current_mac, "speed": "—"}));
                    }
                    current_if = line.split(':').next().unwrap_or("").to_string();
                    current_ip = String::new();
                    current_mac = String::new();
                } else if line.trim_start().starts_with("inet ") && !line.contains("inet6") {
                    current_ip = line
                        .trim_start()
                        .trim_start_matches("inet ")
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_string();
                } else if line.trim_start().starts_with("ether ") {
                    current_mac = line
                        .trim_start()
                        .trim_start_matches("ether ")
                        .trim()
                        .to_string();
                }
            }
            if !current_if.is_empty() {
                ifaces.push(
                    json!({"name": current_if, "ip": current_ip, "mac": current_mac, "speed": "—"}),
                );
            }
        }
    } else {
        let ip_out = Command::new("sh")
            .arg("-c")
            .arg("ip addr show 2>/dev/null | grep -E '^[0-9]+:|inet '")
            .output()
            .await;
        if let Ok(out) = ip_out {
            let s = String::from_utf8_lossy(&out.stdout);
            let mut name = String::new();
            for line in s.lines() {
                if line.contains(": <") {
                    name = line.split(':').nth(1).unwrap_or("").trim().to_string();
                } else if line.trim().starts_with("inet ") {
                    let ip = line
                        .trim()
                        .trim_start_matches("inet ")
                        .split('/')
                        .next()
                        .unwrap_or("")
                        .to_string();
                    ifaces.push(json!({"name": name.clone(), "ip": ip, "mac": "—", "speed": "—"}));
                }
            }
        }
    }
    ifaces.dedup_by(|a, b| a["name"] == b["name"]);
    let ifaces_filtered: Vec<_> = ifaces
        .into_iter()
        .filter(|i| {
            let ip = i["ip"].as_str().unwrap_or("");
            !ip.is_empty()
        })
        .collect();

    // --- Uptime ---
    let uptime_str = Command::new("uptime")
        .output()
        .await
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .unwrap_or_default()
        .trim()
        .to_string();

    Json(json!({
        "hostname": hostname,
        "os_name": os_name,
        "os_version": os_version,
        "os_type": os_type,
        "cpu_brand": cpu_brand,
        "cpu_cores": cpu_cores,
        "cpu_percent": (cpu_percent * 10.0).round() / 10.0,
        "thermal_celsius": thermal_celsius,
        "thermal_status": thermal_status,
        "ram_total_gb": (ram_total_gb * 100.0).round() / 100.0,
        "ram_used_gb": (ram_used_gb * 100.0).round() / 100.0,
        "ram_percent": ram_percent,
        "disks": disks,
        "network_interfaces": ifaces_filtered,
        "uptime": uptime_str
    }))
}

/// Cross-platform helper to detect local /24 subnet prefix (e.g., "192.168.1.")
fn detect_local_subnet_prefix() -> String {
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(std::net::SocketAddr::V4(addr)) = sock.local_addr() {
                let octets = addr.ip().octets();
                if octets[0] != 127 {
                    return format!("{}.{}.{}.", octets[0], octets[1], octets[2]);
                }
            }
        }
    }
    "192.168.1.".to_string()
}

/// GET /detect_subnet — returns detected local /24 CIDR
#[get("/detect_subnet")]
async fn detect_subnet(_auth: ManageDevices) -> Json<serde_json::Value> {
    let prefix = detect_local_subnet_prefix();
    Json(json!({ "subnet": format!("{}0/24", prefix) }))
}

/// GET /scan_network?subnet=192.168.1.0/24  — scans real local network across Windows, Linux, and macOS
#[get("/scan_network?<subnet>")]
async fn scan_network(_auth: ManageDevices, subnet: Option<&str>) -> Json<serde_json::Value> {
    use tokio::process::Command;
    use tokio::sync::Semaphore;

    let raw_subnet = subnet.unwrap_or("").trim();
    let base_prefix = if raw_subnet.is_empty() {
        detect_local_subnet_prefix()
    } else {
        let addr_part = raw_subnet.split('/').next().unwrap_or(raw_subnet).trim();
        let parts: Vec<&str> = addr_part.split('.').collect();
        if parts.len() >= 3
            && parts[0].parse::<u8>().is_ok()
            && parts[1].parse::<u8>().is_ok()
            && parts[2].parse::<u8>().is_ok()
        {
            format!("{}.{}.{}.", parts[0], parts[1], parts[2])
        } else {
            detect_local_subnet_prefix()
        }
    };

    let scanned_cidr = format!("{}0/24", base_prefix);
    let semaphore = Arc::new(Semaphore::new(64));
    let mut handles = Vec::with_capacity(254);

    for i in 1..=254u8 {
        let ip = format!("{}{}", base_prefix, i);
        let sem = semaphore.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            let start = std::time::Instant::now();
            let mut cmd = Command::new("ping");
            if cfg!(target_os = "windows") {
                cmd.args(["-n", "1", "-w", "700", &ip]);
            } else if cfg!(target_os = "macos") {
                cmd.args(["-c", "1", "-W", "700", &ip]);
            } else {
                cmd.args(["-c", "1", "-W", "1", &ip]);
            }

            let out =
                tokio::time::timeout(tokio::time::Duration::from_millis(1200), cmd.output()).await;

            if out
                .ok()
                .and_then(|r| r.ok())
                .map(|o| o.status.success())
                .unwrap_or(false)
            {
                let elapsed_ms = start.elapsed().as_millis().max(1);
                Some((ip, elapsed_ms))
            } else {
                None
            }
        }));
    }

    let mut alive_hosts: Vec<(String, u128)> = Vec::new();
    for handle in handles {
        if let Ok(Some(item)) = handle.await {
            alive_hosts.push(item);
        }
    }

    // Collect ARP table for MAC addresses (cross-platform)
    let mut arp_macs: HashMap<String, String> = HashMap::new();
    if let Ok(Ok(arp_out)) = tokio::time::timeout(
        tokio::time::Duration::from_secs(2),
        Command::new("arp").arg("-a").output(),
    )
    .await
    {
        let arp_text = String::from_utf8_lossy(&arp_out.stdout);
        for line in arp_text.lines() {
            // macOS/Linux: "? (192.168.1.1) at aa:bb:cc:dd:ee:ff ..."
            // Windows:     "  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic"
            let mut found_ip: Option<String> = None;
            let mut found_mac: Option<String> = None;
            for tok in line.split_whitespace() {
                let cleaned = tok.trim_matches(|c| c == '(' || c == ')');
                if cleaned.split('.').count() == 4 && cleaned.parse::<std::net::Ipv4Addr>().is_ok()
                {
                    found_ip = Some(cleaned.to_string());
                } else {
                    let norm = cleaned.replace('-', ":");
                    let mac_parts: Vec<&str> = norm.split(':').collect();
                    if mac_parts.len() == 6
                        && mac_parts.iter().all(|p| {
                            !p.is_empty()
                                && p.len() <= 2
                                && p.chars().all(|c| c.is_ascii_hexdigit())
                        })
                    {
                        let formatted: Vec<String> = mac_parts
                            .iter()
                            .map(|p| format!("{:0>2}", p.to_uppercase()))
                            .collect();
                        let mac = formatted.join(":");
                        if mac != "FF:FF:FF:FF:FF:FF" {
                            found_mac = Some(mac);
                        }
                    }
                }
            }
            if let (Some(ip), Some(mac)) = (found_ip, found_mac) {
                arp_macs.insert(ip, mac);
            }
        }
    }

    // Resolve hostnames & open ports concurrently for all alive hosts
    let port_sem = Arc::new(Semaphore::new(32));
    let mut detail_handles = Vec::with_capacity(alive_hosts.len());
    for (ip, rtt_ms) in alive_hosts {
        let mac = arp_macs
            .get(&ip)
            .cloned()
            .unwrap_or_else(|| "—".to_string());
        let sem = port_sem.clone();
        detail_handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok();

            // Cross-platform reverse lookup via nslookup/getent/host
            let ip_for_dns = ip.clone();
            let hostname = tokio::task::spawn_blocking(move || {
                if let Ok(ip_addr) = ip_for_dns.parse::<std::net::IpAddr>() {
                    // Try standard reverse lookup via nslookup / host
                    let output = if cfg!(target_os = "windows") {
                        std::process::Command::new("nslookup")
                            .arg(&ip_for_dns)
                            .output()
                            .ok()
                    } else {
                        std::process::Command::new("host")
                            .arg(&ip_for_dns)
                            .output()
                            .ok()
                            .or_else(|| {
                                std::process::Command::new("getent")
                                    .args(["hosts", &ip_for_dns])
                                    .output()
                                    .ok()
                            })
                    };
                    if let Some(out) = output {
                        let text = String::from_utf8_lossy(&out.stdout);
                        for line in text.lines() {
                            if line.contains("domain name pointer") {
                                if let Some(name) = line.split_whitespace().last() {
                                    let h = name.trim_end_matches('.').to_string();
                                    if !h.is_empty() {
                                        return h;
                                    }
                                }
                            } else if line.trim_start().starts_with("Name:") {
                                if let Some(name) = line.split(':').nth(1) {
                                    let h = name.trim().trim_end_matches('.').to_string();
                                    if !h.is_empty() {
                                        return h;
                                    }
                                }
                            } else if line.starts_with(&ip_addr.to_string()) {
                                if let Some(name) = line.split_whitespace().nth(1) {
                                    if !name.is_empty() {
                                        return name.to_string();
                                    }
                                }
                            }
                        }
                    }
                }
                ip_for_dns
            })
            .await
            .unwrap_or_else(|_| ip.clone());

            let common_ports: &[(u16, &str)] = &[
                (80, "HTTP/80"),
                (443, "HTTPS/443"),
                (22, "SSH/22"),
                (21, "FTP/21"),
                (25, "SMTP/25"),
                (3306, "MySQL/3306"),
                (5432, "PostgreSQL/5432"),
                (6379, "Redis/6379"),
                (27017, "MongoDB/27017"),
            ];

            let mut port_checks = Vec::with_capacity(common_ports.len());
            for (port, label) in common_ports {
                let addr = format!("{}:{}", ip, port);
                let lbl = (*label).to_string();
                port_checks.push(async move {
                    let open = tokio::time::timeout(
                        tokio::time::Duration::from_millis(300),
                        tokio::net::TcpStream::connect(&addr),
                    )
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .is_some();
                    if open {
                        Some(lbl)
                    } else {
                        None
                    }
                });
            }
            let port_results = futures::future::join_all(port_checks).await;
            let mut ports: Vec<String> = vec!["Ping".to_string()];
            for p in port_results.into_iter().flatten() {
                ports.push(p);
            }

            json!({
                "ip": ip,
                "hostname": hostname,
                "mac": mac,
                "ports": ports,
                "latency": format!("{} ms", rtt_ms)
            })
        }));
    }

    let mut found: Vec<serde_json::Value> = Vec::new();
    for h in detail_handles {
        if let Ok(entry) = h.await {
            found.push(entry);
        }
    }

    // Sort by last octet numerically
    found.sort_by_key(|v| {
        v["ip"]
            .as_str()
            .and_then(|s| s.rsplit('.').next())
            .and_then(|n| n.parse::<u16>().ok())
            .unwrap_or(999)
    });

    Json(json!({ "hosts": found, "total": found.len(), "subnet": scanned_cidr }))
}

#[get("/api/sensors/catalog")]
async fn get_sensor_catalog(_auth: Auth) -> Json<serde_json::Value> {
    let (source, retrieved_utc, count) = sensor_lab::catalog_meta();
    Json(json!({
        "source": source,
        "retrieved_utc": retrieved_utc,
        "count": count,
        "sensors": sensor_lab::get_sensor_registry(),
    }))
}

#[get("/api/sensors/test-presets")]
async fn get_test_presets(_auth: Auth) -> Json<Vec<sensor_lab::SensorTestPreset>> {
    Json(sensor_lab::get_test_presets())
}

#[post("/api/sensors/test", data = "<req>")]
async fn run_sensor_test(
    _auth: ManageDevices,
    req: Json<sensor_lab::SensorRunRequest>,
    stores: &State<sensor_lab::SensorRuntimeStores>,
    devices: &State<SharedDevices>,
) -> Json<sensor_lab::SensorProbeResult> {
    let device_count = devices.lock().await.len();
    Json(sensor_lab::run_sensor_probe(&req, stores.inner(), device_count).await)
}

#[post("/api/sensors/test-all")]
async fn run_all_sensor_tests(
    _auth: ManageDevices,
    stores: &State<sensor_lab::SensorRuntimeStores>,
    devices: &State<SharedDevices>,
) -> Json<Vec<sensor_lab::SensorProbeResult>> {
    let device_count = devices.lock().await.len();
    let presets = sensor_lab::get_test_presets();
    let futs = presets.into_iter().map(|preset| {
        let stores_ref = stores.inner();
        let req = sensor_lab::SensorRunRequest {
            sensor_id: preset.sensor_id,
            target: preset.target,
            port: preset.port,
            param: preset.param,
            ..Default::default()
        };
        async move { sensor_lab::run_sensor_probe(&req, stores_ref, device_count).await }
    });
    Json(futures::future::join_all(futs).await)
}

#[post("/api/sensors/push/<token>", data = "<payload>")]
async fn ingest_push_sensor(
    _auth: ManageDevices,
    token: &str,
    payload: Json<serde_json::Value>,
    stores: &State<sensor_lab::SensorRuntimeStores>,
) -> Json<serde_json::Value> {
    let bucket = stores.record_push(token, payload.into_inner()).await;
    Json(json!({
        "status": "accepted",
        "count": bucket.count,
        "last_updated_utc": bucket.last_updated_utc,
    }))
}

#[post("/api/sensors/packet/<kind>")]
async fn ingest_packet_sensor(
    _auth: ManageDevices,
    kind: &str,
    stores: &State<sensor_lab::SensorRuntimeStores>,
) -> Json<serde_json::Value> {
    stores
        .record_flow(
            &[kind],
            sensor_lab::FlowRecord {
                protocol: kind.to_string(),
                src_ip: "127.0.0.1".into(),
                dst_ip: "collector".into(),
                dst_port: if kind.contains("syslog") { 514 } else if kind.contains("sflow") { 6343 } else if kind.contains("trap") { 162 } else { 2055 },
                bytes: 512,
                packets: 1,
                summary: format!("Sample {} telemetry packet recorded", kind),
                timestamp_utc: chrono::Utc::now().to_rfc3339(),
            },
        )
        .await;
    let count = stores.packet_counters.read().await.get(kind).copied().unwrap_or(1);
    Json(json!({
        "status": "recorded",
        "kind": kind,
        "count": count,
    }))
}

#[get("/api/flows/toplists")]
async fn get_flow_toplists(
    _auth: Auth,
    stores: &State<sensor_lab::SensorRuntimeStores>,
) -> Json<sensor_lab::FlowToplistResponse> {
    Json(stores.get_toplists().await)
}

#[get("/api/templates")]
async fn get_device_templates(_auth: Auth, db: &State<Database>) -> Json<Vec<DeviceTemplate>> {
    Json(db.get_device_templates().unwrap_or_default())
}

#[derive(Deserialize)]
struct CreateTemplateReq {
    name: String,
    category: String,
    sensors: Vec<SensorType>,
    #[serde(default)]
    prtg_sensors: Vec<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    http_path: Option<String>,
    #[serde(default)]
    match_ports: Vec<u16>,
}

#[post("/api/templates", data = "<req>")]
async fn save_device_template_api(
    _auth: ManageDevices,
    req: Json<CreateTemplateReq>,
    db: &State<Database>,
) -> Result<Json<DeviceTemplate>, Status> {
    if req.name.trim().is_empty() || (req.sensors.is_empty() && req.prtg_sensors.is_empty()) {
        return Err(Status::BadRequest);
    }
    let tpl = DeviceTemplate {
        id: String::new(),
        name: req.name.trim().to_string(),
        category: req.category.clone(),
        sensors: req.sensors.clone(),
        prtg_sensors: req.prtg_sensors.clone(),
        port: req.port,
        http_path: req.http_path.clone(),
        match_ports: req.match_ports.clone(),
        created_at: String::new(),
    };
    db.save_device_template(&tpl)
        .map(Json)
        .map_err(|_| Status::InternalServerError)
}

#[delete("/api/templates/<id>")]
async fn delete_device_template_api(_auth: ManageDevices, id: &str, db: &State<Database>) -> Status {
    match db.delete_device_template(id) {
        Ok(_) => Status::Ok,
        Err(_) => Status::InternalServerError,
    }
}

#[get("/api/tickets")]
async fn get_tickets_api(_auth: ViewLogs, db: &State<Database>) -> Json<Vec<IncidentTicket>> {
    Json(db.get_tickets().unwrap_or_default())
}

#[derive(Deserialize)]
struct CreateTicketReq {
    device_name: String,
    device_ip: String,
    title: String,
    #[serde(default)]
    description: String,
    #[serde(default = "default_sev")]
    severity: String,
}
fn default_sev() -> String {
    "critical".to_string()
}

#[post("/api/tickets", data = "<req>")]
async fn create_ticket_api(
    _auth: ManageDevices,
    req: Json<CreateTicketReq>,
    db: &State<Database>,
) -> Result<Json<IncidentTicket>, Status> {
    db.open_incident_ticket(
        &req.device_name,
        &req.device_ip,
        &req.title,
        &req.description,
        &req.severity,
    )
    .map(Json)
    .map_err(|_| Status::InternalServerError)
}

#[derive(Deserialize)]
struct UpdateTicketReq {
    status: Option<String>,
    assignee: Option<String>,
    notes: Option<String>,
}

#[put("/api/tickets/<id>", data = "<req>")]
async fn update_ticket_api(
    _auth: ManageDevices,
    id: &str,
    req: Json<UpdateTicketReq>,
    db: &State<Database>,
) -> Status {
    match db.update_ticket(
        id,
        req.status.as_deref(),
        req.assignee.as_deref(),
        req.notes.as_deref(),
    ) {
        Ok(_) => Status::Ok,
        Err(_) => Status::InternalServerError,
    }
}

#[allow(clippy::too_many_arguments)]
async fn apply_probe_results_pipeline(
    results: Vec<ProbeDeviceResult>,
    db: &Database,
    devices_arc: &SharedDevices,
    email_service: &EmailService,
    alerted_down_devices: &mut HashSet<String>,
    elapsed_secs: u64,
    only_device_ids: Option<&HashSet<String>>,
    orig_configs: Option<&HashMap<String, ModelDevice>>,
) {
    let alerts_suppressed = db
        .alerts_suppressed(&chrono::Utc::now().to_rfc3339())
        .unwrap_or(true);
    let site_cfg = db.get_site_settings().unwrap_or_default();
    let email_enabled = site_cfg.alert_emails_enabled;
    let webhook_target = site_cfg.webhook_url.clone().filter(|u| !u.trim().is_empty());

    let mut down_parents: HashSet<String> = HashSet::new();
    for res in &results {
        if res.health_status == "Down" {
            down_parents.insert(res.device_name.clone());
            down_parents.insert(res.device_ip.clone());
        }
    }

    let now_local = Local::now();
    let sample_ts = now_local.format("%Y-%m-%d %H:%M:%S").to_string();
    let now_utc = chrono::Utc::now();
    let now_utc_iso = now_utc.to_rfc3339();
    let mut alerted_transitions: HashMap<String, bool> = HashMap::new();
    let mut rtt_by_device_id: HashMap<String, f64> = HashMap::new();
    let mut updated_ids: Vec<String> = Vec::new();

    {
        let mut devices_locked = devices_arc.lock().await;
        let device_index: HashMap<String, usize> = devices_locked
            .iter()
            .enumerate()
            .filter_map(|(i, d)| d.id.clone().map(|id| (id, i)))
            .collect();
        alerted_down_devices.retain(|id| device_index.contains_key(id));

        for mut res in results {
            if let Some(allowed) = only_device_ids {
                if !allowed.contains(&res.device_id) {
                    continue;
                }
            }
            let Some(&idx) = device_index.get(&res.device_id) else {
                continue;
            };
            let device = &mut devices_locked[idx];
            if let Some(expected) = orig_configs.and_then(|m| m.get(&res.device_id)) {
                if !device.same_monitor_config(expected) {
                    continue;
                }
            }
            if device.paused && res.health_status != "Paused" {
                continue;
            }
            if res.health_status != "Paused" {
                let parent_down = device
                    .parent_device
                    .as_deref()
                    .map(|p| !p.trim().is_empty() && down_parents.contains(p.trim()))
                    .unwrap_or(false);
                if parent_down && !device.paused {
                    res.health_status = "Paused (Dependency)".into();
                }
            }

            let health = res.health_status.as_str();
            if !alerts_suppressed {
                match health {
                    "Down" if alerted_down_devices.insert(res.device_id.clone()) => {
                        alerted_transitions.insert(res.device_id.clone(), true);
                    }
                    "Up" if alerted_down_devices.remove(&res.device_id) => {
                        alerted_transitions.insert(res.device_id.clone(), false);
                    }
                    _ => {}
                }
            }

            if let Some(rtt) = res.ping_rtt_ms {
                rtt_by_device_id.insert(res.device_id.clone(), rtt);
            }
            for (ch_name, ch_val, ch_unit) in &res.channel_values {
                let _ = db.add_channel_sample(
                    &device.name,
                    ch_name,
                    *ch_val,
                    ch_unit,
                    res.ping_status.as_deref().unwrap_or(health),
                    &sample_ts,
                );
            }
            if let Some(bw) = res.bandwidth_usage {
                let bytes_delta = (bw * 125_000.0 * (elapsed_secs.max(1) as f64)) as i64;
                let _ = db.record_traffic_volume(
                    &res.device_id,
                    &device.name,
                    "core:Bandwidth",
                    bw,
                    bytes_delta,
                    &now_utc_iso,
                );
            }

            device.ping_status = res.ping_status.clone();
            device.port_status = res.port_status.clone();
            device.health_status = Some(res.health_status.clone());
            device.http_status = res.http_status.clone();
            device.bandwidth_usage = res.bandwidth_usage;
            device.ssl_status = res.ssl_status.clone();
            device.dns_status = res.dns_status.clone();
            device.db_status = res.db_status.clone();
            device.ssh_status = res.ssh_status.clone();
            device.smtp_status = res.smtp_status.clone();
            device.ntp_status = res.ntp_status.clone();
            device.ftp_status = res.ftp_status.clone();
            device.jitter_status = res.jitter_status.clone();
            device.http_latency = res.http_latency.clone();
            device.packet_loss = res.packet_loss.clone();
            device.cpu_load = res.cpu_load.clone();
            device.disk_space = res.disk_space.clone();
            device.ws_status = res.ws_status.clone();
            device.sensor_readings = res.sensor_readings.clone();

            let _ = db.update_device_statuses(
                &res.device_id,
                res.ping_status.as_deref(),
                res.http_status.as_deref(),
                res.bandwidth_usage,
                res.ssl_status.as_deref(),
                res.dns_status.as_deref(),
                res.db_status.as_deref(),
                res.ssh_status.as_deref(),
                res.smtp_status.as_deref(),
                res.ntp_status.as_deref(),
                res.ftp_status.as_deref(),
                res.jitter_status.as_deref(),
                res.http_latency.as_deref(),
                res.packet_loss.as_deref(),
                res.cpu_load.as_deref(),
                res.disk_space.as_deref(),
                res.ws_status.as_deref(),
                res.port_status.as_deref(),
                health,
                &device.sensor_readings,
            );
            updated_ids.push(res.device_id);
        }

        // Write history & dispatch host-level notifications
        let updated_set: HashSet<String> = updated_ids.into_iter().collect();
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .open(LOG_FILE)
            .map_err(|e| error!("Failed to open monitoring log: {}", e))
            .ok();

        for dev in devices_locked.iter() {
            let Some(dev_id) = dev.id.as_deref() else { continue; };
            if !updated_set.contains(dev_id) {
                continue;
            }
            let Some(health) = dev.health_status.as_deref() else { continue; };
            if matches!(health, "Paused" | "Paused (Dependency)" | "Checking") {
                continue;
            }
            let http_status = if dev.sensors.contains(&SensorType::Http)
                || dev.sensors.contains(&SensorType::Https)
            {
                dev.http_status.as_deref().unwrap_or("N/A")
            } else {
                "N/A"
            };
            let bandwidth = dev
                .bandwidth_usage
                .map_or_else(|| "N/A".to_string(), |b| format!("{b:.2} Mbps"));
            let ping_status_str = dev.ping_status.as_deref().unwrap_or("N/A");

            let log_entry = format!(
                "{} - {} ({}): Ping: {}, HTTP: {}, Bandwidth: {}\n",
                sample_ts, dev.name, dev.ip, ping_status_str, http_status, bandwidth
            );
            if let Some(log) = &mut file {
                let _ = log.write_all(log_entry.as_bytes());
            }
            let _ = db.add_sensor_log(
                Some(dev_id),
                &dev.name,
                &dev.ip,
                ping_status_str,
                http_status,
                &bandwidth,
                &sample_ts,
                Some(health),
            );

            if let Some(down) = alerted_transitions.get(dev_id) {
                let state = if *down { "down" } else { "recovered" };
                let _ = db.add_notification(
                    &dev.name,
                    &dev.ip,
                    &format!("{} ({}) is {}", dev.name, dev.ip, state),
                    &format!(
                        "Health: {} · Ping: {} · HTTP: {}",
                        health, ping_status_str, http_status
                    ),
                    if *down { "critical" } else { "info" },
                    &sample_ts,
                );
                if *down {
                    let _ = db.open_incident_ticket(
                        &dev.name,
                        &dev.ip,
                        &format!("{} ({}) has a monitoring failure", dev.name, dev.ip),
                        &format!(
                            "Automated incident: health={}, ping={}, HTTP={}",
                            health, ping_status_str, http_status
                        ),
                        "critical",
                    );
                }
                if let Some(ref wh_url) = webhook_target {
                    let wh_url_c = wh_url.clone();
                    let payload = json!({
                        "text": format!("[RustPing] {} ({}) is {} · PING: {} · HTTP: {}", dev.name, dev.ip, state, ping_status_str, http_status),
                        "device": dev.name,
                        "ip": dev.ip,
                        "state": state,
                        "health": health,
                        "ping": ping_status_str,
                        "http": http_status,
                        "timestamp": sample_ts,
                    });
                    tokio::spawn(async move {
                        if let Ok(client) = reqwest::Client::builder().timeout(Duration::from_secs(5)).build() {
                            let _ = client.post(wh_url_c).json(&payload).send().await;
                        }
                    });
                }
                if email_enabled {
                    let log_data = email::LogData {
                        recovered: !down,
                        device_ip: dev.ip.clone(),
                        category: dev.category.clone(),
                        date: now_local.format("%Y-%m-%d").to_string(),
                        time: now_local.format("%H:%M:%S").to_string(),
                        ping_status: ping_status_str.to_string(),
                        http_status: http_status.to_string(),
                        bandwidth: bandwidth.clone(),
                    };
                    let dname = dev.name.clone();
                    let email_c = email_service.clone();
                    tokio::spawn(async move {
                        if let Err(e) = email_c.send_email(&dname, &log_data).await {
                            debug!("Alert email skipped/failed for {}: {}", dname, e);
                        }
                    });
                }
            }
        }

        // Evaluate advanced per-sensor / sustained / traffic-rate / volume rules
        let rule_transitions = alerts::evaluate_alert_rules(
            db,
            &devices_locked,
            &rtt_by_device_id,
            alerts_suppressed,
            now_utc,
        );
        for tr in rule_transitions {
            let verb = if tr.recovered { "RECOVERED" } else { "TRIGGERED" };
            let sev = if tr.recovered { "info" } else { &tr.rule.severity };
            let title = format!("[Rule: {}] {} — {}", tr.rule.name, tr.device_name, verb);
            let msg = format!(
                "Metric: {} · Measured: {} · Threshold: {} {} ({} checks / {}s sustained)",
                tr.rule.metric,
                tr.measured_value,
                tr.rule.operator,
                tr.rule.threshold_text.as_deref().unwrap_or(&tr.rule.threshold_value.to_string()),
                tr.rule.consecutive_breaches,
                tr.rule.sustained_seconds
            );
            let _ = db.add_notification(&tr.device_name, &tr.device_ip, &title, &msg, sev, &sample_ts);
            if !tr.recovered && tr.rule.create_ticket {
                let _ = db.open_incident_ticket(&tr.device_name, &tr.device_ip, &title, &msg, sev);
            }
            if tr.rule.notify_webhook {
                if let Some(ref wh_url) = webhook_target {
                    let wh_url_c = wh_url.clone();
                    let payload = json!({
                        "text": format!("{title} · {msg}"),
                        "rule": tr.rule.name,
                        "device": tr.device_name,
                        "ip": tr.device_ip,
                        "recovered": tr.recovered,
                        "measured": tr.measured_value,
                        "severity": sev,
                        "timestamp": sample_ts,
                    });
                    tokio::spawn(async move {
                        if let Ok(client) = reqwest::Client::builder().timeout(Duration::from_secs(5)).build() {
                            let _ = client.post(wh_url_c).json(&payload).send().await;
                        }
                    });
                }
            }
            if tr.rule.notify_email && email_enabled {
                let html_body = format!(
                    "<div style='font-family:sans-serif;padding:20px;border:1px solid #e2e8f0'>\
                     <h2 style='margin:0 0 8px'>{}</h2>\
                     <p style='margin:0 0 8px;color:#334155'>{}</p>\
                     <small style='color:#64748b'>Target: {} ({}) at {}</small></div>",
                    email::html_escape(&title),
                    email::html_escape(&msg),
                    email::html_escape(&tr.device_name),
                    email::html_escape(&tr.device_ip),
                    email::html_escape(&sample_ts),
                );
                let email_c = email_service.clone();
                let title_c = title.clone();
                tokio::spawn(async move {
                    let _ = email_c.send_custom_html(&[], &title_c, &html_body).await;
                });
            }
        }
    }
}

#[get("/api/probes")]
async fn get_remote_probes_api(_auth: Auth, db: &State<Database>) -> Json<Vec<RemoteProbe>> {
    Json(db.get_remote_probes().unwrap_or_default())
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RegisterProbeReq {
    id: String,
    name: String,
    location: String,
    assigned_groups: Vec<String>,
    capabilities: Vec<String>,
}

#[post("/api/probes", data = "<req>")]
async fn create_remote_probe_api(
    auth: ManageDevices,
    req: Json<RegisterProbeReq>,
    db: &State<Database>,
) -> Result<Json<serde_json::Value>, Status> {
    if req.name.trim().is_empty() {
        return Err(Status::BadRequest);
    }
    let probe_id = if req.id.trim().is_empty() {
        format!("probe-{}", uuid::Uuid::new_v4().to_string().split('-').next().unwrap_or("branch"))
    } else {
        req.id.trim().to_string()
    };
    let raw_token = format!("rp_probe_{}", uuid::Uuid::new_v4().to_string().replace('-', ""));
    let token_hash = probe_agent::hash_probe_token(&raw_token);
    let caps = if req.capabilities.is_empty() {
        vec!["icmp".into(), "http".into(), "snmpv3".into(), "wmi".into(), "vmware".into(), "aws".into()]
    } else {
        req.capabilities.clone()
    };
    let loc = if req.location.trim().is_empty() {
        "Branch Site".to_string()
    } else {
        req.location.trim().to_string()
    };
    let probe = db
        .upsert_remote_probe_full(
            &probe_id,
            req.name.trim(),
            &loc,
            "online",
            0,
            0,
            Some("2.0.0"),
            &caps,
            &req.assigned_groups,
            Some(&token_hash),
        )
        .map_err(|_| Status::InternalServerError)?;
    let _ = db.log_audit(&auth.0.email, "REGISTER_PROBE", &format!("{} ({})", probe.name, probe.id));
    let launch_cmd = format!(
        "./target/release/RustPing --probe --server http://CENTRAL_HOST:8000 --probe-id {} --probe-token {} --name \"{}\" --location \"{}\"",
        probe.id, raw_token, probe.name, probe.location
    );
    Ok(Json(json!({
        "probe": probe,
        "deploy_token": raw_token,
        "launch_command": launch_cmd,
    })))
}

#[delete("/api/probes/<id>")]
async fn delete_remote_probe_api(
    auth: ManageDevices,
    id: &str,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Status {
    if db.delete_remote_probe(id).is_err() {
        return Status::InternalServerError;
    }
    let mut locked = devices.lock().await;
    for d in locked.iter_mut() {
        if d.probe_id.as_deref() == Some(id) {
            d.probe_id = None;
        }
    }
    let _ = db.log_audit(&auth.0.email, "DELETE_PROBE", id);
    Status::Ok
}

#[derive(Deserialize)]
struct ProbeHeartbeatReq {
    #[serde(default)]
    id: String,
    name: String,
    location: String,
    #[serde(default = "default_probe_status")]
    status: String,
    #[serde(default)]
    latency_ms: u64,
    #[serde(default)]
    queue_depth: u64,
}
fn default_probe_status() -> String {
    "online".to_string()
}

#[post("/api/probes/heartbeat", data = "<req>")]
async fn probe_heartbeat_api(
    auth: ProbeHeartbeatAuth,
    req: Json<ProbeHeartbeatReq>,
    db: &State<Database>,
) -> Result<Json<RemoteProbe>, Status> {
    if let Some(pid) = auth.via_probe_id.as_deref() {
        if pid != req.id {
            return Err(Status::Forbidden);
        }
    }
    db.upsert_remote_probe(
        &req.id,
        &req.name,
        &req.location,
        &req.status,
        req.latency_ms,
        req.queue_depth,
    )
    .map(Json)
    .map_err(|_| Status::InternalServerError)
}

#[get("/api/probes/<id>/config")]
async fn get_probe_config_api(
    id: &str,
    _auth: ProbePathAuth,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Json<ProbeConfigSync>, Status> {
    let probes = db.get_remote_probes().unwrap_or_default();
    let probe = probes.into_iter().find(|p| p.id == id);
    let (probe_name, config_version, assigned_groups) = match probe {
        Some(p) => (p.name, p.config_version, p.assigned_groups),
        None => (id.to_string(), 1, Vec::new()),
    };
    let _ = db.touch_remote_probe(id, 1, 0, None);
    let site_cfg = db.get_site_settings().unwrap_or_default();
    let alerts_suppressed = db
        .alerts_suppressed(&chrono::Utc::now().to_rfc3339())
        .unwrap_or(false);
    let locked = devices.lock().await;
    let assigned_devices: Vec<_> = locked
        .iter()
        .filter(|d| {
            d.probe_id.as_deref() == Some(id)
                || assigned_groups.iter().any(|g| d.category.eq_ignore_ascii_case(g))
        })
        .map(probe_agent::device_to_probe_config)
        .collect();
    Ok(Json(ProbeConfigSync {
        probe_id: id.to_string(),
        probe_name,
        config_version,
        poll_interval_secs: (site_cfg.refresh_rate / 1000).clamp(3, 60) as u64,
        alerts_suppressed,
        server_time_utc: chrono::Utc::now().to_rfc3339(),
        devices: assigned_devices,
    }))
}

#[post("/api/probes/<id>/results", data = "<batch>")]
async fn post_probe_results_api(
    id: &str,
    _auth: ProbePathAuth,
    batch: Json<ProbeResultsBatch>,
    db: &State<Database>,
    devices: &State<SharedDevices>,
    email_service: &State<EmailService>,
) -> Result<Json<serde_json::Value>, Status> {
    let ver = (!batch.version.trim().is_empty()).then_some(batch.version.as_str());
    let _ = db.touch_remote_probe(id, batch.latency_ms, batch.queue_depth, ver);

    let probes = db.get_remote_probes().unwrap_or_default();
    let assigned_groups = probes
        .into_iter()
        .find(|p| p.id == id)
        .map(|p| p.assigned_groups)
        .unwrap_or_default();
    let allowed_ids: HashSet<String> = {
        let locked = devices.lock().await;
        locked
            .iter()
            .filter(|d| {
                d.probe_id.as_deref() == Some(id)
                    || assigned_groups.iter().any(|g| d.category.eq_ignore_ascii_case(g))
            })
            .filter_map(|d| d.id.clone())
            .collect()
    };

    let ingested_count = batch
        .results
        .iter()
        .filter(|r| allowed_ids.contains(&r.device_id))
        .count();
    let mut dummy_down = HashSet::new();
    apply_probe_results_pipeline(
        batch.into_inner().results,
        db.inner(),
        devices.inner(),
        email_service.inner(),
        &mut dummy_down,
        5,
        Some(&allowed_ids),
        None,
    )
    .await;

    Ok(Json(json!({ "ok": true, "probe_id": id, "ingested": ingested_count })))
}

#[post("/api/discovery/inspect", data = "<req>")]
async fn inspect_deep_discovery_api(
    _auth: ManageDevices,
    req: Json<discovery::DeepDiscoveryRequest>,
    db: &State<Database>,
) -> Json<models::DeepDiscoveryResult> {
    let tpls = db.get_device_templates().unwrap_or_default();
    Json(discovery::run_deep_discovery(&req, &tpls).await)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ProvisionDiscoveryReq {
    device_id: Option<String>,
    device_name: String,
    ip: String,
    category: String,
    probe_id: Option<String>,
    snmp_version: Option<String>,
    snmp_community: Option<String>,
    snmp_username: Option<String>,
    snmp_security_level: Option<String>,
    snmp_auth_protocol: Option<String>,
    snmp_auth_password: Option<String>,
    snmp_priv_protocol: Option<String>,
    snmp_priv_password: Option<String>,
    credential_username: Option<String>,
    credential_password: Option<String>,
    insecure_tls: bool,
    create_child_vms: bool,
    objects: Vec<DiscoveredObject>,
}

fn parse_core_sensor(name: &str) -> Option<SensorType> {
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

#[post("/api/discovery/provision", data = "<req>")]
async fn provision_discovered_objects_api(
    auth: ManageDevices,
    req: Json<ProvisionDiscoveryReq>,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Json<serde_json::Value>, Status> {
    if req.ip.trim().is_empty() || req.device_name.trim().is_empty() {
        return Err(Status::BadRequest);
    }
    let mut core_sensors: Vec<SensorType> = Vec::new();
    let mut prtg_sensors: Vec<String> = Vec::new();
    let mut sensor_settings: HashMap<String, SensorSettings> = HashMap::new();
    let mut child_vms: Vec<DiscoveredObject> = Vec::new();

    for obj in req.objects.iter().filter(|o| o.selected) {
        if req.create_child_vms && matches!(obj.kind.as_str(), "vm" | "container") {
            child_vms.push(obj.clone());
            continue;
        }
        if obj.recommended_sensor_kind == "core" {
            if let Some(st) = parse_core_sensor(&obj.recommended_sensor_id) {
                if !core_sensors.contains(&st) {
                    core_sensors.push(st);
                }
                let key = st.attachment_key();
                sensor_settings.entry(key).or_insert_with(|| SensorSettings {
                    label: Some(obj.name.clone()),
                    target: (!obj.target.is_empty()).then(|| obj.target.clone()),
                    port: obj.port,
                    param: obj.param.clone(),
                    insecure_tls: req.insecure_tls,
                    ..Default::default()
                });
            }
        } else if !obj.recommended_sensor_id.trim().is_empty() {
            let sid = obj.recommended_sensor_id.trim().to_string();
            if !prtg_sensors.contains(&sid) {
                prtg_sensors.push(sid.clone());
            }
            let key = format!("prtg:{sid}");
            sensor_settings.entry(key).or_insert_with(|| SensorSettings {
                label: Some(obj.name.clone()),
                target: (!obj.target.is_empty()).then(|| obj.target.clone()),
                port: obj.port,
                param: obj.param.clone(),
                insecure_tls: req.insecure_tls,
                ..Default::default()
            });
        }
    }
    if core_sensors.is_empty() && prtg_sensors.is_empty() {
        core_sensors.push(SensorType::Ping);
    }

    let mut locked = devices.lock().await;
    let existing = req
        .device_id
        .as_deref()
        .and_then(|id| locked.iter().find(|d| d.id.as_deref() == Some(id)).cloned())
        .or_else(|| locked.iter().find(|d| d.name == req.device_name.trim()).cloned());

    let mut dev = if let Some(mut ex) = existing {
        for s in core_sensors {
            if !ex.sensors.contains(&s) {
                ex.sensors.push(s);
            }
        }
        for ps in prtg_sensors {
            if !ex.prtg_sensors.contains(&ps) {
                ex.prtg_sensors.push(ps);
            }
        }
        for (k, v) in sensor_settings {
            ex.sensor_settings.insert(k, v);
        }
        ex
    } else {
        ModelDevice {
            id: None,
            name: req.device_name.trim().to_string(),
            ip: req.ip.trim().to_string(),
            category: if req.category.trim().is_empty() {
                "Infrastructure".into()
            } else {
                req.category.trim().to_string()
            },
            sensors: core_sensors,
            prtg_sensors,
            sensor_settings,
            sensor_readings: HashMap::new(),
            paused: false,
            http_path: None,
            port: None,
            snmp_community: req.snmp_community.clone(),
            snmp_version: req.snmp_version.clone(),
            snmp_username: req.snmp_username.clone(),
            snmp_security_level: req.snmp_security_level.clone(),
            snmp_auth_protocol: req.snmp_auth_protocol.clone(),
            snmp_auth_password: req.snmp_auth_password.clone(),
            snmp_priv_protocol: req.snmp_priv_protocol.clone(),
            snmp_priv_password: req.snmp_priv_password.clone(),
            credential_username: req.credential_username.clone(),
            credential_password: req.credential_password.clone(),
            cloud_region: None,
            insecure_tls: req.insecure_tls,
            probe_id: req.probe_id.clone().filter(|p| !p.trim().is_empty()),
            parent_device: None,
            ping_status: None,
            port_status: None,
            health_status: None,
            http_status: None,
            bandwidth_usage: None,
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
        }
    };

    let saved_id = db.save_device(&dev).map_err(|_| Status::InternalServerError)?;
    dev.id = Some(saved_id.clone());
    if let Some(slot) = locked.iter_mut().find(|d| d.id.as_deref() == Some(&saved_id)) {
        *slot = dev.clone();
    } else {
        locked.push(dev.clone());
    }

    let mut children_created = 0usize;
    for vm in child_vms {
        let vm_name = format!("{} · {}", dev.name, vm.name);
        if locked.iter().any(|d| d.name == vm_name) {
            continue;
        }
        let mut vm_dev = ModelDevice {
            id: None,
            name: vm_name,
            ip: if vm.target.is_empty() { dev.ip.clone() } else { vm.target.clone() },
            category: "Virtualization".into(),
            sensors: vec![],
            prtg_sensors: vec![vm.recommended_sensor_id.clone()],
            sensor_settings: HashMap::from([(
                format!("prtg:{}", vm.recommended_sensor_id),
                SensorSettings {
                    label: Some(vm.name.clone()),
                    target: (!vm.target.is_empty()).then(|| vm.target.clone()),
                    port: vm.port,
                    param: vm.param.clone(),
                    insecure_tls: req.insecure_tls,
                    ..Default::default()
                },
            )]),
            sensor_readings: HashMap::new(),
            paused: false,
            http_path: None,
            port: vm.port,
            snmp_community: None,
            snmp_version: None,
            snmp_username: None,
            snmp_security_level: None,
            snmp_auth_protocol: None,
            snmp_auth_password: None,
            snmp_priv_protocol: None,
            snmp_priv_password: None,
            credential_username: req.credential_username.clone(),
            credential_password: req.credential_password.clone(),
            cloud_region: None,
            insecure_tls: req.insecure_tls,
            probe_id: dev.probe_id.clone(),
            parent_device: Some(dev.name.clone()),
            ping_status: None,
            port_status: None,
            health_status: None,
            http_status: None,
            bandwidth_usage: None,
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
        };
        if let Ok(cid) = db.save_device(&vm_dev) {
            vm_dev.id = Some(cid);
            locked.push(vm_dev);
            children_created += 1;
        }
    }

    let _ = db.log_audit(
        &auth.0.email,
        "PROVISION_DISCOVERY",
        &format!("Provisioned {} sensors on {} (+{} VM child hosts)", dev.sensors.len() + dev.prtg_sensors.len(), dev.name, children_created),
    );
    Ok(Json(json!({ "ok": true, "device_id": saved_id, "children_created": children_created })))
}

#[get("/api/dashboards")]
async fn get_custom_dashboards_api(_auth: Auth, db: &State<Database>) -> Json<Vec<CustomDashboard>> {
    Json(db.get_custom_dashboards().unwrap_or_default())
}

#[post("/api/dashboards", data = "<dash>")]
async fn create_custom_dashboard_api(
    auth: ManageSettings,
    dash: Json<CustomDashboard>,
    db: &State<Database>,
) -> Result<Json<CustomDashboard>, Status> {
    save_custom_dashboard_inner(&auth, None, dash.into_inner(), db)
}

#[put("/api/dashboards/<id>", data = "<dash>")]
async fn update_custom_dashboard_api(
    auth: ManageSettings,
    id: &str,
    dash: Json<CustomDashboard>,
    db: &State<Database>,
) -> Result<Json<CustomDashboard>, Status> {
    save_custom_dashboard_inner(&auth, Some(id), dash.into_inner(), db)
}

fn save_custom_dashboard_inner(
    auth: &ManageSettings,
    id_override: Option<&str>,
    mut d: CustomDashboard,
    db: &Database,
) -> Result<Json<CustomDashboard>, Status> {
    if let Some(id) = id_override {
        d.id = id.to_string();
    }
    if d.title.trim().is_empty()
        || d.slug.trim().is_empty()
        || !d.slug.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(Status::BadRequest);
    }
    d.title = d.title.trim().to_string();
    d.slug = d.slug.trim().to_string();
    // Sanitize external URLs on widgets and background to http(s) only
    for w in &mut d.widgets {
        for opt in [&mut w.external_url, &mut w.image_url] {
            if let Some(url) = opt.as_deref() {
                let u = url.trim();
                if !u.is_empty() && !u.starts_with("http://") && !u.starts_with("https://") {
                    return Err(Status::BadRequest);
                }
            }
        }
    }
    if let Some(bg) = d.background_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !bg.starts_with("http://") && !bg.starts_with("https://") && !bg.starts_with('/') {
            return Err(Status::BadRequest);
        }
    }
    let saved = db.save_custom_dashboard(&d).map_err(|err| match err {
        rusqlite::Error::SqliteFailure(c, _) if c.code == rusqlite::ErrorCode::ConstraintViolation => {
            Status::Conflict
        }
        _ => Status::InternalServerError,
    })?;
    let _ = db.log_audit(&auth.0.email, "SAVE_CUSTOM_DASHBOARD", &saved.title);
    Ok(Json(saved))
}

#[delete("/api/dashboards/<id>")]
async fn delete_custom_dashboard_api(
    auth: ManageSettings,
    id: &str,
    db: &State<Database>,
) -> Status {
    match db.delete_custom_dashboard(id) {
        Ok(_) => {
            let _ = db.log_audit(&auth.0.email, "DELETE_CUSTOM_DASHBOARD", id);
            Status::Ok
        }
        Err(_) => Status::InternalServerError,
    }
}

#[get("/api/dashboards/<id>/data")]
async fn get_custom_dashboard_data_api(
    _auth: Auth,
    id: &str,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Json<serde_json::Value>, Status> {
    let dash = db
        .get_custom_dashboards()
        .unwrap_or_default()
        .into_iter()
        .find(|d| d.id == id || d.slug == id)
        .ok_or(Status::NotFound)?;
    let devs = devices.lock().await.clone();
    let volume = db
        .get_traffic_volume_summary(&(chrono::Utc::now() - chrono::Duration::hours(24)).to_rfc3339())
        .unwrap_or_default();
    let alert_states = db.get_alert_rule_states().unwrap_or_default();
    let mut series_by_widget = HashMap::new();
    for w in &dash.widgets {
        if w.widget_type == "metric_chart" {
            if let Some(dev) = w
                .device_id
                .as_deref()
                .and_then(|did| devs.iter().find(|d| d.id.as_deref() == Some(did) || d.name == did))
            {
                let samples = db
                    .get_channel_samples_for_device(
                        &dev.name,
                        w.channel_name.as_deref().filter(|s| !s.is_empty()),
                        30,
                    )
                    .unwrap_or_default();
                series_by_widget.insert(w.id.clone(), samples);
            }
        }
    }
    Ok(Json(json!({
        "dashboard": dash,
        "devices": devs,
        "series": series_by_widget,
        "traffic_volume": volume,
        "alert_states": alert_states,
    })))
}

#[get("/dashboard/<slug>")]
fn render_public_custom_dashboard(
    slug: &str,
    auth: Option<Auth>,
    db: &State<Database>,
) -> Result<StatusHtml, Status> {
    let dash = db
        .get_custom_dashboard_by_slug(slug)
        .map_err(|_| Status::InternalServerError)?
        .ok_or(Status::NotFound)?;
    if !dash.is_public
        && !auth
            .as_ref()
            .is_some_and(|a| a.0.permissions.manage_settings)
    {
        return Err(Status::NotFound);
    }
    let devices = db.get_devices().unwrap_or_default();
    let up = devices.iter().filter(|d| d.health_status.as_deref() == Some("Up")).count();
    let down = devices.iter().filter(|d| d.health_status.as_deref() == Some("Down")).count();

    let mut cards = String::new();
    for w in &dash.widgets {
        let span = w.col_span.clamp(3, 12);
        let body = match w.widget_type.as_str() {
            "kpi_summary" => format!(
                "<div class='kpi'><span>{} Up</span> · <span class='down'>{} Down</span> · <b>{} Total</b></div>",
                up, down, devices.len()
            ),
            "device_status" | "sensor_gauge" | "map_node" => {
                let target = w.device_id.as_deref().and_then(|did| {
                    devices.iter().find(|d| d.id.as_deref() == Some(did) || d.name == did)
                });
                match target {
                    Some(d) => {
                        let st = d.health_status.as_deref().unwrap_or("Checking");
                        let cls = if st == "Down" { "down" } else if st == "Up" { "up" } else { "warn" };
                        format!(
                            "<div><strong>{}</strong> <span class='badge {cls}'>{st}</span><div class='sub'>{}</div></div>",
                            email::html_escape(&d.name),
                            email::html_escape(&d.category),
                        )
                    }
                    None => "<div class='sub'>No bound target</div>".into(),
                }
            }
            "external_object" => {
                let link_html = w
                    .external_url
                    .as_deref()
                    .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
                    .map(|u| {
                        format!(
                            "<a href='{}' target='_blank' rel='noopener noreferrer'>Open External Resource &rarr;</a>",
                            email::html_escape(u)
                        )
                    })
                    .unwrap_or_default();
                let img_html = w
                    .image_url
                    .as_deref()
                    .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
                    .map(|u| {
                        format!(
                            "<img src='{}' alt='' style='max-width:100%;max-height:140px;object-fit:contain;margin-top:8px'/>",
                            email::html_escape(u)
                        )
                    })
                    .unwrap_or_default();
                format!(
                    "<p>{}</p>{link_html}{img_html}",
                    email::html_escape(w.notes.as_deref().unwrap_or(""))
                )
            }
            _ => format!(
                "<div class='sub'>{} · Live Telemetry Widget</div>",
                email::html_escape(&w.widget_type)
            ),
        };
        cards.push_str(&format!(
            "<section class='card' style='grid-column: span {span}'><small>{}</small><h3>{}</h3>{body}</section>",
            email::html_escape(&w.widget_type.to_uppercase()),
            email::html_escape(&w.title)
        ));
    }

    let title = email::html_escape(&dash.title);
    let desc = email::html_escape(&dash.description);
    let refresh = dash.refresh_seconds.clamp(5, 300);
    Ok(StatusHtml {
        cache: rocket::http::Header::new("Cache-Control", "no-store"),
        body: rocket::response::content::RawHtml(format!(
            r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="{refresh}"><title>{title}</title><style>:root{{color-scheme:light dark}}body{{margin:0;padding:24px;background:#f5f7fa;font-family:Inter,-apple-system,Segoe UI,sans-serif;color:#0f172a}}.wrap{{max-width:1180px;margin:0 auto}}.head{{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;border-bottom:1px solid #e2e8f0;padding-bottom:14px;margin-bottom:18px}}.head h1{{margin:0;font-size:24px;letter-spacing:-.02em}}.grid{{display:grid;grid-template-columns:repeat(12,1fr);gap:14px}}.card{{background:#fff;border:1px solid #e2e8f0;padding:16px;min-width:0}}.card small{{font:700 10px monospace;color:#64748b;letter-spacing:.08em}}.card h3{{margin:6px 0 10px;font-size:15px}}.kpi{{font-size:16px}}.kpi span{{color:#15803d;font-weight:700}}.kpi .down{{color:#dc2626}}.badge{{padding:3px 8px;font-size:11px;font-weight:700;display:inline-block}}.badge.up{{background:#dcfce7;color:#15803d}}.badge.down{{background:#fee2e2;color:#dc2626}}.badge.warn{{background:#fef3c7;color:#b45309}}.sub{{font-size:12px;color:#64748b;margin-top:6px}}.card a{{color:#15803d;font-weight:600;text-decoration:none;display:inline-block;margin-top:6px}}@media (max-width:780px){{body{{padding:14px}}.grid{{grid-template-columns:1fr}}.card{{grid-column:span 1 !important}}}}@media (prefers-color-scheme:dark){{body{{background:#171922;color:#e2e8f0}}.head{{border-color:#363b4d}}.card{{background:#232633;border-color:#363b4d}}.sub,.card small{{color:#a4aabd}}}}</style></head><body><div class="wrap"><div class="head"><div><h1>{title}</h1><p class="sub">{desc}</p></div><small>© 2026 RustPing · Auto-refresh {refresh}s</small></div><div class="grid">{cards}</div></div></body></html>"#
        )),
    })
}

#[get("/api/alert-rules")]
async fn get_alert_rules_api(_auth: Auth, db: &State<Database>) -> Json<serde_json::Value> {
    let rules = db.get_alert_rules().unwrap_or_default();
    let states = db.get_alert_rule_states().unwrap_or_default();
    Json(json!({ "rules": rules, "states": states }))
}

#[post("/api/alert-rules", data = "<rule>")]
async fn create_alert_rule_api(
    auth: ManageSettings,
    rule: Json<AlertRule>,
    db: &State<Database>,
) -> Result<Json<AlertRule>, Status> {
    let mut r = rule.into_inner();
    if r.name.trim().is_empty() || r.metric.trim().is_empty() {
        return Err(Status::BadRequest);
    }
    r.id = String::new();
    r.consecutive_breaches = r.consecutive_breaches.max(1);
    r.window_minutes = r.window_minutes.max(1);
    if r.severity.is_empty() {
        r.severity = "critical".into();
    }
    let saved = db.save_alert_rule(&r).map_err(|_| Status::InternalServerError)?;
    let _ = db.log_audit(&auth.0.email, "CREATE_ALERT_RULE", &saved.name);
    Ok(Json(saved))
}

#[put("/api/alert-rules/<id>", data = "<rule>")]
async fn update_alert_rule_api(
    auth: ManageSettings,
    id: &str,
    rule: Json<AlertRule>,
    db: &State<Database>,
) -> Result<Json<AlertRule>, Status> {
    let mut r = rule.into_inner();
    r.id = id.to_string();
    r.consecutive_breaches = r.consecutive_breaches.max(1);
    r.window_minutes = r.window_minutes.max(1);
    let saved = db.save_alert_rule(&r).map_err(|_| Status::InternalServerError)?;
    let _ = db.log_audit(&auth.0.email, "UPDATE_ALERT_RULE", &saved.name);
    Ok(Json(saved))
}

#[delete("/api/alert-rules/<id>")]
async fn delete_alert_rule_api(auth: ManageSettings, id: &str, db: &State<Database>) -> Status {
    match db.delete_alert_rule(id) {
        Ok(_) => {
            let _ = db.log_audit(&auth.0.email, "DELETE_ALERT_RULE", id);
            Status::Ok
        }
        Err(_) => Status::InternalServerError,
    }
}

#[get("/api/analytics/traffic-volume?<window_minutes>")]
async fn get_traffic_volume_api(
    _auth: Auth,
    window_minutes: Option<i64>,
    db: &State<Database>,
) -> Json<Vec<serde_json::Value>> {
    let mins = window_minutes.unwrap_or(1440).clamp(5, 43200);
    let since = (chrono::Utc::now() - chrono::Duration::minutes(mins)).to_rfc3339();
    Json(db.get_traffic_volume_summary(&since).unwrap_or_default())
}

#[get("/api/analytics/device-history/<device_name>")]
async fn get_device_channel_history_api(
    _auth: Auth,
    device_name: &str,
    db: &State<Database>,
) -> Json<Vec<serde_json::Value>> {
    Json(
        db.get_channel_samples_for_device(device_name, None, 120)
            .unwrap_or_default(),
    )
}

#[get("/api/report-templates")]
async fn get_report_templates_api(_auth: Auth, db: &State<Database>) -> Json<Vec<ReportTemplate>> {
    Json(db.get_report_templates().unwrap_or_default())
}

#[post("/api/report-templates", data = "<tpl>")]
async fn save_report_template_api(
    auth: ManageSettings,
    tpl: Json<ReportTemplate>,
    db: &State<Database>,
) -> Result<Json<ReportTemplate>, Status> {
    let mut t = tpl.into_inner();
    if t.name.trim().is_empty() {
        return Err(Status::BadRequest);
    }
    if t.team.trim().is_empty() {
        t.team = "Operations".into();
    }
    let saved = db.save_report_template(&t).map_err(|_| Status::InternalServerError)?;
    let _ = db.log_audit(&auth.0.email, "SAVE_REPORT_TEMPLATE", &saved.name);
    Ok(Json(saved))
}

#[put("/api/report-templates/<id>", data = "<tpl>")]
async fn update_report_template_api(
    auth: ManageSettings,
    id: &str,
    tpl: Json<ReportTemplate>,
    db: &State<Database>,
) -> Result<Json<ReportTemplate>, Status> {
    let mut t = tpl.into_inner();
    t.id = id.to_string();
    let saved = db.save_report_template(&t).map_err(|_| Status::InternalServerError)?;
    let _ = db.log_audit(&auth.0.email, "UPDATE_REPORT_TEMPLATE", &saved.name);
    Ok(Json(saved))
}

#[delete("/api/report-templates/<id>")]
async fn delete_report_template_api(_auth: ManageSettings, id: &str, db: &State<Database>) -> Status {
    match db.delete_report_template(id) {
        Ok(_) => Status::Ok,
        Err(_) => Status::InternalServerError,
    }
}

#[get("/api/report-schedules")]
async fn get_report_schedules_api(_auth: Auth, db: &State<Database>) -> Json<Vec<ReportSchedule>> {
    Json(db.get_report_schedules().unwrap_or_default())
}

#[post("/api/report-schedules", data = "<sched>")]
async fn save_report_schedule_api(
    auth: ManageSettings,
    sched: Json<ReportSchedule>,
    db: &State<Database>,
) -> Result<Json<ReportSchedule>, Status> {
    let mut s = sched.into_inner();
    if s.name.trim().is_empty() || s.template_id.trim().is_empty() {
        return Err(Status::BadRequest);
    }
    if s.next_run_at.trim().is_empty() {
        s.next_run_at = reports_engine::compute_next_run_iso(&s.frequency, chrono::Utc::now());
    }
    let saved = db.save_report_schedule(&s).map_err(|_| Status::InternalServerError)?;
    let _ = db.log_audit(&auth.0.email, "SAVE_REPORT_SCHEDULE", &saved.name);
    Ok(Json(saved))
}

#[put("/api/report-schedules/<id>", data = "<sched>")]
async fn update_report_schedule_api(
    auth: ManageSettings,
    id: &str,
    sched: Json<ReportSchedule>,
    db: &State<Database>,
) -> Result<Json<ReportSchedule>, Status> {
    let mut s = sched.into_inner();
    s.id = id.to_string();
    let saved = db.save_report_schedule(&s).map_err(|_| Status::InternalServerError)?;
    let _ = db.log_audit(&auth.0.email, "UPDATE_REPORT_SCHEDULE", &saved.name);
    Ok(Json(saved))
}

#[delete("/api/report-schedules/<id>")]
async fn delete_report_schedule_api(_auth: ManageSettings, id: &str, db: &State<Database>) -> Status {
    match db.delete_report_schedule(id) {
        Ok(_) => Status::Ok,
        Err(_) => Status::InternalServerError,
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct GenerateCustomReportReq {
    start_date: Option<String>,
    end_date: Option<String>,
    recipients: Option<String>,
}

#[post("/api/report-templates/<id>/generate", data = "<req>")]
async fn generate_report_template_custom_api(
    auth: ManageSettings,
    id: &str,
    req: Json<GenerateCustomReportReq>,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Json<GeneratedReport>, Status> {
    let tpl = db
        .get_report_templates()
        .unwrap_or_default()
        .into_iter()
        .find(|t| t.id == id)
        .ok_or(Status::NotFound)?;
    let today = chrono::Local::now().date_naive();
    let start = reports_engine::validate_date_or_default(
        req.start_date.as_deref(),
        today - chrono::Duration::days(6),
    );
    let end = reports_engine::validate_date_or_default(req.end_date.as_deref(), today);
    let devs = devices.lock().await.clone();
    let rep = reports_engine::generate_report_for_dates(
        db,
        &devs,
        &tpl,
        &start,
        &end,
        None,
        req.recipients.as_deref().unwrap_or(""),
    )
    .map_err(|_| Status::InternalServerError)?;
    let _ = db.log_audit(
        &auth.0.email,
        "GENERATE_CUSTOM_REPORT",
        &format!("{} ({start}..{end})", tpl.name),
    );
    Ok(Json(rep))
}

#[post("/api/report-schedules/<id>/run")]
async fn run_report_schedule_now_api(
    auth: ManageSettings,
    id: &str,
    db: &State<Database>,
    devices: &State<SharedDevices>,
    email_service: &State<EmailService>,
) -> Result<Json<GeneratedReport>, Status> {
    let mut sched = db
        .get_report_schedules()
        .unwrap_or_default()
        .into_iter()
        .find(|s| s.id == id)
        .ok_or(Status::NotFound)?;
    let tpl = db
        .get_report_templates()
        .unwrap_or_default()
        .into_iter()
        .find(|t| t.id == sched.template_id)
        .ok_or(Status::NotFound)?;
    let devs = devices.lock().await.clone();
    let rep = reports_engine::generate_report_from_template(
        db,
        &devs,
        &tpl,
        sched.period_days,
        Some(&sched.id),
        &sched.recipients,
    )
    .map_err(|_| Status::InternalServerError)?;
    let site_cfg = db.get_site_settings().unwrap_or_default();
    reports_engine::deliver_generated_report(
        &rep,
        &sched,
        email_service,
        site_cfg.webhook_url.as_deref(),
    )
    .await;
    sched.last_run_at = Some(chrono::Utc::now().to_rfc3339());
    sched.next_run_at = reports_engine::compute_next_run_iso(&sched.frequency, chrono::Utc::now());
    let _ = db.save_report_schedule(&sched);
    let _ = db.log_audit(&auth.0.email, "RUN_REPORT_SCHEDULE", &sched.name);
    Ok(Json(rep))
}

#[get("/api/generated-reports")]
async fn get_generated_reports_api(_auth: Auth, db: &State<Database>) -> Json<Vec<GeneratedReport>> {
    Json(db.get_generated_reports(60).unwrap_or_default())
}

#[get("/api/generated-reports/<id>")]
async fn get_generated_report_detail_api(
    _auth: Auth,
    id: &str,
    db: &State<Database>,
) -> Result<Json<GeneratedReport>, Status> {
    db.get_generated_report_by_id(id)
        .map_err(|_| Status::InternalServerError)?
        .map(Json)
        .ok_or(Status::NotFound)
}

#[derive(rocket::Responder)]
struct DownloadReport {
    body: String,
    content_type: rocket::http::ContentType,
    disposition: rocket::http::Header<'static>,
}

#[get("/api/generated-reports/<id>/download?<format>")]
async fn download_generated_report_api(
    _auth: Auth,
    id: &str,
    format: Option<&str>,
    db: &State<Database>,
) -> Result<DownloadReport, Status> {
    let rep = db
        .get_generated_report_by_id(id)
        .map_err(|_| Status::InternalServerError)?
        .ok_or(Status::NotFound)?;
    let fmt = format.unwrap_or(&rep.format).to_ascii_lowercase();
    if fmt == "csv" {
        Ok(DownloadReport {
            body: rep.rendered_csv,
            content_type: rocket::http::ContentType::CSV,
            disposition: rocket::http::Header::new(
                "Content-Disposition",
                format!("attachment; filename=\"rustping-report-{id}.csv\""),
            ),
        })
    } else {
        Ok(DownloadReport {
            body: rep.rendered_html,
            content_type: rocket::http::ContentType::HTML,
            disposition: rocket::http::Header::new(
                "Content-Disposition",
                format!("attachment; filename=\"rustping-report-{id}.html\""),
            ),
        })
    }
}

#[delete("/api/generated-reports/<id>")]
async fn delete_generated_report_api(_auth: ManageSettings, id: &str, db: &State<Database>) -> Status {
    match db.delete_generated_report(id) {
        Ok(_) => Status::Ok,
        Err(_) => Status::InternalServerError,
    }
}

#[get("/api/cluster/status")]
async fn get_cluster_status_api(
    _auth: Auth,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Json<cluster::ClusterStatusResponse> {
    let devs = devices.lock().await.clone();
    Json(cluster::evaluate_cluster_state(db, &devs, chrono::Utc::now()))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ClusterConfigReq {
    enabled: bool,
    cluster_id: String,
    node_id: String,
    node_name: String,
    role_mode: String,
    priority: u32,
    advertise_url: String,
    peers: Vec<String>,
    shared_secret: Option<String>,
    heartbeat_interval_secs: u64,
    failover_timeout_secs: u64,
}

#[post("/api/cluster/config", data = "<req>")]
async fn save_cluster_config_api(
    auth: ManageSettings,
    req: Json<ClusterConfigReq>,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Json<cluster::ClusterStatusResponse>, Status> {
    let mut cfg = db.get_cluster_settings().unwrap_or_default();
    cfg.enabled = req.enabled;
    if !req.cluster_id.trim().is_empty() {
        cfg.cluster_id = req.cluster_id.trim().to_string();
    }
    if !req.node_id.trim().is_empty() {
        cfg.node_id = req.node_id.trim().to_string();
    }
    if !req.node_name.trim().is_empty() {
        cfg.node_name = req.node_name.trim().to_string();
    }
    if !req.role_mode.trim().is_empty() {
        cfg.role_mode = req.role_mode.trim().to_string();
    }
    cfg.priority = req.priority;
    if !req.advertise_url.trim().is_empty() {
        cfg.advertise_url = req.advertise_url.trim().to_string();
    }
    cfg.peers = req.peers.clone();
    if req.heartbeat_interval_secs > 0 {
        cfg.heartbeat_interval_secs = req.heartbeat_interval_secs.clamp(2, 60);
    }
    if req.failover_timeout_secs > 0 {
        cfg.failover_timeout_secs = req.failover_timeout_secs.clamp(4, 300);
    }
    if let Some(sec) = req.shared_secret.as_deref().filter(|s| !s.trim().is_empty()) {
        cfg.shared_secret = Some(cluster::hash_secret(sec.trim()));
        cfg.secret_configured = true;
    }
    db.save_cluster_settings(&cfg).map_err(|_| Status::InternalServerError)?;
    let _ = db.log_audit(&auth.0.email, "SAVE_CLUSTER_CONFIG", &format!("enabled={}, node={}", cfg.enabled, cfg.node_id));
    let devs = devices.lock().await.clone();
    Ok(Json(cluster::evaluate_cluster_state(db, &devs, chrono::Utc::now())))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RegisterClusterNodeReq {
    node_id: String,
    node_name: String,
    advertise_url: String,
    priority: u32,
}

#[post("/api/cluster/nodes", data = "<req>")]
async fn register_cluster_node_api(
    auth: ManageSettings,
    req: Json<RegisterClusterNodeReq>,
    db: &State<Database>,
) -> Result<Json<ClusterNode>, Status> {
    if req.node_id.trim().is_empty() || req.node_name.trim().is_empty() {
        return Err(Status::BadRequest);
    }
    let now = chrono::Utc::now();
    let cfg = db.get_cluster_settings().unwrap_or_default();
    let node = ClusterNode {
        node_id: req.node_id.trim().to_string(),
        node_name: req.node_name.trim().to_string(),
        advertise_url: req.advertise_url.trim().to_string(),
        role: "standby".into(),
        priority: req.priority,
        status: "online".into(),
        term: 1,
        devices_count: 0,
        config_version: 1,
        lease_expires_utc: (now + chrono::Duration::seconds(cfg.failover_timeout_secs.max(5) as i64)).to_rfc3339(),
        last_heartbeat_utc: now.to_rfc3339(),
    };
    db.upsert_cluster_node(&node).map_err(|_| Status::InternalServerError)?;
    let _ = db.log_audit(&auth.0.email, "REGISTER_CLUSTER_NODE", &node.node_id);
    Ok(Json(node))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct FailoverReq {
    target_node_id: Option<String>,
}

#[post("/api/cluster/failover", data = "<req>")]
async fn trigger_cluster_failover_api(
    auth: ManageSettings,
    req: Option<Json<FailoverReq>>,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Json<cluster::ClusterStatusResponse>, Status> {
    let devs = devices.lock().await.clone();
    let target = req.and_then(|r| r.into_inner().target_node_id);
    cluster::trigger_manual_failover(db, target.as_deref(), &devs, &auth.0.email)
        .map(Json)
        .map_err(|_| Status::BadRequest)
}

#[post("/api/cluster/heartbeat", data = "<hb>")]
async fn cluster_heartbeat_api(
    _auth: ClusterAuth,
    hb: Json<cluster::ClusterHeartbeatPayload>,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Json<cluster::ClusterStatusResponse>, Status> {
    let cfg = db.get_cluster_settings().unwrap_or_default();
    let now = chrono::Utc::now();
    let node = ClusterNode {
        node_id: hb.node_id.clone(),
        node_name: hb.node_name.clone(),
        advertise_url: hb.advertise_url.clone(),
        role: hb.role.clone(),
        priority: hb.priority,
        status: "online".into(),
        term: hb.term,
        devices_count: hb.devices_count,
        config_version: hb.config_version,
        lease_expires_utc: (now + chrono::Duration::seconds(cfg.failover_timeout_secs.max(5) as i64)).to_rfc3339(),
        last_heartbeat_utc: now.to_rfc3339(),
    };
    db.upsert_cluster_node(&node).map_err(|_| Status::InternalServerError)?;
    if hb.role == "primary" {
        let local_term: u64 = db
            .get_cluster_kv("cluster_term")
            .ok()
            .flatten()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        if hb.term >= local_term {
            let _ = db.set_cluster_kv("cluster_term", &hb.term.to_string());
            let _ = db.set_cluster_kv("cluster_leader_id", &hb.node_id);
            let _ = db.set_cluster_kv("cluster_lease_expires_utc", &node.lease_expires_utc);
        }
    }
    let devs = devices.lock().await.clone();
    Ok(Json(cluster::evaluate_cluster_state(db, &devs, now)))
}

#[get("/api/cluster/sync")]
async fn cluster_sync_export_api(
    _auth: ClusterAuth,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Json<serde_json::Value>, Status> {
    let devs = devices.lock().await.clone();
    let probe_configs: Vec<_> = devs.iter().map(probe_agent::device_to_probe_config).collect();
    let groups = db.get_device_groups().unwrap_or_default();
    let rules = db.get_alert_rules().unwrap_or_default();
    let dashboards = db.get_custom_dashboards().unwrap_or_default();
    Ok(Json(json!({
        "devices": probe_configs,
        "groups": groups,
        "alert_rules": rules,
        "dashboards": dashboards,
        "exported_at_utc": chrono::Utc::now().to_rfc3339(),
    })))
}

#[get("/api/analytics/baselines")]
async fn get_channel_baselines_api(_auth: Auth, db: &State<Database>) -> Json<Vec<serde_json::Value>> {
    Json(db.get_channel_baselines().unwrap_or_default())
}

#[get("/api/groups")]
async fn get_device_groups_api(_auth: Auth, db: &State<Database>) -> Json<Vec<DeviceGroup>> {
    Json(db.get_device_groups().unwrap_or_default())
}

#[derive(Deserialize)]
struct CreateGroupReq {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    parent_group: Option<String>,
}

#[post("/api/groups", data = "<req>")]
async fn save_device_group_api(
    _auth: ManageDevices,
    req: Json<CreateGroupReq>,
    db: &State<Database>,
) -> Result<Json<DeviceGroup>, Status> {
    if req.name.trim().is_empty() {
        return Err(Status::BadRequest);
    }
    db.save_device_group(
        req.name.trim(),
        req.description.trim(),
        req.parent_group.as_deref(),
    )
    .map(Json)
    .map_err(|_| Status::InternalServerError)
}

#[delete("/api/groups/<id>")]
async fn delete_device_group_api(_auth: ManageDevices, id: &str, db: &State<Database>) -> Status {
    match db.delete_device_group(id) {
        Ok(_) => Status::Ok,
        Err(_) => Status::InternalServerError,
    }
}

#[post("/devices/<id>/probe")]
async fn probe_single_device_api(
    _auth: ManageDevices,
    id: &str,
    db: &State<Database>,
    devices: &State<SharedDevices>,
    stores: &State<sensor_lab::SensorRuntimeStores>,
) -> Result<Json<serde_json::Value>, Status> {
    let (dev, total_devices) = {
        let locked = devices.lock().await;
        let dev = locked
            .iter()
            .find(|dev| dev.id.as_deref() == Some(id))
            .ok_or(Status::NotFound)?;
        (dev.clone(), locked.len())
    };
    let mut probes: Vec<_> = dev
        .prtg_sensors
        .iter()
        .map(|sid| (format!("prtg:{sid}"), sid.as_str()))
        .collect();
    for s in &dev.sensors {
        probes.push((s.attachment_key(), probe_agent::map_core_sensor_to_catalog_id(*s)));
    }

    let stores_ref = stores.inner();
    let futs = probes.into_iter().filter_map(|(key, sid)| {
        let settings = dev.sensor_settings.get(&key);
        if settings.is_some_and(|settings| settings.paused) {
            return None;
        }
        let target = settings
            .and_then(|settings| settings.target.clone())
            .unwrap_or_else(|| {
                if sid.starts_with("http") || sid.contains("ssl") || sid.starts_with("rest") {
                    dev.http_path.clone().unwrap_or_else(|| dev.ip.clone())
                } else {
                    dev.ip.clone()
                }
            });
        let req = sensor_lab::SensorRunRequest {
            sensor_id: sid.to_owned(),
            target,
            port: settings.and_then(|settings| settings.port).or(dev.port),
            param: settings.and_then(|settings| settings.param.clone()),
            community: settings
                .and_then(|settings| settings.community.clone())
                .or_else(|| dev.snmp_community.clone()),
            username: settings
                .and_then(|settings| settings.username.clone())
                .or_else(|| dev.credential_username.clone()),
            password: settings
                .and_then(|settings| settings.password.clone())
                .or_else(|| dev.credential_password.clone()),
            snmp_version: settings
                .and_then(|settings| settings.snmp_version.clone())
                .or_else(|| dev.snmp_version.clone()),
            snmp_username: settings
                .and_then(|settings| settings.snmp_username.clone())
                .or_else(|| dev.snmp_username.clone()),
            snmp_security_level: settings
                .and_then(|settings| settings.snmp_security_level.clone())
                .or_else(|| dev.snmp_security_level.clone()),
            snmp_auth_protocol: settings
                .and_then(|settings| settings.snmp_auth_protocol.clone())
                .or_else(|| dev.snmp_auth_protocol.clone()),
            snmp_auth_password: settings
                .and_then(|settings| settings.snmp_auth_password.clone())
                .or_else(|| dev.snmp_auth_password.clone()),
            snmp_priv_protocol: settings
                .and_then(|settings| settings.snmp_priv_protocol.clone())
                .or_else(|| dev.snmp_priv_protocol.clone()),
            snmp_priv_password: settings
                .and_then(|settings| settings.snmp_priv_password.clone())
                .or_else(|| dev.snmp_priv_password.clone()),
            region: settings
                .and_then(|settings| settings.region.clone())
                .or_else(|| dev.cloud_region.clone()),
            insecure_tls: settings.is_some_and(|s| s.insecure_tls) || dev.insecure_tls,
            allow_opt_in: true,
            ..Default::default()
        };
        Some(async move {
            let result = sensor_lab::run_sensor_probe(&req, stores_ref, total_devices).await;
            (result, key)
        })
    });
    let results_raw = futures::future::join_all(futs).await;
    let ts_iso = chrono::Utc::now().to_rfc3339();
    let ts_local = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let mut any_up = false;
    let mut any_down = false;
    let mut ping_msg = "N/A".to_string();
    let mut http_msg = "N/A".to_string();
    let mut bw_mbps: Option<f64> = None;

    let mut results = Vec::with_capacity(results_raw.len());
    for (probe, key) in results_raw {
        match probe.status {
            sensor_lab::ProbeStatus::Up | sensor_lab::ProbeStatus::Warning => any_up = true,
            sensor_lab::ProbeStatus::Down | sensor_lab::ProbeStatus::Unreachable => any_down = true,
            _ => {}
        }
        if key == "core:Ping" {
            ping_msg = if matches!(probe.status, sensor_lab::ProbeStatus::Up | sensor_lab::ProbeStatus::Warning) {
                "Up".into()
            } else {
                "Down".into()
            };
        }
        if matches!(key.as_str(), "core:Http" | "core:Https") {
            http_msg = if matches!(probe.status, sensor_lab::ProbeStatus::Up | sensor_lab::ProbeStatus::Warning) {
                "Up".into()
            } else {
                "Down".into()
            };
        }
        for ch in &probe.channels {
            if let Some(v) = ch.numeric_value {
                let st = if matches!(probe.status, sensor_lab::ProbeStatus::Down | sensor_lab::ProbeStatus::Unreachable) {
                    "Down"
                } else {
                    "Up"
                };
                let _ = db.add_channel_sample(&dev.name, &ch.name, v, &ch.unit, st, &ts_iso);
                if key == "core:Bandwidth" && ch.unit.to_ascii_lowercase().contains("mbps") {
                    bw_mbps = Some(v);
                }
            }
        }
        let mut val = serde_json::to_value(&probe).expect("probe results are serializable");
        val["attachment_key"] = json!(key);
        results.push(val);
    }

    if !results.is_empty() {
        let health = if any_down && !any_up {
            "Down"
        } else if any_down || dev.health_status.as_deref() == Some("Warning") {
            "Warning"
        } else {
            "Up"
        };
        let bw_str = bw_mbps.map_or_else(|| "N/A".into(), |b| format!("{b:.2} Mbps"));
        let _ = db.add_sensor_log(
            dev.id.as_deref(),
            &dev.name,
            &dev.ip,
            &ping_msg,
            &http_msg,
            &bw_str,
            &ts_local,
            Some(health),
        );
    }

    Ok(Json(json!({
        "device_name": dev.name,
        "device_ip": dev.ip,
        "count": results.len(),
        "results": results,
    })))
}

type HostTraffic = Arc<tokio::sync::RwLock<traffic::TrafficHistory>>;

#[get("/api/host-traffic")]
async fn get_host_traffic(_auth: Auth, history: &State<HostTraffic>) -> Json<traffic::TrafficHistory> {
    Json(history.read().await.clone())
}

fn build_rocket(
    devices: SharedDevices,
    db: Database,
    email_service: EmailService,
    sensor_stores: sensor_lab::SensorRuntimeStores,
) -> rocket::Rocket<rocket::Build> {
    let figment = rocket::Config::figment().merge(("log_level", "off"));
    rocket::custom(figment)
        .attach(Shield::default().disable::<Permission>())
        .manage(devices)
        .manage(db)
        .manage(email_service)
        .manage(sensor_stores)
        .manage(HostTraffic::default())
        .mount(
            "/",
            routes![
                index,
                login_page,
                favicon_ico,
                favicon_png,
                apple_touch_icon,
                apple_touch_icon_precomposed,
                get_devices,
                export_log,
                logs_json,
                delete_logs,
                get_report,
                add_web_device,
                delete_web_device,
                update_device,
                update_device_sensor,
                remove_device_sensor,
                get_email_config,
                update_email_config_post,
                update_email_config_put,
                send_test_email,
                get_users,
                create_user,
                delete_user,
                login_user,
                current_session,
                logout,
                change_password,
                get_settings,
                get_integration_settings,
                save_settings,
                get_audit_logs,
                get_system_logs,
                clear_system_logs,
                get_notifications,
                delete_notification,
                clear_notifications,
                get_status_pages,
                create_status_page,
                update_status_page,
                render_public_status,
                get_maintenance_windows,
                create_maintenance_window,
                get_system_info,
                get_host_traffic,
                detect_subnet,
                scan_network,
                inspect_deep_discovery_api,
                provision_discovered_objects_api,
                get_sensor_catalog,
                get_test_presets,
                run_sensor_test,
                run_all_sensor_tests,
                ingest_push_sensor,
                ingest_packet_sensor,
                get_flow_toplists,
                get_device_templates,
                save_device_template_api,
                delete_device_template_api,
                get_tickets_api,
                create_ticket_api,
                update_ticket_api,
                get_remote_probes_api,
                create_remote_probe_api,
                delete_remote_probe_api,
                probe_heartbeat_api,
                get_probe_config_api,
                post_probe_results_api,
                get_custom_dashboards_api,
                create_custom_dashboard_api,
                update_custom_dashboard_api,
                delete_custom_dashboard_api,
                get_custom_dashboard_data_api,
                render_public_custom_dashboard,
                get_alert_rules_api,
                create_alert_rule_api,
                update_alert_rule_api,
                delete_alert_rule_api,
                get_traffic_volume_api,
                get_device_channel_history_api,
                get_report_templates_api,
                save_report_template_api,
                update_report_template_api,
                delete_report_template_api,
                get_report_schedules_api,
                save_report_schedule_api,
                update_report_schedule_api,
                delete_report_schedule_api,
                generate_report_template_custom_api,
                run_report_schedule_now_api,
                get_generated_reports_api,
                get_generated_report_detail_api,
                download_generated_report_api,
                delete_generated_report_api,
                get_cluster_status_api,
                save_cluster_config_api,
                register_cluster_node_api,
                trigger_cluster_failover_api,
                cluster_heartbeat_api,
                cluster_sync_export_api,
                get_channel_baselines_api,
                get_device_groups_api,
                save_device_group_api,
                delete_device_group_api,
                probe_single_device_api,
            ],
        )
        .mount(
            "/static/app",
            FileServer::new(relative!("static/app"), rocket::fs::Options::Missing),
        )
        .register("/", catchers![unauthorized])
}

#[allow(dead_code)]
fn scheduled_health<'a>(readings: impl IntoIterator<Item = Option<&'a str>>) -> &'static str {
    let mut health = "Checking";
    for reading in readings.into_iter().flatten() {
        let kind = reading.split_whitespace().next().unwrap_or("");
        if matches!(kind, "Down" | "FAIL" | "TIMEOUT" | "OFFLINE" | "EXPIRED")
            || reading
                .strip_suffix("% packet loss")
                .and_then(|v| v.parse::<f64>().ok())
                == Some(100.0)
        {
            return "Down";
        }
        if matches!(kind, "WARN" | "EXPIRING" | "Agent" | "unavailable")
            || reading.contains("unavailable")
        {
            health = "Warning";
        } else if health == "Checking" {
            health = "Up";
        }
    }
    health
}

#[tokio::main]
async fn main() {
    init_web_logger();
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--probe") {
        let get_arg = |flag: &str, env_k: &str, def: &str| -> String {
            args.windows(2)
                .find(|w| w[0] == flag)
                .map(|w| w[1].clone())
                .or_else(|| std::env::var(env_k).ok())
                .unwrap_or_else(|| def.to_string())
        };
        let server = get_arg("--server", "RUSTPING_PROBE_SERVER", "http://127.0.0.1:8000");
        let probe_id = get_arg("--probe-id", "RUSTPING_PROBE_ID", "probe-branch-1");
        let token = get_arg("--probe-token", "RUSTPING_PROBE_TOKEN", "");
        let name = get_arg("--name", "RUSTPING_PROBE_NAME", &probe_id);
        let location = get_arg("--location", "RUSTPING_PROBE_LOCATION", "Branch Site");
        probe_agent::run_remote_probe_daemon(server, probe_id, token, name, location).await;
        return;
    }

    info!("Starting RustPing Enterprise Infrastructure Monitor...");

    let db = Database::new("rustping_enterprise.db").expect("Failed to initialize database engine");
    let initial_devices = db.get_devices().expect("Failed to load monitored devices");
    let devices: SharedDevices = Arc::new(Mutex::new(initial_devices));
    let email_service = EmailService::new();
    let sensor_stores = sensor_lab::SensorRuntimeStores::new();
    sensor_lab::spawn_udp_flow_listeners(sensor_stores.clone());
    let _ = db.ensure_default_templates();
    let _ = db.ensure_default_report_templates();

    let rocket_instance = build_rocket(
        devices.clone(),
        db.clone(),
        email_service.clone(),
        sensor_stores.clone(),
    );

    let history = rocket_instance.state::<HostTraffic>().expect("managed traffic history").clone();
    tokio::spawn(traffic::sample_forever(history));

    // Spawn HA Cluster Election + Multi-Protocol Monitoring + Alert Rules + Scheduled Reports Loop
    let devices_clone = devices.clone();
    let email_service_clone = email_service.clone();
    let db_clone = db.clone();
    let stores_clone = sensor_stores.clone();

    tokio::spawn(async move {
        let mut alerted_down_devices = HashSet::new();
        let mut monitor_interval = tokio::time::interval(Duration::from_secs(5));
        monitor_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut tick_count: u64 = 0;

        loop {
            monitor_interval.tick().await;
            tick_count = tick_count.wrapping_add(1);

            let devices_to_monitor: Vec<ModelDevice> = {
                let locked = devices_clone.lock().await;
                locked.clone()
            };

            // 1. Evaluate HA Cluster leadership & send peer heartbeats
            let cluster_state = cluster::evaluate_cluster_state(&db_clone, &devices_to_monitor, chrono::Utc::now());
            if cluster_state.settings.enabled {
                let peer_secret = std::env::var("RUSTPING_CLUSTER_SECRET").ok();
                cluster::sync_with_peers(&db_clone, &devices_to_monitor, peer_secret.as_deref()).await;
                if !cluster_state.is_active_leader {
                    // Hot standby stays ready without generating duplicate checks/alerts
                    continue;
                }
            }

            // 2. Mark remote probes offline if no check-in for 90s
            let stale_cutoff = (chrono::Utc::now() - chrono::Duration::seconds(90)).to_rfc3339();
            let _ = db_clone.mark_stale_probes_offline(&stale_cutoff);
            let online_probes: HashSet<String> = db_clone
                .get_remote_probes()
                .unwrap_or_default()
                .into_iter()
                .filter(|p| p.status == "online")
                .map(|p| p.id)
                .collect();

            // 3. Execute unified checks (all 19 core + 364 catalog sensors, SNMPv3, WMI, VMware, AWS, Vendor)
            //    for devices owned by the central server (or whose assigned remote probe is offline)
            let local_targets: Vec<_> = devices_to_monitor
                .iter()
                .filter(|d| {
                    !d.probe_id
                        .as_deref()
                        .is_some_and(|pid| !pid.is_empty() && pid != "local" && online_probes.contains(pid))
                })
                .map(probe_agent::device_to_probe_config)
                .collect();

            let total_devices = devices_to_monitor.len();
            let orig_map: HashMap<String, ModelDevice> = devices_to_monitor
                .iter()
                .filter_map(|d| d.id.clone().map(|id| (id, d.clone())))
                .collect();
            use futures::StreamExt;
            let check_results: Vec<ProbeDeviceResult> = futures::stream::iter(local_targets)
                .map(|cfg| {
                    let st = &stores_clone;
                    async move { probe_agent::execute_probe_device_checks(&cfg, st, total_devices).await }
                })
                .buffer_unordered(48)
                .collect()
                .await;

            apply_probe_results_pipeline(
                check_results,
                &db_clone,
                &devices_clone,
                &email_service_clone,
                &mut alerted_down_devices,
                5,
                None,
                Some(&orig_map),
            )
            .await;

            // 4. Every 30s (6 ticks), evaluate due Scheduled Reports
            if tick_count % 6 == 0 {
                let site_cfg = db_clone.get_site_settings().unwrap_or_default();
                let current_devs = devices_clone.lock().await.clone();
                reports_engine::run_due_scheduled_reports(
                    &db_clone,
                    &current_devs,
                    &email_service_clone,
                    site_cfg.webhook_url.as_deref(),
                )
                .await;
            }
        }
    });

    if let Err(e) = rocket_instance.launch().await {
        eprintln!("Failed to launch the web server: {}", e);
    }
}

#[cfg(test)]
mod e2e_tests {
    use super::*;
    use rocket::http::{ContentType, Status};
    use rocket::local::asynchronous::Client;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn create_test_client() -> Client {
        let db = Database::new(":memory:").expect("test db");
        let devices: SharedDevices = Arc::new(Mutex::new(db.get_devices().unwrap_or_default()));
        let email_service = EmailService::new();
        let stores = sensor_lab::SensorRuntimeStores::new();
        Client::tracked(build_rocket(devices, db, email_service, stores))
            .await
            .expect("valid rocket instance")
    }

    async fn login_test_admin(client: &Client) {
        let response = client
            .post("/api/login")
            .json(&json!({"username":"admin","password_hash":db::TEST_LOGIN}))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn persistent_sessions_keep_max_age_and_revoke_explicitly() {
        let client = create_test_client().await;
        assert_eq!(client.get("/api/session").dispatch().await.status(), Status::Unauthorized);

        let login_res = client
            .post("/api/login")
            .json(&json!({"username":"admin","password_hash":db::TEST_LOGIN}))
            .dispatch()
            .await;
        assert_eq!(login_res.status(), Status::Ok);
        let auth_cookie = login_res.cookies().get("auth").expect("auth cookie");
        assert_eq!(auth_cookie.max_age(), Some(rocket::time::Duration::days(365)));

        let session_res = client.get("/api/session").dispatch().await;
        assert_eq!(session_res.status(), Status::Ok);
        let refreshed = session_res.cookies().get("auth").expect("refreshed auth cookie");
        assert_eq!(refreshed.max_age(), Some(rocket::time::Duration::days(365)));

        assert_eq!(client.post("/api/logout").dispatch().await.status(), Status::NoContent);
        assert_eq!(client.get("/api/session").dispatch().await.status(), Status::Unauthorized);
    }

    #[rocket::async_test]
    async fn system_logs_require_auth_and_capture_errors() {
        let client = create_test_client().await;
        assert_eq!(client.get("/api/system-logs").dispatch().await.status(), Status::Unauthorized);

        record_system_log("ERROR", "RustPing::test", "synthetic web-sink error".to_string());
        login_test_admin(&client).await;

        let res = client.get("/api/system-logs").dispatch().await;
        assert_eq!(res.status(), Status::Ok);
        let items: Vec<serde_json::Value> = res.into_json().await.expect("json");
        assert!(items.iter().any(|e| e["level"] == "ERROR" && e["message"] == "synthetic web-sink error"));

        assert_eq!(client.delete("/api/system-logs").dispatch().await.status(), Status::NoContent);
    }

    #[rocket::async_test]
    async fn e2e_sensors_api_requires_auth_and_executes_probes() {
        let client = create_test_client().await;

        // 1. Auth guard blocks unauthenticated access
        let unauth = client.get("/api/sensors/catalog").dispatch().await;
        assert_eq!(unauth.status(), Status::Unauthorized);

        login_test_admin(&client).await;

        // 2. Catalog returns all 364 official sensors
        let cat_res = client.get("/api/sensors/catalog").dispatch().await;
        assert_eq!(cat_res.status(), Status::Ok);
        let cat_json: serde_json::Value = cat_res.into_json().await.expect("catalog json");
        assert_eq!(cat_json["count"].as_u64(), Some(364));
        assert_eq!(cat_json["sensors"].as_array().map(|a| a.len()), Some(364));

        // 3. Test presets endpoint returns built-in test items
        let presets_res = client.get("/api/sensors/test-presets").dispatch().await;
        assert_eq!(presets_res.status(), Status::Ok);
        let presets: Vec<sensor_lab::SensorTestPreset> =
            presets_res.into_json().await.expect("presets json");
        assert!(presets.len() >= 10);

        // 4. Push ingest + push sensor readback
        let push_res = client
            .post("/api/sensors/push/e2e-token")
            .header(ContentType::JSON)
            .body(r#"{"cpu": 42, "queue_depth": 7}"#)
            .dispatch()
            .await;
        assert_eq!(push_res.status(), Status::Ok);

        let push_probe = client
            .post("/api/sensors/test")
            .header(ContentType::JSON)
            .body(r#"{"sensor_id":"http_push_data","target":"e2e-token"}"#)
            .dispatch()
            .await;
        assert_eq!(push_probe.status(), Status::Ok);
        let push_json: sensor_lab::SensorProbeResult =
            push_probe.into_json().await.expect("push result");
        assert_eq!(push_json.status, sensor_lab::ProbeStatus::Up);

        // 5. Packet counter + Syslog sensor readback
        let pkt_res = client
            .post("/api/sensors/packet/syslog_receiver")
            .dispatch()
            .await;
        assert_eq!(pkt_res.status(), Status::Ok);

        let syslog_probe = client
            .post("/api/sensors/test")
            .header(ContentType::JSON)
            .body(r#"{"sensor_id":"syslog_receiver","target":""}"#)
            .dispatch()
            .await;
        assert_eq!(syslog_probe.status(), Status::Ok);
        let syslog_json: sensor_lab::SensorProbeResult =
            syslog_probe.into_json().await.expect("syslog result");
        assert_eq!(syslog_json.status, sensor_lab::ProbeStatus::Up);
    }

    #[rocket::async_test]
    async fn e2e_http_probe_with_local_listener() {
        let client = create_test_client().await;
        login_test_admin(&client).await;
        // 6. Local ephemeral HTTP test server probe
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"status":"ok","workers":4}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let http_body = serde_json::json!({
            "sensor_id": "rest_json_data",
            "target": format!("http://127.0.0.1:{}/health", port),
            "port": port,
            "param": "workers"
        })
        .to_string();
        let http_probe = client
            .post("/api/sensors/test")
            .header(ContentType::JSON)
            .body(http_body)
            .dispatch()
            .await;
        assert_eq!(http_probe.status(), Status::Ok);
        let http_json: sensor_lab::SensorProbeResult =
            http_probe.into_json().await.expect("http json");
        assert_eq!(http_json.status, sensor_lab::ProbeStatus::Up);
    }

    #[rocket::async_test]
    async fn blocked_probe_policies() {
        let client = create_test_client().await;
        login_test_admin(&client).await;
        // 7. Opt-in safety & platform honesty checks
        let script_probe = client
            .post("/api/sensors/test")
            .header(ContentType::JSON)
            .body(r#"{"sensor_id":"exe_script","target":"localhost","param":"echo hi"}"#)
            .dispatch()
            .await;
        let script_json: sensor_lab::SensorProbeResult =
            script_probe.into_json().await.expect("script json");
        assert_eq!(script_json.status, sensor_lab::ProbeStatus::Blocked);

        let wmi_probe = client
            .post("/api/sensors/test")
            .header(ContentType::JSON)
            .body(r#"{"sensor_id":"wmi_cpu_load_v2","target":"127.0.0.1"}"#)
            .dispatch()
            .await;
        let wmi_json: sensor_lab::SensorProbeResult =
            wmi_probe.into_json().await.expect("wmi json");
        assert_eq!(wmi_json.status, sensor_lab::ProbeStatus::Blocked);
    }

    #[rocket::async_test]
    async fn e2e_enterprise_templates_tickets_probes_toplists_baselines() {
        let client = create_test_client().await;
        login_test_admin(&client).await;

        // 1. Default seeded templates + create + delete template
        let tpls: Vec<DeviceTemplate> = client.get("/api/templates").dispatch().await.into_json().await.unwrap();
        assert!(tpls.len() >= 4);
        let new_tpl = client.post("/api/templates").json(&json!({
            "name": "Custom API Stack",
            "category": "Services",
            "sensors": ["Ping", "Https", "SslCert"],
            "prtg_sensors": ["rest_json_data"],
            "port": 443,
            "match_ports": [443]
        })).dispatch().await;
        assert_eq!(new_tpl.status(), Status::Ok);
        let created_tpl: DeviceTemplate = new_tpl.into_json().await.unwrap();
        assert_eq!(client.delete(format!("/api/templates/{}", created_tpl.id)).dispatch().await.status(), Status::Ok);

        // 2. Incident ticket open -> acknowledge -> resolve lifecycle
        let tkt_res = client.post("/api/tickets").json(&json!({
            "device_name": "Edge FW",
            "device_ip": "10.0.0.1",
            "title": "Edge FW unreachable",
            "description": "ICMP timeout",
            "severity": "critical"
        })).dispatch().await;
        assert_eq!(tkt_res.status(), Status::Ok);
        let tkt: IncidentTicket = tkt_res.into_json().await.unwrap();
        assert_eq!(tkt.status, "open");
        assert_eq!(
            client.put(format!("/api/tickets/{}", tkt.id)).json(&json!({
                "status": "resolved",
                "assignee": "admin",
                "notes": "Reset uplink interface"
            })).dispatch().await.status(),
            Status::Ok
        );
        let tickets: Vec<IncidentTicket> = client.get("/api/tickets").dispatch().await.into_json().await.unwrap();
        assert_eq!(tickets[0].status, "resolved");

        // 3. Distributed probe heartbeat registry
        let hb_res = client.post("/api/probes/heartbeat").json(&json!({
            "id": "probe-eu-west",
            "name": "EU-West DMZ Probe",
            "location": "Frankfurt VPC",
            "status": "online",
            "latency_ms": 14,
            "queue_depth": 0
        })).dispatch().await;
        assert_eq!(hb_res.status(), Status::Ok);
        let probes: Vec<RemoteProbe> = client.get("/api/probes").dispatch().await.into_json().await.unwrap();
        assert_eq!(probes.len(), 1);

        // 4. Flow Toplist API (with recorded packet)
        assert_eq!(client.post("/api/sensors/packet/netflow_v5").dispatch().await.status(), Status::Ok);
        let top: sensor_lab::FlowToplistResponse = client.get("/api/flows/toplists").dispatch().await.into_json().await.unwrap();
        assert!(top.total_packets >= 1);
        assert!(!top.top_talkers.is_empty());

        // 5. Channel Baseline & Anomaly Detection math
        {
            let db = client.rocket().state::<Database>().unwrap();
            for v in [10.0, 10.5, 9.8, 10.2, 10.1, 45.0] {
                db.add_channel_sample("Edge FW", "HTTP TTFB", v, "ms", "Up", "2026-12-06 10:00:00").unwrap();
            }
        }
        let baselines: Vec<serde_json::Value> = client.get("/api/analytics/baselines").dispatch().await.into_json().await.unwrap();
        assert!(!baselines.is_empty());
        assert_eq!(baselines[0]["anomaly"], json!(true));

        // 6. Multi-Group CRUD + Device Pause/Resume + On-Demand Single-Device Probe
        let grp_res = client.post("/api/groups").json(&json!({
            "name": "DMZ Edge",
            "description": "External firewall & proxy tier",
            "parent_group": "Root"
        })).dispatch().await;
        assert_eq!(grp_res.status(), Status::Ok);
        let created_grp: DeviceGroup = grp_res.into_json().await.unwrap();
        assert_eq!(created_grp.name, "DMZ Edge");
        let groups: Vec<DeviceGroup> = client.get("/api/groups").dispatch().await.into_json().await.unwrap();
        assert!(groups.iter().any(|g| g.name == "DMZ Edge"));

        assert_eq!(
            client.post("/devices").json(&json!({
                "name": "DMZ GW",
                "ip": "127.0.0.1",
                "category": "DMZ Edge",
                "sensors": ["Ping"],
                "prtg_sensors": ["system_uptime"]
            })).dispatch().await.status(),
            Status::Ok
        );
        let inventory: Vec<ModelDevice> = client
            .get("/devices")
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        let id = inventory
            .into_iter()
            .find(|d| d.name == "DMZ GW")
            .unwrap()
            .id
            .unwrap();
        let probe_res = client.post(format!("/devices/{id}/probe")).dispatch().await;
        assert_eq!(probe_res.status(), Status::Ok);
        let probe_body: serde_json::Value = probe_res.into_json().await.unwrap();
        assert!(probe_body["count"].as_u64().unwrap() >= 2);

        assert_eq!(
            client
                .put(format!("/devices/{id}"))
                .json(&json!({
                    "name": "DMZ GW",
                    "ip": "127.0.0.1",
                    "category": "DMZ Edge",
                    "sensors": ["Ping"],
                    "prtg_sensors": ["system_uptime"],
                    "paused": true
                }))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        let devs: Vec<serde_json::Value> = client.get("/devices").dispatch().await.into_json().await.unwrap();
        let dmz = devs.iter().find(|d| d["name"] == "DMZ GW").unwrap();
        assert_eq!(dmz["paused"], json!(true));
        assert_eq!(client.delete(format!("/api/groups/{}", created_grp.id)).dispatch().await.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn e2e_v2_8_capabilities_end_to_end() {
        let client = create_test_client().await;
        login_test_admin(&client).await;

        // 1. Deeper Auto-Discovery & One-Click Provisioning (interfaces & VMs)
        let disc_res = client
            .post("/api/discovery/inspect")
            .json(&json!({"target":"127.0.0.1"}))
            .dispatch()
            .await;
        assert_eq!(disc_res.status(), Status::Ok);
        let disc_json: models::DeepDiscoveryResult = disc_res.into_json().await.unwrap();
        assert!(!disc_json.objects.is_empty());

        let prov_res = client
            .post("/api/discovery/provision")
            .json(&json!({
                "device_name": "Core-VM-Host",
                "ip": "127.0.0.1",
                "category": "Virtualization",
                "snmp_version": "v3",
                "snmp_username": "v3op",
                "snmp_security_level": "authPriv",
                "snmp_auth_protocol": "SHA256",
                "snmp_auth_password": "secret-v3-auth-password",
                "snmp_priv_protocol": "AES128",
                "snmp_priv_password": "secret-v3-priv-password",
                "credential_username": "Administrator",
                "credential_password": "secret-winrm-password",
                "create_child_vms": true,
                "objects": [
                    {"object_id":"iface:1","kind":"interface","name":"eth0","recommended_sensor_kind":"core","recommended_sensor_id":"Bandwidth","port":161,"target":"127.0.0.1","param":"1.3.6.1.2.1.2.2.1.10.1","selected":true},
                    {"object_id":"vm:101","kind":"vm","name":"app-vm-01","recommended_sensor_kind":"prtg","recommended_sensor_id":"system_uptime","port":22,"target":"127.0.0.1","selected":true}
                ]
            }))
            .dispatch()
            .await;
        assert_eq!(prov_res.status(), Status::Ok);
        let prov_json: serde_json::Value = prov_res.into_json().await.unwrap();
        assert_eq!(prov_json["children_created"], json!(1));
        let host_id = prov_json["device_id"].as_str().unwrap().to_string();

        // Verify SNMPv3 & WinRM secrets are redacted from /devices GET
        let dev_list_str = client.get("/devices").dispatch().await.into_string().await.unwrap();
        assert!(dev_list_str.contains("Core-VM-Host"));
        assert!(!dev_list_str.contains("secret-v3-auth-password"));
        assert!(!dev_list_str.contains("secret-v3-priv-password"));
        assert!(!dev_list_str.contains("secret-winrm-password"));

        // 2. Custom Dashboards & Map Builder + Publishable URL
        let dash_create = client
            .post("/api/dashboards")
            .json(&json!({
                "title": "Exec NOC Board",
                "slug": "exec-noc-board",
                "description": "Live infrastructure overview",
                "kind": "map",
                "is_public": false,
                "refresh_seconds": 15,
                "widgets": [
                    {"id":"w1","widget_type":"kpi_summary","title":"Fleet Health","col_span":6,"x":80,"y":60},
                    {"id":"w2","widget_type":"external_object","title":"Cloudflare Status","col_span":6,"x":400,"y":60,"external_url":"https://www.cloudflarestatus.com"}
                ],
                "connections": [{"id":"c1","from_widget_id":"w1","to_widget_id":"w2","label":"WAN Link","style":"solid"}]
            }))
            .dispatch()
            .await;
        assert_eq!(dash_create.status(), Status::Ok);
        let dash: CustomDashboard = dash_create.into_json().await.unwrap();
        assert_eq!(client.get(format!("/api/dashboards/{}/data", dash.id)).dispatch().await.status(), Status::Ok);

        // Publish dashboard & verify public access works while rejecting unauth draft
        client.put(format!("/api/dashboards/{}", dash.id)).json(&json!({
            "id": dash.id, "title": "Exec NOC Board", "slug": "exec-noc-board",
            "description": "Live", "kind": "map", "is_public": true, "refresh_seconds": 15,
            "widgets": dash.widgets, "connections": dash.connections
        })).dispatch().await;
        client.post("/api/logout").dispatch().await;
        let pub_html = client.get("/dashboard/exec-noc-board").dispatch().await;
        assert_eq!(pub_html.status(), Status::Ok);
        assert!(pub_html.into_string().await.unwrap().contains("Exec NOC Board"));
        login_test_admin(&client).await;

        // 3. Alert Rules & Traffic Volume
        let rule_res = client
            .post("/api/alert-rules")
            .json(&json!({
                "name": "Sustained WAN Latency",
                "enabled": true,
                "device_id": host_id,
                "sensor_key": "core:Ping",
                "metric": "latency_ms",
                "operator": "gt",
                "threshold_value": 50.0,
                "sustained_seconds": 60,
                "consecutive_breaches": 3,
                "severity": "critical"
            }))
            .dispatch()
            .await;
        assert_eq!(rule_res.status(), Status::Ok);
        assert_eq!(client.get("/api/alert-rules").dispatch().await.status(), Status::Ok);
        assert_eq!(client.get("/api/analytics/traffic-volume?window_minutes=60").dispatch().await.status(), Status::Ok);

        // 4. Report Templates & Scheduled Reports + Run Now + Download CSV
        let tpls: Vec<ReportTemplate> = client.get("/api/report-templates").dispatch().await.into_json().await.unwrap();
        assert!(tpls.len() >= 4);
        let sched_res = client
            .post("/api/report-schedules")
            .json(&json!({
                "name": "Weekly Exec Report",
                "template_id": tpls[0].id,
                "team": tpls[0].team,
                "frequency": "weekly",
                "period_days": 7,
                "recipients": "ops@example.invalid",
                "deliver_email": false,
                "deliver_webhook": false,
                "enabled": true
            }))
            .dispatch()
            .await;
        assert_eq!(sched_res.status(), Status::Ok);
        let sched: ReportSchedule = sched_res.into_json().await.unwrap();
        let run_rep = client.post(format!("/api/report-schedules/{}/run", sched.id)).dispatch().await;
        assert_eq!(run_rep.status(), Status::Ok);
        let gen_rep: GeneratedReport = run_rep.into_json().await.unwrap();
        assert!(gen_rep.rendered_html.contains("Core-VM-Host"));
        assert_eq!(client.get(format!("/api/generated-reports/{}/download?format=csv", gen_rep.id)).dispatch().await.status(), Status::Ok);

        // 5. High Availability Cluster & Manual/Peer Failover
        let cl_cfg = client
            .post("/api/cluster/config")
            .json(&json!({
                "enabled": true,
                "cluster_id": "prod-cluster",
                "node_id": "node-a",
                "node_name": "Primary Node A",
                "role_mode": "auto",
                "priority": 10,
                "advertise_url": "http://127.0.0.1:8000",
                "shared_secret": "cluster-top-secret",
                "failover_timeout_secs": 8
            }))
            .dispatch()
            .await;
        assert_eq!(cl_cfg.status(), Status::Ok);
        let cl_body = cl_cfg.into_string().await.unwrap();
        assert!(!cl_body.contains("cluster-top-secret"));
        assert_eq!(
            client.post("/api/cluster/nodes").json(&json!({"node_id":"node-b","node_name":"Standby Node B","advertise_url":"http://127.0.0.1:8001","priority":20})).dispatch().await.status(),
            Status::Ok
        );
        let fo_res = client.post("/api/cluster/failover").json(&json!({"target_node_id":"node-b"})).dispatch().await;
        assert_eq!(fo_res.status(), Status::Ok);
        let fo_json: cluster::ClusterStatusResponse = fo_res.into_json().await.unwrap();
        assert_eq!(fo_json.active_leader_id, "node-b");
        assert!(fo_json.events.iter().any(|e| e.event_type == "MANUAL_FAILOVER"));

        // 6. Distributed Remote Probe Deploy Token, Config Pull, & Result Push
        let pr_reg = client
            .post("/api/probes")
            .json(&json!({"name":"Branch-West","location":"Austin Office","assigned_groups":["Virtualization"]}))
            .dispatch()
            .await;
        assert_eq!(pr_reg.status(), Status::Ok);
        let pr_json: serde_json::Value = pr_reg.into_json().await.unwrap();
        let pid = pr_json["probe"]["id"].as_str().unwrap().to_string();
        let ptok = pr_json["deploy_token"].as_str().unwrap().to_string();
        assert!(pr_json["launch_command"].as_str().unwrap().contains("--probe-token"));

        client.post("/api/logout").dispatch().await;
        // Unauthenticated without token -> Unauthorized
        assert_eq!(client.get(format!("/api/probes/{pid}/config")).dispatch().await.status(), Status::Unauthorized);

        // With valid X-Probe-Token -> pulls Virtualization device config including SNMPv3 creds
        let cfg_res = client
            .get(format!("/api/probes/{pid}/config"))
            .header(rocket::http::Header::new("X-Probe-Token", ptok.clone()))
            .dispatch()
            .await;
        assert_eq!(cfg_res.status(), Status::Ok);
        let sync: ProbeConfigSync = cfg_res.into_json().await.unwrap();
        assert!(sync.devices.iter().any(|d| d.name == "Core-VM-Host" && d.snmp_auth_password.as_deref() == Some("secret-v3-auth-password")));

        // Probe pushes real check result back -> updates device health & logs
        let push_res = client
            .post(format!("/api/probes/{pid}/results"))
            .header(rocket::http::Header::new("X-Probe-Token", ptok))
            .json(&json!({
                "probe_id": pid,
                "latency_ms": 11,
                "queue_depth": 0,
                "version": "2.0.0",
                "reported_at_utc": chrono::Utc::now().to_rfc3339(),
                "results": [{
                    "device_id": host_id,
                    "device_name": "Core-VM-Host",
                    "device_ip": "127.0.0.1",
                    "health_status": "Up",
                    "ping_status": "Up",
                    "ping_rtt_ms": 2.4,
                    "bandwidth_usage": 48.5,
                    "sensor_readings": {"core:Bandwidth": "48.50 Mbps"},
                    "channel_values": [["Ping RTT", 2.4, "ms"], ["Bandwidth", 48.5, "Mbps"]],
                    "checked_at_utc": chrono::Utc::now().to_rfc3339()
                }]
            }))
            .dispatch()
            .await;
        assert_eq!(push_res.status(), Status::Ok);
        let push_json: serde_json::Value = push_res.into_json().await.unwrap();
        assert_eq!(push_json["ingested"], json!(1));
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use rocket::http::Method;
    use rocket::local::asynchronous::Client;

    async fn client() -> Client {
        Client::tracked(build_rocket(
            Arc::new(Mutex::new(Vec::new())),
            Database::new(":memory:").unwrap(),
            EmailService::new(),
            sensor_lab::SensorRuntimeStores::new(),
        ))
        .await
        .unwrap()
    }

    #[rocket::async_test]
    async fn response_omits_retired_browser_policy() {
        let client = client().await;
        let response = client.get("/api/settings").dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        assert!(response.headers().get_one("Permissions-Policy").is_none());
        assert_eq!(
            response.headers().get_one("X-Content-Type-Options"),
            Some("nosniff")
        );
    }

    #[rocket::async_test]
    async fn host_traffic_returns_measured_rates_to_signed_in_users() {
        let client = client().await;
        let login = client
            .post("/api/login")
            .json(&json!({"username":"admin","password_hash":db::TEST_LOGIN}))
            .dispatch()
            .await;
        assert_eq!(login.status(), Status::Ok);
        let history = client.rocket().state::<HostTraffic>().unwrap();
        {
            let mut history = history.write().await;
            history.interface = Some("en0".into());
            history.available = true;
            history.samples.push_back(traffic::TrafficSample {
                timestamp: "2026-12-09T11:00:00+05:30".into(),
                ingress_mbps: 2.0,
                egress_mbps: 0.5,
            });
        }

        let response = client.get("/api/host-traffic").dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        let body: serde_json::Value = response.into_json().await.unwrap();
        assert_eq!(body["interface"], "en0");
        assert_eq!(body["samples"][0]["ingress_mbps"], 2.0);
        assert_eq!(body["samples"][0]["egress_mbps"], 0.5);
    }

    #[rocket::async_test]
    async fn protected_routes_require_session_and_user_permissions() {
        let client = client().await;
        // Check guards before calling any collector or destructive handler.
        for (method, path) in [
            (Method::Get, "/devices"),
            (Method::Get, "/api/host-traffic"),
            (Method::Get, "/logs_json"),
            (Method::Get, "/export_log"),
            (Method::Get, "/api/report"),
            (Method::Get, "/api/users"),
            (Method::Get, "/api/email/config"),
            (Method::Get, "/api/audit-logs"),
            (Method::Get, "/api/notifications"),
            (Method::Get, "/api/maintenance"),
            (Method::Get, "/api/sensors/catalog"),
            (Method::Get, "/api/sensors/test-presets"),
            (Method::Get, "/system_info"),
            (Method::Get, "/detect_subnet"),
            (Method::Get, "/scan_network"),
            (Method::Post, "/devices"),
            (Method::Put, "/devices/0"),
            (Method::Delete, "/devices/0"),
            (Method::Post, "/api/users"),
            (Method::Delete, "/api/users/missing"),
            (Method::Post, "/api/settings"),
            (Method::Get, "/api/settings/integrations"),
            (Method::Post, "/api/sensors/test"),
            (Method::Post, "/api/sensors/test-all"),
            (Method::Post, "/api/sensors/push/sample"),
            (Method::Post, "/api/sensors/packet/sample"),
            (Method::Post, "/api/email/config"),
            (Method::Put, "/api/email/config"),
            (Method::Post, "/api/email/config/test"),
            (Method::Post, "/api/status-pages"),
            (Method::Post, "/api/maintenance"),
            (Method::Delete, "/api/notifications"),
            (Method::Delete, "/api/notifications/example"),
            (Method::Get, "/api/session"),
            (Method::Post, "/api/user/change-password"),
            (Method::Delete, "/logs"),
            (Method::Get, "/api/dashboards"),
            (Method::Post, "/api/dashboards"),
            (Method::Get, "/api/alert-rules"),
            (Method::Post, "/api/alert-rules"),
            (Method::Get, "/api/analytics/traffic-volume"),
            (Method::Get, "/api/report-templates"),
            (Method::Get, "/api/report-schedules"),
            (Method::Get, "/api/generated-reports"),
            (Method::Get, "/api/cluster/status"),
            (Method::Post, "/api/cluster/config"),
            (Method::Post, "/api/cluster/nodes"),
            (Method::Post, "/api/cluster/failover"),
            (Method::Post, "/api/cluster/heartbeat"),
            (Method::Get, "/api/cluster/sync"),
            (Method::Post, "/api/discovery/inspect"),
            (Method::Post, "/api/discovery/provision"),
            (Method::Post, "/api/probes"),
            (Method::Post, "/api/probes/heartbeat"),
            (Method::Get, "/api/probes/p1/config"),
            (Method::Post, "/api/probes/p1/results"),
        ] {
            assert_eq!(
                client.req(method, path).dispatch().await.status(),
                Status::Unauthorized,
                "{path}"
            );
        }
        let login = |secret: &str| json!({"username":"admin","password_hash":secret});
        assert_eq!(
            client
                .post("/api/login")
                .json(&login("invalid"))
                .dispatch()
                .await
                .status(),
            Status::Unauthorized
        );
        let response = client
            .post("/api/login")
            .json(&login(db::TEST_LOGIN))
            .dispatch()
            .await;
        assert!(response
            .cookies()
            .get("auth")
            .unwrap()
            .http_only()
            .unwrap_or(false));
        assert!(response
            .into_json::<serde_json::Value>()
            .await
            .unwrap()
            .get("password_hash")
            .is_none());

        let user = json!({"username":"reader","email":"reader@example.invalid","password_hash":"fixture","role":"Viewer",
            "permissions":{"manage_users":false,"manage_settings":false,"view_logs":true,"manage_devices":false}});
        assert_eq!(
            client
                .post("/api/users")
                .json(&user)
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        assert_eq!(
            client.post("/api/logout").dispatch().await.status(),
            Status::NoContent
        );
        assert_eq!(
            client.get("/api/session").dispatch().await.status(),
            Status::Unauthorized
        );
        assert_eq!(
            client
                .post("/api/login")
                .json(&user)
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        for path in ["/api/users", "/api/email/config", "/detect_subnet"] {
            assert_eq!(
                client.get(path).dispatch().await.status(),
                Status::Forbidden
            );
        }
        assert_eq!(
            client.get("/api/report").dispatch().await.status(),
            Status::Ok
        );
    }

    #[test]
    fn scheduled_health_distinguishes_service_failures_and_missing_readings() {
        assert_eq!(scheduled_health([None, Some("TIMEOUT")]), "Down");
        assert_eq!(scheduled_health([Some("Down"), Some("Up")]), "Down");
        assert_eq!(scheduled_health([None, Some("Up")]), "Up");
        assert_eq!(scheduled_health([None, None]), "Checking");
        assert_eq!(
            scheduled_health([Some("Up"), Some("Agent Required (SNMP/SSH)")]),
            "Warning"
        );
        assert_eq!(scheduled_health([Some("100.0% packet loss")]), "Down");
    }

    #[rocket::async_test]
    async fn reports_include_all_matching_history() {
        let client = client().await;
        client
            .post("/api/login")
            .json(&json!({"username":"admin","password_hash":db::TEST_LOGIN}))
            .dispatch()
            .await;
        let db = client.rocket().state::<Database>().unwrap();
        for _ in 0..5001 {
            db.add_sensor_log(
                None,
                "one",
                "localhost",
                "Up",
                "Down",
                "0 Mbps",
                "2026-12-06 00:00:00",
                None,
            )
            .unwrap();
        }
        let report: serde_json::Value = client
            .get("/api/report?device=one")
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert_eq!(report["summary"]["failed_checks"], 5001);
        assert_eq!(report["summary"]["avg_bandwidth_mbps"], 0.0);
        assert_eq!(report["daily"][0]["failed_checks"], 5001);
        assert_eq!(report["daily"][0]["uptime_pct"], 0.0);
        assert_eq!(report["daily"][0]["peak_bandwidth_mbps"], 0.0);
        assert_eq!(report["logs"].as_array().unwrap().len(), 200);
        let empty: serde_json::Value = client
            .get("/api/report?device=two")
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert!(empty["summary"]["uptime_pct"].is_null());
        assert_eq!(
            client
                .get("/api/report?start_date=invalid")
                .dispatch()
                .await
                .status(),
            Status::BadRequest
        );
    }

    #[rocket::async_test]
    async fn status_pages_and_public_visibility() {
        let client = client().await;
        // Only explicitly published pages can be viewed without a session.
        assert_eq!(
            client
                .get("/status/global-status")
                .dispatch()
                .await
                .status(),
            Status::NotFound
        );
        assert_eq!(
            client.get("/api/status-pages").dispatch().await.status(),
            Status::Unauthorized
        );
        client
            .post("/api/login")
            .json(&json!({"username":"admin","password_hash":db::TEST_LOGIN}))
            .dispatch()
            .await;
        let db = client.rocket().state::<Database>().unwrap();
        let add_device = |name| {
            client.post("/devices").json(
                &json!({"name":name,"ip":"private.internal","sensors":["Dns"],"category":"Lab"}),
            )
        };
        assert_eq!(
            add_device("Public & service").dispatch().await.status(),
            Status::Ok
        );
        assert_eq!(
            add_device("Private device").dispatch().await.status(),
            Status::Ok
        );
        let id = db
            .get_devices()
            .unwrap()
            .into_iter()
            .find(|d| d.name == "Public & service")
            .unwrap()
            .id
            .unwrap();
        for public in [true, false] {
            let slug = if public { "published" } else { "draft" };
            assert_eq!(client.post("/api/status-pages").json(&json!({"title":"Team & services","description":"Lab","slug":slug,"is_public":public,"device_ids":[id]})).dispatch().await.status(), Status::Ok);
        }
        let email_config: serde_json::Value = client
            .get("/api/email/config")
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert!(
            email_config.get("smtp_password").is_none()
                && email_config.get("sender_password").is_none()
        );
        let public = client.get("/status/published").dispatch().await;
        assert_eq!(public.headers().get_one("Cache-Control"), Some("no-store"));
        let html = public.into_string().await.unwrap();
        assert!(html.contains("Team &amp; services"));
        assert!(html.contains("Public &amp; service"));
        assert!(!html.contains("Private device"));
        assert!(!html.contains("private.internal"));
        client.post("/api/logout").dispatch().await;
        assert_eq!(
            client.get("/status/draft").dispatch().await.status(),
            Status::NotFound
        );
        assert_eq!(
            client.get("/status/published").dispatch().await.status(),
            Status::Ok
        );
        assert_eq!(
            client.get("/api/status-pages").dispatch().await.status(),
            Status::Unauthorized
        );
        client
            .post("/api/login")
            .json(&json!({"username":"admin","password_hash":db::TEST_LOGIN}))
            .dispatch()
            .await;
        let page = db
            .get_status_pages()
            .unwrap()
            .into_iter()
            .find(|page| page.slug == "published")
            .unwrap();
        let updated = client
            .put(format!("/api/status-pages/{}", page.id))
            .json(&json!({
                "title": page.title, "slug": page.slug, "description": page.description,
                "is_public": false, "device_ids": page.device_ids
            }))
            .dispatch()
            .await;
        assert_eq!(updated.status(), Status::Ok);
        client.post("/api/logout").dispatch().await;
        assert_eq!(
            client.get("/status/published").dispatch().await.status(),
            Status::NotFound
        );
    }

    #[rocket::async_test]
    async fn sensor_updates_and_removal_preserve_the_device_and_history() {
        let client = client().await;
        client
            .post("/api/login")
            .json(&json!({
                "username": "admin", "password_hash": db::TEST_LOGIN
            }))
            .dispatch()
            .await;
        let mut device = json!({"name":"sensor-test","ip":"localhost","category":"Lab",
            "sensors":["Port","Ping"],"prtg_sensors":["snmp_traffic_v2"]});
        assert_eq!(
            client
                .post("/devices")
                .json(&device)
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        let db = client.rocket().state::<Database>().unwrap();
        let original = db
            .get_devices()
            .unwrap()
            .into_iter()
            .find(|d| d.name == "sensor-test")
            .unwrap();
        let id = original.id.unwrap();
        db.add_sensor_log(
            Some(&id),
            "sensor-test",
            "localhost",
            "Up",
            "N/A",
            "N/A",
            "2026-12-06 12:00:00",
            Some("Up"),
        )
        .unwrap();

        let port = format!("/devices/{id}/sensors/core%3APort");
        let snmp = format!("/devices/{id}/sensors/prtg%3Asnmp_traffic_v2");
        assert_eq!(
            client
                .put(&port)
                .json(&json!({"label":"App port","target":"127.0.0.1","port":8443,"paused":true}))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        assert_eq!(
            client
                .put(&snmp)
                .json(&json!({"community":"fixture-secret","param":"1.3.6.1.2.1.1.3.0"}))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        let visible = client
            .get("/devices")
            .dispatch()
            .await
            .into_string()
            .await
            .unwrap();
        assert!(!visible.contains("fixture-secret"));

        let edited = db
            .get_devices()
            .unwrap()
            .into_iter()
            .find(|d| d.id.as_deref() == Some(&id))
            .unwrap();
        assert_eq!(
            edited.sensor_target(SensorType::Port, &edited.ip),
            "127.0.0.1"
        );
        assert_eq!(
            edited.sensor_target(SensorType::Ping, &edited.ip),
            "localhost"
        );
        assert_eq!(edited.sensor_port(SensorType::Port), Some(8443));
        assert!(!edited.sensor_enabled(SensorType::Port));
        assert!(edited.sensor_enabled(SensorType::Ping));

        for path in [&port, &snmp, &format!("/devices/{id}/sensors/core%3APing")] {
            assert_eq!(client.delete(path).dispatch().await.status(), Status::Ok);
        }
        assert_eq!(
            client.delete(&port).dispatch().await.status(),
            Status::NotFound
        );
        let remaining = db
            .get_devices()
            .unwrap()
            .into_iter()
            .find(|d| d.id.as_deref() == Some(&id))
            .unwrap();
        assert!(remaining.sensors.is_empty() && remaining.prtg_sensors.is_empty());
        assert!(remaining.sensor_settings.is_empty());
        device["sensors"] = json!([]);
        device["prtg_sensors"] = json!([]);
        assert_eq!(
            client
                .put(format!("/devices/{id}"))
                .json(&device)
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        assert!(db
            .get_sensor_logs(10)
            .unwrap()
            .iter()
            .any(|log| log["device"] == "sensor-test (localhost)"));
    }

    #[rocket::async_test]
    async fn device_lifecycle_and_settings() {
        let client = client().await;
        client
            .post("/api/login")
            .json(&json!({"username":"admin","password_hash":db::TEST_LOGIN}))
            .dispatch()
            .await;
        let mut device = json!({"name":"audit-test","ip":"localhost","category":"Lab","sensors":["Ping"],"snmp_community":"test-only"});
        assert_eq!(
            client
                .post("/devices")
                .json(&device)
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        assert_eq!(
            client
                .post("/devices")
                .json(&device)
                .dispatch()
                .await
                .status(),
            Status::Conflict
        );
        let db = client.rocket().state::<Database>().unwrap();
        let id = db
            .get_devices()
            .unwrap()
            .iter()
            .find(|d| d.name == "audit-test")
            .unwrap()
            .id
            .clone()
            .unwrap();
        let path = format!("/devices/{id}");
        db.add_sensor_log(
            None,
            "audit-test",
            "localhost",
            "Up",
            "N/A",
            "N/A",
            "2026-12-06 12:00:00",
            None,
        )
        .unwrap();
        db.add_sensor_log(
            Some(&id),
            "audit-test",
            "localhost",
            "Up",
            "N/A",
            "N/A",
            "2026-12-06 12:00:01",
            Some("Down"),
        )
        .unwrap();
        device["sensors"] = json!(["invalid"]);
        assert_eq!(
            client
                .post("/devices")
                .json(&device)
                .dispatch()
                .await
                .status(),
            Status::BadRequest
        );
        device["sensors"] = json!(["Http"]);
        device["prtg_sensors"] = json!(["ping_jitter_v2", "ssl_tls_certificate", "rest_json_data"]);
        device["name"] = json!("renamed");
        device["snmp_community"] = json!(null);
        assert_eq!(
            client.put(&path).json(&device).dispatch().await.status(),
            Status::Ok
        );
        let devices: Vec<serde_json::Value> = client
            .get("/devices")
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        let updated = devices.iter().find(|d| d["name"] == "renamed").unwrap();
        assert!(updated.get("snmp_community").is_none());
        assert_eq!(
            updated["prtg_sensors"],
            json!(["ping_jitter_v2", "ssl_tls_certificate", "rest_json_data"])
        );
        let report: serde_json::Value = client
            .get("/api/report?device=renamed")
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert_eq!(report["summary"]["total_checks"], 2);
        assert_eq!(report["summary"]["failed_checks"], 1);
        assert_eq!(
            db.get_devices()
                .unwrap()
                .iter()
                .find(|d| d.name == "renamed")
                .unwrap()
                .snmp_community
                .as_deref(),
            Some("test-only")
        );
        assert_eq!(client.delete(&path).dispatch().await.status(), Status::Ok);
        assert_eq!(
            client.delete(&path).dispatch().await.status(),
            Status::NotFound
        );
        let mut settings: serde_json::Value = client
            .get("/api/settings")
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        settings["site_name"] = json!("Audit");
        settings["alert_emails_enabled"] = json!(false);
        settings["escalation_minutes"] = json!(13);
        settings["webhook_url"] = json!("https://example.test/secret");
        assert_eq!(
            client
                .post("/api/settings")
                .json(&settings)
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        assert_eq!(
            client
                .post("/api/settings")
                .json(&json!({"graph_style":"Area"}))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        let public: serde_json::Value = client
            .get("/api/settings")
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert!(public.get("webhook_url").is_none());
        let integrations: serde_json::Value = client
            .get("/api/settings/integrations")
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert_eq!(integrations["webhook_configured"], true);
        assert!(integrations.get("webhook_url").is_none());
        assert_eq!(db.get_site_settings().unwrap().escalation_minutes, 13);
        assert_eq!(
            client
                .post("/api/settings")
                .json(&json!({"webhook_url":null}))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        assert!(db.get_site_settings().unwrap().webhook_url.is_none());
        assert_eq!(db.get_site_settings().unwrap().site_name, "Audit");
        assert!(!db.get_site_settings().unwrap().alert_emails_enabled);
        db.add_maintenance_window("test", "2026-12-06T09:00:00Z", "2026-12-06T10:00:00Z")
            .unwrap();
        assert!(db.alerts_suppressed("2026-12-06T09:00:00Z").unwrap());
        assert!(!db.alerts_suppressed("2026-12-06T10:00:00Z").unwrap());
        assert!(!db.get_audit_logs().unwrap().is_empty());
    }

    #[tokio::test]
    async fn each_registered_sensor_handles_an_empty_request() {
        use sensor_lab::*;
        let stores = SensorRuntimeStores::new();
        for spec in get_sensor_registry() {
            let result = run_sensor_probe(
                &SensorRunRequest {
                    sensor_id: spec.id.clone(),
                    ..Default::default()
                },
                &stores,
                0,
            )
            .await;
            assert_eq!(result.sensor_id, spec.id);
            assert!(!spec.config_fields.is_empty());
            assert!(!result.timestamp_utc.is_empty());
            if spec.id != "core_health" {
                assert_ne!(result.status, ProbeStatus::Up, "{}", spec.id);
            }
            println!(
                "AUDIT_SENSOR {}",
                json!({"definition":spec,"empty_status":result.status,"error":result.error_kind})
            );
        }
    }

    #[test]
    fn history_persists_after_reopen_and_sessions_revoke() {
        let path = std::env::temp_dir().join(format!("rustping-audit-{}.db", uuid::Uuid::new_v4()));
        let path_str = path.to_str().unwrap();
        {
            let db = Database::new(path_str).unwrap();
            let user = db
                .authenticate_user("admin", db::TEST_LOGIN)
                .unwrap()
                .unwrap();
            let token = db.start_session(&user.id).unwrap();
            assert!(db.session_user(&token).unwrap().is_some());
            db.update_user_password("admin", "new-test-secret").unwrap();
            assert!(db.session_user(&token).unwrap().is_none());
            db.add_sensor_log(
                None,
                "fixture",
                "localhost",
                "Up",
                "Down",
                "N/A",
                "2026-12-06 12:00:00",
                None,
            )
            .unwrap();
            db.add_notification(
                "fixture",
                "localhost",
                "State change",
                "HTTP Down",
                "critical",
                "2026-12-06 12:00:00",
            )
            .unwrap();
        }
        let db = Database::new(path_str).unwrap();
        assert!(db
            .authenticate_user("admin", "new-test-secret")
            .unwrap()
            .is_some());
        assert_eq!(db.get_sensor_logs(10).unwrap()[0]["down"], true);
        let mut matches = 0;
        db.visit_sensor_logs_by_date_range(Some("2026-12-07"), None, |_| matches += 1)
            .unwrap();
        assert_eq!(matches, 0);
        let notifications = db.get_notifications(10).unwrap();
        assert_eq!(notifications.len(), 1);
        db.delete_notification(notifications[0]["id"].as_str().unwrap())
            .unwrap();
        assert!(db.get_notifications(10).unwrap().is_empty());
        drop(db);
        std::fs::remove_file(path).unwrap();
    }
}

#[cfg(test)]
mod capacity_tests {
    use super::*;
    use sensor_lab::{run_sensor_probe, ProbeStatus, SensorRunRequest, SensorRuntimeStores};

    #[tokio::test]
    async fn controlled_push_workloads() {
        for size in [10, 100, 500, 1000, 5000, 10000] {
            let stores = SensorRuntimeStores::new();
            let db = Database::new(":memory:").unwrap();
            let began = std::time::Instant::now();
            for n in 0..size {
                let target = format!("fixture-{n}");
                stores.record_push(&target, json!({"sample":n})).await;
                let req = SensorRunRequest {
                    sensor_id: "http_push_data".into(),
                    target: target.clone(),
                    ..Default::default()
                };
                let probe = run_sensor_probe(&req, &stores, size).await;
                assert_eq!(probe.status, ProbeStatus::Up);
                assert!(probe
                    .channels
                    .iter()
                    .any(|ch| ch.name == "sample" && ch.numeric_value == Some(n as f64)));
                db.add_sensor_log(
                    None,
                    &target,
                    "localhost",
                    "Up",
                    "N/A",
                    "N/A",
                    "2026-12-06 12:00:00",
                    None,
                )
                .unwrap();
            }
            let collect_ms = began.elapsed().as_secs_f64() * 1000.0;
            let query = std::time::Instant::now();
            assert_eq!(db.get_sensor_logs(size).unwrap().len(), size);
            println!(
                "AUDIT_LOAD {size},{collect_ms:.2},{:.2}",
                query.elapsed().as_secs_f64() * 1000.0
            );
        }
    }
}
