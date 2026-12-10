// src/main.rs
extern crate rocket;

mod alerts;
mod aruba;
mod auth_crypto;
mod benchmark;
mod cluster;
mod db;
mod discovery;
mod discovery_cidr;
mod email;
mod enterprise_auth;
mod enterprise_protocols;
mod host_probe;
mod infra_extensions;
mod interfaces;
mod models;
mod operations;
mod page_access;
mod restart;
mod netflow;
mod sla;
mod probe_agent;
mod reports_engine;
mod sensor_lab;
mod sensors;
mod snmpv3;
#[cfg(test)]
mod tests_milestone1;
#[cfg(test)]
mod tests_milestone2;
#[cfg(test)]
mod tests_milestone3;
#[cfg(test)]
mod tests_milestone4;
#[cfg(test)]
mod tests_milestone5;
#[cfg(test)]
mod tests_milestone6;
#[cfg(test)]
mod tests_milestone7;
#[cfg(test)]
mod tests_milestone8;
mod traffic;
mod tz;

use db::Database;
use log::{error, info, warn};
use models::{
    AlertRule, AuditLog, ChannelReadingReport, ClusterNode, CustomDashboard, Device as ModelDevice,
    DeviceAlertState, DeviceGroup, DeviceTemplate, DiscoveredObject, GeneratedReport,
    IncidentTicket, MaintenanceWindow, ProbeBatchAck, ProbeConfigSync, ProbeDeviceResult,
    ProbeResultsBatch, RemoteProbe, ReportSchedule, ReportTemplate, SensorAttachment,
    SensorSettings, SensorType, StatusPage, User, UserPermissions, UserRole,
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

#[get("/<page>", rank = 99)]
async fn information_page(page: &str) -> Option<NamedFile> {
    match page {
        "terms" | "privacy" | "help" | "guide" | "how-to-use" => index().await,
        _ => None,
    }
}

#[catch(404)]
async fn not_found(request: &Request<'_>) -> rocket::Either<NamedFile, &'static str> {
    let path = request.uri().path().as_str();
    if matches!(request.method(), rocket::http::Method::Get | rocket::http::Method::Head)
        && !path.starts_with("/api/")
        && !path.starts_with("/static/")
        && request.accept().is_some_and(|accept| {
            accept.iter().any(|media| media.media_type() == &rocket::http::MediaType::HTML)
        })
    {
        if let Some(page) = index().await {
            return rocket::Either::Left(page);
        }
    }
    rocket::Either::Right("Not found")
}

// API to get the list of devices from persistent database
#[get("/devices")]
async fn get_devices(auth: Auth, db: &State<Database>) -> Result<Json<Vec<ModelDevice>>, Status> {
    db.get_devices()
        .map(|devs| enterprise_auth::filter_devices_for_user(&auth.0, devs))
        .map(Json)
        .map_err(|e| {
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
    let has_filter = cat_clean.is_some() || dev_clean.is_some();
    let all_devices = db.get_devices().map_err(|_| Status::InternalServerError)?;
    let mut global_name_ip_counts: HashMap<(String, String), usize> = HashMap::new();
    let mut global_ip_set: std::collections::HashSet<String> = std::collections::HashSet::new();
    for d in &all_devices {
        *global_name_ip_counts
            .entry((d.name.to_lowercase(), d.ip.clone()))
            .or_default() += 1;
        global_ip_set.insert(d.ip.clone());
    }
    let filtered_devices: Vec<ModelDevice> = all_devices
        .into_iter()
        .filter(|d| {
            let cat_ok = cat_clean.map_or(true, |c| d.in_group(c));
            let dev_ok = dev_clean.map_or(true, |n| {
                d.name.eq_ignore_ascii_case(n) || d.ip == n || d.id.as_deref() == Some(n)
            });
            cat_ok && dev_ok
        })
        .collect();

    let by_legacy_identity: HashMap<_, _> = filtered_devices
        .iter()
        .filter(|d| global_name_ip_counts.get(&(d.name.to_lowercase(), d.ip.clone())) == Some(&1))
        .filter_map(|d| Some(((d.name.to_lowercase(), d.ip.as_str()), d.id.as_deref()?)))
        .collect();
    let allowed_ids: std::collections::HashSet<&str> = filtered_devices
        .iter()
        .filter_map(|d| d.id.as_deref())
        .collect();
    let owned_allowed_ids: std::collections::HashSet<String> =
        allowed_ids.iter().map(|s| (*s).to_string()).collect();
    let names_by_id: BTreeMap<String, String> = filtered_devices
        .iter()
        .filter_map(|d| Some((d.id.clone()?, d.name.clone())))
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
    if !(cat_clean.is_some() && filtered_devices.is_empty()) {
        db.visit_sensor_logs_by_date_range(start_clean, end_clean, |log| {
            let device_name = log["device_name"].as_str().unwrap_or("");
            let device_ip = log["device_ip"].as_str().unwrap_or("");
            let recorded_id = log["device_id"].as_str().filter(|s| !s.trim().is_empty());
            let id = recorded_id.or_else(|| {
                by_legacy_identity
                    .get(&(device_name.to_lowercase(), device_ip))
                    .copied()
            });
            if has_filter {
                let matched_configured = id.is_some_and(|id| allowed_ids.contains(id));
                let matches_legacy_untracked = recorded_id.is_none()
                    && filtered_devices.is_empty()
                    && cat_clean.is_none()
                    && dev_clean.is_some_and(|d| {
                        device_name.eq_ignore_ascii_case(d)
                            || (device_ip == d && !global_ip_set.contains(device_ip))
                    });
                if !matched_configured && !matches_legacy_untracked {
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

            if let Some(day) = ts
                .get(..10)
                .and_then(|date| NaiveDate::parse_from_str(date, "%Y-%m-%d").ok())
            {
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
    }

    let start_bound_iso = start_clean
        .map(|s| format!("{s}T00:00:00Z"))
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string());
    let end_bound_iso = end_clean
        .and_then(|e| NaiveDate::parse_from_str(e, "%Y-%m-%d").ok())
        .map(|d| format!("{}T00:00:00Z", d + chrono::Duration::days(1)))
        .unwrap_or_else(|| "2999-12-31T23:59:59Z".to_string());
    let volume_summary = db
        .get_traffic_volume_summary_bounded(
            &start_bound_iso,
            &end_bound_iso,
            has_filter.then_some(&owned_allowed_ids),
            has_filter.then_some(&names_by_id),
            has_filter,
        )
        .unwrap_or_default();
    let snapshot_captured_at = chrono::Utc::now().to_rfc3339();
    let scope_label = format!(
        "category={}, device={}",
        cat_clean.unwrap_or("all"),
        dev_clean.unwrap_or("all")
    );

    let device_rows: Vec<serde_json::Value> = filtered_devices
        .iter()
        .map(|d| {
            let agg = d.id.as_deref().and_then(|id| per_device.get(id));
            let total = agg.map_or(0, |a| a.total);
            let passed = agg.map_or(0, |a| a.passed);
            let failed = agg.map_or(0, |a| a.failed);
            let uptime_pct =
                (total > 0).then(|| ((passed as f64 / total as f64) * 1000.0).round() / 10.0);
            let avg_bw = agg
                .filter(|a| a.bw_count > 0)
                .map(|a| ((a.bw_sum / a.bw_count as f64) * 100.0).round() / 100.0);

            json!({
                "device_id": d.id,
                "name": d.name,
                "ip": d.ip,
                "category": d.category,
                "sensors": d.sensors,
                "current_status": if d.paused { "Paused" } else { d.health_status.as_deref().unwrap_or("Checking") },
                "snapshot_captured_at": snapshot_captured_at,
                "http_status": d.http_status.clone().unwrap_or_else(|| "N/A".to_string()),
                "total_checks": total,
                "passed_checks": passed,
                "failed_checks": failed,
                "uptime_pct": uptime_pct,
                "insufficient_data": total == 0,
                "availability_basis": if total == 0 { "insufficient_data" } else { "check_success" },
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

    let daily: Vec<_> = daily
        .into_iter()
        .map(|(date, stats)| {
            json!({
                "date": date.to_string(),
                "total_checks": stats.total,
                "failed_checks": stats.failed,
                "uptime_pct": (stats.total > 0).then(|| ((stats.total - stats.failed) as f64 / stats.total as f64 * 1000.0).round() / 10.0),
                "avg_bandwidth_mbps": (stats.bw_count > 0).then(|| (stats.bw_sum / stats.bw_count as f64 * 100.0).round() / 100.0),
                "peak_bandwidth_mbps": stats.bw_peak,
                "bandwidth_samples": stats.bw_count
            })
        })
        .collect();

    Ok(Json(json!({
        "summary": {
            "start_date": start_clean.unwrap_or("All"),
            "end_date": end_clean.unwrap_or("All"),
            "scope_filter": scope_label,
            "snapshot_scope": scope_label,
            "snapshot_captured_at": snapshot_captured_at,
            "device_count": filtered_devices.len(),
            "online_count": online_count,
            "offline_count": offline_count,
            "total_checks": total_checks,
            "passed_checks": passed_checks,
            "failed_checks": failed_checks,
            "insufficient_data": total_checks == 0,
            "availability_basis": if total_checks == 0 { "insufficient_data" } else { "check_success" },
            "uptime_pct": overall_uptime,
            "avg_bandwidth_mbps": avg_bw
        },
        "devices": device_rows,
        "daily": daily,
        "volume_summary": volume_summary,
        "logs": recent_logs
    })))
}

struct Auth(User);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for Auth {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> request::Outcome<Self, Self::Error> {
        let authorize = |user: User| {
            if page_access::authorizes(
                &user.permissions,
                request.uri().path().as_str(),
                matches!(request.method(), rocket::http::Method::Get | rocket::http::Method::Head),
            ) {
                Outcome::Success(Auth(user))
            } else {
                Outcome::Error((Status::Forbidden, ()))
            }
        };
        let db = request
            .rocket()
            .state::<Database>()
            .expect("managed database");
        if let Some(cookie) = request.cookies().get("auth") {
            return match db.session_user(cookie.value()) {
                Ok(Some(user)) => authorize(user),
                Ok(None) => Outcome::Error((Status::Unauthorized, ())),
                Err(_) => Outcome::Error((Status::InternalServerError, ())),
            };
        }
        let bearer_opt = request
            .headers()
            .get_one("Authorization")
            .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
            .or_else(|| request.headers().get_one("X-Service-Token"));
        if let Some(raw_tok) = bearer_opt {
            return match db.authenticate_service_token(raw_tok) {
                Ok(Some(user)) => authorize(user),
                Ok(None) => Outcome::Error((Status::Unauthorized, ())),
                Err(_) => Outcome::Error((Status::InternalServerError, ())),
            };
        }
        Outcome::Error((Status::Unauthorized, ()))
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

struct ManageAlerts(User);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ManageAlerts {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> request::Outcome<Self, ()> {
        request.guard::<Auth>().await.and_then(|Auth(user)| {
            if user.permissions.can_manage_alerts() {
                Outcome::Success(ManageAlerts(user))
            } else {
                Outcome::Error((Status::Forbidden, ()))
            }
        })
    }
}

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
    #[serde(default)]
    groups: Vec<String>,
    sensors: Vec<SensorType>,
    #[serde(default)]
    prtg_sensors: Vec<String>,
    #[serde(default)]
    sensor_instances: Vec<SensorAttachment>,
    #[serde(default)]
    paused: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ws_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    disk_path: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    probe_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    observing_site: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_device: Option<String>,
}

impl From<WebDevice> for ModelDevice {
    fn from(web_device: WebDevice) -> Self {
        let (norm_category, norm_groups) =
            ModelDevice::normalize_groups_list(&web_device.category, &web_device.groups);
        ModelDevice {
            id: None,
            name: web_device.name,
            ip: web_device.ip,
            category: norm_category,
            groups: norm_groups,
            sensors: web_device.sensors,
            prtg_sensors: web_device.prtg_sensors,
            sensor_instances: web_device.sensor_instances,
            sensor_settings: HashMap::new(),
            sensor_readings: HashMap::new(),
            paused: web_device.paused,
            http_path: web_device.http_path.filter(|s| !s.trim().is_empty()),
            ws_url: web_device.ws_url.filter(|s| !s.trim().is_empty()),
            disk_path: web_device.disk_path.filter(|s| !s.trim().is_empty()),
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
            probe_policy: web_device.probe_policy.filter(|p| !p.trim().is_empty()),
            observing_site: web_device.observing_site.filter(|s| !s.trim().is_empty()),
            parent_device: web_device.parent_device,
            ..Default::default()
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
    if !enterprise_auth::user_can_access_device(&_auth.0, &devices_locked[index]) {
        return Status::Forbidden;
    }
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
    if !enterprise_auth::user_can_access_device(&_auth.0, &devices_locked[index]) {
        return Status::Forbidden;
    }

    let had_explicit_groups = updated_web_device.groups.is_empty();
    let mut model_dev = ModelDevice::from(updated_web_device);
    if devices_locked
        .iter()
        .enumerate()
        .any(|(i, dev)| i != index && dev.name == model_dev.name)
    {
        return Status::Conflict;
    }
    if had_explicit_groups && devices_locked[index].groups.len() > 1 {
        let old_primary = devices_locked[index].category.trim();
        let mut merged = vec![model_dev.category.clone()];
        for g in &devices_locked[index].groups {
            if !g.eq_ignore_ascii_case(old_primary) {
                merged.push(g.clone());
            }
        }
        let (cat, groups) = ModelDevice::normalize_groups_list(&model_dev.category, &merged);
        model_dev.category = cat;
        model_dev.groups = groups;
    }
    model_dev.id = devices_locked[index].id.clone();
    if model_dev.sensor_instances.is_empty() {
        model_dev.sensor_instances = devices_locked[index]
            .sensor_instances
            .iter()
            .filter(|att| {
                if att.kind == "prtg" {
                    model_dev.prtg_sensors.iter().any(|p| p == &att.sensor_id)
                } else {
                    model_dev.sensors.iter().any(|s| format!("{s:?}") == att.sensor_id)
                }
            })
            .cloned()
            .collect();
    }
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

#[derive(Deserialize)]
struct UpdateDeviceGroupsReq {
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
}

#[put("/devices/<id>/groups", data = "<req>")]
async fn update_device_groups_api(
    auth: ManageDevices,
    id: &str,
    req: Json<UpdateDeviceGroupsReq>,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Json<ModelDevice>, Status> {
    let input = req.into_inner();
    let mut devices_locked = devices.lock().await;
    let Some(index) = devices_locked
        .iter()
        .position(|dev| dev.id.as_deref() == Some(id))
    else {
        return Err(Status::NotFound);
    };
    if !enterprise_auth::user_can_access_device(&auth.0, &devices_locked[index]) {
        return Err(Status::Forbidden);
    }

    let primary_hint = input
        .category
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| input.groups.first().map(|s| s.trim()).filter(|s| !s.is_empty()))
        .unwrap_or(&devices_locked[index].category);
    let (norm_cat, norm_groups) = ModelDevice::normalize_groups_list(primary_hint, &input.groups);

    if norm_groups.is_empty() {
        return Err(Status::BadRequest);
    }
    for g in &norm_groups {
        let _ = db.ensure_device_group(g);
    }

    match db.update_device_groups_by_id(id, &norm_cat, &norm_groups) {
        Ok(Some((saved_cat, saved_groups))) => {
            devices_locked[index].category = saved_cat.clone();
            devices_locked[index].groups = saved_groups.clone();
            let updated_dev = devices_locked[index].clone();
            let _ = db.log_audit(
                &auth.0.email,
                "UPDATE_DEVICE_GROUPS",
                &format!(
                    "Assigned device {} to groups [{}]",
                    updated_dev.name,
                    saved_groups.join(", ")
                ),
            );
            Ok(Json(updated_dev))
        }
        Ok(None) => Err(Status::NotFound),
        Err(e) => {
            error!("Failed to update groups for device {}: {}", id, e);
            Err(Status::InternalServerError)
        }
    }
}

#[derive(Deserialize)]
struct AttachDeviceSensor {
    kind: String,
    sensor_id: String,
    settings: SensorSettings,
}

#[post("/devices/<id>/sensors", data = "<input>")]
async fn attach_device_sensor(
    auth: ManageDevices,
    id: &str,
    input: Json<AttachDeviceSensor>,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Status, Status> {
    let AttachDeviceSensor { kind, sensor_id, mut settings } = input.into_inner();
    validate_sensor_settings(&mut settings)?;
    let core = match kind.as_str() {
        "core" => Some(probe_agent::parse_core_sensor_name(&sensor_id).ok_or(Status::BadRequest)?),
        "prtg" => {
            let spec = sensor_lab::find_sensor_by_id(&sensor_id).ok_or(Status::BadRequest)?;
            if spec.id != sensor_id {
                return Err(Status::BadRequest);
            }
            None
        }
        _ => return Err(Status::BadRequest),
    };
    let key = format!("{kind}:{sensor_id}");
    if is_certificate_sensor(&key) {
        settings.port = Some(certificate_website_port(settings.target.as_deref()).ok_or(Status::BadRequest)?);
    }

    let mut devices = devices.lock().await;
    let device = devices.iter_mut().find(|device| device.id.as_deref() == Some(id)).ok_or(Status::NotFound)?;
    if device.has_sensor(&key)
        || device.sensor_instances.iter().any(|attachment| attachment.kind == kind && attachment.sensor_id == sensor_id)
    {
        return Err(Status::Conflict);
    }
    let mut updated = device.clone();
    if let Some(core) = core {
        updated.sensors.push(core);
    } else {
        updated.prtg_sensors.push(sensor_id);
    }
    if settings != SensorSettings::default() {
        updated.sensor_settings.insert(key.clone(), settings);
    }
    db.save_device(&updated).map_err(|error| {
        error!("Failed to attach sensor: {error}");
        Status::InternalServerError
    })?;
    *device = updated;
    let _ = db.log_audit(&auth.0.email, "ATTACH_SENSOR", &format!("{key} on {}", device.name));
    Ok(Status::Created)
}

fn is_certificate_sensor(key: &str) -> bool {
    matches!(key.split('@').next(), Some("core:SslCert" | "prtg:ssl_tls_certificate"))
}

fn certificate_website_port(target: Option<&str>) -> Option<u16> {
    let url = reqwest::Url::parse(target?).ok()?;
    if url.scheme() != "https" || url.host_str().is_none() || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    url.port_or_known_default().filter(|port| *port != 0)
}

fn validate_sensor_settings(input: &mut SensorSettings) -> Result<(), Status> {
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
    Ok(())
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
    validate_sensor_settings(&mut input)?;
    if is_certificate_sensor(key) && input.target.as_deref().is_some_and(|target| target.contains("://")) {
        input.port = Some(certificate_website_port(input.target.as_deref()).ok_or(Status::BadRequest)?);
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
            let had_instances = !updated.sensor_instances.is_empty();
            updated.sensor_instances.retain(|att| att.id != key);
            if let Some(rest) = key.strip_prefix("prtg:") {
                let catalog_id = rest.split('@').next().unwrap_or(rest);
                let still_referenced = updated
                    .sensor_instances
                    .iter()
                    .any(|att| att.kind == "prtg" && att.sensor_id == catalog_id);
                if !still_referenced {
                    updated.prtg_sensors.retain(|sensor| sensor != catalog_id);
                }
            } else if let Some(rest) = key.strip_prefix("core:") {
                let core_name = rest.split('@').next().unwrap_or(rest);
                let still_referenced = updated
                    .sensor_instances
                    .iter()
                    .any(|att| att.kind == "core" && att.sensor_id == core_name);
                if !still_referenced || !had_instances {
                    updated
                        .sensors
                        .retain(|sensor| format!("{sensor:?}") != core_name && sensor.attachment_key() != key);
                }
            }
            updated.sensor_settings.remove(key);
            updated.sensor_readings.remove(key);
            "REMOVE_SENSOR"
        }
    };
    db.save_device(&updated).map_err(|error| {
        error!("Failed to save sensor settings: {error}");
        Status::InternalServerError
    })?;
    updated.health_status = None;
    if action == "UPDATE_SENSOR" {
        updated.sensor_readings.remove(key);
    }
    *device = updated;
    let _ = db.log_audit(&auth.0.email, action, &format!("{key} on {}", device.name));
    Ok(Status::Ok)
}

// Authentication & User RBAC Management Endpoints
#[derive(Deserialize)]
struct LoginReq {
    username: String,
    #[serde(alias = "password_hash")]
    password: String,
}

#[post("/api/login", data = "<login_req>")]
async fn login_user(
    jar: &CookieJar<'_>,
    login_req: Json<LoginReq>,
    db: &State<Database>,
) -> Result<Json<User>, Status> {
    if login_req.username.trim().is_empty() || login_req.password.is_empty() {
        return Err(Status::Unauthorized);
    }
    match db.authenticate_user(&login_req.username, &login_req.password) {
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
    if let Ok(file) = NamedFile::open(relative!("favicon.ico")).await {
        return Some(file);
    }
    NamedFile::open(relative!("static/app/favicon.png")).await.ok()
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
    #[serde(alias = "old_password_hash")]
    old_password: String,
    #[serde(alias = "new_password_hash")]
    new_password: String,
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
    if req.new_password.trim().is_empty() {
        return Status::BadRequest;
    }
    info!("Password change request for user: {}", req.username);
    match db.authenticate_user(&req.username, &req.old_password) {
        Ok(Some(_user)) => {
            if let Ok(true) = db.update_user_password(&req.username, &req.new_password) {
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
async fn get_users(auth: ManageUsers, db: &State<Database>) -> Json<Vec<User>> {
    match db.get_users() {
        Ok(users) => Json(users.into_iter().filter(|user| can_manage_account(&auth.0, user)).collect()),
        Err(_) => Json(vec![]),
    }
}

#[derive(Deserialize)]
struct CreateUserReq {
    username: String,
    email: String,
    #[serde(alias = "password_hash")]
    password: String,
    role: String,
    permissions: UserPermissions,
    #[serde(default)]
    allowed_sites: Vec<String>,
}

#[post("/api/users", data = "<user_req>")]
async fn create_user(
    _auth: ManageUsers,
    user_req: Json<CreateUserReq>,
    db: &State<Database>,
) -> Result<Json<User>, Status> {
    if user_req.username.trim().is_empty() || user_req.password.is_empty() {
        return Err(Status::BadRequest);
    }
    if !page_access::valid(&user_req.permissions) {
        return Err(Status::BadRequest);
    }
    if !page_access::can_delegate(&_auth.0.permissions, &user_req.permissions)
        || !can_delegate_sites(&_auth.0, &user_req.allowed_sites)
    {
        return Err(Status::Forbidden);
    }
    let role = UserRole::from_str(&user_req.role);
    if role.is_admin() && !_auth.0.role.is_admin() {
        return Err(Status::Forbidden);
    }
    match db.add_user_with_sites(
        &user_req.username,
        &user_req.email,
        &user_req.password,
        role,
        &user_req.permissions,
        &user_req.allowed_sites,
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
        Err(rusqlite::Error::SqliteFailure(err, _))
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            Err(Status::Conflict)
        }
        Err(e) => {
            error!("Failed to create user: {}", e);
            Err(Status::InternalServerError)
        }
    }
}

#[derive(Deserialize)]
struct UpdateUserReq {
    email: String,
    role: String,
    permissions: UserPermissions,
    #[serde(default)]
    allowed_sites: Option<Vec<String>>,
}

#[put("/api/users/<username>", data = "<user_req>")]
async fn update_user_api(
    auth: ManageUsers,
    username: &str,
    user_req: Json<UpdateUserReq>,
    db: &State<Database>,
) -> Result<Json<User>, Status> {
    let req = user_req.into_inner();
    if !page_access::valid(&req.permissions) {
        return Err(Status::BadRequest);
    }
    if !page_access::can_delegate(&auth.0.permissions, &req.permissions) {
        return Err(Status::Forbidden);
    }
    if req.allowed_sites.as_ref().is_some_and(|sites| !can_delegate_sites(&auth.0, sites)) {
        return Err(Status::Forbidden);
    }
    check_user_target(&auth.0, username, db)?;
    let email = if req.email.trim().is_empty() {
        format!("{username}@rustping.local")
    } else {
        req.email.trim().to_string()
    };
    if (!req.permissions.manage_users || !page_access::allows(&req.permissions, "users"))
        && (username == "admin"
            || username == auth.0.username
            || db.count_user_managers().unwrap_or(0) <= 1)
    {
        return Err(Status::Conflict);
    }
    let role = UserRole::from_str(&req.role);
    if role.is_admin() && !auth.0.role.is_admin() {
        return Err(Status::Forbidden);
    }
    match db.update_user_details(
        username,
        &email,
        role,
        &req.permissions,
        req.allowed_sites.as_deref(),
    ) {
        Ok(Some(user)) => {
            let _ = db.log_audit(
                &auth.0.email,
                "UPDATE_USER",
                &format!("Updated user {} ({})", user.username, user.role.as_str()),
            );
            Ok(Json(user))
        }
        Ok(None) => Err(Status::NotFound),
        Err(e) => {
            error!("Failed to update user {}: {}", username, e);
            Err(Status::InternalServerError)
        }
    }
}

fn can_delegate_sites(actor: &User, target_sites: &[String]) -> bool {
    actor.permissions.pages.is_none()
        || actor.allowed_sites.is_empty()
        || actor.allowed_sites.iter().any(|s| s.trim() == "*")
        || (!target_sites.is_empty() && target_sites.iter().all(|site| {
            actor.allowed_sites.iter().any(|s| s.trim().eq_ignore_ascii_case(site.trim()))
        }))
}

fn can_manage_account(actor: &User, target: &User) -> bool {
    (!target.role.is_admin() || actor.role.is_admin())
        && page_access::can_delegate(&actor.permissions, &target.permissions)
        && can_delegate_sites(actor, &target.allowed_sites)
}

fn check_user_target(actor: &User, username: &str, db: &Database) -> Result<(), Status> {
    let target = db.get_users().map_err(|_| Status::InternalServerError)?
        .into_iter().find(|u| u.username == username).ok_or(Status::NotFound)?;
    if !can_manage_account(actor, &target) {
        return Err(Status::Forbidden);
    }
    Ok(())
}

#[derive(Deserialize)]
struct AdminResetPasswordReq {
    #[serde(alias = "password")]
    new_password: String,
}

#[post("/api/users/<username>/password", data = "<req>")]
async fn admin_reset_user_password(
    auth: ManageUsers,
    username: &str,
    req: Json<AdminResetPasswordReq>,
    db: &State<Database>,
) -> Result<Json<serde_json::Value>, Status> {
    check_user_target(&auth.0, username, db)?;
    if req.new_password.trim().is_empty() {
        return Err(Status::BadRequest);
    }
    match db.update_user_password(username, &req.new_password) {
        Ok(true) => {
            let _ = db.log_audit(
                &auth.0.email,
                "RESET_USER_PASSWORD",
                &format!("Administrator {} reset password for user {}", auth.0.username, username),
            );
            Ok(Json(json!({
                "ok": true,
                "username": username,
                "self_reset": username == auth.0.username
            })))
        }
        Ok(false) => Err(Status::NotFound),
        Err(e) => {
            error!("Failed to reset password for user {}: {}", username, e);
            Err(Status::InternalServerError)
        }
    }
}

#[delete("/api/users/<username>")]
async fn delete_user(_auth: ManageUsers, username: &str, db: &State<Database>) -> Status {
    if username == _auth.0.username {
        return Status::Conflict;
    }
    if let Err(status) = check_user_target(&_auth.0, username, db) {
        return status;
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
        "theme": settings.theme,
        "graph_style": settings.graph_style,
        "density": settings.density,
        "refresh_rate": settings.refresh_rate,
        "time_format": settings.time_format,
        "nav_layout": settings.nav_layout,
        "accent_color": settings.accent_color,
        "bg_style": settings.bg_style,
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
    theme: Option<String>,
    graph_style: Option<String>,
    density: Option<String>,
    refresh_rate: Option<u32>,
    time_format: Option<String>,
    nav_layout: Option<String>,
    accent_color: Option<String>,
    bg_style: Option<String>,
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
    let display_change = settings.theme.is_some() || settings.graph_style.is_some()
        || settings.density.is_some() || settings.refresh_rate.is_some()
        || settings.time_format.is_some() || settings.nav_layout.is_some()
        || settings.accent_color.is_some() || settings.bg_style.is_some() || settings.site_name.is_some();
    let integration_change = settings.webhook_url.is_some() || settings.alert_emails_enabled.is_some()
        || settings.escalation_minutes.is_some();
    if (display_change && !page_access::allows(&_auth.0.permissions, "settings"))
        || (integration_change && !page_access::allows(&_auth.0.permissions, "integrations"))
    {
        return Status::Forbidden;
    }

    let settings = settings.into_inner();
    let webhook = settings
        .webhook_url
        .map(|value| value.unwrap_or_default().trim().to_owned());
    let valid_theme = settings
        .theme
        .as_deref()
        .is_none_or(|v| matches!(v, "light" | "dark"));
    let valid_nav = settings
        .nav_layout
        .as_deref()
        .is_none_or(|v| matches!(v, "Sidebar" | "Topbar"));
    let valid_accent = settings.accent_color.as_deref().is_none_or(|v| {
        matches!(
            v,
            "emerald" | "cobalt" | "indigo" | "violet" | "crimson" | "amber" | "teal" | "mono"
        )
    });
    let valid_bg = settings.bg_style.as_deref().is_none_or(|v| {
        matches!(
            v,
            "slate" | "obsidian" | "midnight" | "steel" | "warm"
        )
    });
    if !valid_theme
        || !valid_nav
        || !valid_accent
        || !valid_bg
        || webhook.as_ref().is_some_and(|value| {
            !value.is_empty()
                && !reqwest::Url::parse(value)
                    .is_ok_and(|url| matches!(url.scheme(), "http" | "https") && url.host().is_some())
        })
        || settings.refresh_rate == Some(0)
    {
        return Status::BadRequest;
    }
    let updates = [
        ("theme", settings.theme),
        ("graph_style", settings.graph_style),
        ("density", settings.density),
        ("refresh_rate", settings.refresh_rate.map(|v| v.to_string())),
        ("time_format", settings.time_format),
        ("nav_layout", settings.nav_layout),
        ("accent_color", settings.accent_color),
        ("bg_style", settings.bg_style),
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
        let (status, badge_cls) = match (device.paused, device.health_status.as_deref()) {
            (true, _) | (_, Some("Paused" | "Paused (Dependency)")) => ("Monitoring paused", "paused"),
            (_, Some("Up")) => ("Operational", "up"),
            (_, Some("Down")) => ("Service disruption", "down"),
            (_, Some("Warning")) => ("Degraded", "warn"),
            _ => ("Awaiting check", "warn"),
        };
        services.push_str(&format!(
            "<li class='svc-row'><strong>{}</strong><span class='badge {badge_cls}'>{status}</span></li>",
            email::html_escape(&device.name)
        ));
    }
    let services = if services.is_empty() {
        "<p class='sub'>No services configured.</p>".into()
    } else {
        format!("<ul class='svc-list'>{services}</ul>")
    };
    Ok(StatusHtml {
        cache: rocket::http::Header::new("Cache-Control", "no-store"),
        body: rocket::response::content::RawHtml(format!(
            r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title><style>:root{{color-scheme:light dark}}*{{box-sizing:border-box}}body{{margin:0;padding:28px 20px;background:#f5f7fa;font-family:Inter,-apple-system,Segoe UI,sans-serif;color:#0f172a}}main{{max-width:860px;margin:0 auto}}.head{{border-bottom:1px solid #e2e8f0;padding-bottom:14px;margin-bottom:20px}}h1{{margin:0 0 6px;font-size:24px;letter-spacing:-.02em}}.card{{background:#fff;border:1px solid #e2e8f0;padding:20px}}h2{{margin:0 0 12px;font-size:15px}}.sub{{margin:0;color:#64748b;font-size:13px}}.svc-list{{list-style:none;margin:0;padding:0}}.svc-row{{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:11px 0;border-bottom:1px solid #e2e8f0;font-size:13px}}.svc-row:last-child{{border-bottom:0}}.badge{{padding:3px 9px;font:700 11px monospace;text-transform:uppercase}}.badge.up{{background:#dcfce7;color:#15803d}}.badge.down{{background:#fee2e2;color:#dc2626}}.badge.warn{{background:#fef3c7;color:#b45309}}.badge.paused{{background:#e2e8f0;color:#475569}}.foot{{margin-top:16px;font-size:11px;color:#64748b}}@media (prefers-color-scheme:dark){{body{{background:#171922;color:#e2e8f0}}.head,.card,.svc-row{{border-color:#363b4d}}.card{{background:#232633}}.sub,.foot{{color:#a4aabd}}.badge.paused{{background:#334155;color:#cbd5e1}}}}</style></head><body><main><div class="head"><h1>{title}</h1><p class="sub">{description}</p></div><section class="card"><h2>Service status</h2>{services}</section><div class="foot">© 2026 RustPing · Live Status</div></main></body></html>"#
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
    #[serde(default)]
    scope_type: Option<String>,
    #[serde(default)]
    scope_value: Option<String>,
    #[serde(default)]
    recurrence_rule: Option<String>,
    #[serde(default)]
    timezone: Option<String>,
}

#[post("/api/maintenance", data = "<m_req>")]
async fn create_maintenance_window(
    _auth: ManageSettings,
    m_req: Json<CreateMaintenanceReq>,
    db: &State<Database>,
) -> Result<Json<MaintenanceWindow>, Status> {
    let scope_t = m_req.scope_type.as_deref().unwrap_or("global");
    let tz_s = m_req.timezone.as_deref().unwrap_or("UTC");
    match db.add_scoped_maintenance_window(
        &m_req.title,
        &m_req.start_time,
        &m_req.end_time,
        scope_t,
        m_req.scope_value.as_deref(),
        m_req.recurrence_rule.as_deref(),
        tz_s,
    ) {
        Ok(win) => {
            let _ = db.log_audit(
                &_auth.0.email,
                "CREATE_MAINTENANCE",
                &format!("Scheduled maintenance ({}): {}", win.scope_type, win.title),
            );
            Ok(Json(win))
        }
        Err(e) => {
            error!("Failed to create maintenance window: {}", e);
            Err(Status::InternalServerError)
        }
    }
}

#[delete("/api/maintenance/<id>")]
async fn delete_maintenance_window_api(
    auth: ManageSettings,
    id: &str,
    db: &State<Database>,
) -> Status {
    match db.delete_maintenance_window(id) {
        Ok(0) => Status::NotFound,
        Ok(_) => {
            let _ = db.log_audit(&auth.0.email, "DELETE_MAINTENANCE", id);
            Status::Ok
        }
        Err(_) => Status::InternalServerError,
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
    #[serde(default)]
    enabled: Option<bool>,
}

#[derive(Deserialize)]
struct EmailToggleInput {
    enabled: bool,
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
    let recipients = if let Some(to) = input.to_email.filter(|s| !s.trim().is_empty()) {
        to.split([',', ';'])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    } else if let Some(recs) = input.recipients.filter(|r| !r.is_empty()) {
        recs.into_iter()
            .flat_map(|r| r.split([',', ';']).map(|s| s.trim().to_string()).collect::<Vec<_>>())
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        existing.recipients.clone()
    };

    email::EmailConfig {
        enabled: input.enabled.unwrap_or(existing.enabled),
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
    db: &State<Database>,
    email_service: &State<EmailService>,
) -> Json<serde_json::Value> {
    let config = match db.get_smtp_config() {
        Ok(Some(db_cfg)) => {
            email_service.sync_from_db(db_cfg.clone()).await;
            db_cfg
        }
        _ => email_service.get_config().await,
    };
    let username = if config.smtp_username.is_empty() {
        config.sender_email.clone()
    } else {
        config.smtp_username.clone()
    };
    Json(json!({
        "enabled": config.enabled,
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

async fn save_email_config_impl(
    auth: &ManageSettings,
    config: EmailConfigInput,
    db: &Database,
    email_service: &EmailService,
) -> (Status, Json<serde_json::Value>) {
    let existing = match db.get_smtp_config() {
        Ok(Some(db_cfg)) => db_cfg,
        _ => email_service.get_config().await,
    };
    let parsed = parse_email_input(config, &existing);
    if let Err(e) = email_service.update_config(parsed.clone()).await {
        error!("Failed to update email config: {}", e);
        return (
            Status::BadRequest,
            Json(json!({ "ok": false, "error": e.to_string() })),
        );
    }
    if let Err(e) = db.save_smtp_config(&parsed) {
        error!("Failed to persist SMTP config in database: {}", e);
        return (
            Status::InternalServerError,
            Json(json!({ "ok": false, "error": "Failed to save SMTP configuration in database" })),
        );
    }
    let _ = db.log_audit(
        &auth.0.email,
        "UPDATE_EMAIL_CONFIG",
        &format!("Updated SMTP gateway {}:{}", parsed.smtp_server, parsed.smtp_port),
    );
    (
        Status::Ok,
        Json(json!({ "ok": true, "message": "Email configuration saved in database" })),
    )
}

#[post("/api/email/config", data = "<config>")]
async fn update_email_config_post(
    auth: ManageSettings,
    config: Json<EmailConfigInput>,
    db: &State<Database>,
    email_service: &State<EmailService>,
) -> (Status, Json<serde_json::Value>) {
    save_email_config_impl(&auth, config.into_inner(), db.inner(), email_service.inner()).await
}

#[put("/api/email/config", data = "<config>")]
async fn update_email_config_put(
    auth: ManageSettings,
    config: Json<EmailConfigInput>,
    db: &State<Database>,
    email_service: &State<EmailService>,
) -> (Status, Json<serde_json::Value>) {
    save_email_config_impl(&auth, config.into_inner(), db.inner(), email_service.inner()).await
}

#[post("/api/email/config/toggle", data = "<req>")]
async fn toggle_email_config(
    auth: ManageSettings,
    req: Json<EmailToggleInput>,
    db: &State<Database>,
    email_service: &State<EmailService>,
) -> (Status, Json<serde_json::Value>) {
    if let Ok(Some(db_cfg)) = db.get_smtp_config() {
        email_service.sync_from_db(db_cfg).await;
    }
    match email_service.set_enabled(req.enabled).await {
        Ok(enabled) => {
            let current = email_service.get_config().await;
            if let Err(e) = db.save_smtp_config(&current) {
                error!("Failed to update SMTP toggle in database: {}", e);
                return (
                    Status::InternalServerError,
                    Json(json!({ "ok": false, "error": "Failed to persist SMTP toggle in database" })),
                );
            }
            let _ = db.log_audit(
                &auth.0.email,
                "TOGGLE_EMAIL_CONFIG",
                if enabled {
                    "Enabled SMTP email delivery"
                } else {
                    "Paused SMTP email delivery"
                },
            );
            (
                Status::Ok,
                Json(json!({
                    "ok": true,
                    "enabled": enabled,
                    "message": if enabled {
                        "SMTP mail delivery enabled"
                    } else {
                        "SMTP mail delivery paused; saved configuration preserved"
                    }
                })),
            )
        }
        Err(e) => {
            error!("Failed to toggle SMTP config: {}", e);
            (
                Status::InternalServerError,
                Json(json!({ "ok": false, "error": e.to_string() })),
            )
        }
    }
}

#[post("/api/email/config/test", data = "<req>")]
async fn send_test_email(
    _auth: ManageSettings,
    req: Option<Json<TestEmailInput>>,
    db: &State<Database>,
    email_service: &State<EmailService>,
) -> (Status, Json<serde_json::Value>) {
    if let Ok(Some(db_cfg)) = db.get_smtp_config() {
        email_service.sync_from_db(db_cfg).await;
    }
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

/// GET /system_info — returns real OS-level hardware telemetry concurrently
#[get("/system_info")]
async fn get_system_info(_auth: Auth) -> Json<serde_json::Value> {
    let (hostname, facts, telemetry, interfaces) = tokio::join!(
        host_probe::local_hostname(),
        host_probe::host_platform_facts(),
        host_probe::collect_host_telemetry(),
        host_probe::collect_local_interfaces(),
    );
    let gib = |bytes: u64| (bytes as f64 / 1_073_741_824.0 * 100.0).round() / 100.0;
    let disks: Vec<_> = telemetry.volumes.iter().map(|v| json!({
        "mount": v.mount,
        "label": v.label,
        "total": format!("{:.2} GiB", gib(v.total_bytes)),
        "used": format!("{:.2} GiB", gib(v.used_bytes)),
        "percent": v.percent,
        "primary": v.primary,
    })).collect();
    let uptime = telemetry.uptime_secs.map(|seconds| {
        format!("{}d {}h {}m", seconds / 86_400, (seconds / 3600) % 24, (seconds / 60) % 60)
    });
    let thermal = &telemetry.thermal;
    let host_temperature = host_probe::host_metric(&telemetry, SensorType::HostThermal, None);
    Json(json!({
        "hostname": hostname,
        "os_name": facts.0,
        "os_version": facts.1,
        "os_type": host_probe::local_os(),
        "cpu_brand": facts.2,
        "cpu_cores": std::thread::available_parallelism().ok().map(|n| n.get()),
        "cpu_percent": telemetry.cpu_percent,
        "thermal_celsius": thermal.celsius,
        "host_temperature_celsius": host_temperature.value,
        "host_temperature_status": host_temperature.status(),
        "thermal_peak_celsius": thermal.peak_celsius,
        "thermal_status": thermal.status,
        "thermal_pressure": thermal.pressure,
        "thermal_sensors": thermal.sensors,
        "ram_total_gb": telemetry.memory.as_ref().map(|m| gib(m.total_bytes)),
        "ram_used_gb": telemetry.memory.as_ref().map(|m| gib(m.used_bytes)),
        "ram_percent": telemetry.memory.as_ref().map(host_probe::HostMemory::percent),
        "disks": disks,
        "network_interfaces": interfaces,
        "uptime": uptime,
    }))
}

async fn detect_local_subnet_cidr() -> String {
    let interfaces = host_probe::collect_local_interfaces().await;
    host_probe::pick_primary_lan_interface(&interfaces)
        .and_then(|i| Some((i.ip.parse::<std::net::Ipv4Addr>().ok()?, i.prefix.unwrap_or(24))))
        .map(|(ip, prefix)| {
            let prefix = prefix.min(32);
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            let network = std::net::Ipv4Addr::from(u32::from(ip) & mask);
            format!("{network}/{prefix}")
        })
        .unwrap_or_else(|| "192.168.1.0/24".into())
}

/// GET /detect_subnet — returns the local interface's IPv4 CIDR and hardware inventory.
#[get("/detect_subnet")]
async fn detect_subnet(_auth: ManageDevices) -> Json<serde_json::Value> {
    let (subnet, inventory) = tokio::join!(
        detect_local_subnet_cidr(),
        host_probe::collect_host_inventory(),
    );
    Json(json!({
        "subnet": subnet,
        "local_host": inventory.identity,
        "host_sensors": discovery::discover_host_hardware(&inventory),
    }))
}

static ACTIVE_SCAN_CANCEL: std::sync::OnceLock<std::sync::Mutex<Option<Arc<std::sync::atomic::AtomicBool>>>> =
    std::sync::OnceLock::new();

fn current_scan_slot() -> &'static std::sync::Mutex<Option<Arc<std::sync::atomic::AtomicBool>>> {
    ACTIVE_SCAN_CANCEL.get_or_init(|| std::sync::Mutex::new(None))
}

#[post("/scan_network/cancel")]
async fn cancel_network_scan(_auth: ManageDevices) -> Json<serde_json::Value> {
    let mut cancelled = false;
    if let Ok(guard) = current_scan_slot().lock() {
        if let Some(ref flag) = *guard {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
            cancelled = true;
        }
    }
    Json(json!({ "cancelled": cancelled }))
}

/// GET /scan_network?subnet=192.0.2.8/30 — parses strict CIDR scope (autodetects ONLY when empty), enforces limit, supports cancellation
#[get("/scan_network?<subnet>")]
async fn scan_network(
    _auth: ManageDevices,
    subnet: Option<&str>,
) -> (Status, Json<serde_json::Value>) {
    use tokio::process::Command;

    let autodetect_needed = subnet.as_deref().unwrap_or("").trim().is_empty();
    let autodetect_prefix = if autodetect_needed {
        detect_local_subnet_cidr().await
    } else {
        String::new()
    };
    let scope = match discovery_cidr::parse_discovery_scope(
        subnet,
        move || autodetect_prefix,
        discovery_cidr::DEFAULT_MAX_CIDR_HOSTS,
    ) {
        Ok(s) => s,
        Err(err) => {
            let st = Status::from_code(err.status_code).unwrap_or(Status::BadRequest);
            return (st, Json(json!(err)));
        }
    };

    let cancel_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    if let Ok(mut guard) = current_scan_slot().lock() {
        if let Some(ref old) = *guard {
            old.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        *guard = Some(cancel_flag.clone());
    }

    // Collect ARP table + local host interfaces/identity concurrently
    let arp_fut = async {
        let mut map = HashMap::new();
        if let Ok(Ok(arp_out)) = tokio::time::timeout(
            tokio::time::Duration::from_secs(2),
            Command::new("arp").arg("-a").output(),
        )
        .await
        {
            let arp_text = String::from_utf8_lossy(&arp_out.stdout);
            map = host_probe::parse_arp_table(&arp_text);
        }
        map
    };
    let (mut arp_macs, local_ifaces, inventory) = tokio::join!(
        arp_fut,
        host_probe::collect_local_interfaces(),
        host_probe::collect_host_inventory(),
    );
    let host_sensors = discovery::discover_host_hardware(&inventory);
    let local_host = inventory.identity;

    let mut local_ips: std::collections::HashSet<String> = std::collections::HashSet::new();
    for iface in &local_ifaces {
        local_ips.insert(iface.ip.clone());
        if iface.mac != "—" {
            arp_macs.insert(iface.ip.clone(), iface.mac.clone());
        }
    }
    let local_hostname = local_host.hostname.clone();
    let local_ips_arc = Arc::new(local_ips);
    let arp_known_ips_arc: Arc<std::collections::HashSet<String>> =
        Arc::new(arp_macs.keys().cloned().collect());

    let local_ips_probe = local_ips_arc.clone();
    let arp_ips_probe = arp_known_ips_arc.clone();
    let (exec_res, alive_enriched) = discovery_cidr::scan_scope_with_prober(
        scope.clone(),
        64,
        Some(cancel_flag.clone()),
        &arp_macs,
        move |ip| {
            let local_ips_inner = local_ips_probe.clone();
            let arp_ips_inner = arp_ips_probe.clone();
            async move {
                let start = std::time::Instant::now();
                if local_ips_inner.contains(&ip) {
                    return Some(1);
                }
                let mut cmd = Command::new("ping");
                if cfg!(target_os = "windows") {
                    cmd.args(["-n", "1", "-w", "700", &ip]);
                } else if cfg!(target_os = "macos") {
                    cmd.args(["-c", "1", "-W", "700", &ip]);
                } else {
                    cmd.args(["-c", "1", "-W", "1", &ip]);
                }
                let out = tokio::time::timeout(
                    tokio::time::Duration::from_millis(1200),
                    cmd.kill_on_drop(true).output(),
                )
                .await;
                if out
                    .ok()
                    .and_then(|r| r.ok())
                    .is_some_and(|o| o.status.success())
                {
                    return Some(start.elapsed().as_millis().max(1));
                }
                // Hosts on the local L2 LAN with ICMP firewalling still resolve in ARP or accept TCP SYN.
                if arp_ips_inner.contains(&ip) {
                    return Some(start.elapsed().as_millis().max(1));
                }
                for port in [80u16, 443, 22, 445, 3389, 8000] {
                    let addr = format!("{ip}:{port}");
                    if tokio::time::timeout(
                        tokio::time::Duration::from_millis(220),
                        tokio::net::TcpStream::connect(&addr),
                    )
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .is_some()
                    {
                        return Some(start.elapsed().as_millis().max(1));
                    }
                }
                None
            }
        },
    )
    .await;

    if let Ok(mut guard) = current_scan_slot().lock() {
        *guard = None;
    }

    let alive_hosts: Vec<(String, u128)> = alive_enriched
        .into_iter()
        .map(|(ip, _, rtt)| (ip, rtt))
        .collect();

    // Resolve hostnames & open ports concurrently for all alive hosts
    let port_sem = Arc::new(tokio::sync::Semaphore::new(32));
    let mut detail_handles = Vec::with_capacity(alive_hosts.len());
    for (ip, rtt_ms) in alive_hosts {
        let mac = arp_macs
            .get(&ip)
            .cloned()
            .unwrap_or_else(|| "—".to_string());
        let is_local = local_ips_arc.contains(&ip);
        let host_name_override = if is_local {
            Some(local_hostname.clone())
        } else {
            None
        };
        let sem = port_sem.clone();
        detail_handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok();

            // Use known OS hostname for local host; reverse-lookup remote IPs
            let hostname = if let Some(h) = host_name_override {
                h
            } else {
                let ip_for_dns = ip.clone();
                tokio::task::spawn_blocking(move || {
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
                .unwrap_or_else(|_| ip.clone())
            };

            let common_ports: &[(u16, &str)] = &[
                (80, "HTTP/80"),
                (443, "HTTPS/443"),
                (8000, "HTTP/8000"),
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
                "is_local_host": is_local,
                "os": is_local.then(host_probe::local_os),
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

    // Sort by IP address (with local host cleanly tagged)
    found.sort_by_key(|v| {
        v["ip"]
            .as_str()
            .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok())
            .map(u32::from)
            .unwrap_or(u32::MAX)
    });

    (
        Status::Ok,
        Json(json!({
            "hosts": found,
            "total": found.len(),
            "subnet": exec_res.scope.normalized_cidr,
            "scope": exec_res.scope,
            "local_host": local_host,
            "host_sensors": host_sensors,
            "cancelled": exec_res.cancelled,
            "probed_count": exec_res.probed_count,
            "ipv6_supported": false,
        })),
    )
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
    let k_norm = kind.trim();
    if k_norm.contains("syslog") {
        stores
            .ingest_udp_datagram(
                "syslog",
                "127.0.0.1",
                b"<134>1 2026-12-09T00:00:00Z localhost rustping - - - Sample syslog telemetry event",
            )
            .await;
    } else if k_norm.contains("trap") {
        stores
            .ingest_udp_datagram(
                "trap",
                "127.0.0.1",
                &[0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x06, 0x03, 0x01, 0x01, 0x05],
            )
            .await;
    } else {
        let mut nf = vec![0u8; 72];
        nf[0..2].copy_from_slice(&5u16.to_be_bytes());
        nf[2..4].copy_from_slice(&1u16.to_be_bytes());
        nf[24..28].copy_from_slice(&[127, 0, 0, 1]);
        nf[28..32].copy_from_slice(&[127, 0, 0, 1]);
        nf[40..44].copy_from_slice(&1u32.to_be_bytes());
        nf[44..48].copy_from_slice(&512u32.to_be_bytes());
        nf[58..60].copy_from_slice(&2055u16.to_be_bytes());
        nf[62] = 17;
        stores.ingest_udp_datagram("netflow", "127.0.0.1", &nf).await;
    }
    let count = stores.packet_counters.read().await.get(k_norm).copied().unwrap_or(1);
    Json(json!({
        "status": "recorded",
        "kind": kind,
        "count": count,
    }))
}

#[get("/api/flows/toplists?<start_utc>&<end_utc>&<version_key>&<exporter_ip>&<proto>")]
async fn get_flow_toplists(
    _auth: Auth,
    start_utc: Option<String>,
    end_utc: Option<String>,
    version_key: Option<String>,
    exporter_ip: Option<String>,
    proto: Option<String>,
    stores: &State<sensor_lab::SensorRuntimeStores>,
) -> Json<sensor_lab::FlowToplistResponse> {
    Json(
        stores
            .get_toplists_filtered(
                start_utc.as_deref(),
                end_utc.as_deref(),
                version_key.as_deref(),
                exporter_ip.as_deref(),
                proto.as_deref(),
            )
            .await,
    )
}

#[get("/api/events?<source_kind>&<severity_max>&<exporter_ip>&<trap_oid>&<q>&<start_utc>&<end_utc>&<limit>")]
async fn get_network_events_api(
    _auth: ViewLogs,
    source_kind: Option<String>,
    severity_max: Option<u8>,
    exporter_ip: Option<String>,
    trap_oid: Option<String>,
    q: Option<String>,
    start_utc: Option<String>,
    end_utc: Option<String>,
    limit: Option<usize>,
    db: &State<Database>,
) -> Json<Vec<models::StoredNetworkEvent>> {
    Json(
        db.query_network_events(
            source_kind.as_deref(),
            severity_max,
            exporter_ip.as_deref(),
            trap_oid.as_deref(),
            q.as_deref(),
            start_utc.as_deref(),
            end_utc.as_deref(),
            limit.unwrap_or(200),
        )
        .unwrap_or_default(),
    )
}

#[derive(Deserialize)]
struct FlowIngestReq {
    kind: String, // "netflow" | "sflow" | "syslog" | "trap"
    exporter_ip: Option<String>,
    payload_hex: Option<String>,
    payload_text: Option<String>,
    observed_at_utc: Option<String>,
}

fn decode_hex_bytes(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    if clean.len() % 2 != 0 || clean.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let b = u8::from_str_radix(&clean[i..i + 2], 16).ok()?;
        out.push(b);
    }
    Some(out)
}

#[post("/api/flows/ingest", data = "<req>")]
async fn ingest_flow_datagram_api(
    _auth: ManageDevices,
    req: Json<FlowIngestReq>,
    stores: &State<sensor_lab::SensorRuntimeStores>,
) -> Result<Json<serde_json::Value>, (Status, Json<serde_json::Value>)> {
    let exp = req.exporter_ip.as_deref().unwrap_or("127.0.0.1");
    let raw_bytes = if let Some(ref hx) = req.payload_hex {
        decode_hex_bytes(hx).ok_or_else(|| {
            (
                Status::BadRequest,
                Json(json!({ "error": "Invalid hex payload" })),
            )
        })?
    } else if let Some(ref txt) = req.payload_text {
        txt.as_bytes().to_vec()
    } else {
        return Err((
            Status::BadRequest,
            Json(json!({ "error": "Provide payload_hex or payload_text" })),
        ));
    };
    let obs_dt = req
        .observed_at_utc
        .as_deref()
        .and_then(crate::tz::parse_observation_utc)
        .unwrap_or_else(chrono::Utc::now);
    stores
        .ingest_udp_datagram_at(&req.kind, exp, &raw_bytes, obs_dt)
        .await;
    Ok(Json(json!({
        "status": "ingested",
        "kind": req.kind,
        "exporter_ip": exp,
        "bytes": raw_bytes.len(),
    })))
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

#[derive(Deserialize, Default)]
#[serde(default)]
struct AcknowledgeTicketReq {
    note: Option<String>,
}

#[post("/api/tickets/<id>/acknowledge", data = "<req>")]
async fn acknowledge_ticket_api(
    auth: ManageDevices,
    id: &str,
    req: Option<Json<AcknowledgeTicketReq>>,
    db: &State<Database>,
) -> Result<Json<IncidentTicket>, Status> {
    let note = req.and_then(|r| r.into_inner().note);
    db.acknowledge_ticket(id, &auth.0.email, note.as_deref())
        .map(Json)
        .map_err(|_| Status::NotFound)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct EscalateTicketReq {
    target: Option<String>,
    reason: Option<String>,
}

#[post("/api/tickets/<id>/escalate", data = "<req>")]
async fn escalate_ticket_api(
    auth: ManageDevices,
    id: &str,
    req: Option<Json<EscalateTicketReq>>,
    db: &State<Database>,
) -> Result<Json<IncidentTicket>, Status> {
    let body = req.map(|r| r.into_inner()).unwrap_or_default();
    db.escalate_ticket(id, &auth.0.email, body.target.as_deref(), body.reason.as_deref())
        .map(Json)
        .map_err(|_| Status::NotFound)
}

#[derive(Deserialize)]
struct TicketCommentReq {
    comment: String,
}

#[post("/api/tickets/<id>/comment", data = "<req>")]
async fn add_ticket_comment_api(
    auth: ManageDevices,
    id: &str,
    req: Json<TicketCommentReq>,
    db: &State<Database>,
) -> Result<Json<models::IncidentTimelineEvent>, Status> {
    if req.comment.trim().is_empty() {
        return Err(Status::BadRequest);
    }
    db.add_ticket_timeline_comment(id, &auth.0.email, req.comment.trim())
        .map(Json)
        .map_err(|_| Status::InternalServerError)
}

#[get("/api/tickets/<id>/timeline")]
async fn get_ticket_timeline_api(
    _auth: ViewLogs,
    id: &str,
    db: &State<Database>,
) -> Json<Vec<models::IncidentTimelineEvent>> {
    Json(db.get_ticket_timeline(id).unwrap_or_default())
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RunEscalationsReq {
    max_unacked_secs: Option<i64>,
    default_target: Option<String>,
    as_of_utc: Option<String>,
}

#[post("/api/tickets/run-escalations", data = "<req>")]
async fn run_ticket_escalations_api(
    _auth: ManageSettings,
    req: Option<Json<RunEscalationsReq>>,
    db: &State<Database>,
) -> Json<serde_json::Value> {
    let body = req.map(|r| r.into_inner()).unwrap_or_default();
    let now = body
        .as_of_utc
        .as_deref()
        .and_then(crate::tz::parse_observation_utc)
        .unwrap_or_else(chrono::Utc::now);
    let max_secs = body.max_unacked_secs.unwrap_or(900);
    let tgt = body.default_target.as_deref().unwrap_or("oncall-tier2");
    let escalated = db.run_auto_escalations(now, max_secs, tgt).unwrap_or_default();
    Json(json!({
        "escalated_count": escalated.len(),
        "escalated_tickets": escalated,
    }))
}

#[get("/api/sla/summary?<start_utc>&<end_utc>&<device_id>&<category>&<max_stale_secs>")]
async fn get_sla_summary_api(
    auth: Auth,
    start_utc: Option<String>,
    end_utc: Option<String>,
    device_id: Option<String>,
    category: Option<String>,
    max_stale_secs: Option<i64>,
    db: &State<Database>,
) -> Result<Json<models::SlaSummaryResponse>, Status> {
    let now = chrono::Utc::now();
    let end_dt = end_utc
        .as_deref()
        .and_then(crate::tz::parse_observation_utc)
        .unwrap_or(now);
    let start_dt = start_utc
        .as_deref()
        .and_then(crate::tz::parse_observation_utc)
        .unwrap_or_else(|| end_dt - chrono::Duration::hours(24));
    let stale = max_stale_secs.unwrap_or(300).max(10);
    let all_devs = db.get_devices().unwrap_or_default();
    if let Some(ref req_did) = device_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(d) = all_devs.iter().find(|d| d.id.as_deref() == Some(req_did)) {
            if !enterprise_auth::user_can_access_device(&auth.0, d) {
                return Err(Status::Forbidden);
            }
        }
    }
    let mut sum = db
        .compute_sla_summary(start_dt, end_dt, device_id.as_deref(), category.as_deref(), stale)
        .unwrap_or_default();
    if !auth.0.allowed_sites.is_empty() {
        let visible_ids: HashSet<String> = enterprise_auth::filter_devices_for_user(&auth.0, all_devs)
            .into_iter()
            .filter_map(|d| d.id)
            .collect();
        sum.devices.retain(|d| visible_ids.contains(&d.device_id));
        sum.total_up_secs = sum.devices.iter().map(|d| d.up_secs).sum();
        sum.total_down_secs = sum.devices.iter().map(|d| d.down_secs).sum();
        sum.total_maintenance_secs = sum.devices.iter().map(|d| d.maintenance_secs).sum();
        sum.total_unknown_secs = sum.devices.iter().map(|d| d.unknown_secs).sum();
        let obs = sum.total_up_secs + sum.total_down_secs;
        let tot: u64 = sum.devices.iter().map(|d| d.total_window_secs).sum();
        sum.insufficient_data = obs == 0;
        sum.overall_availability_pct = if obs > 0 {
            Some(((sum.total_up_secs as f64 / obs as f64) * 10000.0).round() / 100.0)
        } else {
            None
        };
        sum.overall_coverage_pct = if tot > 0 {
            (((obs + sum.total_maintenance_secs) as f64 / tot as f64) * 10000.0).round() / 100.0
        } else {
            0.0
        };
    }
    Ok(Json(sum))
}

#[get("/api/service-paths?<device_id>&<source_probe_id>&<target_host>&<start_utc>&<end_utc>&<limit>")]
async fn get_service_paths_api(
    _auth: Auth,
    device_id: Option<String>,
    source_probe_id: Option<String>,
    target_host: Option<String>,
    start_utc: Option<String>,
    end_utc: Option<String>,
    limit: Option<usize>,
    db: &State<Database>,
) -> Json<Vec<models::ServicePathTrace>> {
    Json(
        db.query_service_paths(
            device_id.as_deref(),
            source_probe_id.as_deref(),
            target_host.as_deref(),
            start_utc.as_deref(),
            end_utc.as_deref(),
            limit.unwrap_or(100),
        )
        .unwrap_or_default(),
    )
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct TraceServicePathReq {
    device_id: Option<String>,
    target_host: String,
    source_probe_id: Option<String>,
    protocol: Option<String>,
    target_port: Option<u16>,
    observed_at_utc: Option<String>,
    hops: Option<Vec<models::ServicePathHop>>,
}

#[post("/api/service-paths/trace", data = "<req>")]
async fn trace_service_path_api(
    _auth: ManageDevices,
    req: Json<TraceServicePathReq>,
    db: &State<Database>,
) -> Result<Json<models::ServicePathTrace>, (Status, Json<serde_json::Value>)> {
    let body = req.into_inner();
    let tgt = body.target_host.trim().to_string();
    if tgt.is_empty() {
        return Err((Status::BadRequest, Json(json!({ "error": "target_host required" }))));
    }
    let probe = body
        .source_probe_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("local")
        .to_string();
    let proto = body
        .protocol
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("icmp")
        .to_ascii_lowercase();

    let mut trace = if let Some(hops) = body.hops {
        let timeout_hops = hops.iter().filter(|h| h.status == "timeout").count();
        let total = hops.len() as u8;
        let reached = hops.iter().any(|h| {
            h.status == "dest" || h.hop_ip.as_deref() == Some(tgt.as_str())
        });
        let total_rtt_ms = hops.iter().rev().find_map(|h| h.rtt_ms);
        let loss = if total > 0 {
            ((timeout_hops as f64 / total as f64) * 100.0 * 100.0).round() / 100.0
        } else {
            100.0
        };
        models::ServicePathTrace {
            id: uuid::Uuid::new_v4().to_string(),
            device_id: body.device_id,
            target_host: tgt,
            source_probe_id: probe,
            protocol: proto,
            target_port: body.target_port,
            observed_at_utc: body
                .observed_at_utc
                .unwrap_or_else(|| chrono::Utc::now().to_rfc3339()),
            total_hops: total,
            reached_destination: reached,
            total_rtt_ms,
            packet_loss_pct: loss,
            path_changed_from_prev: false,
            hops,
        }
    } else {
        sla::run_live_service_path_probe(body.device_id, &tgt, &probe, &proto, body.target_port).await
    };

    if let Err(e) = db.record_service_path_trace(&mut trace) {
        return Err((
            Status::InternalServerError,
            Json(json!({ "error": e.to_string() })),
        ));
    }
    Ok(Json(trace))
}

#[get("/api/service-paths/compare?<left_id>&<right_id>")]
async fn compare_service_paths_api(
    _auth: Auth,
    left_id: &str,
    right_id: &str,
    db: &State<Database>,
) -> Result<Json<models::ServicePathCompareResponse>, Status> {
    let left = db
        .get_service_path_by_id(left_id)
        .ok()
        .flatten()
        .ok_or(Status::NotFound)?;
    let right = db
        .get_service_path_by_id(right_id)
        .ok()
        .flatten()
        .ok_or(Status::NotFound)?;
    Ok(Json(sla::compare_service_paths(&left, &right)))
}

#[get("/api/wireless/connectors")]
async fn list_wireless_connectors_api(
    _auth: Auth,
    db: &State<Database>,
) -> Json<Vec<models::ArubaConnector>> {
    Json(db.list_aruba_connectors().unwrap_or_default())
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SaveArubaConnectorReq {
    id: String,
    name: String,
    vendor: Option<String>,
    base_url: String,
    api_version: Option<String>,
    controller_site_id: Option<String>,
    auth_header_name: Option<String>,
    insecure_tls: Option<bool>,
    custom_aps_path: Option<String>,
    custom_clients_path: Option<String>,
    custom_sites_path: Option<String>,
    client_id: String,
    oauth_token_url: String,
    enabled: Option<bool>,
    client_secret: Option<String>,
    refresh_token: Option<String>,
    access_token: Option<String>,
    token_expires_at: Option<String>,
}

#[post("/api/wireless/connectors", data = "<req>")]
async fn save_wireless_connector_api(
    auth: ManageSettings,
    req: Json<SaveArubaConnectorReq>,
    db: &State<Database>,
) -> Result<Json<models::ArubaConnector>, (Status, Json<serde_json::Value>)> {
    let body = req.into_inner();
    if body.name.trim().is_empty() || body.base_url.trim().is_empty() {
        return Err((
            Status::BadRequest,
            Json(json!({ "error": "name and base_url are required" })),
        ));
    }
    let cid = if body.id.trim().is_empty() {
        uuid::Uuid::new_v4().to_string()
    } else {
        body.id.trim().to_string()
    };
    let existing = db.get_aruba_connector_with_secrets(&cid).ok().flatten();
    let vendor = body
        .vendor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| existing.as_ref().map(|e| e.connector.vendor.as_str()).filter(|s| !s.is_empty()))
        .unwrap_or("aruba_central")
        .to_string();
    let default_ver = match vendor.as_str() {
        "cisco_meraki" | "juniper_mist" | "tplink_omada" | "unifi" | "ruckus" | "cisco_wlc" | "generic_json" => "v1",
        _ => "v2",
    };
    let default_auth_hdr = match vendor.as_str() {
        "cisco_meraki" => "X-Cisco-Meraki-API-Key",
        "unifi" => "Authorization",
        _ => "Authorization",
    };
    let sec = models::ArubaConnectorSecrets {
        connector: models::ArubaConnector {
            id: cid.clone(),
            name: body.name.trim().to_string(),
            vendor: vendor.clone(),
            base_url: body.base_url.trim().trim_end_matches('/').to_string(),
            api_version: body
                .api_version
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(default_ver)
                .to_string(),
            controller_site_id: body
                .controller_site_id
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .to_string(),
            auth_header_name: body
                .auth_header_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(default_auth_hdr)
                .to_string(),
            insecure_tls: body.insecure_tls.unwrap_or(false),
            custom_aps_path: body.custom_aps_path.as_deref().map(str::trim).unwrap_or("").to_string(),
            custom_clients_path: body.custom_clients_path.as_deref().map(str::trim).unwrap_or("").to_string(),
            custom_sites_path: body.custom_sites_path.as_deref().map(str::trim).unwrap_or("").to_string(),
            client_id: body.client_id.trim().to_string(),
            oauth_token_url: body.oauth_token_url.trim().to_string(),
            enabled: body.enabled.unwrap_or(true),
            token_expires_at: body.token_expires_at.or_else(|| existing.as_ref().and_then(|e| e.connector.token_expires_at.clone())),
            last_status: existing.as_ref().map(|e| e.connector.last_status.clone()).unwrap_or_else(|| "idle".into()),
            ..Default::default()
        },
        client_secret: body.client_secret.unwrap_or_default(),
        refresh_token: body.refresh_token.unwrap_or_default(),
        access_token: body.access_token.unwrap_or_default(),
    };
    match db.save_aruba_connector_secrets(&sec) {
        Ok(saved) => {
            let _ = db.log_audit(
                &auth.0.email,
                "SAVE_WIRELESS_CONNECTOR",
                &format!("Saved read-only {} connector {} ({})", saved.vendor, saved.name, saved.base_url),
            );
            Ok(Json(saved))
        }
        Err(e) => Err((
            Status::InternalServerError,
            Json(json!({ "error": e.to_string() })),
        )),
    }
}

#[delete("/api/wireless/connectors/<id>")]
async fn delete_wireless_connector_api(
    auth: ManageSettings,
    id: &str,
    db: &State<Database>,
) -> Status {
    match db.delete_aruba_connector(id) {
        Ok(0) => Status::NotFound,
        Ok(_) => {
            let _ = db.log_audit(&auth.0.email, "DELETE_ARUBA_CONNECTOR", id);
            Status::Ok
        }
        Err(_) => Status::InternalServerError,
    }
}

#[post("/api/wireless/connectors/<id>/sync")]
async fn sync_wireless_connector_api(
    _auth: ManageDevices,
    id: &str,
    db: &State<Database>,
) -> Json<aruba::ArubaSyncSummary> {
    Json(aruba::sync_wireless_connector(db, id).await)
}

#[get("/api/wireless/overview?<connector_id>&<site>")]
async fn get_wireless_overview_api(
    _auth: Auth,
    connector_id: Option<String>,
    site: Option<String>,
    db: &State<Database>,
) -> Json<models::WirelessOverviewResponse> {
    Json(
        db.get_wireless_overview(connector_id.as_deref(), site.as_deref())
            .unwrap_or_default(),
    )
}

#[get("/api/wireless/clients?<connector_id>&<site>&<ap_serial>&<q>&<failure_stage>")]
async fn get_wireless_clients_api(
    _auth: Auth,
    connector_id: Option<String>,
    site: Option<String>,
    ap_serial: Option<String>,
    q: Option<String>,
    failure_stage: Option<String>,
    db: &State<Database>,
) -> Json<models::WirelessClientSearchResponse> {
    Json(
        db.search_wireless_clients(
            connector_id.as_deref(),
            site.as_deref(),
            ap_serial.as_deref(),
            q.as_deref(),
            failure_stage.as_deref(),
        )
        .unwrap_or_default(),
    )
}

#[get("/api/wireless/clients/<client_key>/events")]
async fn get_wireless_client_events_api(
    _auth: Auth,
    client_key: &str,
    db: &State<Database>,
) -> Json<Vec<models::WirelessClientEvent>> {
    Json(db.get_wireless_client_events(client_key).unwrap_or_default())
}

#[get("/api/ipam/subnets")]
async fn get_ipam_subnets_api(_auth: Auth, db: &State<Database>) -> Json<Vec<models::IpamSubnet>> {
    Json(db.get_ipam_subnets().unwrap_or_default())
}

#[post("/api/ipam/subnets", data = "<req>")]
async fn save_ipam_subnet_api(
    auth: ManageDevices,
    req: Json<models::IpamSubnet>,
    db: &State<Database>,
) -> Result<Json<models::IpamSubnet>, (Status, Json<serde_json::Value>)> {
    let body = req.into_inner();
    match db.save_ipam_subnet(&body) {
        Ok(saved) => {
            let _ = db.log_audit(
                &auth.0.email,
                "SAVE_IPAM_SUBNET",
                &format!("Subnet {} ({})", saved.name, saved.cidr),
            );
            Ok(Json(saved))
        }
        Err(e) => Err((Status::BadRequest, Json(json!({ "error": e })))),
    }
}

#[delete("/api/ipam/subnets/<id>")]
async fn delete_ipam_subnet_api(auth: ManageDevices, id: &str, db: &State<Database>) -> Status {
    match db.delete_ipam_subnet(id) {
        Ok(0) => Status::NotFound,
        Ok(_) => {
            let _ = db.log_audit(&auth.0.email, "DELETE_IPAM_SUBNET", id);
            Status::Ok
        }
        Err(_) => Status::InternalServerError,
    }
}

#[get("/api/ipam/leases?<subnet_id>")]
async fn get_ipam_leases_api(
    _auth: Auth,
    subnet_id: Option<String>,
    db: &State<Database>,
) -> Json<Vec<models::IpamLease>> {
    Json(db.get_ipam_leases(subnet_id.as_deref()).unwrap_or_default())
}

#[post("/api/ipam/leases", data = "<req>")]
async fn record_ipam_lease_api(
    _auth: ManageDevices,
    req: Json<models::IpamLease>,
    db: &State<Database>,
) -> Result<Json<models::IpamLease>, (Status, Json<serde_json::Value>)> {
    match db.record_ipam_observation(&req.into_inner()) {
        Ok(saved) => Ok(Json(saved)),
        Err(e) => Err((Status::BadRequest, Json(json!({ "error": e })))),
    }
}

#[get("/api/switch-ports?<switch_device_id>&<q>")]
async fn get_switch_ports_api(
    _auth: Auth,
    switch_device_id: Option<String>,
    q: Option<String>,
    db: &State<Database>,
) -> Json<Vec<models::SwitchPortMapping>> {
    Json(
        db.query_switch_port_mappings(switch_device_id.as_deref(), q.as_deref())
            .unwrap_or_default(),
    )
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SyncSwitchFdbEntry {
    if_index: u32,
    port_name: String,
    vlan_id: Option<u32>,
    mac_address: String,
    evidence_source: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SyncSwitchPortsReq {
    switch_device_id: String,
    entries: Vec<SyncSwitchFdbEntry>,
}

#[post("/api/switch-ports/sync", data = "<req>")]
async fn sync_switch_ports_api(
    _auth: ManageDevices,
    req: Json<SyncSwitchPortsReq>,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Json<Vec<models::SwitchPortMapping>>, (Status, Json<serde_json::Value>)> {
    let body = req.into_inner();
    if body.switch_device_id.trim().is_empty() {
        return Err((Status::BadRequest, Json(json!({ "error": "switch_device_id required" }))));
    }
    let dev_list = devices.lock().await.clone();
    let sw_name = dev_list
        .iter()
        .find(|d| d.id.as_deref() == Some(body.switch_device_id.trim()))
        .map(|d| d.name.clone())
        .unwrap_or_else(|| body.switch_device_id.clone());

    let mut arp_map = std::collections::HashMap::new();
    for l in db.get_ipam_leases(None).unwrap_or_default() {
        if !l.mac_address.is_empty() && l.state != "dhcp_churn" {
            arp_map.insert(
                infra_extensions::normalize_mac(&l.mac_address),
                (
                    l.ip_address,
                    if l.hostname.is_empty() { None } else { Some(l.hostname) },
                    l.device_id,
                ),
            );
        }
    }

    let now_iso = chrono::Utc::now().to_rfc3339();
    let tuples: Vec<(u32, String, Option<u32>, String, String)> = body
        .entries
        .into_iter()
        .map(|e| {
            (
                e.if_index,
                e.port_name,
                e.vlan_id,
                e.mac_address,
                e.evidence_source.unwrap_or_else(|| "fdb_table".into()),
            )
        })
        .collect();
    let mapped = infra_extensions::correlate_switch_port_entries(
        body.switch_device_id.trim(),
        &sw_name,
        tuples,
        &arp_map,
        &now_iso,
    );
    if let Err(e) = db.save_switch_port_mappings(body.switch_device_id.trim(), &mapped) {
        return Err((Status::InternalServerError, Json(json!({ "error": e.to_string() }))));
    }
    Ok(Json(mapped))
}

#[get("/api/configs/revisions?<device_id>")]
async fn get_config_revisions_api(
    auth: ViewLogs,
    device_id: Option<String>,
    db: &State<Database>,
) -> Json<Vec<models::DeviceConfigRevision>> {
    let _ = db.log_audit(
        &auth.0.email,
        "VIEW_CONFIG_REVISIONS",
        device_id.as_deref().unwrap_or("all"),
    );
    Json(
        db.get_device_config_revisions(device_id.as_deref())
            .unwrap_or_default(),
    )
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CaptureConfigReq {
    device_id: String,
    retrieved_via: Option<String>,
    raw_config: Option<String>,
    error_detail: Option<String>,
}

#[post("/api/configs/capture", data = "<req>")]
async fn capture_config_revision_api(
    auth: ManageDevices,
    req: Json<CaptureConfigReq>,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Json<models::DeviceConfigRevision>, (Status, Json<serde_json::Value>)> {
    let body = req.into_inner();
    if body.device_id.trim().is_empty() {
        return Err((Status::BadRequest, Json(json!({ "error": "device_id required" }))));
    }
    let dev_list = devices.lock().await.clone();
    let dev_name = dev_list
        .iter()
        .find(|d| d.id.as_deref() == Some(body.device_id.trim()))
        .map(|d| d.name.clone())
        .unwrap_or_else(|| body.device_id.clone());

    let outcome = if let Some(err) = body.error_detail.filter(|s| !s.trim().is_empty()) {
        Err(err)
    } else if let Some(raw) = body.raw_config {
        Ok(raw)
    } else {
        Err("No configuration content retrieved (device SSH/API unavailable)".into())
    };
    let rev = infra_extensions::build_config_revision(
        body.device_id.trim(),
        &dev_name,
        body.retrieved_via.as_deref().unwrap_or("manual"),
        outcome,
        &auth.0.email,
    );
    if let Err(e) = db.save_device_config_revision(&rev) {
        return Err((Status::InternalServerError, Json(json!({ "error": e.to_string() }))));
    }
    let _ = db.log_audit(
        &auth.0.email,
        "CAPTURE_CONFIG_REVISION",
        &format!(
            "device={} status={} redactions={}",
            rev.device_id, rev.status, rev.secret_redactions_count
        ),
    );
    Ok(Json(rev))
}

#[get("/api/configs/diff?<left_id>&<right_id>")]
async fn diff_device_configs_api(
    auth: ViewLogs,
    left_id: &str,
    right_id: &str,
    db: &State<Database>,
) -> Result<Json<models::ConfigDiffResponse>, Status> {
    let _ = db.log_audit(
        &auth.0.email,
        "DIFF_CONFIG_REVISION",
        &format!("left={left_id} right={right_id}"),
    );
    match db.diff_device_configs(left_id, right_id) {
        Ok(Some(d)) => Ok(Json(d)),
        Ok(None) => Err(Status::NotFound),
        Err(_) => Err(Status::InternalServerError),
    }
}

#[get("/api/endpoints")]
async fn get_endpoints_overview_api(_auth: Auth, db: &State<Database>) -> Json<serde_json::Value> {
    Json(json!({
        "connectors": db.list_endpoint_connectors().unwrap_or_default(),
        "links": db.get_endpoint_links().unwrap_or_default(),
    }))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SaveEndpointConnectorReq {
    id: String,
    provider: String,
    name: String,
    base_url: String,
    consent_confirmed: bool,
    enabled: bool,
    client_id: String,
    bearer_token: Option<String>,
}

#[post("/api/endpoints/connectors", data = "<req>")]
async fn save_endpoint_connector_api(
    auth: ManageSettings,
    req: Json<SaveEndpointConnectorReq>,
    db: &State<Database>,
) -> Result<Json<models::EndpointConnectorConfig>, (Status, Json<serde_json::Value>)> {
    let body = req.into_inner();
    if body.name.trim().is_empty() || body.base_url.trim().is_empty() {
        return Err((Status::BadRequest, Json(json!({ "error": "name and base_url required" }))));
    }
    if body.enabled && !body.consent_confirmed {
        return Err((
            Status::BadRequest,
            Json(json!({ "error": "Explicit read-only integration consent must be confirmed before enabling" })),
        ));
    }
    let cfg = models::EndpointConnectorConfig {
        id: body.id,
        provider: if body.provider.trim().is_empty() { "intune".into() } else { body.provider.trim().to_ascii_lowercase() },
        name: body.name.trim().to_string(),
        base_url: body.base_url.trim().to_string(),
        consent_confirmed: body.consent_confirmed,
        enabled: body.enabled && body.consent_confirmed,
        client_id: body.client_id.trim().to_string(),
        ..Default::default()
    };
    let saved = db
        .save_endpoint_connector(&cfg, body.bearer_token.as_deref().unwrap_or(""))
        .map_err(|e| (Status::InternalServerError, Json(json!({ "error": e.to_string() }))))?;
    let _ = db.log_audit(&auth.0.email, "SAVE_ENDPOINT_CONNECTOR", &saved.name);
    Ok(Json(saved))
}

#[post("/api/endpoints/connectors/<id>/sync")]
async fn sync_endpoint_connector_api(
    _auth: ManageDevices,
    id: &str,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Json<serde_json::Value>, (Status, Json<serde_json::Value>)> {
    let Some((cfg, tok)) = db.get_endpoint_connector_with_token(id).ok().flatten() else {
        return Err((Status::NotFound, Json(json!({ "error": "Connector not found" }))));
    };
    let devs = devices.lock().await.clone();
    match infra_extensions::sync_endpoint_connector_readonly(&cfg, &tok, &devs).await {
        Ok(links) => {
            let cnt = links.len();
            let _ = db.apply_endpoint_links(id, &links, "ok", None);
            Ok(Json(json!({ "status": "ok", "links_synced": cnt })))
        }
        Err(err_msg) => {
            let _ = db.apply_endpoint_links(id, &[], "error", Some(&err_msg));
            Ok(Json(json!({ "status": "error", "error": err_msg })))
        }
    }
}

#[get("/api/sso/oidc/providers")]
async fn list_oidc_providers_api(_auth: Auth, db: &State<Database>) -> Json<Vec<models::OidcProviderConfig>> {
    Json(db.list_oidc_providers().unwrap_or_default())
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SaveOidcProviderReq {
    id: String,
    name: String,
    issuer_url: String,
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: String,
    client_id: String,
    client_secret: Option<String>,
    scopes: Option<String>,
    group_claim: Option<String>,
    group_role_map: HashMap<String, String>,
    allowed_sites_map: HashMap<String, Vec<String>>,
    enabled: Option<bool>,
}

#[post("/api/sso/oidc/providers", data = "<req>")]
async fn save_oidc_provider_api(
    auth: ManageUsers,
    req: Json<SaveOidcProviderReq>,
    db: &State<Database>,
) -> Result<Json<models::OidcProviderConfig>, (Status, Json<serde_json::Value>)> {
    if !auth.0.role.is_admin() {
        return Err((Status::Forbidden, Json(json!({"error": "Administrator role required"}))));
    }
    let body = req.into_inner();
    if body.name.trim().is_empty() || body.authorization_endpoint.trim().is_empty() || body.token_endpoint.trim().is_empty() || body.client_id.trim().is_empty() {
        return Err((Status::BadRequest, Json(json!({ "error": "name, endpoints, and client_id are required" }))));
    }
    let cfg = models::OidcProviderConfig {
        id: body.id,
        name: body.name,
        issuer_url: body.issuer_url,
        authorization_endpoint: body.authorization_endpoint,
        token_endpoint: body.token_endpoint,
        userinfo_endpoint: body.userinfo_endpoint,
        client_id: body.client_id,
        scopes: body.scopes.unwrap_or_else(|| "openid profile email groups".into()),
        group_claim: body.group_claim.unwrap_or_else(|| "groups".into()),
        group_role_map: body.group_role_map,
        allowed_sites_map: body.allowed_sites_map,
        enabled: body.enabled.unwrap_or(true),
        ..Default::default()
    };
    let saved = db
        .save_oidc_provider(&cfg, body.client_secret.as_deref().unwrap_or(""))
        .map_err(|e| (Status::InternalServerError, Json(json!({ "error": e.to_string() }))))?;
    let _ = db.log_audit(&auth.0.email, "SAVE_OIDC_PROVIDER", &saved.name);
    Ok(Json(saved))
}

#[delete("/api/sso/oidc/providers/<id>")]
async fn delete_oidc_provider_api(auth: ManageUsers, id: &str, db: &State<Database>) -> Status {
    if !auth.0.role.is_admin() {
        return Status::Forbidden;
    }
    match db.delete_oidc_provider(id) {
        Ok(0) => Status::NotFound,
        Ok(_) => {
            let _ = db.log_audit(&auth.0.email, "DELETE_OIDC_PROVIDER", id);
            Status::Ok
        }
        Err(_) => Status::InternalServerError,
    }
}

#[get("/api/sso/oidc/login/<provider_id>?<redirect_uri>")]
async fn start_oidc_login_api(
    provider_id: &str,
    redirect_uri: Option<String>,
    db: &State<Database>,
) -> Result<Json<serde_json::Value>, (Status, Json<serde_json::Value>)> {
    let Some((cfg, _)) = db.get_oidc_provider_secret(provider_id).ok().flatten() else {
        return Err((Status::NotFound, Json(json!({ "error": "OIDC provider not found" }))));
    };
    if !cfg.enabled {
        return Err((Status::BadRequest, Json(json!({ "error": "OIDC provider is disabled" }))));
    }
    let redir = redirect_uri.unwrap_or_else(|| "http://127.0.0.1:8000/api/sso/oidc/callback".into());
    let (state, verifier, challenge) = enterprise_auth::generate_pkce_state_and_verifier();
    if let Err(e) = db.create_oidc_auth_state(&state, &verifier, provider_id, &redir) {
        return Err((Status::InternalServerError, Json(json!({ "error": e.to_string() }))));
    }
    let auth_url = enterprise_auth::build_oidc_authorize_url(&cfg, &state, &challenge, &redir);
    Ok(Json(json!({
        "auth_url": auth_url,
        "state": state,
        "code_challenge_method": "S256",
    })))
}

#[derive(Deserialize)]
struct OidcExchangeReq {
    code: String,
    state: String,
}

async fn finish_oidc_login_flow(
    jar: &CookieJar<'_>,
    code: &str,
    state: &str,
    db: &Database,
) -> Result<User, (Status, Json<serde_json::Value>)> {
    let Some((code_verifier, provider_id, redirect_uri)) = db.consume_oidc_auth_state(state).ok().flatten() else {
        return Err((Status::Unauthorized, Json(json!({ "error": "Invalid or expired OIDC state" }))));
    };
    let Some((cfg, secret)) = db.get_oidc_provider_secret(&provider_id).ok().flatten() else {
        return Err((Status::NotFound, Json(json!({ "error": "OIDC provider missing" }))));
    };
    let (username, email, sub, role, perms, allowed_sites) =
        enterprise_auth::exchange_oidc_code_and_resolve_user(
            &cfg,
            &secret,
            code,
            &code_verifier,
            &redirect_uri,
        )
        .await
        .map_err(|e| (Status::Forbidden, Json(json!({ "error": e }))))?;

    let user = db
        .upsert_sso_user(&username, &email, &cfg.name, &sub, role, &perms, &allowed_sites)
        .map_err(|e| (Status::InternalServerError, Json(json!({ "error": e.to_string() }))))?;
    let tok = db
        .start_session(&user.id)
        .map_err(|e| (Status::InternalServerError, Json(json!({ "error": e.to_string() }))))?;
    let mut cookie = Cookie::new("auth", tok);
    cookie.set_http_only(true);
    cookie.set_path("/");
    cookie.set_same_site(rocket::http::SameSite::Lax);
    jar.add(cookie);
    let _ = db.log_audit(
        &user.email,
        "OIDC_LOGIN",
        &format!("provider={} role={} sites={:?}", cfg.name, user.role.as_str(), user.allowed_sites),
    );
    Ok(user)
}

#[get("/api/sso/oidc/callback?<code>&<state>")]
async fn oidc_callback_get_api(
    jar: &CookieJar<'_>,
    code: &str,
    state: &str,
    db: &State<Database>,
) -> Result<Json<User>, (Status, Json<serde_json::Value>)> {
    finish_oidc_login_flow(jar, code, state, db).await.map(Json)
}

#[post("/api/sso/oidc/exchange", data = "<req>")]
async fn oidc_exchange_post_api(
    jar: &CookieJar<'_>,
    req: Json<OidcExchangeReq>,
    db: &State<Database>,
) -> Result<Json<User>, (Status, Json<serde_json::Value>)> {
    finish_oidc_login_flow(jar, &req.code, &req.state, db).await.map(Json)
}

#[derive(Deserialize)]
struct UpdateUserSitesReq {
    allowed_sites: Vec<String>,
}

#[put("/api/users/<username>/sites", data = "<req>")]
async fn update_user_sites_api(
    auth: ManageUsers,
    username: &str,
    req: Json<UpdateUserSitesReq>,
    db: &State<Database>,
) -> Status {
    if let Err(status) = check_user_target(&auth.0, username, db) {
        return status;
    }
    if !can_delegate_sites(&auth.0, &req.allowed_sites) {
        return Status::Forbidden;
    }
    match db.update_user_sites(username, &req.allowed_sites) {
        Ok(true) => {
            let _ = db.log_audit(&auth.0.email, "UPDATE_USER_SITES", &format!("{username} -> {:?}", req.allowed_sites));
            Status::Ok
        }
        Ok(false) => Status::NotFound,
        Err(_) => Status::InternalServerError,
    }
}

#[get("/api/service-identities")]
async fn list_service_identities_api(_auth: ManageUsers, db: &State<Database>) -> Json<Vec<models::ServiceIdentity>> {
    Json(db.list_service_identities().unwrap_or_default())
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CreateServiceIdentityReq {
    name: String,
    role: String,
    permissions: Option<UserPermissions>,
    allowed_sites: Vec<String>,
    expires_at_utc: Option<String>,
}

#[post("/api/service-identities", data = "<req>")]
async fn create_service_identity_api(
    auth: ManageUsers,
    req: Json<CreateServiceIdentityReq>,
    db: &State<Database>,
) -> Result<Json<models::ServiceIdentityCreatedResponse>, (Status, Json<serde_json::Value>)> {
    let body = req.into_inner();
    if body.name.trim().is_empty() {
        return Err((Status::BadRequest, Json(json!({ "error": "Service identity name required" }))));
    }
    let role = UserRole::from_str(&body.role);
    let perms = body.permissions.unwrap_or_else(|| UserPermissions::for_role(&role));
    if !page_access::valid(&perms) || !page_access::can_delegate(&auth.0.permissions, &perms)
        || !can_delegate_sites(&auth.0, &body.allowed_sites)
    {
        return Err((Status::Forbidden, Json(json!({ "error": "Service identity access exceeds delegated permissions" }))));
    }
    let (identity, token) = db
        .create_service_identity(
            &body.name,
            role,
            &perms,
            &body.allowed_sites,
            body.expires_at_utc.as_deref(),
            &auth.0.email,
        )
        .map_err(|e| (Status::InternalServerError, Json(json!({ "error": e.to_string() }))))?;
    let _ = db.log_audit(&auth.0.email, "CREATE_SERVICE_IDENTITY", &identity.name);
    Ok(Json(models::ServiceIdentityCreatedResponse { identity, token }))
}

#[derive(Deserialize)]
struct ToggleServiceReq {
    enabled: bool,
}

#[post("/api/service-identities/<id>/toggle", data = "<req>")]
async fn toggle_service_identity_api(
    auth: ManageUsers,
    id: &str,
    req: Json<ToggleServiceReq>,
    db: &State<Database>,
) -> Status {
    match db.toggle_service_identity(id, req.enabled) {
        Ok(true) => {
            let _ = db.log_audit(&auth.0.email, "TOGGLE_SERVICE_IDENTITY", &format!("{id} enabled={}", req.enabled));
            Status::Ok
        }
        Ok(false) => Status::NotFound,
        Err(_) => Status::InternalServerError,
    }
}

#[delete("/api/service-identities/<id>")]
async fn delete_service_identity_api(auth: ManageUsers, id: &str, db: &State<Database>) -> Status {
    match db.delete_service_identity(id) {
        Ok(0) => Status::NotFound,
        Ok(_) => {
            let _ = db.log_audit(&auth.0.email, "DELETE_SERVICE_IDENTITY", id);
            Status::Ok
        }
        Err(_) => Status::InternalServerError,
    }
}

#[get("/api/audit-logs/export?<format>&<start_utc>&<end_utc>&<action>")]
async fn export_audit_logs_api(
    auth: ViewLogs,
    format: Option<String>,
    start_utc: Option<String>,
    end_utc: Option<String>,
    action: Option<String>,
    db: &State<Database>,
) -> (rocket::http::ContentType, String) {
    let rows = db
        .get_audit_logs_filtered(start_utc.as_deref(), end_utc.as_deref(), action.as_deref(), 2000)
        .unwrap_or_default();
    let _ = db.log_audit(
        &auth.0.email,
        "EXPORT_AUDIT_LOGS",
        &format!("count={} format={}", rows.len(), format.as_deref().unwrap_or("csv")),
    );
    if format.as_deref().is_some_and(|f| f.eq_ignore_ascii_case("json")) {
        return (
            rocket::http::ContentType::JSON,
            serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".into()),
        );
    }
    let mut csv = vec!["Timestamp,User,Action,Details,AuditId".to_string()];
    for a in rows {
        csv.push(
            [
                csv_field(&a.timestamp),
                csv_field(&a.user_email),
                csv_field(&a.action),
                csv_field(&a.details),
                csv_field(&a.id),
            ]
            .join(","),
        );
    }
    (rocket::http::ContentType::CSV, csv.join("\n"))
}

#[get("/api/system/compatibility")]
async fn get_system_compatibility_api(_auth: Auth) -> Json<serde_json::Value> {
    Json(json!({
        "app_version": env!("CARGO_PKG_VERSION"),
        "probe_protocol_version": "2.0.0",
        "supported_probe_versions": ["1.9.0", "2.0.0"],
        "schema_version": 8,
        "storage_mode": "sqlite-wal",
        "break_glass_local_login_enabled": true,
    }))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct BackupReq {
    dest_path: Option<String>,
}

#[post("/api/system/backup", data = "<req>")]
async fn create_system_backup_api(
    auth: ManageSettings,
    req: Option<Json<BackupReq>>,
    db: &State<Database>,
) -> Result<Json<serde_json::Value>, (Status, Json<serde_json::Value>)> {
    let custom = req.and_then(|r| r.into_inner().dest_path).filter(|s| !s.trim().is_empty());
    let dest = custom.unwrap_or_else(|| {
        std::env::temp_dir()
            .join(format!("rustping_backup_{}.db", chrono::Utc::now().format("%Y%m%d_%H%M%S")))
            .to_string_lossy()
            .to_string()
    });
    let (bytes, integrity_ok) = db
        .backup_sqlite_to_path(&dest)
        .map_err(|e| (Status::InternalServerError, Json(json!({ "error": e.to_string() }))))?;
    let _ = db.log_audit(&auth.0.email, "CREATE_SYSTEM_BACKUP", &format!("{dest} ({bytes} B, ok={integrity_ok})"));
    Ok(Json(json!({
        "backup_path": dest,
        "size_bytes": bytes,
        "integrity_ok": integrity_ok,
    })))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct BenchmarkReq {
    device_count: Option<usize>,
    cycles: Option<usize>,
}

#[post("/api/system/benchmark", data = "<req>")]
async fn run_benchmark_api(
    _auth: ManageSettings,
    req: Option<Json<BenchmarkReq>>,
) -> Json<models::BenchmarkMetrics> {
    let body = req.map(|r| r.into_inner()).unwrap_or_default();
    let devs = body.device_count.unwrap_or(100).clamp(20, 1000);
    let cycs = body.cycles.unwrap_or(4).clamp(2, 20);
    let metrics = tokio::task::spawn_blocking(move || benchmark::run_realistic_benchmark(devs, cycs))
        .await
        .unwrap_or_default();
    Json(metrics)
}

/// Dispatches durable post-commit alert notifications from `notification_outbox`
/// without holding the `devices` mutex or SQLite transaction lock during network I/O.
async fn dispatch_pending_outbox(db: &Database, email_service: &EmailService) {
    let Ok(_dispatch) = db.outbox_dispatch.try_lock() else { return; };
    if db.startup_alerts.remaining_seconds() > 0 {
        return;
    }
    let items = db.get_pending_outbox_items(32).unwrap_or_default();
    if items.is_empty() {
        return;
    }
    let site_cfg = db.get_site_settings().unwrap_or_default();
    let webhook_target = site_cfg.webhook_url.clone().filter(|u| !u.trim().is_empty());
    let email_enabled = site_cfg.alert_emails_enabled && email_service.is_enabled().await;

    for item in items {
        let parsed: serde_json::Value =
            serde_json::from_str(&item.payload_json).unwrap_or_else(|_| json!({}));
        if (parsed["is_down"].as_bool() == Some(true) || parsed["kind"] == "incident_escalation")
            && db.startup_alerts.is_held(&format!("device:{}", item.device_id))
        {
            let _ = db.supersede_pending_outbox(&item.id);
            continue;
        }
        let notify_wh = parsed["notify_webhook"].as_bool().unwrap_or(true);
        let notify_em = parsed["notify_email"].as_bool().unwrap_or(true);
        let Ok(delivered) = db.sent_delivery_channels(&item.id) else { continue; };
        let mut all_ok = true;
        let mut recorded = true;
        let mut sent_any = !delivered.is_empty();

        if notify_wh && !delivered.contains("webhook") {
            let (status, detail) = if let Some(ref wh_url) = webhook_target {
                let wh_payload = json!({
                    "text": format!("[RustPing] {} · {}", item.title, item.message),
                    "device": parsed["device_name"].as_str().unwrap_or(""),
                    "ip": parsed["device_ip"].as_str().unwrap_or(""),
                    "severity": item.severity,
                    "title": item.title,
                    "message": item.message,
                    "timestamp": item.created_at_utc,
                });
                match reqwest::Client::builder().timeout(Duration::from_secs(5)).build() {
                    Ok(client) => match client.post(wh_url).json(&wh_payload).send().await {
                        Ok(response) if response.status().is_success() => ("sent", format!("HTTP {}", response.status().as_u16())),
                        Ok(response) => ("failed", format!("HTTP {}", response.status().as_u16())),
                        Err(error) if error.is_timeout() => ("failed", "Webhook timed out".into()),
                        Err(_) => ("failed", "Webhook connection failed".into()),
                    },
                    Err(_) => ("failed", "Could not initialize webhook client".into()),
                }
            } else {
                ("skipped", "Webhook destination is unconfigured".into())
            };
            all_ok &= status != "failed";
            sent_any |= status == "sent";
            recorded &= db.record_delivery_attempt(&item.id, "webhook", status, &detail).is_ok();
        }

        if notify_em && !delivered.contains("email") {
            if !email_enabled {
                recorded &= db.record_delivery_attempt(&item.id, "email", "skipped", "Email delivery is disabled or unconfigured").is_ok();
            } else {
                let sev_upper = item.severity.to_ascii_uppercase();
                let is_recovery = item.title.to_ascii_lowercase().contains("recover")
                    || item.title.to_ascii_lowercase().contains("resolved")
                    || item.message.to_ascii_lowercase().contains("recovered");
                let is_warn = item.severity.eq_ignore_ascii_case("warning")
                    || item.severity.eq_ignore_ascii_case("warn");
                let (badge_text, badge_bg, badge_fg) = if is_recovery {
                    ("HOST RECOVERED", "#ecfdf5", "#15803d")
                } else if is_warn {
                    ("WARNING ALERT", "#fffbeb", "#b45309")
                } else {
                    ("HOST DOWN", "#fef2f2", "#dc2626")
                };
                let ping_txt = parsed["ping_status"].as_str().unwrap_or(if is_recovery {
                    "Up"
                } else {
                    sev_upper.as_str()
                });
                let http_txt = parsed["http_status"].as_str().unwrap_or("N/A");
                let bw_txt = parsed["bandwidth"].as_str().unwrap_or("—");
                let dev_cat = parsed["category"].as_str().unwrap_or("Infrastructure");
                let (date_part, time_part) = item
                    .created_at_utc
                    .split_once('T')
                    .map(|(d, t)| (d, t.trim_end_matches('Z')))
                    .unwrap_or((item.created_at_utc.as_str(), ""));
                let html_body = email::build_rustping_alert_html(
                    badge_text,
                    badge_bg,
                    badge_fg,
                    &item.title,
                    &item.message,
                    parsed["device_name"].as_str().unwrap_or("Monitored Host"),
                    parsed["device_ip"].as_str().unwrap_or("—"),
                    dev_cat,
                    date_part,
                    time_part,
                    ping_txt,
                    http_txt,
                    bw_txt,
                );
                let subject = if item.title.starts_with("RustPing") {
                    item.title.clone()
                } else {
                    format!("RustPing Alert | {}", item.title)
                };
                let (status, detail) = match email_service.send_custom_html(&[], &subject, &html_body).await {
                    Ok(_) => ("sent", "SMTP accepted the message"),
                    Err(error) => {
                        let message = error.to_string().to_ascii_lowercase();
                        if message.contains("not configured") || message.contains("disabled") {
                            ("skipped", "Email delivery is disabled or unconfigured")
                        } else if message.contains("auth") || message.contains("credential") {
                            ("failed", "SMTP authentication failed")
                        } else if message.contains("timeout") || message.contains("timed out") {
                            ("failed", "SMTP delivery timed out")
                        } else {
                            ("failed", "SMTP delivery failed. Check server configuration and logs.")
                        }
                    }
                };
                all_ok &= status != "failed";
                sent_any |= status == "sent";
                recorded &= db.record_delivery_attempt(&item.id, "email", status, detail).is_ok();
            }
        }

        if recorded {
            if all_ok && !sent_any {
                let _ = db.mark_outbox_skipped(&item.id);
            } else {
                let _ = db.mark_outbox_result(&item.id, all_ok);
            }
        } else {
            warn!("Could not record notification delivery for {}", item.id);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn apply_probe_results_pipeline(
    results: Vec<ProbeDeviceResult>,
    source_probe_id: &str,
    db: &Database,
    devices_arc: &SharedDevices,
    email_service: &EmailService,
    elapsed_secs: u64,
    only_device_ids: Option<&HashSet<String>>,
    orig_configs: Option<&HashMap<String, ModelDevice>>,
) -> usize {
    let ack = apply_probe_results_pipeline_detailed(
        results,
        source_probe_id,
        db,
        devices_arc,
        email_service,
        elapsed_secs,
        only_device_ids,
        orig_configs,
    )
    .await;
    ack.applied
}

#[allow(clippy::too_many_arguments)]
async fn apply_probe_results_pipeline_detailed(
    results: Vec<ProbeDeviceResult>,
    source_probe_id: &str,
    db: &Database,
    devices_arc: &SharedDevices,
    email_service: &EmailService,
    elapsed_secs: u64,
    only_device_ids: Option<&HashSet<String>>,
    orig_configs: Option<&HashMap<String, ModelDevice>>,
) -> ProbeBatchAck {
    let mut rtt_by_device_id: HashMap<String, f64> = HashMap::new();
    let mut channels_by_device_id: HashMap<String, Vec<ChannelReadingReport>> = HashMap::new();
    let mut applied_count = 0usize;
    let mut in_order_devices: Vec<ModelDevice> = Vec::new();
    let mut accepted_ids: Vec<String> = Vec::new();
    let mut duplicate_ids: Vec<String> = Vec::new();
    let mut failed_ids: Vec<String> = Vec::new();
    let mut latest_rule_obs_utc: Option<chrono::DateTime<chrono::Utc>> = None;
    let mut latest_sample_ts = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

    let prev_alert_states: HashMap<String, DeviceAlertState> = db
        .get_all_device_alert_states()
        .unwrap_or_default()
        .into_iter()
        .map(|s| (s.device_id.clone(), s))
        .collect();

    {
        let mut devices_locked = devices_arc.lock().await;
        let device_index: HashMap<String, usize> = devices_locked
            .iter()
            .enumerate()
            .filter_map(|(i, d)| d.id.clone().map(|id| (id, i)))
            .collect();

        // Build projected health state for cross-probe parent dependency checks.
        let mut projected_health: HashMap<String, String> = devices_locked
            .iter()
            .filter_map(|d| {
                let id = d.id.clone()?;
                let st = prev_alert_states
                    .get(&id)
                    .map(|s| s.last_health.clone())
                    .or_else(|| d.health_status.clone())
                    .unwrap_or_else(|| "Checking".into());
                Some((id, st))
            })
            .collect();
        for res in &results {
            if let Some(allowed) = only_device_ids {
                if !allowed.contains(&res.device_id) {
                    continue;
                }
            }
            let obs = chrono::DateTime::parse_from_rfc3339(res.checked_at_utc.trim())
                .map(|d| d.with_timezone(&chrono::Utc))
                .ok();
            let prev_ts = prev_alert_states
                .get(&res.device_id)
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s.last_checked_utc.trim()).ok())
                .map(|d| d.with_timezone(&chrono::Utc));
            if let (Some(o), Some(p)) = (obs, prev_ts) {
                if o < p {
                    continue;
                }
            }
            projected_health.insert(res.device_id.clone(), res.health_status.clone());
        }

        let transitive_suppressed = interfaces::compute_transitive_suppressions(&devices_locked, &projected_health);

        let mut log_file = OpenOptions::new()
            .append(true)
            .create(true)
            .open(LOG_FILE)
            .ok();

        for mut res in results {
            let obs_utc = chrono::DateTime::parse_from_rfc3339(res.checked_at_utc.trim())
                .map(|d| d.with_timezone(&chrono::Utc))
                .unwrap_or_else(|_| chrono::Utc::now());
            let obs_utc_iso = obs_utc.to_rfc3339();
            let sample_ts = obs_utc.with_timezone(&Local).format("%Y-%m-%d %H:%M:%S").to_string();
            let res_key = res
                .result_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("{source_probe_id}:{}:{obs_utc_iso}", res.device_id));

            if let Some(allowed) = only_device_ids {
                if !allowed.contains(&res.device_id) {
                    continue;
                }
            }
            let Some(&idx) = device_index.get(&res.device_id) else {
                continue;
            };
            let device_name = {
                let dev_ref = &devices_locked[idx];
                if let Some(expected) = orig_configs.and_then(|m| m.get(&res.device_id)) {
                    if !dev_ref.same_monitor_config(expected) {
                        continue;
                    }
                }
                if dev_ref.paused && res.health_status != "Paused" {
                    continue;
                }
                if !dev_ref.paused
                    && res.health_status != "Paused"
                    && transitive_suppressed.contains_key(&res.device_id)
                {
                    res.health_status = "Paused (Dependency)".into();
                }
                dev_ref.name.clone()
            };

            let fallback_iv = (elapsed_secs > 0 && source_probe_id == "local").then_some(elapsed_secs as f64);
            match db.commit_probe_observation_tx(
                &res,
                &device_name,
                &res_key,
                source_probe_id,
                obs_utc,
                &obs_utc_iso,
                &sample_ts,
                fallback_iv,
                false,
            ) {
                Ok(db::ObsCommitOutcome::Duplicate) => {
                    duplicate_ids.push(res_key);
                    continue;
                }
                Ok(db::ObsCommitOutcome::Committed {
                    applied,
                    out_of_order,
                    alert_transition,
                    ..
                }) => {
                    accepted_ids.push(res_key);
                    if !applied || out_of_order {
                        continue;
                    }
                    applied_count += 1;

                    if let Some(rtt) = res.ping_rtt_ms {
                        rtt_by_device_id.insert(res.device_id.clone(), rtt);
                    }
                    if !res.channel_readings.is_empty() {
                        channels_by_device_id.insert(res.device_id.clone(), res.channel_readings.clone());
                    }
                    if latest_rule_obs_utc.is_none_or(|prev| obs_utc > prev) {
                        latest_rule_obs_utc = Some(obs_utc);
                        latest_sample_ts = sample_ts.clone();
                    }

                    let device = &mut devices_locked[idx];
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
                    device.last_observing_probe = Some(source_probe_id.to_string());
                    if source_probe_id == "local" {
                        device.observing_site = Some("central".to_string());
                    } else if let Some(p) = db
                        .get_remote_probes()
                        .unwrap_or_default()
                        .into_iter()
                        .find(|p| p.id == source_probe_id)
                    {
                        device.observing_site = Some(p.location);
                    }

                    if !matches!(res.health_status.as_str(), "Paused" | "Paused (Dependency)" | "Checking") {
                        let http_status = if device.sensors.contains(&SensorType::Http)
                            || device.sensors.contains(&SensorType::Https)
                        {
                            device.http_status.as_deref().unwrap_or("N/A")
                        } else {
                            "N/A"
                        };
                        let bandwidth = device
                            .bandwidth_usage
                            .map_or_else(|| "N/A".to_string(), |b| format!("{b:.2} Mbps"));
                        let ping_status_str = device.ping_status.as_deref().unwrap_or("N/A");
                        if let Some(log) = &mut log_file {
                            let _ = log.write_all(
                                format!(
                                    "{} - {} ({}): Ping: {}, HTTP: {}, Bandwidth: {}\n",
                                    sample_ts, device.name, device.ip, ping_status_str, http_status, bandwidth
                                )
                                .as_bytes(),
                            );
                        }
                        if alert_transition == Some(true) {
                            let _ = db.open_incident_ticket_for_device(
                                Some(&res.device_id),
                                &device.name,
                                &device.ip,
                                &format!("{} ({}) has a monitoring failure", device.name, device.ip),
                                &format!(
                                    "Automated incident: health={}, ping={}, HTTP={}",
                                    res.health_status, ping_status_str, http_status
                                ),
                                if res.health_status == "Down" { "critical" } else { "warning" },
                            );
                        }
                    }

                    in_order_devices.push(device.clone());
                }
                Err(e) => {
                    error!("Atomic commit failed for probe result {}: {}", res_key, e);
                    failed_ids.push(res_key);
                }
            }
        }
    } // `devices_locked` mutex released BEFORE rule notification persistence and external HTTP/SMTP I/O!

    if !in_order_devices.is_empty() {
        let eval_utc = latest_rule_obs_utc.unwrap_or_else(chrono::Utc::now);
        let eval_suppressed = db.alerts_suppressed(&eval_utc.to_rfc3339()).unwrap_or(true);
        let rule_transitions = alerts::evaluate_alert_rules_with_channels(
            db,
            &in_order_devices,
            &rtt_by_device_id,
            &channels_by_device_id,
            eval_suppressed,
            eval_utc,
        );
        for tr in rule_transitions {
            // Reachability and check-state events share the incident's confirmation and delivery.
            if alerts::covered_by_device_incident(&tr.rule) {
                continue;
            }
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
            let _ = db.add_notification(&tr.device_name, &tr.device_ip, &title, &msg, sev, &latest_sample_ts);
            if !tr.recovered && tr.rule.create_ticket {
                let _ = db.open_incident_ticket_for_device(Some(&tr.device_id), &tr.device_name, &tr.device_ip, &title, &msg, sev);
            }
            let outbox_id = format!("rule:{}:{}:{}:{}", tr.rule.id, tr.target_key, eval_utc.timestamp(), verb);
            let dev_ctx = in_order_devices.iter().find(|d| d.id.as_deref() == Some(tr.device_id.as_str()));
            let payload = json!({
                "kind": "alert_rule",
                "rule": tr.rule.name,
                "device_name": tr.device_name,
                "device_ip": tr.device_ip,
                "category": dev_ctx.map(|d| d.category.as_str()).unwrap_or("Infrastructure"),
                "ping_status": dev_ctx.and_then(|d| d.ping_status.as_deref()).unwrap_or(if tr.recovered { "Up" } else { "Down" }),
                "http_status": dev_ctx.and_then(|d| d.http_status.as_deref()).unwrap_or("N/A"),
                "bandwidth": dev_ctx.and_then(|d| d.bandwidth_usage).map_or_else(|| "—".to_string(), |b| format!("{b:.2} Mbps")),
                "recovered": tr.recovered,
                "measured": tr.measured_value,
                "notify_webhook": tr.rule.notify_webhook,
                "notify_email": tr.rule.notify_email,
            })
            .to_string();
            let _ = db.enqueue_notification_outbox(&outbox_id, &tr.device_id, &title, &msg, sev, &payload);
        }
    }

    dispatch_pending_outbox(db, email_service).await;

    let status = if !failed_ids.is_empty() && accepted_ids.is_empty() && duplicate_ids.is_empty() {
        "failed"
    } else if !failed_ids.is_empty() {
        "partial"
    } else {
        "ok"
    };

    ProbeBatchAck {
        status: status.to_string(),
        applied: applied_count,
        accepted_ids,
        duplicate_ids,
        failed_ids,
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
    #[serde(default)]
    discarded_count: u64,
    #[serde(default)]
    oldest_queued_age_secs: u64,
    #[serde(default)]
    version: Option<String>,
    host_inventory: Option<host_probe::HostInventory>,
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
    let res = db.upsert_remote_probe(
        &req.id,
        &req.name,
        &req.location,
        &req.status,
        req.latency_ms,
        req.queue_depth,
    );
    if let Ok(mut p) = res {
        let ver = req.version.as_deref().filter(|s| !s.trim().is_empty());
        let _ = db.touch_remote_probe_metrics(
            &p.id,
            req.latency_ms,
            req.queue_depth,
            req.discarded_count,
            req.oldest_queued_age_secs,
            ver,
        );
        if let Some(inventory) = &req.host_inventory {
            db.save_probe_host_inventory(&p.id, inventory).map_err(|_| Status::InternalServerError)?;
        }
        p.discarded_count = req.discarded_count;
        p.oldest_queued_age_secs = req.oldest_queued_age_secs;
        return Ok(Json(p));
    }
    Err(Status::InternalServerError)
}

#[get("/api/probes/<id>/config")]
async fn get_probe_config_api(
    id: &str,
    _auth: ProbePathAuth,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Json<ProbeConfigSync>, Status> {
    let _ = db.touch_remote_probe(id, 1, 0, None);
    let probes = db.get_remote_probes().unwrap_or_default();
    let probe = probes.iter().find(|p| p.id == id);
    let (probe_name, config_version) = match probe {
        Some(p) => (p.name.clone(), p.config_version),
        None => (id.to_string(), 1),
    };
    let site_cfg = db.get_site_settings().unwrap_or_default();
    let alerts_suppressed = db
        .alerts_suppressed(&chrono::Utc::now().to_rfc3339())
        .unwrap_or(false);
    let locked = devices.lock().await;
    let assigned_devices: Vec<_> = locked
        .iter()
        .filter(|d| probe_agent::resolve_device_owner(d, &probes) == id)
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
    let _ = db.touch_remote_probe_metrics(
        id,
        batch.latency_ms,
        batch.queue_depth,
        batch.discarded_count,
        batch.oldest_queued_age_secs,
        ver,
    );

    let probes = db.get_remote_probes().unwrap_or_default();
    let allowed_ids: HashSet<String> = {
        let locked = devices.lock().await;
        locked
            .iter()
            .filter(|d| probe_agent::resolve_device_owner(d, &probes) == id)
            .filter_map(|d| d.id.clone())
            .collect()
    };

    let ack = apply_probe_results_pipeline_detailed(
        batch.into_inner().results,
        id,
        db.inner(),
        devices.inner(),
        email_service.inner(),
        0,
        Some(&allowed_ids),
        None,
    )
    .await;

    if ack.status == "failed" {
        return Err(Status::InternalServerError);
    }

    Ok(Json(json!({
        "ok": ack.failed_ids.is_empty(),
        "status": ack.status,
        "probe_id": id,
        "ingested": ack.applied,
        "accepted_ids": ack.accepted_ids,
        "duplicate_ids": ack.duplicate_ids,
        "failed_ids": ack.failed_ids,
    })))
}

#[get("/api/discovery/probe-hosts")]
fn list_probe_host_hardware_api(
    _auth: ManageDevices,
    db: &State<Database>,
) -> Result<Json<Vec<serde_json::Value>>, Status> {
    let probes = db.get_remote_probes().map_err(|_| Status::InternalServerError)?;
    let mut hosts = Vec::with_capacity(probes.len());
    for probe in probes {
        let inventory = db.get_probe_host_inventory(&probe.id).map_err(|_| Status::InternalServerError)?;
        hosts.push(json!({
            "probe_id": probe.id,
            "name": probe.name,
            "location": probe.location,
            "host": inventory.as_ref().map(discovery::host_hardware_result),
        }));
    }
    Ok(Json(hosts))
}

#[post("/api/discovery/inspect", data = "<req>")]
async fn inspect_deep_discovery_api(
    _auth: ManageDevices,
    req: Json<discovery::DeepDiscoveryRequest>,
    db: &State<Database>,
) -> Result<Json<models::DeepDiscoveryResult>, Status> {
    if req.host_hardware {
        let inventory = match req.probe_id.as_deref().filter(|id| !id.is_empty() && *id != "local") {
            Some(id) => db.get_probe_host_inventory(id).map_err(|_| Status::InternalServerError)?
                .ok_or(Status::ServiceUnavailable)?,
            None => host_probe::collect_host_inventory().await,
        };
        return Ok(Json(discovery::host_hardware_result(&inventory)));
    }
    let tpls = db.get_device_templates().unwrap_or_default();
    Ok(Json(discovery::run_deep_discovery(&req, &tpls).await))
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

fn sanitize_attachment_obj_token(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    cleaned.trim_matches('_').to_string()
}

fn discovery_attachment_id(kind: &str, sensor_id: &str, object_id: &str) -> String {
    let token = sanitize_attachment_obj_token(object_id);
    if token.is_empty() {
        format!("{kind}:{sensor_id}")
    } else {
        format!("{kind}:{sensor_id}@{token}")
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
    let native_objects: Vec<_> = req.objects.iter().filter(|obj| obj.selected
        && obj.recommended_sensor_kind == "core"
        && probe_agent::parse_core_sensor_name(&obj.recommended_sensor_id).is_some_and(SensorType::is_native_host)
    ).collect();
    let native_probe = if native_objects.is_empty() {
        None
    } else {
        let owner = req.probe_id.as_deref().filter(|id| !id.is_empty()).unwrap_or("local");
        let inventory = if owner == "local" {
            host_probe::collect_host_inventory().await
        } else {
            db.get_probe_host_inventory(owner).map_err(|_| Status::InternalServerError)?
                .ok_or(Status::ServiceUnavailable)?
        };
        let same_host = req.ip.trim() == inventory.identity.ip
            || (owner == "local" && host_probe::is_local_target(&discovery::clean_host(&req.ip)).await);
        if !same_host || native_objects.iter().any(|obj| obj.target != inventory.identity.hostname) {
            return Err(Status::Conflict);
        }
        Some(owner.to_string())
    };
    let mut core_sensors: Vec<SensorType> = Vec::new();
    let mut prtg_sensors: Vec<String> = Vec::new();
    let mut new_instances: Vec<SensorAttachment> = Vec::new();
    let mut sensor_settings: HashMap<String, SensorSettings> = HashMap::new();
    let mut child_vms: Vec<DiscoveredObject> = Vec::new();

    for obj in req.objects.iter().filter(|o| o.selected) {
        if req.create_child_vms && matches!(obj.kind.as_str(), "vm" | "container") {
            child_vms.push(obj.clone());
            continue;
        }
        if obj.recommended_sensor_kind == "core" {
            if let Some(st) = probe_agent::parse_core_sensor_name(&obj.recommended_sensor_id) {
                if !core_sensors.contains(&st) {
                    core_sensors.push(st);
                }
                let sname = format!("{st:?}");
                let key = discovery_attachment_id("core", &sname, &obj.object_id);
                if !new_instances.iter().any(|a| a.id == key) {
                    new_instances.push(SensorAttachment {
                        id: key.clone(),
                        kind: "core".into(),
                        sensor_id: sname,
                        object_id: (!obj.object_id.trim().is_empty()).then(|| obj.object_id.clone()),
                    });
                }
                sensor_settings.insert(
                    key,
                    SensorSettings {
                        label: Some(obj.name.clone()),
                        target: (!obj.target.is_empty()).then(|| obj.target.clone()),
                        port: obj.port,
                        param: obj.param.clone(),
                        insecure_tls: req.insecure_tls,
                        ..Default::default()
                    },
                );
            }
        } else if !obj.recommended_sensor_id.trim().is_empty() {
            let sid = obj.recommended_sensor_id.trim().to_string();
            if !prtg_sensors.contains(&sid) {
                prtg_sensors.push(sid.clone());
            }
            let key = discovery_attachment_id("prtg", &sid, &obj.object_id);
            if !new_instances.iter().any(|a| a.id == key) {
                new_instances.push(SensorAttachment {
                    id: key.clone(),
                    kind: "prtg".into(),
                    sensor_id: sid,
                    object_id: (!obj.object_id.trim().is_empty()).then(|| obj.object_id.clone()),
                });
            }
            sensor_settings.insert(
                key,
                SensorSettings {
                    label: Some(obj.name.clone()),
                    target: (!obj.target.is_empty()).then(|| obj.target.clone()),
                    port: obj.port,
                    param: obj.param.clone(),
                    insecure_tls: req.insecure_tls,
                    ..Default::default()
                },
            );
        }
    }
    if core_sensors.is_empty() && prtg_sensors.is_empty() {
        core_sensors.push(SensorType::Ping);
        new_instances.push(SensorAttachment {
            id: "core:Ping".into(),
            kind: "core".into(),
            sensor_id: "Ping".into(),
            object_id: None,
        });
    }

    let mut locked = devices.lock().await;
    let existing = req
        .device_id
        .as_deref()
        .and_then(|id| locked.iter().find(|d| d.id.as_deref() == Some(id)).cloned())
        .or_else(|| locked.iter().find(|d| d.name == req.device_name.trim()).cloned())
        .or_else(|| native_probe.as_deref().and_then(|probe| locked.iter().find(|d| {
            d.ip == req.ip.trim() && d.probe_id.as_deref().unwrap_or("local") == probe
        })).cloned());
    if let (Some(existing), Some(owner)) = (&existing, &native_probe) {
        if existing.ip != req.ip.trim() || existing.probe_id.as_deref().is_some_and(|id| id != owner) {
            return Err(Status::Conflict);
        }
    }


    let mut dev = if let Some(mut ex) = existing {
        // Seed legacy instances first before merging discovered attachments so nothing gets lost
        ex.sensor_instances = ex.effective_attachments();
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
        for att in new_instances {
            if !ex.sensor_instances.iter().any(|cur| {
                cur.id == att.id
                    || (att.object_id.is_some()
                        && cur.kind == att.kind
                        && cur.sensor_id == att.sensor_id
                        && cur.object_id == att.object_id)
            }) {
                ex.sensor_instances.push(att);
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
            sensor_instances: new_instances,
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
            ..Default::default()
        }
    };

    if let Some(owner) = native_probe {
        dev.probe_id = Some(owner);
        dev.probe_policy = Some("pinned".into());
    }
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
        let vm_att_key = discovery_attachment_id("prtg", &vm.recommended_sensor_id, &vm.object_id);
        let mut vm_dev = ModelDevice {
            id: None,
            name: vm_name,
            ip: if vm.target.is_empty() { dev.ip.clone() } else { vm.target.clone() },
            category: "Virtualization".into(),
            sensors: vec![],
            prtg_sensors: vec![vm.recommended_sensor_id.clone()],
            sensor_instances: vec![SensorAttachment {
                id: vm_att_key.clone(),
                kind: "prtg".into(),
                sensor_id: vm.recommended_sensor_id.clone(),
                object_id: (!vm.object_id.trim().is_empty()).then(|| vm.object_id.clone()),
            }],
            sensor_settings: HashMap::from([(
                vm_att_key,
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
            ..Default::default()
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

fn build_dashboard_snapshot_json(
    dash: &CustomDashboard,
    devs: &[ModelDevice],
    db: &Database,
    redact_ips: bool,
) -> serde_json::Value {
    let now = chrono::Utc::now();
    let since = (now - chrono::Duration::hours(24)).to_rfc3339();
    let until = (now + chrono::Duration::seconds(1)).to_rfc3339();
    let names_by_id: BTreeMap<String, String> = devs
        .iter()
        .filter_map(|d| Some((d.id.clone()?, d.name.clone())))
        .collect();
    let volume = db
        .get_traffic_volume_summary_bounded(&since, &until, None, Some(&names_by_id), false)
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
                    .get_channel_samples_for_device_id(
                        dev.id.as_deref(),
                        &dev.name,
                        w.channel_name.as_deref().filter(|s| !s.is_empty()),
                        30,
                    )
                    .unwrap_or_default();
                series_by_widget.insert(w.id.clone(), samples);
            }
        }
    }
    let out_devices: Vec<serde_json::Value> = devs
        .iter()
        .map(|d| {
            let mut v = serde_json::to_value(d).unwrap_or_default();
            if redact_ips {
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("ip".into(), json!("Protected"));
                }
            }
            v
        })
        .collect();
    json!({
        "dashboard": dash,
        "devices": out_devices,
        "series": series_by_widget,
        "traffic_volume": volume,
        "alert_states": alert_states,
    })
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
    Ok(Json(build_dashboard_snapshot_json(&dash, &devs, db, false)))
}

#[get("/api/dashboards/<slug>/public-data")]
async fn get_public_custom_dashboard_data_api(
    slug: &str,
    auth: Option<Auth>,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Json<serde_json::Value>, Status> {
    let dash = db
        .get_custom_dashboard_by_slug(slug)
        .map_err(|_| Status::InternalServerError)?
        .ok_or(Status::NotFound)?;
    let is_authorized = auth
        .as_ref()
        .is_some_and(|a| a.0.permissions.manage_settings || a.0.permissions.view_logs);
    if !dash.is_public && !is_authorized {
        return Err(Status::NotFound);
    }
    let devs = devices.lock().await.clone();
    Ok(Json(build_dashboard_snapshot_json(&dash, &devs, db, !is_authorized)))
}

fn is_safe_http_or_root_url(raw: Option<&str>, allow_relative: bool) -> Option<&str> {
    let u = raw.map(str::trim).filter(|s| !s.is_empty())?;
    if u.starts_with("http://") || u.starts_with("https://") || (allow_relative && u.starts_with('/')) {
        Some(u)
    } else {
        None
    }
}

fn render_dashboard_widget_body(
    w: &models::DashboardWidget,
    devices: &[ModelDevice],
    alert_states: &[models::AlertRuleState],
    traffic_volume: &[serde_json::Value],
    db: &Database,
    show_ips: bool,
) -> String {
    let up = devices
        .iter()
        .filter(|d| !d.paused && d.health_status.as_deref() == Some("Up"))
        .count();
    let down = devices
        .iter()
        .filter(|d| !d.paused && d.health_status.as_deref() == Some("Down"))
        .count();
    let pct = if devices.is_empty() {
        100
    } else {
        ((up as f64 / devices.len() as f64) * 100.0).round() as usize
    };
    match w.widget_type.as_str() {
        "kpi_summary" => format!(
            "<div class='kpi-strip'>\
              <div class='kpi-cell'><small>DEVICES</small><strong>{}</strong></div>\
              <div class='kpi-cell'><small>HEALTHY</small><strong class='up'>{up}</strong></div>\
              <div class='kpi-cell'><small>DOWN</small><strong class='{}'>{down}</strong></div>\
              <div class='kpi-cell'><small>SLA</small><strong>{pct}%</strong></div>\
            </div>",
            devices.len(),
            if down > 0 { "down" } else { "" }
        ),
        "device_list" | "device_status" | "sensor_gauge" | "map_node" => {
            if let Some(ref did) = w.device_id.as_deref().filter(|s| !s.trim().is_empty()) {
                if w.widget_type != "device_list" {
                    return match devices
                        .iter()
                        .find(|d| d.id.as_deref() == Some(did) || d.name == *did)
                    {
                        Some(d) => {
                            let st = d.health_status.as_deref().unwrap_or("Checking");
                            let cls = if st == "Down" {
                                "down"
                            } else if st == "Up" {
                                "up"
                            } else {
                                "warn"
                            };
                            let sub = if show_ips {
                                format!("{} ({})", d.category, d.ip)
                            } else {
                                d.category.clone()
                            };
                            format!(
                                "<div><strong>{}</strong> <span class='badge {cls}'>{}</span><div class='sub'>{}</div></div>",
                                email::html_escape(&d.name),
                                email::html_escape(st),
                                email::html_escape(&sub)
                            )
                        }
                        None => "<div class='sub'>No bound device target</div>".into(),
                    };
                }
            }
            let cat_filter = w.category.as_deref().map(str::trim).filter(|s| !s.is_empty());
            let filtered: Vec<&ModelDevice> = devices
                .iter()
                .filter(|d| {
                    cat_filter.is_none_or(|c| d.in_group(c))
                })
                .take(8)
                .collect();
            if filtered.is_empty() {
                return match cat_filter {
                    Some(c) => format!(
                        "<div class='sub'>No devices match group '{}'</div>",
                        email::html_escape(c)
                    ),
                    None => "<div class='sub'>No monitored devices available</div>".into(),
                };
            }
            let mut rows = String::new();
            for d in filtered {
                let st = if d.paused {
                    "Paused"
                } else {
                    d.health_status.as_deref().unwrap_or("Checking")
                };
                let cls = if st == "Down" {
                    "down"
                } else if st == "Up" {
                    "up"
                } else {
                    "warn"
                };
                let meta = if show_ips {
                    format!("{} · {}", d.category, d.ip)
                } else {
                    d.category.clone()
                };
                rows.push_str(&format!(
                    "<div class='list-row'><span><b>{}</b> <small class='sub-inline'>({})</small></span><span class='badge {cls}'>{}</span></div>",
                    email::html_escape(&d.name),
                    email::html_escape(&meta),
                    email::html_escape(st),
                ));
            }
            rows
        }
        "metric_chart" => {
            let target = w.device_id.as_deref().and_then(|did| {
                devices
                    .iter()
                    .find(|d| d.id.as_deref() == Some(did) || d.name == did)
            });
            let Some(dev) = target else {
                return "<div class='sub'>No target device bound to chart widget</div>".into();
            };
            let samples = db
                .get_channel_samples_for_device_id(
                    dev.id.as_deref(),
                    &dev.name,
                    w.channel_name.as_deref().filter(|s| !s.trim().is_empty()),
                    30,
                )
                .unwrap_or_default();
            if samples.is_empty() {
                return format!(
                    "<div class='sub'>No channel samples recorded yet for {}</div>",
                    email::html_escape(&dev.name)
                );
            }
            let unit = samples[0]["unit"].as_str().unwrap_or("");
            let latest_val = samples[0]["value"].as_f64().unwrap_or(0.0);
            let mut vals: Vec<f64> = samples
                .iter()
                .filter_map(|s| s["value"].as_f64())
                .rev()
                .collect();
            if vals.len() == 1 {
                vals.push(vals[0]);
            }
            let min = vals.iter().copied().fold(f64::INFINITY, f64::min);
            let max = vals.iter().copied().fold(f64::NEG_INFINITY, f64::max).max(min + 1.0);
            let pts: String = vals
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    let x = ((i as f64 / (vals.len().saturating_sub(1).max(1)) as f64) * 280.0).round() as i64 + 10;
                    let y = (85.0 - ((*v - min) / (max - min)) * 70.0).round() as i64;
                    format!("{x},{y}")
                })
                .collect::<Vec<_>>()
                .join(" ");
            format!(
                "<div class='chart-meta'><b>{}</b> · Latest: <span class='up'>{:.2} {}</span></div>\
                 <svg viewBox='0 0 300 95' class='sparkline'><polyline points='{pts}' fill='none' stroke='#22c55e' stroke-width='2'/></svg>",
                email::html_escape(&dev.name),
                latest_val,
                email::html_escape(unit)
            )
        }
        "alert_feed" => {
            if alert_states.is_empty() {
                return "<div class='sub'>No active alert rule breaches.</div>".into();
            }
            let mut rows = String::new();
            for st in alert_states.iter().take(6) {
                let cls = if st.active_alert { "down" } else { "warn" };
                let label = if st.active_alert { "FIRING" } else { "BREACH" };
                rows.push_str(&format!(
                    "<div class='list-row'><span><b>{}</b> · {}</span><span class='badge {cls}'>{label}</span></div>",
                    email::html_escape(&st.device_name),
                    email::html_escape(&st.last_message),
                ));
            }
            rows
        }
        "traffic_volume" => {
            if traffic_volume.is_empty() {
                return "<div class='sub'>Awaiting traffic volume ledger samples.</div>".into();
            }
            let mut rows = String::new();
            for v in traffic_volume.iter().take(6) {
                let name = v["device_name"].as_str().unwrap_or("");
                let total_mb = v["total_mb"].as_f64().unwrap_or(0.0);
                let meas_mb = v["measured_mb"].as_f64().unwrap_or(0.0);
                let est_mb = v["estimated_mb"].as_f64().unwrap_or(0.0);
                let peak = v["peak_mbps"].as_f64().unwrap_or(0.0);
                rows.push_str(&format!(
                    "<div class='list-row'><span><b>{}</b> <small class='sub-inline'>({meas_mb:.2}m/{est_mb:.2}e MB)</small></span><span class='mono'>{total_mb:.2} MB · Peak {peak:.2} Mbps</span></div>",
                    email::html_escape(name),
                ));
            }
            rows
        }
        "external_object" => {
            let link_html = is_safe_http_or_root_url(w.external_url.as_deref(), false)
                .map(|u| {
                    format!(
                        "<a href='{}' target='_blank' rel='noopener noreferrer'>Open External Resource &rarr;</a>",
                        email::html_escape(u)
                    )
                })
                .unwrap_or_default();
            let img_html = is_safe_http_or_root_url(w.image_url.as_deref(), true)
                .map(|u| {
                    format!(
                        "<img src='{}' alt='' style='max-width:100%;max-height:140px;object-fit:contain;margin-top:8px;display:block'/>",
                        email::html_escape(u)
                    )
                })
                .unwrap_or_default();
            let notes = w.notes.as_deref().unwrap_or("");
            if link_html.is_empty() && img_html.is_empty() && notes.trim().is_empty() {
                "<div class='sub'>No external link or image configured.</div>".into()
            } else {
                format!("<p class='notes'>{}</p>{img_html}{link_html}", email::html_escape(notes))
            }
        }
        other => format!(
            "<div class='sub'>Unsupported widget type '{}'</div>",
            email::html_escape(other)
        ),
    }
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
    let is_authorized = auth
        .as_ref()
        .is_some_and(|a| a.0.permissions.manage_settings || a.0.permissions.view_logs);
    if !dash.is_public && !is_authorized {
        return Err(Status::NotFound);
    }
    let devices = db.get_devices().unwrap_or_default();
    let now = chrono::Utc::now();
    let since = (now - chrono::Duration::hours(24)).to_rfc3339();
    let until = (now + chrono::Duration::seconds(1)).to_rfc3339();
    let names_by_id: BTreeMap<String, String> = devices
        .iter()
        .filter_map(|d| Some((d.id.clone()?, d.name.clone())))
        .collect();
    let traffic_volume = db
        .get_traffic_volume_summary_bounded(&since, &until, None, Some(&names_by_id), false)
        .unwrap_or_default();
    let alert_states = db.get_alert_rule_states().unwrap_or_default();

    let body_content = if dash.kind == "map" {
        let mut svg_lines = String::new();
        for c in &dash.connections {
            let a = dash.widgets.iter().find(|w| w.id == c.from_widget_id);
            let b = dash.widgets.iter().find(|w| w.id == c.to_widget_id);
            if let (Some(wa), Some(wb)) = (a, b) {
                let x1 = wa.x as f64 + (wa.w.max(120) as f64) / 2.0;
                let y1 = wa.y as f64 + (wa.h.max(80) as f64) / 2.0;
                let x2 = wb.x as f64 + (wb.w.max(120) as f64) / 2.0;
                let y2 = wb.y as f64 + (wb.h.max(80) as f64) / 2.0;
                let mx = (x1 + x2) / 2.0;
                let my = (y1 + y2) / 2.0 - 6.0;
                let stroke = if c.style == "critical" { "#ef4444" } else { "#22c55e" };
                let dash_attr = if c.style == "dashed" { " stroke-dasharray='6,5'" } else { "" };
                svg_lines.push_str(&format!(
                    "<g><line x1='{x1:.1}' y1='{y1:.1}' x2='{x2:.1}' y2='{y2:.1}' stroke='{stroke}' stroke-width='2'{dash_attr}/><text x='{mx:.1}' y='{my:.1}' fill='currentColor' font-size='10' text-anchor='middle'>{}</text></g>",
                    email::html_escape(&c.label)
                ));
            }
        }
        let mut nodes_html = String::new();
        let mut max_w = 880i64;
        let mut max_h = 480i64;
        for w in &dash.widgets {
            let left = i64::from(w.x.max(0));
            let top = i64::from(w.y.max(0));
            let width = i64::from(w.w.max(180));
            let height = i64::from(w.h.max(100));
            max_w = max_w.max(left + width + 40);
            max_h = max_h.max(top + height + 40);
            let w_body = render_dashboard_widget_body(
                w,
                &devices,
                &alert_states,
                &traffic_volume,
                db,
                is_authorized,
            );
            nodes_html.push_str(&format!(
                "<article class='card map-node' data-widget-id='{}' style='left:{left}px;top:{top}px;width:{width}px;min-height:{height}px'><small>{}</small><h3>{}</h3>{w_body}</article>",
                email::html_escape(&w.id),
                email::html_escape(&w.widget_type.to_uppercase()),
                email::html_escape(&w.title)
            ));
        }
        let bg_style = is_safe_http_or_root_url(dash.background_url.as_deref(), true)
            .map(|u| format!("background-image:url(\"{}\");background-size:cover;", email::html_escape(u)))
            .unwrap_or_default();
        format!(
            "<div class='map-scroll'><div class='map-stage' style='min-width:{max_w}px;min-height:{max_h}px;{bg_style}'><svg class='map-svg'>{svg_lines}</svg>{nodes_html}</div></div>"
        )
    } else {
        let mut cards = String::new();
        for w in &dash.widgets {
            let span = w.col_span.clamp(3, 12);
            let min_h = i64::from(w.h.max(100));
            let w_body = render_dashboard_widget_body(
                w,
                &devices,
                &alert_states,
                &traffic_volume,
                db,
                is_authorized,
            );
            cards.push_str(&format!(
                "<section class='card' data-widget-id='{}' style='grid-column: span {span};min-height:{min_h}px'><small>{}</small><h3>{}</h3>{w_body}</section>",
                email::html_escape(&w.id),
                email::html_escape(&w.widget_type.to_uppercase()),
                email::html_escape(&w.title)
            ));
        }
        if cards.is_empty() {
            cards = "<section class='card' style='grid-column: span 12'><div class='sub'>No widgets configured on this dashboard yet.</div></section>".into();
        }
        format!("<div class='grid'>{cards}</div>")
    };

    let title = email::html_escape(&dash.title);
    let desc = email::html_escape(&dash.description);
    let slug_js = serde_json::to_string(&dash.slug).unwrap_or_else(|_| "\"\"".into());
    let refresh = dash.refresh_seconds.clamp(5, 300);
    let refresh_ms = (refresh as u64) * 1000;
    Ok(StatusHtml {
        cache: rocket::http::Header::new("Cache-Control", "no-store"),
        body: rocket::response::content::RawHtml(format!(
            r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="{refresh}"><title>{title}</title><style>:root{{color-scheme:light dark}}body{{margin:0;padding:24px;background:#f5f7fa;font-family:Inter,-apple-system,Segoe UI,sans-serif;color:#0f172a}}.wrap{{max-width:1240px;margin:0 auto}}.head{{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;border-bottom:1px solid #e2e8f0;padding-bottom:14px;margin-bottom:18px}}.head h1{{margin:0;font-size:24px;letter-spacing:-.02em}}.grid{{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:14px}}.card{{background:#fff;border:1px solid #e2e8f0;padding:16px;min-width:0;box-sizing:border-box}}.card small{{font:700 10px monospace;color:#64748b;letter-spacing:.08em}}.card h3{{margin:6px 0 10px;font-size:15px}}.kpi-strip{{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}}.kpi-cell{{border:1px solid #e2e8f0;padding:8px 10px}}.kpi-cell small{{display:block;font-size:10px}}.kpi-cell strong{{font-size:18px}}.up{{color:#15803d;font-weight:700}}.down{{color:#dc2626;font-weight:700}}.badge{{padding:3px 8px;font-size:11px;font-weight:700;display:inline-block}}.badge.up{{background:#dcfce7;color:#15803d}}.badge.down{{background:#fee2e2;color:#dc2626}}.badge.warn{{background:#fef3c7;color:#b45309}}.sub{{font-size:12px;color:#64748b;margin-top:6px}}.sub-inline{{font-size:11px;color:#64748b}}.list-row{{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:7px 0;border-bottom:1px solid #e2e8f0;font-size:12px}}.list-row:last-child{{border-bottom:0}}.mono{{font-family:monospace;font-size:11px}}.sparkline{{width:100%;height:95px;border:1px solid #e2e8f0;margin-top:6px;display:block}}.chart-meta{{font-size:12px;margin-bottom:4px}}.map-scroll{{overflow:auto;border:1px solid #e2e8f0;background:#fff}}.map-stage{{position:relative;background-image:radial-gradient(circle,rgba(148,163,184,0.22) 1px,transparent 1px);background-size:24px 24px}}.map-svg{{position:absolute;inset:0;width:100%;height:100%;pointer-events:none}}.map-node{{position:absolute}}.card a{{color:#15803d;font-weight:600;text-decoration:none;display:inline-block;margin-top:6px}}@media (max-width:780px){{body{{padding:14px}}.grid{{grid-template-columns:1fr}}.card{{grid-column:span 1 !important}}.kpi-strip{{grid-template-columns:repeat(2,minmax(0,1fr))}}.map-stage{{min-width:0 !important;min-height:0 !important;padding:12px;display:flex;flex-direction:column;gap:12px}}.map-svg{{display:none}}.map-node{{position:static !important;width:100% !important}}}}@media (prefers-color-scheme:dark){{body{{background:#171922;color:#e2e8f0}}.head,.card,.kpi-cell,.list-row,.sparkline,.map-scroll{{border-color:#363b4d}}.card,.map-scroll{{background:#232633}}.sub,.sub-inline,.card small{{color:#a4aabd}}}}</style></head><body><div class="wrap"><div class="head"><div><h1>{title}</h1><p class="sub">{desc}</p></div><small>© 2026 RustPing · Live {refresh}s</small></div>{body_content}</div><script>(function(){{var slug={slug_js};setInterval(function(){{fetch('/api/dashboards/'+encodeURIComponent(slug)+'/public-data').then(function(r){{if(r.ok)window.location.reload();}}).catch(function(){{}});}},{refresh_ms});}})();</script></body></html>"#
        )),
    })
}

#[get("/api/alert-rules")]
async fn get_alert_rules_api(auth: Auth, db: &State<Database>) -> Json<serde_json::Value> {
    let rules = if page_access::allows(&auth.0.permissions, "alerts") {
        db.get_alert_rules().unwrap_or_default()
    } else {
        Vec::new()
    };
    let states = db.get_alert_rule_states().unwrap_or_default();
    Json(json!({ "rules": rules, "states": states }))
}

#[post("/api/alert-rules", data = "<rule>")]
async fn create_alert_rule_api(
    auth: ManageAlerts,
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
    auth: ManageAlerts,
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
async fn delete_alert_rule_api(auth: ManageAlerts, id: &str, db: &State<Database>) -> Status {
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
    auth: Auth,
    window_minutes: Option<i64>,
    db: &State<Database>,
) -> Json<Vec<serde_json::Value>> {
    let mins = window_minutes.unwrap_or(1440).clamp(5, 43200);
    let now = chrono::Utc::now();
    let since = (now - chrono::Duration::minutes(mins)).to_rfc3339();
    let until = (now + chrono::Duration::seconds(1)).to_rfc3339();
    let visible_devs = enterprise_auth::filter_devices_for_user(
        &auth.0,
        db.get_devices().unwrap_or_default(),
    );
    let restricted = !auth.0.allowed_sites.is_empty() && !auth.0.allowed_sites.iter().any(|s| s == "*");
    let allowed_ids: Option<HashSet<String>> = if restricted {
        Some(visible_devs.iter().filter_map(|d| d.id.clone()).collect())
    } else {
        None
    };
    let names_by_id: BTreeMap<String, String> = visible_devs
        .into_iter()
        .filter_map(|d| Some((d.id?, d.name)))
        .collect();
    Json(
        db.get_traffic_volume_summary_bounded(&since, &until, allowed_ids.as_ref(), Some(&names_by_id), restricted)
            .unwrap_or_default(),
    )
}

#[get("/api/analytics/device-history/<device_name>?<channel>")]
async fn get_device_channel_history_api(
    auth: Auth,
    device_name: &str,
    channel: Option<&str>,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Json<Vec<serde_json::Value>>, Status> {
    let resolved = {
        let locked = devices.lock().await;
        locked
            .iter()
            .find(|d| d.id.as_deref() == Some(device_name) || d.name == device_name)
            .cloned()
    };
    if let Some(ref dev) = resolved {
        if !enterprise_auth::user_can_access_device(&auth.0, dev) {
            return Err(Status::Forbidden);
        }
    } else if !auth.0.allowed_sites.is_empty() {
        return Err(Status::Forbidden);
    }
    let history_limit = if resolved.as_ref().is_some_and(|d| d.sensors.iter().any(|s| s.is_native_host())) {
        800
    } else {
        120
    };
    let resolved_id = resolved.and_then(|d| d.id);
    Ok(Json(
        db.get_channel_samples_for_device_id(
            resolved_id.as_deref(),
            device_name,
            channel,
            history_limit,
        )
        .unwrap_or_default(),
    ))
}

#[get("/api/analytics/device-coverage/<device_id>?<channel>&<hours>&<bucket_secs>")]
async fn get_device_channel_coverage_api(
    auth: Auth,
    device_id: &str,
    channel: Option<&str>,
    hours: Option<u64>,
    bucket_secs: Option<u64>,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Json<models::SeriesCoverageReport>, Status> {
    let resolved_dev = {
        let locked = devices.lock().await;
        locked
            .iter()
            .find(|d| d.id.as_deref() == Some(device_id) || d.name == device_id)
            .cloned()
    };
    if let Some(ref d) = resolved_dev {
        if !enterprise_auth::user_can_access_device(&auth.0, d) {
            return Err(Status::Forbidden);
        }
    } else if !auth.0.allowed_sites.is_empty() {
        return Err(Status::Forbidden);
    }
    let resolved_id = resolved_dev
        .and_then(|d| d.id)
        .unwrap_or_else(|| device_id.to_string());
    let end_utc = chrono::Utc::now();
    let span_hrs = hours.unwrap_or(24).clamp(1, 24 * 365);
    let start_utc = end_utc - chrono::Duration::hours(span_hrs as i64);
    let bsecs = bucket_secs.unwrap_or(300);
    Ok(Json(
        db.query_channel_series_with_coverage(
            &resolved_id,
            channel.unwrap_or(""),
            start_utc,
            end_utc,
            5,
            bsecs,
        )
        .unwrap_or_default(),
    ))
}

async fn operational_device_ids(auth: &User, devices: &State<SharedDevices>) -> HashSet<String> {
    devices.lock().await.iter()
        .filter(|dev| enterprise_auth::user_can_access_device(auth, dev))
        .filter_map(|dev| dev.id.clone()).collect()
}

fn unrestricted_site_access(user: &User) -> bool {
    enterprise_auth::user_can_access_site(user, None, None)
}

#[get("/api/operations/incidents")]
async fn monitoring_incidents_api(auth: Auth, db: &State<Database>, devices: &State<SharedDevices>)
    -> Result<Json<Vec<operations::MonitoringIncident>>, Status> {
    let allowed = operational_device_ids(&auth.0, devices).await;
    db.monitoring_incidents(&allowed).map(Json).map_err(|_| Status::InternalServerError)
}

#[get("/api/operations/deliveries")]
async fn delivery_history_api(auth: Auth, db: &State<Database>, devices: &State<SharedDevices>)
    -> Result<Json<Vec<operations::DeliveryHistory>>, Status> {
    let allowed = operational_device_ids(&auth.0, devices).await;
    db.delivery_history((!unrestricted_site_access(&auth.0)).then_some(&allowed), 100)
        .map(Json).map_err(|_| Status::InternalServerError)
}

#[post("/api/operations/deliveries/<id>/retry", format = "json")]
async fn retry_delivery_api(auth: ManageAlerts, id: &str, db: &State<Database>, devices: &State<SharedDevices>) -> Status {
    if !auth.0.role.is_admin() { return Status::Forbidden; }
    let allowed = operational_device_ids(&auth.0, devices).await;
    let _dispatch = db.outbox_dispatch.lock().await;
    match db.retry_delivery(id, (!unrestricted_site_access(&auth.0)).then_some(&allowed)) {
        Ok(true) => {
            let _ = db.log_audit(&auth.0.email, "RETRY_NOTIFICATION", id);
            Status::Accepted
        }
        Ok(false) => Status::Conflict,
        Err(_) => Status::InternalServerError,
    }
}

#[get("/api/system/monitoring-health")]
async fn monitoring_health_api(
    auth: Auth, db: &State<Database>, sched: &State<SharedSchedulerHealth>, restart: &State<restart::RestartState>,
) -> Result<Json<serde_json::Value>, Status> {
    let now = chrono::Utc::now();
    let probes = db.get_remote_probes().map_err(|_| Status::InternalServerError)?;
    let probes: Vec<_> = probes.into_iter().filter(|probe| {
        enterprise_auth::user_can_access_site(&auth.0, Some(&probe.location), None)
            || probe.assigned_groups.iter().any(|group| enterprise_auth::user_can_access_site(&auth.0, None, Some(group)))
    }).map(|probe| {
        let age = crate::tz::parse_observation_utc(&probe.last_seen_utc)
            .map(|seen| (now - seen).num_seconds().max(0));
        json!({
            "id":probe.id, "name":probe.name, "location":probe.location,
            "status":probe.status, "last_seen_utc":probe.last_seen_utc,
            "stale":probe.status != "online" || age.is_none_or(|age| age >= 90),
            "age_seconds":age, "queued_results":probe.queue_depth
        })
    }).collect();
    let scheduler = sched.read().await.clone();
    let delayed_by_seconds = crate::tz::parse_observation_utc(&scheduler.poll_due_utc)
        .map(|due| (now - due).num_seconds().max(0));
    let deliveries = if unrestricted_site_access(&auth.0) {
        let (pending, exhausted) = db.delivery_backlog().map_err(|_| Status::InternalServerError)?;
        Some(json!({"pending":pending,"exhausted":exhausted}))
    } else { None };
    Ok(Json(json!({
        "probes": probes, "scheduler":scheduler, "poll_overdue_seconds":delayed_by_seconds,
        "delivery": deliveries, "restart": restart.monitoring_summary(),
        "startup_alert_hold_seconds":db.startup_alerts.remaining_seconds(),
        "recent_starts": db.recent_monitor_starts().map_err(|_| Status::InternalServerError)?
    })))
}

#[get("/api/system/scheduler-health")]
async fn get_scheduler_health_api(
    _auth: Auth,
    sched: &State<SharedSchedulerHealth>,
) -> Json<models::SchedulerHealth> {
    Json(sched.read().await.clone())
}

#[get("/api/system/retention")]
async fn get_retention_policy_api(
    _auth: ViewLogs,
    db: &State<Database>,
) -> Json<models::RetentionPolicy> {
    Json(db.get_retention_policy())
}

#[post("/api/system/retention", data = "<policy>")]
async fn save_retention_policy_api(
    auth: ManageSettings,
    policy: Json<models::RetentionPolicy>,
    db: &State<Database>,
) -> Result<Json<models::RetentionPolicy>, Status> {
    let mut p = policy.into_inner();
    p.raw_channel_days = p.raw_channel_days.clamp(1, 3650);
    p.raw_logs_days = p.raw_logs_days.clamp(1, 3650);
    p.raw_traffic_days = p.raw_traffic_days.clamp(1, 3650);
    p.rollup_days = p.rollup_days.clamp(7, 3650);
    p.probe_dedupe_days = p.probe_dedupe_days.clamp(1, 365);
    p.batch_delete_size = p.batch_delete_size.clamp(100, 10000);
    db.save_retention_policy(&p).map_err(|_| Status::InternalServerError)?;
    let _ = db.log_audit(&auth.0.email, "UPDATE_RETENTION", &format!("raw_ch={}d, rollup={}d", p.raw_channel_days, p.rollup_days));
    Ok(Json(p))
}

#[post("/api/system/retention/compact")]
async fn compact_retention_api(
    auth: ManageSettings,
    db: &State<Database>,
) -> Result<Json<models::RetentionSummary>, Status> {
    let policy = db.get_retention_policy();
    let res = db.compact_and_prune_history(&policy, chrono::Utc::now()).map_err(|_| Status::InternalServerError)?;
    let _ = db.log_audit(&auth.0.email, "COMPACT_RETENTION", &format!("pruned_ch={}, rollups_5m={}", res.raw_channels_pruned, res.channel_rollups_5m_written));
    Ok(Json(res))
}

#[get("/api/interfaces")]
async fn get_all_interfaces_api(
    _auth: Auth,
    db: &State<Database>,
) -> Json<Vec<models::NetworkInterface>> {
    Json(db.get_device_interfaces(None).unwrap_or_default())
}

#[get("/api/devices/<id>/interfaces")]
async fn get_device_interfaces_api(
    auth: Auth,
    id: &str,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Json<Vec<models::NetworkInterface>>, Status> {
    if let Some(d) = devices.lock().await.iter().find(|d| d.id.as_deref() == Some(id)) {
        if !enterprise_auth::user_can_access_device(&auth.0, d) {
            return Err(Status::Forbidden);
        }
    }
    Ok(Json(db.get_device_interfaces(Some(id)).unwrap_or_default()))
}

#[get("/api/interfaces/<iface_id>/samples")]
async fn get_interface_samples_api(
    _auth: Auth,
    iface_id: &str,
    db: &State<Database>,
) -> Json<Vec<models::InterfaceSample>> {
    Json(db.get_interface_samples(iface_id, 120).unwrap_or_default())
}

#[post("/api/devices/<id>/interfaces/poll")]
async fn poll_device_interfaces_api(
    _auth: ManageDevices,
    id: &str,
    db: &State<Database>,
    devices: &State<SharedDevices>,
) -> Result<Json<serde_json::Value>, (Status, Json<serde_json::Value>)> {
    let dev = {
        let locked = devices.lock().await;
        locked
            .iter()
            .find(|d| d.id.as_deref() == Some(id))
            .cloned()
    }
    .ok_or_else(|| (Status::NotFound, Json(json!({"error": "Device not found"}))))?;
    if !enterprise_auth::user_can_access_device(&_auth.0, &dev) {
        return Err((Status::Forbidden, Json(json!({"error": "Device outside site scope"}))));
    }

    let creds = probe_agent::build_snmp_creds_for(
        dev.snmp_version.as_deref(),
        dev.snmp_community.as_deref(),
        dev.snmp_username.as_deref(),
        dev.snmp_security_level.as_deref(),
        dev.snmp_auth_protocol.as_deref(),
        dev.snmp_auth_password.as_deref(),
        dev.snmp_priv_protocol.as_deref(),
        dev.snmp_priv_password.as_deref(),
        dev.sensor_settings.get("core:Bandwidth").or_else(|| dev.sensor_settings.get("core:Snmp")),
    );
    let port = dev.port.unwrap_or(161);
    match interfaces::poll_and_reconcile_interfaces(db.inner(), &dev, port, &creds, chrono::Utc::now()).await {
        Ok(report) => Ok(Json(json!({
            "device_id": report.device_id,
            "interfaces": report.interfaces,
            "lldp_links": report.lldp_links,
        }))),
        Err(e) => Err((Status::BadGateway, Json(json!({ "error": e })))),
    }
}

#[get("/api/topology/lldp-links")]
async fn get_lldp_links_api(
    _auth: Auth,
    db: &State<Database>,
) -> Json<Vec<models::LldpLink>> {
    Json(db.get_lldp_links().unwrap_or_default())
}

#[get("/api/dependencies/graph")]
async fn get_dependency_graph_api(
    _auth: Auth,
    devices: &State<SharedDevices>,
) -> Json<models::DependencyGraphResponse> {
    let locked = devices.lock().await;
    Json(interfaces::compute_dependency_graph_with_health(
        &locked,
        &HashMap::new(),
    ))
}

#[get("/api/report-templates")]
async fn get_report_templates_api(
    _auth: ViewLogs,
    db: &State<Database>,
) -> Json<Vec<ReportTemplate>> {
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
async fn get_report_schedules_api(
    auth: ViewLogs,
    db: &State<Database>,
) -> Json<Vec<ReportSchedule>> {
    let list = db.get_report_schedules().unwrap_or_default();
    if auth.0.permissions.manage_settings {
        Json(list)
    } else {
        Json(list.into_iter().map(|s| s.redacted_for_viewer()).collect())
    }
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
    s.timezone = reports_engine::normalize_timezone_label(&s.timezone);
    if s.next_run_at.trim().is_empty() {
        s.next_run_at = reports_engine::compute_next_run_iso_in_tz(
            &s.frequency,
            &s.timezone,
            chrono::Utc::now(),
        );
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
    s.timezone = reports_engine::normalize_timezone_label(&s.timezone);
    if s.next_run_at.trim().is_empty() {
        s.next_run_at = reports_engine::compute_next_run_iso_in_tz(
            &s.frequency,
            &s.timezone,
            chrono::Utc::now(),
        );
    }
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
    auth: ViewLogs,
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
    let today = chrono::Utc::now().date_naive();
    let start = reports_engine::validate_date_or_default(
        req.start_date.as_deref(),
        today - chrono::Duration::days(6),
    );
    let end = reports_engine::validate_date_or_default(req.end_date.as_deref(), today);
    let devs = enterprise_auth::filter_devices_for_user(&auth.0, devices.lock().await.clone());
    let recip = if auth.0.permissions.manage_settings {
        req.recipients.as_deref().unwrap_or("")
    } else {
        ""
    };
    let rep = reports_engine::generate_report_for_dates(
        db, &devs, &tpl, &start, &end, None, recip,
    )
    .map_err(|_| Status::InternalServerError)?;
    let _ = db.log_audit(
        &auth.0.email,
        "GENERATE_CUSTOM_REPORT",
        &format!("{} ({start}..{end})", tpl.name),
    );
    Ok(Json(if auth.0.permissions.manage_settings {
        rep
    } else {
        rep.redacted_for_viewer()
    }))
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

    let now = chrono::Utc::now();
    let now_iso = now.to_rfc3339();
    let is_due_slot = if sched.next_run_at.trim().is_empty() {
        true
    } else {
        chrono::DateTime::parse_from_rfc3339(sched.next_run_at.trim())
            .is_ok_and(|dt| dt.with_timezone(&chrono::Utc) <= now)
    };
    let slot_key = if is_due_slot && !sched.next_run_at.trim().is_empty() {
        sched.next_run_at.trim().to_string()
    } else {
        format!("manual:{}", now.format("%Y-%m-%dT%H:%M:%S.%f"))
    };
    let next_run_iso = reports_engine::compute_next_run_iso_in_tz(
        &sched.frequency,
        &sched.timezone,
        now,
    );
    let claimed = db
        .claim_report_schedule_slot(&sched.id, &slot_key, &next_run_iso, &now_iso, true)
        .map_err(|_| Status::InternalServerError)?;
    if !claimed {
        return Err(Status::Conflict);
    }

    let devs = devices.lock().await.clone();
    let calendar_month = sched.frequency.eq_ignore_ascii_case("monthly");
    let mut rep = reports_engine::generate_report_from_template_in_tz(
        db,
        &devs,
        &tpl,
        sched.period_days,
        &sched.timezone,
        calendar_month,
        Some(&sched.id),
        "",
    )
    .map_err(|_| Status::InternalServerError)?;
    let site_cfg = db.get_site_settings().unwrap_or_default();
    reports_engine::deliver_generated_report_with_outcome(
        db,
        &mut rep,
        &sched,
        email_service,
        site_cfg.webhook_url.as_deref(),
        false,
    )
    .await;
    sched.last_run_at = Some(now_iso);
    sched.next_run_at = next_run_iso;
    sched.last_claimed_slot = Some(slot_key);
    sched.last_delivery_status = Some(rep.delivery_state.clone());
    sched.last_delivery_error = reports_engine::schedule_delivery_error_summary(&rep);
    sched.retry_count = rep.delivery_attempts.saturating_sub(1);
    let _ = db.save_report_schedule(&sched);
    let _ = db.log_audit(&auth.0.email, "RUN_REPORT_SCHEDULE", &sched.name);
    Ok(Json(rep))
}

#[post("/api/generated-reports/<id>/retry-delivery")]
async fn retry_generated_report_delivery_api(
    auth: ManageSettings,
    id: &str,
    db: &State<Database>,
    email_service: &State<EmailService>,
) -> Result<Json<GeneratedReport>, Status> {
    let mut rep = db
        .get_generated_report_by_id(id)
        .map_err(|_| Status::InternalServerError)?
        .ok_or(Status::NotFound)?;
    let sched_id = rep.schedule_id.as_deref().ok_or(Status::BadRequest)?;
    let mut sched = db
        .get_report_schedules()
        .unwrap_or_default()
        .into_iter()
        .find(|s| s.id == sched_id)
        .ok_or(Status::NotFound)?;
    if rep.email_status != "failed" && rep.webhook_status != "failed" {
        return Ok(Json(rep));
    }
    let max_attempts = sched.max_retries.saturating_add(1);
    if rep.delivery_attempts >= max_attempts {
        return Err(Status::TooManyRequests);
    }
    let site_cfg = db.get_site_settings().unwrap_or_default();
    reports_engine::deliver_generated_report_with_outcome(
        db,
        &mut rep,
        &sched,
        email_service,
        site_cfg.webhook_url.as_deref(),
        true,
    )
    .await;
    sched.last_delivery_status = Some(rep.delivery_state.clone());
    sched.last_delivery_error = reports_engine::schedule_delivery_error_summary(&rep);
    sched.retry_count = rep.delivery_attempts.saturating_sub(1);
    let _ = db.save_report_schedule(&sched);
    let _ = db.log_audit(&auth.0.email, "RETRY_REPORT_DELIVERY", &rep.id);
    Ok(Json(rep))
}

#[get("/api/generated-reports")]
async fn get_generated_reports_api(
    auth: ViewLogs,
    db: &State<Database>,
) -> Json<Vec<GeneratedReport>> {
    let list = db.get_generated_reports(60).unwrap_or_default();
    if auth.0.permissions.manage_settings {
        Json(list)
    } else {
        Json(list.into_iter().map(|r| r.redacted_for_viewer()).collect())
    }
}

#[get("/api/generated-reports/<id>")]
async fn get_generated_report_detail_api(
    auth: ViewLogs,
    id: &str,
    db: &State<Database>,
) -> Result<Json<GeneratedReport>, Status> {
    let rep = db
        .get_generated_report_by_id(id)
        .map_err(|_| Status::InternalServerError)?
        .ok_or(Status::NotFound)?;
    Ok(Json(if auth.0.permissions.manage_settings {
        rep
    } else {
        rep.redacted_for_viewer()
    }))
}

#[derive(rocket::Responder)]
struct DownloadReport {
    body: String,
    content_type: rocket::http::ContentType,
    disposition: rocket::http::Header<'static>,
}

#[get("/api/generated-reports/<id>/download?<format>")]
async fn download_generated_report_api(
    _auth: ViewLogs,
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
        cfg.heartbeat_interval_secs = req.heartbeat_interval_secs.clamp(1, 60);
    }
    if req.failover_timeout_secs > 0 {
        cfg.failover_timeout_secs = req.failover_timeout_secs.clamp(4, 300);
    }
    if let Some(sec) = req.shared_secret.as_deref().filter(|s| !s.trim().is_empty()) {
        cfg.shared_secret = Some(cluster::hash_secret(sec.trim()));
        cfg.secret_configured = true;
        cluster::remember_runtime_cluster_secret(&cfg.cluster_id, &cfg.node_id, sec.trim());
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
    let mut cfg = db.get_cluster_settings().unwrap_or_default();
    if !cfg.cluster_id.is_empty() && !hb.cluster_id.is_empty() && hb.cluster_id != cfg.cluster_id {
        return Err(Status::Forbidden);
    }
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
        let local_leader = db.get_cluster_kv("cluster_leader_id").ok().flatten().unwrap_or_default();
        if hb.term > local_term
            || (hb.term == local_term && (local_leader.is_empty() || local_leader == hb.node_id))
        {
            let was_self = local_leader == cfg.node_id && hb.node_id != cfg.node_id;
            let _ = db.set_cluster_kv("cluster_term", &hb.term.to_string());
            let _ = db.set_cluster_kv("cluster_leader_id", &hb.node_id);
            let _ = db.set_cluster_kv("cluster_lease_expires_utc", &node.lease_expires_utc);
            if cfg.role_mode == "force_primary" && hb.node_id != cfg.node_id {
                cfg.role_mode = "auto".into();
                let _ = db.save_cluster_settings(&cfg);
            }
            if was_self {
                let _ = db.add_cluster_event(
                    hb.term,
                    "LEADER_STEP_DOWN",
                    Some(&cfg.node_id),
                    Some(&hb.node_id),
                    &format!("Stepped down on peer primary heartbeat (term #{})", hb.term),
                );
            }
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
) -> Result<Json<cluster::ClusterReplicationSnapshot>, Status> {
    let devs = devices.lock().await.clone();
    Ok(Json(cluster::build_replication_snapshot(db, &devs)))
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
        if !enterprise_auth::user_can_access_device(&_auth.0, dev) {
            return Err(Status::Forbidden);
        }
        (dev.clone(), locked.len())
    };
    let attachments = dev.effective_attachments();
    let has_native = attachments.iter().any(|att| att.kind == "core"
        && probe_agent::parse_core_sensor_name(&att.sensor_id).is_some_and(SensorType::is_native_host));
    if has_native && probe_agent::resolve_device_owner(&dev, &db.get_remote_probes().unwrap_or_default()) != "local" {
        return Err(Status::Conflict);
    }

    let cfg = probe_agent::device_to_probe_config(&dev);
    let stores_ref = stores.inner();
    let futs = attachments.into_iter().filter_map(|att| {
        let key = att.id;
        let settings = dev.sensor_settings.get(&key);
        if settings.is_some_and(|settings| settings.paused) {
            return None;
        }
        let core = if att.kind == "core" {
            Some(probe_agent::parse_core_sensor_name(&att.sensor_id)?)
        } else {
            None
        };
        let sid = core.map(probe_agent::map_core_sensor_to_catalog_id)
            .unwrap_or(&att.sensor_id).to_string();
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
            sensor_id: sid,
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
        let cfg = &cfg;
        Some(async move {
            if let Some(sensor) = core.filter(|sensor| sensor.is_native_host()) {
                let start = std::time::Instant::now();
                let result = probe_agent::execute_core_sensor_instance(cfg, sensor, &key, settings).await;
                let status = if result.status == "Warning" {
                    sensor_lab::ProbeStatus::Warning
                } else {
                    sensor_lab::ProbeStatus::Up
                };
                let channels = result.channels.iter().map(|ch| sensor_lab::ChannelMetric {
                    name: ch.channel_name.clone(),
                    value: ch.numeric_value.map(|v| v.to_string()).unwrap_or_else(|| "Unavailable".into()),
                    numeric_value: ch.numeric_value,
                    unit: ch.unit.clone(),
                    status: status.clone(),
                }).collect();
                let probe = sensor_lab::SensorProbeResult {
                    sensor_id: att.sensor_id.clone(),
                    sensor_name: settings.and_then(|s| s.label.clone()).unwrap_or(att.sensor_id),
                    adapter: sensor_lab::CollectorAdapter::InternalCustom,
                    target: req.target,
                    status,
                    summary: result.reading_text,
                    latency_ms: start.elapsed().as_millis() as u64,
                    channels,
                    error_kind: None,
                    timestamp_utc: chrono::Utc::now().to_rfc3339(),
                };
                (probe, key, Some(result.channels))
            } else {
                let result = sensor_lab::run_sensor_probe(&req, stores_ref, total_devices).await;
                (result, key, None)
            }
        })
    });
    let results_raw = futures::future::join_all(futs).await;
    let ts_iso = chrono::Utc::now().to_rfc3339();
    let ts_local = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let mut any_up = false;
    let mut any_down = false;
    let mut any_warning = false;
    let mut ping_msg = "N/A".to_string();
    let mut http_msg = "N/A".to_string();
    let mut ping_status_opt: Option<String> = None;
    let mut port_status_opt: Option<String> = None;
    let mut http_status_opt: Option<String> = None;
    let mut ssl_status_opt: Option<String> = None;
    let mut dns_status_opt: Option<String> = None;
    let mut db_status_opt: Option<String> = None;
    let mut ssh_status_opt: Option<String> = None;
    let mut smtp_status_opt: Option<String> = None;
    let mut ntp_status_opt: Option<String> = None;
    let mut ftp_status_opt: Option<String> = None;
    let mut jitter_status_opt: Option<String> = None;
    let mut http_lat_opt: Option<String> = None;
    let mut pkt_loss_opt: Option<String> = None;
    let mut cpu_load_opt: Option<String> = None;
    let mut disk_space_opt: Option<String> = None;
    let mut ws_status_opt: Option<String> = None;
    let mut bw_mbps: Option<f64> = None;
    let mut sensor_readings = dev.sensor_readings.clone();

    let mut results = Vec::with_capacity(results_raw.len());
    for (probe, key, native_channels) in results_raw {
        match probe.status {
            sensor_lab::ProbeStatus::Up => any_up = true,
            sensor_lab::ProbeStatus::Warning => {
                any_up = true;
                any_warning = true;
            }
            sensor_lab::ProbeStatus::Down | sensor_lab::ProbeStatus::Unreachable => any_down = true,
            _ => {}
        }
        let first_ch_str = probe
            .channels
            .first()
            .map(|c| format!("{} {}", c.value, c.unit).trim().to_string())
            .filter(|s| !s.is_empty());
        let reading_text = if native_channels.is_some() {
            probe.summary.clone()
        } else {
            match probe.status {
                sensor_lab::ProbeStatus::Down | sensor_lab::ProbeStatus::Unreachable => {
                    format!("Down · {}", probe.summary)
                }
                sensor_lab::ProbeStatus::Warning => format!("Warning · {}", probe.summary),
                _ => first_ch_str
                    .map(|m| format!("Up · {m}"))
                    .unwrap_or_else(|| format!("Up · {}", probe.summary)),
            }
        };
        sensor_readings.insert(key.clone(), reading_text.clone());

        match key.as_str() {
            "core:Ping" => {
                ping_msg = if matches!(probe.status, sensor_lab::ProbeStatus::Up | sensor_lab::ProbeStatus::Warning) {
                    "Up".into()
                } else {
                    "Down".into()
                };
                let ping_reading = if matches!(probe.status, sensor_lab::ProbeStatus::Down | sensor_lab::ProbeStatus::Unreachable) {
                    reading_text.clone()
                } else {
                    format!("{} ms", probe.latency_ms)
                };
                ping_status_opt = Some(ping_reading);
            }
            "core:Http" | "core:Https" => {
                http_msg = if matches!(probe.status, sensor_lab::ProbeStatus::Up | sensor_lab::ProbeStatus::Warning) {
                    "Up".into()
                } else {
                    "Down".into()
                };
                http_status_opt = Some(reading_text.clone());
            }
            "core:Port" => port_status_opt = Some(reading_text.clone()),
            "core:SslCert" => ssl_status_opt = Some(reading_text.clone()),
            "core:Dns" => dns_status_opt = Some(reading_text.clone()),
            "core:Database" => db_status_opt = Some(reading_text.clone()),
            "core:Ssh" => ssh_status_opt = Some(reading_text.clone()),
            "core:Smtp" => smtp_status_opt = Some(reading_text.clone()),
            "core:Ntp" => ntp_status_opt = Some(reading_text.clone()),
            "core:Ftp" => ftp_status_opt = Some(reading_text.clone()),
            "core:Jitter" => jitter_status_opt = Some(reading_text.clone()),
            "core:HttpLatency" => http_lat_opt = Some(reading_text.clone()),
            "core:PacketLoss" => pkt_loss_opt = Some(reading_text.clone()),
            "core:CpuLoad" => cpu_load_opt = Some(reading_text.clone()),
            "core:DiskSpace" => disk_space_opt = Some(reading_text.clone()),
            "core:WebSocket" => ws_status_opt = Some(reading_text.clone()),
            _ => {}
        }

        if let Some(channels) = native_channels {
            for ch in channels {
                if let Some(value) = ch.numeric_value {
                    let _ = db.add_channel_sample_detailed(
                        Some(id), Some(&ch.attachment_id), Some(&ch.channel_id), &dev.name,
                        &ch.channel_name, value, None, &ch.unit, &ch.status, &ch.quality,
                        Some("local"), &ts_iso, Some(&ch.observed_at_utc),
                    );
                }
            }
        } else {
            for ch in &probe.channels {
                if let Some(v) = ch.numeric_value {
                    let st = if matches!(probe.status, sensor_lab::ProbeStatus::Down | sensor_lab::ProbeStatus::Unreachable) {
                        "Down"
                    } else {
                        "Up"
                    };
                    let _ = db.add_channel_sample_for_device(
                        Some(id),
                        &dev.name,
                        &format!("{}:{}", dev.sensor_settings.get(&key).and_then(|s| s.label.as_deref()).unwrap_or(&key), ch.name),
                        v,
                        &ch.unit,
                        st,
                        &ts_iso,
                    );
                    if matches!(key.as_str(), "core:Bandwidth" | "core:Snmp") && ch.unit.to_ascii_lowercase().contains("mbps") {
                        bw_mbps = Some(v);
                    }
                }
            }
        }
        let mut val = serde_json::to_value(&probe).expect("probe results are serializable");
        val["attachment_key"] = json!(key);
        results.push(val);
    }

    let mut applied_health: Option<String> = None;
    if !results.is_empty() && !dev.paused {
        let health = if any_down && !any_up {
            "Down"
        } else if any_down || any_warning {
            "Warning"
        } else {
            "Up"
        };
        applied_health = Some(health.to_string());
        let bw_str = bw_mbps.map_or_else(|| "N/A".into(), |b| format!("{b:.2} Mbps"));
        let final_ping = ping_status_opt.as_deref().or(dev.ping_status.as_deref());
        let final_http = http_status_opt.as_deref().or(dev.http_status.as_deref());
        let final_bw = bw_mbps.or(dev.bandwidth_usage);
        let final_ssl = ssl_status_opt.as_deref().or(dev.ssl_status.as_deref());
        let final_dns = dns_status_opt.as_deref().or(dev.dns_status.as_deref());
        let final_db = db_status_opt.as_deref().or(dev.db_status.as_deref());
        let final_ssh = ssh_status_opt.as_deref().or(dev.ssh_status.as_deref());
        let final_smtp = smtp_status_opt.as_deref().or(dev.smtp_status.as_deref());
        let final_ntp = ntp_status_opt.as_deref().or(dev.ntp_status.as_deref());
        let final_ftp = ftp_status_opt.as_deref().or(dev.ftp_status.as_deref());
        let final_jitter = jitter_status_opt.as_deref().or(dev.jitter_status.as_deref());
        let final_http_lat = http_lat_opt.as_deref().or(dev.http_latency.as_deref());
        let final_pkt = pkt_loss_opt.as_deref().or(dev.packet_loss.as_deref());
        let final_cpu = cpu_load_opt.as_deref().or(dev.cpu_load.as_deref());
        let final_disk = disk_space_opt.as_deref().or(dev.disk_space.as_deref());
        let final_ws = ws_status_opt.as_deref().or(dev.ws_status.as_deref());
        let final_port = port_status_opt.as_deref().or(dev.port_status.as_deref());

        let _ = db.update_device_statuses(
            id,
            final_ping,
            final_http,
            final_bw,
            final_ssl,
            final_dns,
            final_db,
            final_ssh,
            final_smtp,
            final_ntp,
            final_ftp,
            final_jitter,
            final_http_lat,
            final_pkt,
            final_cpu,
            final_disk,
            final_ws,
            final_port,
            health,
            &sensor_readings,
        );
        {
            let mut locked = devices.lock().await;
            if let Some(live_dev) = locked.iter_mut().find(|d| d.id.as_deref() == Some(id)) {
                live_dev.health_status = Some(health.to_string());
                if let Some(v) = ping_status_opt { live_dev.ping_status = Some(v); }
                if let Some(v) = http_status_opt { live_dev.http_status = Some(v); }
                if let Some(v) = bw_mbps { live_dev.bandwidth_usage = Some(v); }
                if let Some(v) = ssl_status_opt { live_dev.ssl_status = Some(v); }
                if let Some(v) = dns_status_opt { live_dev.dns_status = Some(v); }
                if let Some(v) = db_status_opt { live_dev.db_status = Some(v); }
                if let Some(v) = ssh_status_opt { live_dev.ssh_status = Some(v); }
                if let Some(v) = smtp_status_opt { live_dev.smtp_status = Some(v); }
                if let Some(v) = ntp_status_opt { live_dev.ntp_status = Some(v); }
                if let Some(v) = ftp_status_opt { live_dev.ftp_status = Some(v); }
                if let Some(v) = jitter_status_opt { live_dev.jitter_status = Some(v); }
                if let Some(v) = http_lat_opt { live_dev.http_latency = Some(v); }
                if let Some(v) = pkt_loss_opt { live_dev.packet_loss = Some(v); }
                if let Some(v) = cpu_load_opt { live_dev.cpu_load = Some(v); }
                if let Some(v) = disk_space_opt { live_dev.disk_space = Some(v); }
                if let Some(v) = ws_status_opt { live_dev.ws_status = Some(v); }
                if let Some(v) = port_status_opt { live_dev.port_status = Some(v); }
                live_dev.sensor_readings = sensor_readings.clone();
                live_dev.last_observing_probe = Some("local".to_string());
                if live_dev.observing_site.is_none() {
                    live_dev.observing_site = Some("central".to_string());
                }
            }
        }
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
        "health_status": applied_health,
        "count": results.len(),
        "results": results,
    })))
}

type HostTraffic = Arc<tokio::sync::RwLock<traffic::TrafficHistory>>;
type SharedSchedulerHealth = Arc<tokio::sync::RwLock<models::SchedulerHealth>>;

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
    build_rocket_with_scheduler(devices, db, email_service, sensor_stores, SharedSchedulerHealth::default())
}

fn build_rocket_with_scheduler(
    devices: SharedDevices,
    db: Database,
    email_service: EmailService,
    sensor_stores: sensor_lab::SensorRuntimeStores,
    scheduler_health: SharedSchedulerHealth,
) -> rocket::Rocket<rocket::Build> {
    let figment = rocket::Config::figment().merge(("log_level", "off"));
    rocket::custom(figment)
        .attach(Shield::default().disable::<Permission>())
        .manage(devices)
        .manage(db)
        .manage(email_service)
        .manage(sensor_stores)
        .manage(HostTraffic::default())
        .manage(scheduler_health)
        .manage(restart::RestartState::from_launcher())
        .attach(restart::log_ready())
        .mount(
            "/",
            routes![
                index,
                login_page,
                information_page,
                favicon_ico,
                favicon_png,
                apple_touch_icon,
                apple_touch_icon_precomposed,
                get_devices,
                restart::restart_status,
                restart::request_restart,
                export_log,
                logs_json,
                delete_logs,
                get_report,
                add_web_device,
                delete_web_device,
                update_device,
                update_device_groups_api,
                attach_device_sensor,
                update_device_sensor,
                remove_device_sensor,
                get_email_config,
                update_email_config_post,
                update_email_config_put,
                toggle_email_config,
                send_test_email,
                get_users,
                create_user,
                update_user_api,
                admin_reset_user_password,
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
                delete_maintenance_window_api,
                get_system_info,
                get_host_traffic,
                detect_subnet,
                scan_network,
                cancel_network_scan,
                inspect_deep_discovery_api,
                list_probe_host_hardware_api,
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
                get_public_custom_dashboard_data_api,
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
                retry_generated_report_delivery_api,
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
                get_device_channel_coverage_api,
                get_scheduler_health_api,
                monitoring_incidents_api,
                delivery_history_api,
                retry_delivery_api,
                monitoring_health_api,
                get_retention_policy_api,
                save_retention_policy_api,
                compact_retention_api,
                get_all_interfaces_api,
                get_device_interfaces_api,
                get_interface_samples_api,
                poll_device_interfaces_api,
                get_lldp_links_api,
                get_dependency_graph_api,
                get_network_events_api,
                ingest_flow_datagram_api,
                acknowledge_ticket_api,
                escalate_ticket_api,
                add_ticket_comment_api,
                get_ticket_timeline_api,
                run_ticket_escalations_api,
                get_sla_summary_api,
                get_service_paths_api,
                trace_service_path_api,
                compare_service_paths_api,
                list_wireless_connectors_api,
                save_wireless_connector_api,
                delete_wireless_connector_api,
                sync_wireless_connector_api,
                get_wireless_overview_api,
                get_wireless_clients_api,
                get_wireless_client_events_api,
                get_ipam_subnets_api,
                save_ipam_subnet_api,
                delete_ipam_subnet_api,
                get_ipam_leases_api,
                record_ipam_lease_api,
                get_switch_ports_api,
                sync_switch_ports_api,
                get_config_revisions_api,
                capture_config_revision_api,
                diff_device_configs_api,
                get_endpoints_overview_api,
                save_endpoint_connector_api,
                sync_endpoint_connector_api,
                list_oidc_providers_api,
                save_oidc_provider_api,
                delete_oidc_provider_api,
                start_oidc_login_api,
                oidc_callback_get_api,
                oidc_exchange_post_api,
                update_user_sites_api,
                list_service_identities_api,
                create_service_identity_api,
                toggle_service_identity_api,
                delete_service_identity_api,
                export_audit_logs_api,
                get_system_compatibility_api,
                create_system_backup_api,
                run_benchmark_api,
            ],
        )
        .mount(
            "/static/app",
            FileServer::new(relative!("static/app"), rocket::fs::Options::Missing),
        )
        .mount(
            "/screenshots",
            FileServer::new(relative!("screenshots"), rocket::fs::Options::Missing),
        )
        .register("/", catchers![unauthorized, not_found])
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

pub(crate) async fn run_central_poll_cycle(
    devices_arc: &SharedDevices,
    db: &Database,
    email_service: &EmailService,
    stores: &sensor_lab::SensorRuntimeStores,
    sched_health: &SharedSchedulerHealth,
    measured_tick_secs: f64,
    slow_target_budget_ms: u64,
) {
    let started_utc = chrono::Utc::now();
    let start_inst = std::time::Instant::now();
    {
        let mut sh = sched_health.write().await;
        sh.slow_target_budget_ms = slow_target_budget_ms;
        sh.last_tick_started_utc = Some(started_utc.to_rfc3339());
        if !sh.poll_due_utc.is_empty() {
            if let Ok(due) = chrono::DateTime::parse_from_rfc3339(&sh.poll_due_utc) {
                sh.scheduler_lag_ms = (started_utc - due.with_timezone(&chrono::Utc)).num_milliseconds().max(0);
            }
        }
    }

    let devices_to_monitor: Vec<ModelDevice> = {
        let locked = devices_arc.lock().await;
        locked.clone()
    };

    // 1. Check HA active leadership (standby stays ready without duplicating checks/alerts/reports)
    let cluster_state = cluster::evaluate_cluster_state(db, &devices_to_monitor, chrono::Utc::now());
    if cluster_state.settings.enabled && !cluster_state.is_active_leader {
        let mut sh = sched_health.write().await;
        sh.last_tick_finished_utc = Some(chrono::Utc::now().to_rfc3339());
        sh.poll_due_utc = (chrono::Utc::now() + chrono::Duration::seconds(5)).to_rfc3339();
        return;
    }

    // 2. Mark remote probes offline if no check-in for 90s
    let stale_cutoff = (chrono::Utc::now() - chrono::Duration::seconds(90)).to_rfc3339();
    let _ = db.mark_stale_probes_offline(&stale_cutoff);
    let all_probes = db.get_remote_probes().unwrap_or_default();

    // 3. Enforce probe_policy & partition pinned-offline vs central-owned devices (P1-6)
    let mut local_targets: Vec<models::ProbeDeviceConfig> = Vec::new();
    let now_iso = chrono::Utc::now().to_rfc3339();
    for dev in &devices_to_monitor {
        let owner = probe_agent::resolve_device_owner(dev, &all_probes);
        if owner == "local" {
            local_targets.push(probe_agent::device_to_probe_config(dev));
        } else if let Some(site) = probe_agent::owner_probe_offline_site(&owner, &all_probes) {
            if let Some(ref did) = dev.id {
                if db.mark_pinned_device_probe_offline(did, &owner, Some(&site), &now_iso).unwrap_or(false) {
                    let mut locked = devices_arc.lock().await;
                    if let Some(d_mem) = locked.iter_mut().find(|d| d.id.as_deref() == Some(did.as_str())) {
                        d_mem.health_status = Some("Unknown".into());
                        d_mem.last_observing_probe = Some(owner.clone());
                        d_mem.observing_site = Some(site);
                    }
                }
            }
        }
    }

    let total_devices = devices_to_monitor.len();
    let orig_map: HashMap<String, ModelDevice> = devices_to_monitor
        .iter()
        .filter_map(|d| d.id.clone().map(|id| (id, d.clone())))
        .collect();

    {
        let mut sh = sched_health.write().await;
        sh.in_flight_polls = local_targets.len();
    }

    // 4. Slow-target-isolated concurrent collection: each completed device is ingested IMMEDIATELY
    //    via FuturesUnordered instead of blocking healthy devices behind the slowest timed-out target.
    use futures::stream::FuturesUnordered;
    use futures::StreamExt;
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(48));
    let mut futs = FuturesUnordered::new();
    for cfg in local_targets {
        let sem_c = sem.clone();
        let st = stores.clone();
        futs.push(async move {
            let _permit = sem_c.acquire_owned().await.ok();
            let dev_id = cfg.id.clone();
            let dev_name = cfg.name.clone();
            let dev_ip = cfg.ip.clone();
            let budget = Duration::from_millis(slow_target_budget_ms.max(200));
            let res = tokio::time::timeout(
                budget,
                probe_agent::execute_probe_device_checks_with_interval(
                    &cfg,
                    &st,
                    total_devices,
                    Some(measured_tick_secs),
                ),
            )
            .await;
            (dev_id, dev_name, dev_ip, res)
        });
    }

    let mut slow_isolated = 0u64;
    let mut write_failures = 0u64;
    let mut last_write_err: Option<String> = None;
    let mut any_success = false;

    while let Some((did, dname, dip, res)) = futs.next().await {
        {
            let mut sh = sched_health.write().await;
            sh.in_flight_polls = sh.in_flight_polls.saturating_sub(1);
            sh.queued_ingest_items += 1;
        }
        let dev_res = match res {
            Ok(r) => r,
            Err(_) => {
                slow_isolated += 1;
                let mut r = ProbeDeviceResult {
                    result_id: Some(uuid::Uuid::new_v4().to_string()),
                    device_id: did.clone(),
                    device_name: dname,
                    device_ip: dip,
                    health_status: "Warning".into(),
                    checked_at_utc: chrono::Utc::now().to_rfc3339(),
                    sample_interval_secs: Some(measured_tick_secs),
                    ..Default::default()
                };
                r.sensor_readings.insert(
                    "Scheduler".into(),
                    format!("Timed out after {}ms slow-target budget", slow_target_budget_ms),
                );
                r
            }
        };
        let ack = apply_probe_results_pipeline_detailed(
            vec![dev_res],
            "local",
            db,
            devices_arc,
            email_service,
            measured_tick_secs.round().max(1.0) as u64,
            None,
            Some(&orig_map),
        )
        .await;
        if ack.failed_ids.is_empty() {
            any_success = true;
        } else {
            write_failures += ack.failed_ids.len() as u64;
            last_write_err = Some(format!("Ingest failed for {} items", ack.failed_ids.len()));
        }
        let mut sh = sched_health.write().await;
        sh.queued_ingest_items = sh.queued_ingest_items.saturating_sub(1);
    }

    if !any_success {
        dispatch_pending_outbox(db, email_service).await;
    }

    let finished_utc = chrono::Utc::now();
    let elapsed_ms = start_inst.elapsed().as_millis() as u64;
    let mut sh = sched_health.write().await;
    sh.last_tick_finished_utc = Some(finished_utc.to_rfc3339());
    sh.poll_due_utc = (finished_utc + chrono::Duration::seconds(5)).to_rfc3339();
    sh.last_poll_duration_ms = elapsed_ms;
    sh.in_flight_polls = 0;
    sh.slow_targets_isolated = sh.slow_targets_isolated.saturating_add(slow_isolated);
    if write_failures > 0 {
        sh.writer_failures = sh.writer_failures.saturating_add(write_failures);
        sh.last_writer_error = last_write_err;
    }
    if any_success {
        sh.last_success_utc = Some(finished_utc.to_rfc3339());
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if let [_, mode, binary] = args.as_slice() {
        if mode == "--supervise" {
            return restart::supervise(std::path::Path::new(binary));
        }
    }
    init_web_logger();
    if args.iter().any(|a| a == "--init-email-config") {
        match email::EmailService::ensure_default_file_initialized() {
            Ok(path) => {
                println!("{}", path.display());
                return std::process::ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("Failed to initialize encrypted email configuration: {err}");
                std::process::exit(1);
            }
        }
    }
    if args.iter().any(|a| a == "--benchmark") {
        let metrics = benchmark::run_realistic_benchmark(120, 4);
        println!(
            "{}",
            serde_json::to_string_pretty(&metrics).unwrap_or_else(|_| "{}".into())
        );
        return std::process::ExitCode::SUCCESS;
    }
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
        return std::process::ExitCode::SUCCESS;
    }

    info!("Starting RustPing Enterprise Infrastructure Monitor...");

    let db = Database::new("rustping_enterprise.db").expect("Failed to initialize database engine");
    let initial_devices = db.get_devices().expect("Failed to load monitored devices");
    db.startup_alerts.begin(Duration::from_secs(60));
    for device in &initial_devices {
        if !device.paused && device.health_status.as_deref() == Some("Down") {
            if let Some(id) = &device.id {
                db.startup_alerts.observe(&format!("device:{id}"), true, false);
            }
        }
    }
    let devices: SharedDevices = Arc::new(Mutex::new(initial_devices));
    let email_service = EmailService::new_with_db(db.clone());
    let sensor_stores = sensor_lab::SensorRuntimeStores::with_db(db.clone());
    sensor_lab::spawn_udp_flow_listeners(sensor_stores.clone());
    let _ = db.ensure_default_templates();
    let _ = db.ensure_default_report_templates();
    let sched_health = SharedSchedulerHealth::default();

    let rocket_instance = build_rocket_with_scheduler(
        devices.clone(),
        db.clone(),
        email_service.clone(),
        sensor_stores.clone(),
        sched_health.clone(),
    );

    let history = rocket_instance.state::<HostTraffic>().expect("managed traffic history").clone();
    tokio::spawn(traffic::sample_forever(history));

    // Spawn independent HA Cluster Heartbeat & State Replication Loop (decoupled from slow polls/reports)
    let ha_devices_clone = devices.clone();
    let ha_db_clone = db.clone();
    tokio::spawn(async move {
        loop {
            let cfg = ha_db_clone.get_cluster_settings().unwrap_or_default();
            let hb_secs = cfg.heartbeat_interval_secs.clamp(1, 30);
            if cfg.enabled {
                let devs = { ha_devices_clone.lock().await.clone() };
                if cluster::sync_with_peers(&ha_db_clone, &devs, None).await {
                    if let Ok(fresh_devs) = ha_db_clone.get_devices() {
                        *ha_devices_clone.lock().await = fresh_devs;
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(hb_secs)).await;
        }
    });

    // Spawn independent Scheduled Reports & Rollup/Retention Loop (decoupled from device polling cadence!)
    {
        let rep_devices = devices.clone();
        let rep_db = db.clone();
        let rep_email = email_service.clone();
        let rep_sched = sched_health.clone();
        tokio::spawn(async move {
            let mut rep_interval = tokio::time::interval(Duration::from_secs(10));
            rep_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut expected_next = chrono::Utc::now();
            let mut tick_idx = 0u64;
            loop {
                rep_interval.tick().await;
                tick_idx = tick_idx.wrapping_add(1);
                let now = chrono::Utc::now();
                {
                    let mut sh = rep_sched.write().await;
                    sh.last_report_tick_utc = Some(now.to_rfc3339());
                    sh.report_scheduler_lag_ms = (now - expected_next).num_milliseconds().max(0);
                }
                expected_next = now + chrono::Duration::seconds(10);

                let current_devs = rep_devices.lock().await.clone();
                let st = cluster::evaluate_cluster_state(&rep_db, &current_devs, now);
                if st.settings.enabled && !st.is_active_leader {
                    continue;
                }
                let site_cfg = rep_db.get_site_settings().unwrap_or_default();
                reports_engine::run_due_scheduled_reports(
                    &rep_db,
                    &current_devs,
                    &rep_email,
                    site_cfg.webhook_url.as_deref(),
                )
                .await;
                if tick_idx % 360 == 1 {
                    let policy = rep_db.get_retention_policy();
                    let _ = rep_db.compact_and_prune_history(&policy, chrono::Utc::now());
                }
            }
        });
    }

    // Spawn Multi-Protocol Central Polling Loop with per-device slow-target isolation
    let devices_clone = devices.clone();
    let email_service_clone = email_service.clone();
    let db_clone = db.clone();
    let stores_clone = sensor_stores.clone();
    let sched_clone = sched_health.clone();

    tokio::spawn(async move {
        let mut monitor_interval = tokio::time::interval(Duration::from_secs(5));
        monitor_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_poll_instant = std::time::Instant::now();
        {
            let mut sh = sched_clone.write().await;
            sh.poll_due_utc = (chrono::Utc::now() + chrono::Duration::seconds(5)).to_rfc3339();
            sh.slow_target_budget_ms = 12_000;
        }

        loop {
            monitor_interval.tick().await;
            let measured_tick_secs = last_poll_instant.elapsed().as_secs_f64().clamp(1.0, 60.0);
            last_poll_instant = std::time::Instant::now();
            run_central_poll_cycle(
                &devices_clone,
                &db_clone,
                &email_service_clone,
                &stores_clone,
                &sched_clone,
                measured_tick_secs,
                12_000,
            )
            .await;
        }
    });

    match rocket_instance.launch().await {
        Ok(stopped) => stopped.state::<restart::RestartState>()
            .expect("managed restart state").exit_code(),
        Err(error) => {
            eprintln!("Failed to launch the web server: {error}");
            std::process::ExitCode::FAILURE
        }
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
    async fn reboot_requires_an_admin_session_and_a_managed_launcher() {
        let client = create_test_client().await;
        login_test_admin(&client).await;
        let response = client.get("/api/system/reboot").dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        let status: serde_json::Value = response.into_json().await.unwrap();
        assert_eq!(status["managed"], false);
        assert_eq!(client.post("/api/system/reboot").json(&json!({"clean": true}))
            .dispatch().await.status(), Status::ServiceUnavailable);
        let credentials = json!({
            "username": "settings-operator", "email": "settings@rustping.local",
            "password": "test-settings-operator-password", "role": "Operator",
            "permissions": {"manage_devices":false,"view_logs":false,"manage_settings":true,"manage_users":true}
        });
        assert_eq!(client.post("/api/users").json(&credentials).dispatch().await.status(), Status::Ok);
        assert_eq!(client.post("/api/login").json(&credentials).dispatch().await.status(), Status::Ok);
        assert_eq!(client.get("/api/system/reboot").dispatch().await.status(), Status::Forbidden);
        assert_eq!(client.post("/api/system/reboot").json(&json!({"clean":false}))
            .dispatch().await.status(), Status::Forbidden);
        let mut escalation = credentials;
        escalation["username"] = json!("operator-created-admin");
        escalation["role"] = json!("Admin");
        assert_eq!(client.post("/api/users").json(&escalation).dispatch().await.status(), Status::Forbidden);
    }

    #[test]
    fn reboot_holds_startup_device_outages_and_supersedes_pending_failure() {
        let db = Database::new(":memory:").unwrap();
        let id = db.save_device(&ModelDevice {
            name: "Reboot host".into(), ip: "192.0.2.33".into(), ..Default::default()
        }).unwrap();
        db.enqueue_notification_outbox(
            "obs:old:down", &id, "Offline", "Old result", "critical", "{}"
        ).unwrap();
        db.startup_alerts.begin(Duration::from_secs(60));
        let now = chrono::Utc::now();
        for (i, health, expected) in [
            (0, "Down", None), (1, "Down", None), (2, "Down", None),
            (3, "Up", None), (4, "Up", Some(false)), (5, "Down", None), (6, "Down", Some(true)),
        ] {
            if i == 2 { db.startup_alerts.end_grace(); }
            let observed = now + chrono::Duration::seconds(i);
            let result = ProbeDeviceResult {
                device_id: id.clone(), device_ip: "192.0.2.33".into(), health_status: health.into(),
                ..Default::default()
            };
            let outcome = db.commit_probe_observation_tx(
                &result, "Reboot host", &format!("reboot-test-{i}"), "local",
                observed, &observed.to_rfc3339(), &observed.to_rfc3339(), None, false
            ).unwrap();
            assert!(matches!(outcome, db::ObsCommitOutcome::Committed {
                applied: true, alert_transition, .. } if alert_transition == expected), "{outcome:?}");
            let pending = db.get_pending_outbox_items(10).unwrap();
            assert!(!pending.iter().any(|item| item.id == "obs:old:down"));
            if i < 4 { assert!(pending.is_empty()); }
        }
    }

    #[rocket::async_test]
    async fn operations_groups_flapping_checks_and_respects_retry_scope() {
        let client = create_test_client().await;
        login_test_admin(&client).await;
        for (name, ip, category) in [
            ("Edge camera", "192.0.2.10", "Branch A"), ("Private switch", "192.0.2.11", "Branch B")
        ] {
            let result = client.post("/devices").json(&json!({
                "name": name, "ip": ip, "category": category, "sensors": ["Ping", "Port"], "port": 554
            })).dispatch().await;
            assert_eq!(result.status(), Status::Ok);
        }
        let db = client.rocket().state::<Database>().unwrap();
        let devices = db.get_devices().unwrap();
        let camera = devices.iter().find(|d| d.name == "Edge camera").unwrap();
        let private = devices.iter().find(|d| d.name == "Private switch").unwrap();
        let id = camera.id.as_ref().unwrap();
        let private_id = private.id.as_ref().unwrap();
        let now = chrono::Utc::now();
        for (tick, ping, port, transition) in [
            (0, "Up", "Up", None),
            (1, "Down", "Down", None),
            (2, "Up", "Up", None),
            (3, "Down", "Down", None),
            (4, "Down", "Down", Some(true)),
            (5, "Up", "Down", None),
            (6, "Up", "Up", None),
            (7, "Up", "Down", None),
            (8, "Up", "Up", None),
            (9, "Up", "Up", Some(false)),
        ] {
            let at = now + chrono::Duration::seconds(tick);
            let res = ProbeDeviceResult {
                device_id: id.clone(), device_ip: camera.ip.clone(),
                health_status: if ping == "Up" && port == "Up" { "Up".into() } else { "Down".into() },
                sensor_readings: HashMap::from([("core:Ping".into(), ping.into()), ("core:Port".into(), port.into())]),
                ..Default::default()
            };
            let outcome = db.commit_probe_observation_tx(
                &res, &camera.name, &format!("ops-{tick}"), "local", at, &at.to_rfc3339(), &at.to_rfc3339(), None, false
            ).unwrap();
            assert!(matches!(outcome, db::ObsCommitOutcome::Committed { alert_transition, .. } if alert_transition == transition), "{tick}: {outcome:?}");
            if tick == 4 {
                let incidents = db.monitoring_incidents(&HashSet::from([id.clone()])).unwrap();
                assert_eq!(incidents[0].affected_checks.len(), 2);
                assert!(incidents[0].last_success_utc.is_some());
            }
        }
        let incidents = db.monitoring_incidents(&HashSet::from([id.clone()])).unwrap();
        assert_eq!(incidents.len(), 1);
        assert!(incidents[0].resolved_at_utc.is_some());
        assert_eq!(db.get_pending_outbox_items(10).unwrap().len(), 2);

        for (delivery, device_id) in [("retry-allowed", id), ("retry-private", private_id)] {
            db.enqueue_notification_outbox(delivery, device_id, "Notification fixture", "", "warning", "{}").unwrap();
            db.record_delivery_attempt(delivery, "email", "sent", "SMTP accepted the message").unwrap();
            db.record_delivery_attempt(delivery, "webhook", "failed", "HTTP 503").unwrap();
            db.mark_outbox_result(delivery, false).unwrap();
        }
        assert_eq!(client.post("/api/users").json(&json!({
            "username":"ops-site-admin", "email":"ops@rustping.local", "password":"test-site-ops-password",
            "role":"Admin", "allowed_sites":["Branch A"],
            "permissions":{"manage_devices":false,"view_logs":true,"manage_settings":false,
                "manage_users":false,"manage_alerts":true,"pages":["assurance","alerts"]}
        })).dispatch().await.status(), Status::Ok);
        assert_eq!(client.post("/api/login").json(&json!({
            "username":"ops-site-admin","password":"test-site-ops-password"
        })).dispatch().await.status(), Status::Ok);
        let deliveries: serde_json::Value = client.get("/api/operations/deliveries").dispatch().await.into_json().await.unwrap();
        assert!(deliveries.as_array().unwrap().iter().any(|row| row["id"] == "retry-allowed"));
        assert!(!deliveries.as_array().unwrap().iter().any(|row| row["id"] == "retry-private"));
        assert_eq!(client.post("/api/operations/deliveries/retry-private/retry").json(&json!({})).dispatch().await.status(), Status::Conflict);
        assert_eq!(client.post("/api/operations/deliveries/retry-allowed/retry").json(&json!({})).dispatch().await.status(), Status::Accepted);
        assert!(db.sent_delivery_channels("retry-allowed").unwrap().contains("email"));
        dispatch_pending_outbox(db, client.rocket().state::<EmailService>().unwrap()).await;
        let attempts = db.delivery_history(None, 20).unwrap().into_iter()
            .find(|row| row.id == "retry-allowed").unwrap();
        assert_eq!(attempts.channels.iter().filter(|event| event.channel == "email").count(), 1);
        assert_eq!(attempts.status, "sent");
    }

    #[rocket::async_test]
    async fn operations_presets_and_health_are_available_to_an_admin() {
        let client = create_test_client().await;
        login_test_admin(&client).await;
        let presets: Vec<DeviceTemplate> = client.get("/api/templates").dispatch().await.into_json().await.unwrap();
        for id in ["preset-ip-camera", "preset-video-recorder", "preset-managed-switch", "preset-access-point"] {
            assert!(presets.iter().any(|entry| entry.id == id));
        }
        let health: serde_json::Value = client.get("/api/system/monitoring-health").dispatch().await.into_json().await.unwrap();
        assert_eq!(health["delivery"]["pending"], 0);
        assert_eq!(health["restart"]["status"], "online");
    }

    #[rocket::async_test]
    async fn custom_page_access_enforces_permissions_and_independent_alert_management() {
        let client = create_test_client().await;
        login_test_admin(&client).await;
        let response = client.post("/api/users").json(&json!({
            "username": "alert-operator",
            "email": "alerts@rustping.local",
            "password": "test-alert-operator-password",
            "role": "Operator",
            "permissions": {
                "manage_devices": true, "view_logs": true, "manage_settings": false,
                "manage_users": false, "manage_alerts": true,
                "pages": ["dashboard", "alerts"]
            }
        })).dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        assert_eq!(
            client.post("/api/login").json(&json!({
                "username": "alert-operator", "password": "test-alert-operator-password"
            })).dispatch().await.status(),
            Status::Ok
        );
        let user: User = client.get("/api/session").dispatch().await.into_json().await.unwrap();
        assert_eq!(user.permissions.pages, Some(vec!["dashboard".into(), "alerts".into()]));

        for path in ["/devices", "/api/host-traffic", "/api/alert-rules"] {
            assert_eq!(client.get(path).dispatch().await.status(), Status::Ok, "{path}");
        }
        for path in ["/system_info", "/logs_json", "/api/users", "/detect_subnet", "/api/discovery/probe-hosts"] {
            assert_eq!(client.get(path).dispatch().await.status(), Status::Forbidden, "{path}");
        }
        assert_eq!(
            client.post("/devices").json(&json!({"name":"Blocked", "ip":"192.0.2.44"})).dispatch().await.status(),
            Status::Forbidden
        );
        let response = client.post("/api/alert-rules").json(&json!({
            "name": "CPU warning", "metric": "sensor_status", "operator": "eq",
            "threshold_text": "Warning or Down", "sensor_key": "core:HostCpu",
            "notify_email": true, "notify_webhook": true, "enabled": true
        })).dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        let rule: AlertRule = response.into_json().await.unwrap();
        assert!(rule.notify_email && rule.notify_webhook);
    }

    #[rocket::async_test]
    async fn native_host_onboarding_collects_and_persists_selected_channels() {
        let client = create_test_client().await;
        login_test_admin(&client).await;
        let response = client.post("/api/discovery/inspect")
            .json(&json!({"host_hardware": true}))
            .dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        let mut inventory: models::DeepDiscoveryResult = response.into_json().await.unwrap();
        assert_eq!(inventory.os_info, host_probe::local_os());
        assert!(!inventory.hostname.is_empty());
        let disk = inventory.objects.iter().find(|obj| {
            obj.recommended_sensor_id == "HostDisk" && obj.selected
        }).expect("primary volume reported").param.clone();
        let mut exposed_thermal = 0;
        for object in &mut inventory.objects {
            let thermal = object.recommended_sensor_id == "HostThermal"
                && object.selected && exposed_thermal < 2;
            exposed_thermal += usize::from(thermal);
            object.selected = thermal
                || matches!(object.recommended_sensor_id.as_str(), "HostCpu" | "HostMemory" | "HostUptime")
                || (object.recommended_sensor_id == "HostDisk" && object.param == disk);
        }
        let expected = 4 + exposed_thermal;

        let provision = json!({
            "device_name": "Native host validation",
            "ip": inventory.target,
            "category": "Servers",
            "objects": inventory.objects,
        });
        let response = client.post("/api/discovery/provision").json(&provision).dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        let result: serde_json::Value = response.into_json().await.unwrap();
        let id = result["device_id"].as_str().unwrap();
        let response = client.post("/api/discovery/provision").json(&provision).dispatch().await;
        assert_eq!(response.status(), Status::Ok);

        let dev: ModelDevice = client.get("/devices").dispatch().await.into_json::<Vec<ModelDevice>>()
            .await.unwrap().into_iter().find(|d| d.id.as_deref() == Some(id)).unwrap();
        assert_eq!(dev.effective_attachments().len(), expected);
        assert_eq!(dev.probe_id.as_deref(), Some("local"));
        let observed = probe_agent::execute_probe_device_checks_with_interval(
            &probe_agent::device_to_probe_config(&dev),
            &sensor_lab::SensorRuntimeStores::new(), 1, Some(5.0),
        ).await;
        assert_eq!(observed.channel_readings.len(), expected);
        assert!(observed.channel_readings.iter().all(|reading| reading.numeric_value.is_some()),
            "{:?}", observed.channel_readings);

        let response = client.post(format!("/devices/{id}/probe")).dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        let response = client.get(format!("/api/analytics/device-history/{id}")).dispatch().await;
        let channels: Vec<serde_json::Value> = response.into_json().await.unwrap();
        assert_eq!(channels.len(), expected);
        assert!(channels.iter().all(|ch| ch["attachment_id"].as_str().is_some()
            && ch["channel_id"].as_str().is_some() && ch["value"].is_number()));
    }

    #[rocket::async_test]
    async fn native_host_probe_inventory_is_scoped_to_the_selected_probe() {
        let client = create_test_client().await;
        login_test_admin(&client).await;
        let mut inventory = host_probe::collect_host_inventory().await;
        inventory.identity.hostname = "remote-lab".into();
        inventory.identity.ip = "192.0.2.55".into();
        inventory.telemetry.thermal.sensors = vec![
            host_probe::ThermalSensorReading { name: "CPU Package".into(), celsius: 91.0 },
            host_probe::ThermalSensorReading { name: "GPU Die".into(), celsius: 95.0 },
            host_probe::ThermalSensorReading { name: "NAND".into(), celsius: 55.0 },
        ];
        inventory.telemetry.thermal.peak_celsius = 95.0;
        inventory.telemetry.thermal.pressure.clear();
        let heartbeat = json!({
            "id": "test-probe", "name": "Test Probe", "location": "Lab",
            "host_inventory": inventory,
        });
        let response = client.post("/api/probes/heartbeat").json(&heartbeat).dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        let response = client.get("/api/discovery/probe-hosts").dispatch().await;
        let probes: Vec<serde_json::Value> = response.into_json().await.unwrap();
        assert_eq!(probes[0]["host"]["hostname"], "remote-lab");
        let request = json!({"host_hardware": true, "probe_id": "test-probe"});
        let response = client.post("/api/discovery/inspect").json(&request).dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        let inventory: models::DeepDiscoveryResult = response.into_json().await.unwrap();
        assert_eq!(inventory.hostname, "remote-lab");
        let mut thermals = inventory.objects.iter().filter(|o| o.kind == "thermal");
        let thermal = thermals.next().unwrap();
        assert_eq!(thermal.name, "Host temperature");
        assert!(thermals.next().is_none());
        assert_eq!(thermal.status, "warning");
        assert!(thermal.detail.contains("91.0 °C"));
        let payload = json!({
            "device_name":"remote-lab", "ip": inventory.target, "probe_id":"test-probe",
            "objects":[thermal],
        });
        let response = client.post("/api/discovery/provision").json(&payload).dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        let result: serde_json::Value = response.into_json().await.unwrap();
        let id = result["device_id"].as_str().unwrap();
        assert_eq!(client.post(format!("/devices/{id}/probe")).dispatch().await.status(), Status::Conflict);
        let mut wrong_probe = payload;
        wrong_probe["probe_id"] = json!("local");
        assert_eq!(client.post("/api/discovery/provision").json(&wrong_probe).dispatch().await.status(), Status::Conflict);
    }

    #[rocket::async_test]
    async fn catalog_attachment_persists_certificate_settings_without_rewriting_device() {
        let client = create_test_client().await;
        login_test_admin(&client).await;
        assert_eq!(
            client.post("/devices").json(&json!({
                "name": "certificate-test", "ip": "localhost", "category": "Lab",
                "sensors": ["Ping"], "port": 22, "paused": true
            })).dispatch().await.status(),
            Status::Ok
        );
        let db = client.rocket().state::<Database>().unwrap();
        let original = db.get_devices().unwrap().pop().unwrap();
        let id = original.id.as_deref().unwrap();
        let path = format!("/devices/{id}/sensors");
        for (kind, sensor_id, key) in [
            ("core", "SslCert", "core:SslCert"),
            ("prtg", "ssl_tls_certificate", "prtg:ssl_tls_certificate"),
        ] {
            let mut body = json!({"kind": kind, "sensor_id": sensor_id, "settings": {"target": "http://example.test"}});
            assert_eq!(client.post(&path).json(&body).dispatch().await.status(), Status::BadRequest);
            body["settings"] = json!({"target": "https://example.test:8443/status", "label": "Public site"});
            assert_eq!(client.post(&path).json(&body).dispatch().await.status(), Status::Created);
            assert_eq!(client.post(&path).json(&body).dispatch().await.status(), Status::Conflict);

            let stored = db.get_devices().unwrap().pop().unwrap();
            assert_eq!(stored.ip, original.ip);
            assert_eq!(stored.port, Some(22));
            assert!(stored.paused && stored.has_sensor("core:Ping") && stored.has_sensor(key));
            let settings = &stored.sensor_settings[key];
            assert_eq!(settings.target.as_deref(), Some("https://example.test:8443/status"));
            assert_eq!(settings.port, Some(8443));
            assert_eq!(settings.label.as_deref(), Some("Public site"));

            let edit = format!("{path}/{}", key.replace(':', "%3A"));
            let settings = json!({"target": "https://updated.example.test", "label": "Updated site"});
            assert_eq!(client.put(&edit).json(&settings).dispatch().await.status(), Status::Ok);
            let stored = db.get_devices().unwrap().pop().unwrap();
            assert_eq!(stored.sensor_settings[key].port, Some(443));
            assert_eq!(stored.sensor_settings[key].target.as_deref(), Some("https://updated.example.test"));
        }
        assert_eq!(
            sensors::tls_target_parts("https://example.test:8443/status"),
            Some(("example.test".to_owned(), Some(8443)))
        );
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
            (Method::Put, "/devices/0/groups"),
            (Method::Delete, "/devices/0"),
            (Method::Post, "/api/users"),
            (Method::Put, "/api/users/missing"),
            (Method::Post, "/api/users/missing/password"),
            (Method::Delete, "/api/users/missing"),
            (Method::Post, "/api/settings"),
            (Method::Get, "/api/settings/integrations"),
            (Method::Post, "/api/sensors/test"),
            (Method::Post, "/api/sensors/test-all"),
            (Method::Post, "/api/sensors/push/sample"),
            (Method::Post, "/api/sensors/packet/sample"),
            (Method::Post, "/api/email/config"),
            (Method::Put, "/api/email/config"),
            (Method::Post, "/api/email/config/toggle"),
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
            client
                .post("/api/users/admin/password")
                .json(&json!({"new_password":"blocked"}))
                .dispatch()
                .await
                .status(),
            Status::Forbidden
        );
        assert_eq!(
            client
                .put("/api/users/reader")
                .json(&json!({"email":"x@y.z","role":"Admin","permissions":{"manage_users":true}}))
                .dispatch()
                .await
                .status(),
            Status::Forbidden
        );
        assert_eq!(
            client.get("/api/report").dispatch().await.status(),
            Status::Ok
        );
    }

    #[rocket::async_test]
    async fn admin_can_reset_any_users_password_and_update_details_in_db() {
        let client = client().await;
        client
            .post("/api/login")
            .json(&json!({"username":"admin","password_hash":db::TEST_LOGIN}))
            .dispatch()
            .await;

        for (uname, role) in [("op1", "Operator"), ("admin2", "Admin")] {
            let create = client
                .post("/api/users")
                .json(&json!({
                    "username": uname,
                    "email": format!("{uname}@corp.local"),
                    "password": "InitPassword1!",
                    "role": role,
                    "permissions": {
                        "manage_devices": role == "Admin",
                        "view_logs": true,
                        "manage_settings": role == "Admin",
                        "manage_users": role == "Admin"
                    }
                }))
                .dispatch()
                .await;
            assert_eq!(create.status(), Status::Ok);
        }

        // Log op1 in via a second DB session so we can confirm password reset revokes active sessions
        let db = client.rocket().state::<Database>().unwrap();
        let op1 = db.authenticate_user("op1", "InitPassword1!").unwrap().unwrap();
        let op1_tok = db.start_session(&op1.id).unwrap();
        assert!(db.session_user(&op1_tok).unwrap().is_some());

        // Reset both non-admin op1 and peer admin2 without old password
        for (uname, next_pw) in [("op1", "ResetOp99!"), ("admin2", "ResetAdmin99!")] {
            let res = client
                .post(format!("/api/users/{uname}/password"))
                .json(&json!({ "new_password": next_pw }))
                .dispatch()
                .await;
            assert_eq!(res.status(), Status::Ok);
            let body: serde_json::Value = res.into_json().await.unwrap();
            assert_eq!(body["ok"], true);
            assert_eq!(body["self_reset"], false);
        }

        // Old password fails, new password works, and stale session for op1 is invalidated
        assert!(db.authenticate_user("op1", "InitPassword1!").unwrap().is_none());
        assert!(db.authenticate_user("op1", "ResetOp99!").unwrap().is_some());
        assert!(db.authenticate_user("admin2", "InitPassword1!").unwrap().is_none());
        assert!(db.authenticate_user("admin2", "ResetAdmin99!").unwrap().is_some());
        assert!(db.session_user(&op1_tok).unwrap().is_none());

        // Update user details in SQLite DB
        let upd = client
            .put("/api/users/op1")
            .json(&json!({
                "email": "op1.updated@corp.local",
                "role": "Admin",
                "permissions": {
                    "manage_devices": true,
                    "view_logs": true,
                    "manage_settings": true,
                    "manage_users": false
                }
            }))
            .dispatch()
            .await;
        assert_eq!(upd.status(), Status::Ok);
        let upd_body: serde_json::Value = upd.into_json().await.unwrap();
        assert_eq!(upd_body["email"], "op1.updated@corp.local");
        assert_eq!(upd_body["role"], "Admin");
        assert_eq!(upd_body["permissions"]["manage_devices"], true);

        // Guard against stripping manage_users from primary admin
        let strip_admin = client
            .put("/api/users/admin")
            .json(&json!({
                "email": "admin@corp.local",
                "role": "Operator",
                "permissions": {
                    "manage_devices": true,
                    "view_logs": true,
                    "manage_settings": true,
                    "manage_users": false
                }
            }))
            .dispatch()
            .await;
        assert_eq!(strip_admin.status(), Status::Conflict);

        // Missing user password reset returns 404, blank password returns 400
        assert_eq!(
            client
                .post("/api/users/nobody/password")
                .json(&json!({ "new_password": "ValidPassword1!" }))
                .dispatch()
                .await
                .status(),
            Status::NotFound
        );
        assert_eq!(
            client
                .post("/api/users/op1/password")
                .json(&json!({ "new_password": "   " }))
                .dispatch()
                .await
                .status(),
            Status::BadRequest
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
    async fn smtp_config_toggle_preserves_settings_and_alert_outbox_has_telemetry() {
        let client = client().await;
        client
            .post("/api/login")
            .json(&json!({"username":"admin","password_hash":db::TEST_LOGIN}))
            .dispatch()
            .await;

        // 1. Save initial SMTP config, then verify updating `to_email` overrides stale `recipients`
        let save1 = client
            .put("/api/email/config")
            .json(&json!({
                "enabled": true,
                "smtp_server": "smtp.relay.example",
                "smtp_port": "587",
                "smtp_username": "alerts@relay.example",
                "smtp_password": "app-secret-password",
                "from_email": "alerts@relay.example",
                "to_email": "first@relay.example"
            }))
            .dispatch()
            .await;
        assert_eq!(save1.status(), Status::Ok);

        let save2 = client
            .put("/api/email/config")
            .json(&json!({
                "enabled": true,
                "smtp_server": "smtp.relay.example",
                "smtp_port": "587",
                "smtp_username": "alerts@relay.example",
                "smtp_password": "",
                "from_email": "alerts@relay.example",
                "to_email": "second@relay.example, third@relay.example",
                "recipients": ["first@relay.example"]
            }))
            .dispatch()
            .await;
        assert_eq!(save2.status(), Status::Ok);

        // 2. Toggle SMTP off via dedicated toggle endpoint without losing saved credentials
        let toggle_off = client
            .post("/api/email/config/toggle")
            .json(&json!({ "enabled": false }))
            .dispatch()
            .await;
        assert_eq!(toggle_off.status(), Status::Ok);
        let toggle_off_json: serde_json::Value = toggle_off.into_json().await.unwrap();
        assert_eq!(toggle_off_json["enabled"], false);

        let fetched: serde_json::Value = client
            .get("/api/email/config")
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert_eq!(fetched["enabled"], false);
        assert_eq!(fetched["smtp_server"], "smtp.relay.example");
        assert_eq!(fetched["smtp_port"], "587");
        assert_eq!(fetched["from_email"], "alerts@relay.example");
        assert_eq!(fetched["to_email"], "second@relay.example, third@relay.example");
        assert_eq!(fetched["password_configured"], true);

        let db = client.rocket().state::<Database>().unwrap();
        let db_smtp = db.get_smtp_config().unwrap().expect("smtp_config saved in SQLite DB");
        assert_eq!(db_smtp.enabled, false);
        assert_eq!(db_smtp.smtp_server, "smtp.relay.example");
        assert_eq!(db_smtp.smtp_port, 587);
        assert_eq!(db_smtp.sender_email, "alerts@relay.example");
        assert_eq!(db_smtp.sender_password, "app-secret-password");
        assert_eq!(
            db_smtp.recipients,
            vec!["second@relay.example".to_string(), "third@relay.example".to_string()]
        );

        // Test email endpoint refuses cleanly when SMTP is turned off
        let test_blocked = client
            .post("/api/email/config/test")
            .json(&json!({ "test_email": "second@relay.example" }))
            .dispatch()
            .await;
        assert_eq!(test_blocked.status(), Status::BadRequest);
        let test_err: serde_json::Value = test_blocked.into_json().await.unwrap();
        assert!(test_err["error"].as_str().unwrap_or("").contains("turned off"));

        // Scheduled report email delivery marks disabled when SMTP is toggled off
        let email_svc = client.rocket().state::<EmailService>().unwrap();
        let mut rep = GeneratedReport {
            id: "rep-disabled-test".into(),
            schedule_id: Some("sched-disabled".into()),
            template_id: "tpl".into(),
            template_name: "Ops Report".into(),
            team: "Ops".into(),
            period_start: "2026-12-09".into(),
            period_end: "2026-12-09".into(),
            format: "html".into(),
            summary_json: json!({}),
            rendered_html: "<html></html>".into(),
            rendered_csv: String::new(),
            sla_met: true,
            recipients_notified: String::new(),
            email_status: "pending".into(),
            email_error: None,
            email_attempted_at: None,
            webhook_status: "disabled".into(),
            webhook_error: None,
            webhook_attempted_at: None,
            delivery_attempts: 0,
            delivery_state: "pending".into(),
            generated_at: chrono::Utc::now().to_rfc3339(),
        };
        let sched = models::ReportSchedule {
            deliver_email: true,
            recipients: "second@relay.example".into(),
            ..Default::default()
        };
        reports_engine::deliver_generated_report_with_outcome(db, &mut rep, &sched, email_svc, None, false).await;
        assert_eq!(rep.email_status, "disabled");

        // 3. Probe Down transition records live telemetry in outbox and dispatch skips gracefully while SMTP is disabled
        assert_eq!(
            client
                .post("/devices")
                .json(&json!({"name":"Edge-Core","ip":"10.10.1.5","category":"Network","sensors":["Ping","Http"]}))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        let dev = db.get_devices().unwrap().into_iter().find(|d| d.name == "Edge-Core").unwrap();
        let did = dev.id.clone().unwrap();
        let devices_arc = client.rocket().state::<SharedDevices>().unwrap();
        let ack = apply_probe_results_pipeline_detailed(
            (0..2).map(|check| ProbeDeviceResult {
                result_id: Some(format!("res-alert-telemetry-{check}")),
                device_id: did.clone(),
                device_name: "Edge-Core".into(),
                device_ip: "10.10.1.5".into(),
                ping_status: Some("Down (Timeout)".into()),
                http_status: Some("503 Service Unavailable".into()),
                bandwidth_usage: Some(42.5),
                health_status: "Down".into(),
                checked_at_utc: chrono::Utc::now().to_rfc3339(),
                ..Default::default()
            }).collect(),
            "local",
            db,
            devices_arc,
            email_svc,
            5,
            None,
            None,
        )
        .await;
        assert_eq!(ack.applied, 2);
        let (outbox_payload_str, outbox_status) = db.latest_outbox_for_device(&did).unwrap();
        let ob_json: serde_json::Value = serde_json::from_str(&outbox_payload_str).unwrap();
        assert_eq!(outbox_status, "skipped");
        assert_eq!(ob_json["category"], "Network");
        assert_eq!(ob_json["ping_status"], "Down (Timeout)");
        assert_eq!(ob_json["http_status"], "503 Service Unavailable");
        assert_eq!(ob_json["bandwidth"], "42.50 Mbps");

        // Toggle back on preserves all settings
        let toggle_on = client
            .post("/api/email/config/toggle")
            .json(&json!({ "enabled": true }))
            .dispatch()
            .await;
        assert_eq!(toggle_on.status(), Status::Ok);
        let fetched_on: serde_json::Value = client
            .get("/api/email/config")
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert_eq!(fetched_on["enabled"], true);
        assert_eq!(fetched_on["smtp_server"], "smtp.relay.example");
        assert_eq!(fetched_on["password_configured"], true);

        // 4. Appearance settings (nav_layout + accent_color + bg_style) persist, default to midnight, and reject invalid values
        let got_def: serde_json::Value = client
            .get("/api/settings")
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert_eq!(got_def["bg_style"], "midnight");

        let bad_nav = client
            .post("/api/settings")
            .json(&json!({ "nav_layout": "InvalidLayout", "accent_color": "cobalt" }))
            .dispatch()
            .await;
        assert_eq!(bad_nav.status(), Status::BadRequest);
        let bad_acc = client
            .post("/api/settings")
            .json(&json!({ "nav_layout": "Topbar", "accent_color": "neon-bogus" }))
            .dispatch()
            .await;
        assert_eq!(bad_acc.status(), Status::BadRequest);
        let bad_bg = client
            .post("/api/settings")
            .json(&json!({ "bg_style": "ultraviolet" }))
            .dispatch()
            .await;
        assert_eq!(bad_bg.status(), Status::BadRequest);
        let bad_theme = client
            .post("/api/settings")
            .json(&json!({ "theme": "neon" }))
            .dispatch()
            .await;
        assert_eq!(bad_theme.status(), Status::BadRequest);

        let save_app = client
            .post("/api/settings")
            .json(&json!({
                "theme": "dark",
                "graph_style": "Line",
                "density": "Compact",
                "refresh_rate": 10000,
                "time_format": "12h",
                "nav_layout": "Topbar",
                "accent_color": "indigo",
                "bg_style": "obsidian",
                "site_name": "NOC Core"
            }))
            .dispatch()
            .await;
        assert_eq!(save_app.status(), Status::Ok);
        let got_app: serde_json::Value = client
            .get("/api/settings")
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert_eq!(got_app["theme"], "dark");
        assert_eq!(got_app["nav_layout"], "Topbar");
        assert_eq!(got_app["accent_color"], "indigo");
        assert_eq!(got_app["bg_style"], "obsidian");
        assert_eq!(got_app["graph_style"], "Line");
        assert_eq!(got_app["site_name"], "NOC Core");

        let save_mono = client
            .post("/api/settings")
            .json(&json!({ "accent_color": "mono", "bg_style": "steel" }))
            .dispatch()
            .await;
        assert_eq!(save_mono.status(), Status::Ok);
        let got_mono: serde_json::Value = client
            .get("/api/settings")
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert_eq!(got_mono["accent_color"], "mono");
        assert_eq!(got_mono["bg_style"], "steel");

        // 5. Scanning an individual device via POST /devices/<id>/probe persists health_status & sensor_readings immediately
        let add_dev = client
            .post("/devices")
            .json(&json!({
                "name": "probe-now-host",
                "ip": "127.0.0.1",
                "category": "Core",
                "sensors": ["Ping"],
                "prtg_sensors": []
            }))
            .dispatch()
            .await;
        assert_eq!(add_dev.status(), Status::Ok);
        let devs_before: Vec<serde_json::Value> = client.get("/devices").dispatch().await.into_json().await.unwrap();
        let dev_id = devs_before
            .iter()
            .find(|d| d["name"] == "probe-now-host")
            .and_then(|d| d["id"].as_str())
            .expect("created device id")
            .to_string();
        assert!(devs_before.iter().find(|d| d["name"] == "probe-now-host").unwrap()["health_status"].is_null());

        let probe_res = client
            .post(format!("/devices/{dev_id}/probe"))
            .dispatch()
            .await;
        assert_eq!(probe_res.status(), Status::Ok);
        let probe_body: serde_json::Value = probe_res.into_json().await.unwrap();
        assert!(probe_body["health_status"].as_str().is_some());

        let devs_after: Vec<serde_json::Value> = client.get("/devices").dispatch().await.into_json().await.unwrap();
        let updated = devs_after.iter().find(|d| d["name"] == "probe-now-host").unwrap();
        assert!(
            matches!(updated["health_status"].as_str(), Some("Up") | Some("Warning") | Some("Down")),
            "POST /devices/<id>/probe must update device health_status immediately, got: {:?}",
            updated["health_status"]
        );
        assert!(updated["sensor_readings"]["core:Ping"].as_str().is_some());

        // 6. Updating multi-group membership preserves live health_status & sensor_readings and updates SQLite DB
        let grp_res = client
            .put(format!("/devices/{dev_id}/groups"))
            .json(&json!({
                "category": "Edge",
                "groups": ["Edge", "Core"]
            }))
            .dispatch()
            .await;
        assert_eq!(grp_res.status(), Status::Ok);
        let grp_body: serde_json::Value = grp_res.into_json().await.unwrap();
        assert_eq!(grp_body["category"], "Edge");
        assert_eq!(grp_body["groups"], json!(["Edge", "Core"]));
        assert_eq!(grp_body["health_status"], updated["health_status"]);
        assert_eq!(
            grp_body["sensor_readings"]["core:Ping"],
            updated["sensor_readings"]["core:Ping"]
        );
        let db = client.rocket().state::<Database>().unwrap();
        let db_dev = db.get_devices().unwrap().into_iter().find(|d| d.id.as_deref() == Some(&dev_id)).unwrap();
        assert_eq!(db_dev.category, "Edge");
        assert_eq!(db_dev.groups, vec!["Edge".to_string(), "Core".to_string()]);
        assert_eq!(db_dev.health_status, updated["health_status"].as_str().map(|s| s.to_string()));

        // 7. /detect_subnet exposes local_host and /system_info exposes thermal telemetry structure
        let sub_res: serde_json::Value = client.get("/detect_subnet").dispatch().await.into_json().await.unwrap();
        assert!(sub_res["subnet"].as_str().is_some());
        assert_eq!(sub_res["local_host"]["is_local_host"], true);
        let sys_res: serde_json::Value = client.get("/system_info").dispatch().await.into_json().await.unwrap();
        assert!(sys_res.get("thermal_status").is_some());
        assert!(sys_res.get("thermal_sensors").is_some());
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

#[cfg(test)]
mod remediation_tests {
    use super::*;
    use rocket::http::Status;
    use rocket::local::asynchronous::Client;

    async fn test_client() -> Client {
        let _ = std::fs::remove_dir_all("telemetry");
        let _ = std::fs::remove_dir_all("backups");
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
    async fn report_permissions_enforce_view_logs_and_redact_delivery_metadata() {
        let client = test_client().await;
        assert_eq!(
            client.get("/api/report-templates").dispatch().await.status(),
            Status::Unauthorized
        );
        assert_eq!(
            client.get("/api/generated-reports").dispatch().await.status(),
            Status::Unauthorized
        );

        // Sign in as admin to create Viewer (view_logs only) and Restricted (no view_logs, no manage_settings)
        assert_eq!(
            client
                .post("/api/login")
                .json(&json!({"username":"admin","password_hash":db::TEST_LOGIN}))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );

        let tpls: Vec<serde_json::Value> = client
            .get("/api/report-templates")
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        let netops_id = tpls
            .iter()
            .find(|t| t["team"] == "NetOps")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        let sched_res: serde_json::Value = client
            .post("/api/report-schedules")
            .json(&json!({
                "name": "Secret Recipient Schedule",
                "template_id": netops_id,
                "frequency": "daily",
                "timezone": "UTC",
                "period_days": 1,
                "recipients": "vip-sec@private.example",
                "deliver_email": true,
                "deliver_webhook": false,
                "enabled": true
            }))
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        let sched_id = sched_res["id"].as_str().unwrap().to_string();

        // Trigger a run while admin so an archive report with failed SMTP error & recipient exists
        let run_res: serde_json::Value = client
            .post(format!("/api/report-schedules/{sched_id}/run"))
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        let rep_id = run_res["id"].as_str().unwrap().to_string();
        assert_eq!(run_res["email_status"], "failed");

        // Admin sees unredacted recipients & detailed errors
        let admin_scheds: Vec<serde_json::Value> = client
            .get("/api/report-schedules")
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert_eq!(admin_scheds[0]["recipients"], "vip-sec@private.example");

        // Create Viewer user (view_logs=true, manage_settings=false) & Restricted user (no permissions)
        assert_eq!(
            client
                .post("/api/users")
                .json(&json!({
                    "username": "viewer",
                    "email": "viewer@example.invalid",
                    "password_hash": "pw1",
                    "role": "Viewer",
                    "permissions": { "manage_users": false, "manage_settings": false, "view_logs": true, "manage_devices": false }
                }))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        assert_eq!(
            client
                .post("/api/users")
                .json(&json!({
                    "username": "restricted",
                    "email": "restricted@example.invalid",
                    "password_hash": "pw2",
                    "role": "Restricted",
                    "permissions": { "manage_users": false, "manage_settings": false, "view_logs": false, "manage_devices": false }
                }))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );

        // Login as Restricted: denied on ALL report endpoints (read, generate, download, mutate)
        client.post("/api/logout").dispatch().await;
        client
            .post("/api/login")
            .json(&json!({"username":"restricted","password_hash":"pw2"}))
            .dispatch()
            .await;
        for path in [
            "/api/report",
            "/api/report-templates",
            "/api/report-schedules",
            "/api/generated-reports",
            &format!("/api/generated-reports/{rep_id}"),
            &format!("/api/generated-reports/{rep_id}/download"),
        ] {
            assert_eq!(client.get(path).dispatch().await.status(), Status::Forbidden, "{path}");
        }
        assert_eq!(
            client
                .post(format!("/api/report-templates/{netops_id}/generate"))
                .json(&json!({"start_date":"2026-12-07","end_date":"2026-12-07"}))
                .dispatch()
                .await
                .status(),
            Status::Forbidden
        );

        // Login as Viewer: allowed to list, preview, download, and generate custom reports;
        // recipients and SMTP error details are redacted; admin mutations return 403.
        client.post("/api/logout").dispatch().await;
        client
            .post("/api/login")
            .json(&json!({"username":"viewer","password_hash":"pw1"}))
            .dispatch()
            .await;
        assert_eq!(client.get("/api/report-templates").dispatch().await.status(), Status::Ok);
        let viewer_scheds: Vec<serde_json::Value> = client
            .get("/api/report-schedules")
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert_ne!(viewer_scheds[0]["recipients"], "vip-sec@private.example");
        assert_eq!(viewer_scheds[0]["recipients"], "Restricted");

        let viewer_rep: serde_json::Value = client
            .get(format!("/api/generated-reports/{rep_id}"))
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert!(!viewer_rep["email_error"].as_str().unwrap().contains("SMTP"));
        assert_eq!(
            client
                .get(format!("/api/generated-reports/{rep_id}/download?format=csv"))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        assert_eq!(
            client
                .post(format!("/api/report-templates/{netops_id}/generate"))
                .json(&json!({"start_date":"2026-12-07","end_date":"2026-12-07"}))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );

        // Viewer denied administrative mutations & manual/retry delivery
        assert_eq!(
            client
                .post("/api/report-templates")
                .json(&json!({"name":"Hack","team":"X"}))
                .dispatch()
                .await
                .status(),
            Status::Forbidden
        );
        assert_eq!(
            client
                .post(&format!("/api/report-schedules/{sched_id}/run"))
                .dispatch()
                .await
                .status(),
            Status::Forbidden
        );
        assert_eq!(
            client
                .post(&format!("/api/generated-reports/{rep_id}/retry-delivery"))
                .dispatch()
                .await
                .status(),
            Status::Forbidden
        );
        assert_eq!(
            client
                .delete(&format!("/api/generated-reports/{rep_id}"))
                .dispatch()
                .await
                .status(),
            Status::Forbidden
        );
    }

    #[rocket::async_test]
    async fn remote_probe_ownership_dedup_ordering_dependency_and_alerts() {
        let client = test_client().await;
        assert_eq!(
            client
                .post("/api/login")
                .json(&json!({"username":"admin","password_hash":db::TEST_LOGIN}))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );

        // Register two probes covering overlapping "Network" group
        let p1_res: serde_json::Value = client
            .post("/api/probes")
            .json(&json!({"name":"Probe-1","location":"DC-1","assigned_groups":["Network"]}))
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        let p1_id = p1_res["probe"]["id"].as_str().unwrap().to_string();
        let p1_tok = p1_res["deploy_token"].as_str().unwrap().to_string();

        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        let p2_res: serde_json::Value = client
            .post("/api/probes")
            .json(&json!({"name":"Probe-2","location":"DC-2","assigned_groups":["Network"]}))
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        let p2_id = p2_res["probe"]["id"].as_str().unwrap().to_string();
        let p2_tok = p2_res["deploy_token"].as_str().unwrap().to_string();

        // Create parent router (local), group-assigned Net device, explicit local device, explicit p2 device
        for (name, ip, cat, probe_id, parent) in [
            ("Core-GW", "10.0.0.1", "Core", Some("local"), None),
            ("Net-Auto", "10.0.1.1", "Network", None, None),
            ("Net-Local", "10.0.1.2", "Network", Some("local"), None),
            ("Net-P2", "10.0.1.3", "Network", Some(p2_id.as_str()), None),
            ("Net-Child", "10.0.1.4", "Network", None, Some("Core-GW")),
        ] {
            let mut body = json!({
                "name": name,
                "ip": ip,
                "category": cat,
                "sensors": ["Ping"]
            });
            if let Some(pid) = probe_id {
                body["probe_id"] = json!(pid);
            }
            if let Some(par) = parent {
                body["parent_device"] = json!(par);
            }
            assert_eq!(client.post("/devices").json(&body).dispatch().await.status(), Status::Ok);
        }

        let devs: Vec<ModelDevice> = client.get("/devices").dispatch().await.into_json().await.unwrap();
        let id_of = |n: &str| devs.iter().find(|d| d.name == n).unwrap().id.clone().unwrap();
        let gw_id = id_of("Core-GW");
        let net_auto_id = id_of("Net-Auto");
        let net_local_id = id_of("Net-Local");
        let net_p2_id = id_of("Net-P2");
        let child_id = id_of("Net-Child");

        // Warm both probes online via /config pull and check single-owner partitioning
        let cfg1: ProbeConfigSync = client
            .get(format!("/api/probes/{p1_id}/config"))
            .header(rocket::http::Header::new("X-Probe-Token", p1_tok.clone()))
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        let cfg2: ProbeConfigSync = client
            .get(format!("/api/probes/{p2_id}/config"))
            .header(rocket::http::Header::new("X-Probe-Token", p2_tok.clone()))
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();

        assert!(cfg1.devices.iter().any(|d| d.id == net_auto_id));
        assert!(cfg1.devices.iter().any(|d| d.id == child_id));
        assert!(!cfg1.devices.iter().any(|d| d.id == net_local_id));
        assert!(!cfg1.devices.iter().any(|d| d.id == net_p2_id));
        assert!(!cfg2.devices.iter().any(|d| d.id == net_auto_id));
        assert!(cfg2.devices.iter().any(|d| d.id == net_p2_id));

        // Central scheduler must only collect explicit local (Core-GW + Net-Local), not probe-owned devices
        {
            let db = client.rocket().state::<Database>().unwrap();
            let probes_now = db.get_remote_probes().unwrap();
            let local_owned: Vec<_> = devs
                .iter()
                .filter(|d| probe_agent::resolve_device_owner(d, &probes_now) == "local")
                .map(|d| d.name.as_str())
                .collect();
            assert!(local_owned.contains(&"Core-GW"));
            assert!(local_owned.contains(&"Net-Local"));
            assert!(!local_owned.contains(&"Net-Auto"));
            assert!(!local_owned.contains(&"Net-P2"));

            // If p2 goes offline, Net-P2 falls back cleanly to "local"; coming back online restores p2
            db.mark_stale_probes_offline("2999-01-01T00:00:00Z").unwrap();
            let offline_probes = db.get_remote_probes().unwrap();
            let d_p2 = devs.iter().find(|d| d.id == Some(net_p2_id.clone())).unwrap();
            assert_eq!(probe_agent::resolve_device_owner(d_p2, &offline_probes), "local");
            db.touch_remote_probe(&p1_id, 2, 0, None).unwrap();
            db.touch_remote_probe(&p2_id, 2, 0, None).unwrap();
            let recovered_probes = db.get_remote_probes().unwrap();
            assert_eq!(probe_agent::resolve_device_owner(d_p2, &recovered_probes), p2_id);
        }

        // Non-owner probe-2 posting result for probe-1's Net-Auto must be ignored
        let rej: serde_json::Value = client
            .post(format!("/api/probes/{p2_id}/results"))
            .header(rocket::http::Header::new("X-Probe-Token", p2_tok.clone()))
            .json(&json!({
                "probe_id": p2_id,
                "results": [{
                    "result_id": "res-unauth",
                    "device_id": net_auto_id,
                    "device_name": "Net-Auto",
                    "device_ip": "10.0.1.1",
                    "health_status": "Down",
                    "checked_at_utc": "2026-12-09T10:00:00Z"
                }]
            }))
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert_eq!(rej["ingested"], 0);

        // Repeated Down -> 1 ticket & 1 Down notification; Duplicate retry -> 0; Up -> 1 recovery;
        // Out-of-order delayed Down -> does NOT roll back Up or open extra ticket
        async fn post_probe_res(
            cli: &Client,
            pid: &str,
            tok: &str,
            result_id: &str,
            dev_id: &str,
            name: &str,
            ip: &str,
            health: &str,
            ts: &str,
        ) -> serde_json::Value {
            cli.post(format!("/api/probes/{pid}/results"))
                .header(rocket::http::Header::new("X-Probe-Token", tok.to_string()))
                .json(&json!({
                    "probe_id": pid,
                    "results": [{
                        "result_id": result_id,
                        "device_id": dev_id,
                        "device_name": name,
                        "device_ip": ip,
                        "health_status": health,
                        "checked_at_utc": ts
                    }]
                }))
                .dispatch()
                .await
                .into_json::<serde_json::Value>()
                .await
                .unwrap()
        }

        assert_eq!(post_probe_res(&client, &p1_id, &p1_tok, "r1", &net_auto_id, "Net-Auto", "10.0.1.1", "Down", "2026-12-09T10:00:00Z").await["ingested"], 1);
        assert_eq!(post_probe_res(&client, &p1_id, &p1_tok, "r1", &net_auto_id, "Net-Auto", "10.0.1.1", "Down", "2026-12-09T10:00:00Z").await["ingested"], 0);
        assert_eq!(post_probe_res(&client, &p1_id, &p1_tok, "r2", &net_auto_id, "Net-Auto", "10.0.1.1", "Down", "2026-12-09T10:01:00Z").await["ingested"], 1);

        {
            let db = client.rocket().state::<Database>().unwrap();
            assert_eq!(db.get_tickets().unwrap().len(), 1);
            assert_eq!(db.get_notifications(20).unwrap().len(), 1);
        }

        // Up recovery -> 1 recovery notification
        assert_eq!(post_probe_res(&client, &p1_id, &p1_tok, "r3", &net_auto_id, "Net-Auto", "10.0.1.1", "Up", "2026-12-09T10:02:00Z").await["ingested"], 1);
        assert_eq!(post_probe_res(&client, &p1_id, &p1_tok, "r3-confirm", &net_auto_id, "Net-Auto", "10.0.1.1", "Up", "2026-12-09T10:02:10Z").await["ingested"], 1);
        // Delayed out-of-order Down at 10:01:30 arriving after 10:02:00 Up -> ignored!
        assert_eq!(post_probe_res(&client, &p1_id, &p1_tok, "r-ooo", &net_auto_id, "Net-Auto", "10.0.1.1", "Down", "2026-12-09T10:01:30Z").await["ingested"], 0);

        {
            let db = client.rocket().state::<Database>().unwrap();
            assert_eq!(db.get_tickets().unwrap().len(), 1);
            assert_eq!(db.get_notifications(20).unwrap().len(), 2); // 1 down + 1 recovered
            assert_eq!(db.get_device_alert_state(&net_auto_id).unwrap().unwrap().last_health, "Up");
        }

        // Cross-probe parent dependency: Core-GW goes Down via local scheduler pipeline, then Probe-1 reports Net-Child Down
        {
            let db = client.rocket().state::<Database>().unwrap();
            let devs_arc = client.rocket().state::<SharedDevices>().unwrap();
            let email = client.rocket().state::<EmailService>().unwrap();
            apply_probe_results_pipeline(
                (0..2).map(|check| ProbeDeviceResult {
                    result_id: Some(format!("gw-down-{check}")),
                    device_id: gw_id.clone(),
                    device_name: "Core-GW".into(),
                    device_ip: "10.0.0.1".into(),
                    health_status: "Down".into(),
                    checked_at_utc: format!("2026-12-09T10:05:0{check}Z"),
                    ..Default::default()
                }).collect(),
                "local",
                db,
                devs_arc,
                email,
                5,
                None,
                None,
            )
            .await;
        }
        assert_eq!(post_probe_res(&client, &p1_id, &p1_tok, "r-child", &child_id, "Net-Child", "10.0.1.4", "Down", "2026-12-09T10:05:10Z").await["ingested"], 1);
        {
            let db = client.rocket().state::<Database>().unwrap();
            let child_st = db.get_device_alert_state(&child_id).unwrap().unwrap();
            assert_eq!(child_st.last_health, "Paused (Dependency)");
            assert!(!child_st.alerted_down);
            // Still only 1 ticket for Net-Auto + 1 ticket for Core-GW (none for Net-Child!)
            assert_eq!(db.get_tickets().unwrap().len(), 2);
        }

        // Maintenance suppression evaluated at checked_at_utc across probe boundary
        {
            let db = client.rocket().state::<Database>().unwrap();
            db.add_maintenance_window("Probe Maint", "2026-12-09T11:00:00Z", "2026-12-09T12:00:00Z")
                .unwrap();
        }
        let r_p2: serde_json::Value = client
            .post(format!("/api/probes/{p2_id}/results"))
            .header(rocket::http::Header::new("X-Probe-Token", p2_tok))
            .json(&json!({
                "probe_id": p2_id,
                "results": [{
                    "result_id": "p2-maint",
                    "device_id": net_p2_id,
                    "device_name": "Net-P2",
                    "device_ip": "10.0.1.3",
                    "health_status": "Down",
                    "checked_at_utc": "2026-12-09T11:30:00Z"
                }]
            }))
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert_eq!(r_p2["ingested"], 1);
        {
            let db = client.rocket().state::<Database>().unwrap();
            assert!(!db.get_device_alert_state(&net_p2_id).unwrap().unwrap().alerted_down);
            assert_eq!(db.get_tickets().unwrap().len(), 2); // no ticket during maintenance window!
        }
    }

    #[rocket::async_test]
    async fn ha_cluster_replicates_over_http_enforces_fencing_and_steps_down_stale_leader() {
        let dir = std::env::temp_dir().join(format!("rp-ha-e2e-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_a = Database::new(dir.join("node-a.db").to_str().unwrap()).unwrap();
        let db_b = Database::new(dir.join("node-b.db").to_str().unwrap()).unwrap();

        let bind_free = || {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let port_a = bind_free();
        let port_b = bind_free();
        let url_a = format!("http://127.0.0.1:{port_a}");
        let url_b = format!("http://127.0.0.1:{port_b}");

        let sec_hash = cluster::hash_secret("cluster-secret-42");
        let cfg_a = models::ClusterSettings {
            enabled: true,
            cluster_id: "prod-ha".into(),
            node_id: "node-a".into(),
            node_name: "Primary-A".into(),
            role_mode: "auto".into(),
            priority: 10,
            advertise_url: url_a.clone(),
            peers: vec![url_b.clone(), "http://127.0.0.1:1".into()], // 3-member cluster (witness offline) -> 2/3 online suffices!
            shared_secret: Some(sec_hash.clone()),
            secret_configured: true,
            heartbeat_interval_secs: 1,
            failover_timeout_secs: 6,
        };
        let cfg_b = models::ClusterSettings {
            enabled: true,
            cluster_id: "prod-ha".into(),
            node_id: "node-b".into(),
            node_name: "Standby-B".into(),
            role_mode: "auto".into(),
            priority: 20,
            advertise_url: url_b.clone(),
            peers: vec![url_a.clone(), "http://127.0.0.1:1".into()],
            shared_secret: Some(sec_hash),
            secret_configured: true,
            heartbeat_interval_secs: 1,
            failover_timeout_secs: 6,
        };
        db_a.save_cluster_settings(&cfg_a).unwrap();
        db_a.set_cluster_kv("cluster_term", "2").unwrap();
        db_a.set_cluster_kv("cluster_leader_id", "node-a").unwrap();
        db_b.save_cluster_settings(&cfg_b).unwrap();
        db_b.set_cluster_kv("cluster_term", "2").unwrap();
        db_b.set_cluster_kv("cluster_leader_id", "node-a").unwrap();

        // Populate Leader A with device + SNMPv3 credential, alert rule, report schedule, maintenance
        let dev = ModelDevice {
            id: Some("ha-dev-1".into()),
            name: "Core-Switch-HA".into(),
            ip: "10.50.0.1".into(),
            category: "Network".into(),
            sensors: vec![SensorType::Ping, SensorType::Snmp],
            snmp_auth_password: Some("ha-v3-secret".into()),
            health_status: Some("Up".into()),
            ..Default::default()
        };
        db_a.save_device(&dev).unwrap();
        db_a.save_alert_rule(&AlertRule {
            name: "HA Rule".into(),
            enabled: true,
            device_id: Some("ha-dev-1".into()),
            metric: "latency_ms".into(),
            operator: "gt".into(),
            threshold_value: 25.0,
            severity: "warning".into(),
            ..Default::default()
        })
        .unwrap();
        let netops_id = db_a
            .get_report_templates()
            .unwrap()
            .into_iter()
            .find(|t| t.team == "NetOps")
            .unwrap()
            .id;
        db_a.save_report_schedule(&ReportSchedule {
            id: "sched-ha-1".into(),
            name: "HA Report".into(),
            template_id: netops_id,
            team: "NetOps".into(),
            frequency: "daily".into(),
            timezone: "UTC".into(),
            period_days: 1,
            enabled: true,
            ..Default::default()
        })
        .unwrap();
        db_a.add_maintenance_window("HA Window", "2026-12-10T00:00:00Z", "2026-12-10T01:00:00Z")
            .unwrap();

        let devs_a = Arc::new(Mutex::new(db_a.get_devices().unwrap()));
        let devs_b = Arc::new(Mutex::new(db_b.get_devices().unwrap()));

        let rocket_a = build_rocket(
            devs_a.clone(),
            db_a.clone(),
            EmailService::new(),
            sensor_lab::SensorRuntimeStores::new(),
        );
        let fig_a = rocket_a.figment().clone().merge(("port", port_a)).merge(("address", "127.0.0.1"));
        let ignite_a = rocket_a.configure(fig_a).ignite().await.unwrap();
        let shutdown_a = ignite_a.shutdown();
        tokio::spawn(ignite_a.launch());

        let rocket_b = build_rocket(
            devs_b.clone(),
            db_b.clone(),
            EmailService::new(),
            sensor_lab::SensorRuntimeStores::new(),
        );
        let fig_b = rocket_b.figment().clone().merge(("port", port_b)).merge(("address", "127.0.0.1"));
        let ignite_b = rocket_b.configure(fig_b).ignite().await.unwrap();
        let shutdown_b = ignite_b.shutdown();
        tokio::spawn(ignite_b.launch());
        tokio::time::sleep(Duration::from_millis(120)).await;

        // 1. Unauthenticated / wrong-secret requests to /api/cluster/sync must fail 401
        let http = reqwest::Client::new();
        assert_eq!(
            http.get(format!("{url_a}/api/cluster/sync")).send().await.unwrap().status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            http.get(format!("{url_a}/api/cluster/sync"))
                .header("X-Cluster-Secret", "wrong")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );

        // 2. Authenticate node-a and node-b exchange via sync_with_peers -> Standby B receives full config
        let _ = cluster::sync_with_peers(&db_a, &devs_a.lock().await.clone(), Some("cluster-secret-42")).await;
        let changed = cluster::sync_with_peers(&db_b, &devs_b.lock().await.clone(), Some("cluster-secret-42")).await;
        assert!(changed);
        if let Ok(fresh) = db_b.get_devices() {
            *devs_b.lock().await = fresh;
        }

        // Standby B now holds Device + SNMPv3 cred, AlertRule, ReportSchedule, MaintenanceWindow, AND retains Standby-B identity
        assert_eq!(db_b.get_cluster_settings().unwrap().node_id, "node-b");
        let b_devs = devs_b.lock().await;
        let ha_dev = b_devs
            .iter()
            .find(|d| d.id.as_deref() == Some("ha-dev-1"))
            .expect("Standby B replicated ha-dev-1");
        assert_eq!(ha_dev.snmp_auth_password.as_deref(), Some("ha-v3-secret"));
        let synced_count = b_devs.len();
        drop(b_devs);
        assert_eq!(db_b.get_alert_rules().unwrap().len(), 1);
        assert!(db_b.get_report_schedules().unwrap().iter().any(|s| s.id == "sched-ha-1"));
        assert_eq!(db_b.get_maintenance_windows().unwrap().len(), 1);

        // 3. Promote Standby B at higher term=3 and update config on Standby B -> returning Node A must step down and sync up
        cluster::trigger_manual_failover(&db_b, Some("node-b"), &devs_b.lock().await.clone(), "ha-ops").unwrap();
        db_b.save_device(&ModelDevice {
            id: Some("ha-dev-2".into()),
            name: "New-Leader-Device".into(),
            ip: "10.50.0.2".into(),
            category: "Core".into(),
            sensors: vec![SensorType::Ping],
            ..Default::default()
        })
        .unwrap();
        *devs_b.lock().await = db_b.get_devices().unwrap();
        let expected_after_new = synced_count + 1;

        // Partitioned old Leader A reconnects & heartbeats with its stale term=2 state
        let a_synced = cluster::sync_with_peers(&db_a, &devs_a.lock().await.clone(), Some("cluster-secret-42")).await;
        assert!(a_synced);
        let st_a = cluster::evaluate_cluster_state(&db_a, &db_a.get_devices().unwrap(), chrono::Utc::now());
        assert_eq!(st_a.active_leader_id, "node-b");
        assert_eq!(st_a.term, 3);
        assert!(!st_a.is_active_leader); // Stepped down cleanly!
        assert_eq!(db_a.get_devices().unwrap().len(), expected_after_new); // Adopted newer config from Node B without overwriting it!
        assert_eq!(db_b.get_devices().unwrap().len(), expected_after_new);

        shutdown_a.notify();
        shutdown_b.notify();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[rocket::async_test]
    async fn traffic_volume_accounting_handles_byte_deltas_intervals_delays_dedup_and_resets() {
        let client = test_client().await;
        client
            .post("/api/login")
            .json(&json!({"username":"admin","password_hash":db::TEST_LOGIN}))
            .dispatch()
            .await;

        assert_eq!(
            client
                .post("/devices")
                .json(&json!({
                    "name": "Traffic-Test-GW",
                    "ip": "10.60.0.1",
                    "category": "Network",
                    "sensors": ["Ping", "Bandwidth"]
                }))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        let devs: Vec<ModelDevice> = client.get("/devices").dispatch().await.into_json().await.unwrap();
        let dev = devs.into_iter().find(|d| d.name == "Traffic-Test-GW").unwrap();
        let dev_id = dev.id.clone().unwrap();

        let db = client.rocket().state::<Database>().unwrap();
        let devs_arc = client.rocket().state::<SharedDevices>().unwrap();
        let email = client.rocket().state::<EmailService>().unwrap();

        // Save volume alert threshold (> 5 MiB in 60 min)
        db.save_alert_rule(&AlertRule {
            name: "Volume Cap 5MiB".into(),
            enabled: true,
            device_id: Some(dev_id.clone()),
            metric: "transferred_volume_mb".into(),
            operator: "gt".into(),
            threshold_value: 5.0,
            window_minutes: 60,
            severity: "warning".into(),
            ..Default::default()
        })
        .unwrap();

        // 1. Poll 1: establishes SNMP raw counter baseline 1,000,000 bytes (no prior delta -> 0 bytes transferred)
        //    Poll 2 (60s later): counter reaches 4,000,000 bytes -> exact 3,000,000 bytes measured!
        //    Poll 3 (120s later): counter wraps/resets down to 200,000 bytes -> safe reset, 0 bytes (NOT u64 wrap inflation!)
        //    Duplicate retry of Poll 2 -> ignored, does NOT double 3,000,000 bytes!
        for (rid, octets, ts) in [
            ("t-1", 1_000_000_u64, "2026-12-08T10:00:00Z"),
            ("t-2", 4_000_000_u64, "2026-12-08T10:01:00Z"),
            ("t-2", 4_000_000_u64, "2026-12-08T10:01:00Z"), // duplicate!
            ("t-3", 200_000_u64, "2026-12-08T10:03:00Z"),   // counter reset!
        ] {
            apply_probe_results_pipeline(
                vec![ProbeDeviceResult {
                    result_id: Some(rid.into()),
                    device_id: dev_id.clone(),
                    device_name: "Traffic-Test-GW".into(),
                    device_ip: "10.60.0.1".into(),
                    health_status: "Up".into(),
                    checked_at_utc: ts.into(),
                    traffic_samples: vec![models::TrafficSampleReport {
                        sensor_key: "core:Bandwidth".into(),
                        rate_mbps: Some(0.4),
                        raw_counter_bytes: Some(octets),
                        window_end_utc: Some(ts.into()),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                "local",
                db,
                devs_arc,
                email,
                0,
                None,
                None,
            )
            .await;
        }

        // Verify Dec 08 measured bytes == 3,000,000 bytes (2.86 MiB), estimated == 0
        let dec08 = db
            .get_traffic_volume_summary_bounded(
                "2026-12-08T00:00:00Z",
                "2026-12-09T00:00:00Z",
                Some(&HashSet::from([dev_id.clone()])),
                None,
                true,
            )
            .unwrap();
        assert_eq!(dec08[0]["measured_bytes"], 3_000_000);
        assert_eq!(dec08[0]["estimated_bytes"], 0);
        assert_eq!(dec08[0]["accounting_mode"], "measured_counter");

        // 2. Variable sample intervals + invalid interval (no sample_interval_secs on remote rate-only result):
        //    - Rate 8.0 Mbps over explicit 30s interval => 8 * 125_000 * 30 = 30,000,000 estimated bytes
        //    - Rate 8.0 Mbps with invalid/missing interval => 0 bytes (NOT invented 5s!)
        //    - Delayed delivery carrying Dec 07 observation time => lands on Dec 07, NOT Dec 08!
        apply_probe_results_pipeline(
            vec![
                ProbeDeviceResult {
                    result_id: Some("t-rate-30s".into()),
                    device_id: dev_id.clone(),
                    device_name: "Traffic-Test-GW".into(),
                    device_ip: "10.60.0.1".into(),
                    health_status: "Up".into(),
                    bandwidth_usage: Some(8.0),
                    sample_interval_secs: Some(30.0),
                    checked_at_utc: "2026-12-08T10:10:00Z".into(),
                    ..Default::default()
                },
                ProbeDeviceResult {
                    result_id: Some("t-rate-invalid-iv".into()),
                    device_id: dev_id.clone(),
                    device_name: "Traffic-Test-GW".into(),
                    device_ip: "10.60.0.1".into(),
                    health_status: "Up".into(),
                    bandwidth_usage: Some(80.0),
                    sample_interval_secs: Some(0.0), // invalid!
                    checked_at_utc: "2026-12-08T12:30:00Z".into(), // gap > 1h from 10:10 -> no fallback interval!
                    ..Default::default()
                },
                ProbeDeviceResult {
                    result_id: Some("t-delayed-dec07".into()),
                    device_id: dev_id.clone(),
                    device_name: "Traffic-Test-GW".into(),
                    device_ip: "10.60.0.1".into(),
                    health_status: "Up".into(),
                    checked_at_utc: "2026-12-07T20:00:00Z".into(),
                    traffic_samples: vec![models::TrafficSampleReport {
                        sensor_key: "core:Bandwidth".into(),
                        rate_mbps: Some(2.0),
                        bytes_delta: Some(4_194_304), // exact 4 MiB delayed from Dec 07
                        window_start_utc: Some("2026-12-07T19:59:00Z".into()),
                        window_end_utc: Some("2026-12-07T20:00:00Z".into()),
                        interval_secs: 60.0,
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            ],
            "local",
            db,
            devs_arc,
            email,
            0,
            None,
            None,
        )
        .await;

        let dec07 = db
            .get_traffic_volume_summary_bounded(
                "2026-12-07T00:00:00Z",
                "2026-12-08T00:00:00Z",
                Some(&HashSet::from([dev_id.clone()])),
                None,
                true,
            )
            .unwrap();
        assert_eq!(dec07[0]["measured_bytes"], 4_194_304);
        assert_eq!(dec07[0]["total_mb"], 4.0);

        let dec08_after = db
            .get_traffic_volume_summary_bounded(
                "2026-12-08T00:00:00Z",
                "2026-12-09T00:00:00Z",
                Some(&HashSet::from([dev_id.clone()])),
                None,
                true,
            )
            .unwrap();
        assert_eq!(dec08_after[0]["measured_bytes"], 3_000_000);
        assert_eq!(dec08_after[0]["estimated_bytes"], 30_000_000);
        assert_eq!(dec08_after[0]["accounting_mode"], "mixed");

        // Alert engine and report engine consume identical bounded samples (Dec 08 = 33,000,000 bytes = 31.47 MiB > 5 MiB)
        let tpl = ReportTemplate {
            id: "tpl-trf".into(),
            name: "Traffic Check".into(),
            team: "NetOps".into(),
            device_ids: vec![dev_id.clone()],
            sla_target_pct: 99.0,
            ..Default::default()
        };
        let devs_snap = devs_arc.lock().await.clone();
        let rep08 = reports_engine::generate_report_for_dates(
            db, &devs_snap, &tpl, "2026-12-08", "2026-12-08", None, "",
        )
        .unwrap();
        assert_eq!(rep08.summary_json["devices"][0]["traffic_total_mb"], 31.47);
        assert_eq!(rep08.summary_json["devices"][0]["traffic_measured_mb"], 2.86);
        assert_eq!(rep08.summary_json["devices"][0]["traffic_estimated_mb"], 28.61);

        let alert_ts = chrono::DateTime::parse_from_rfc3339("2026-12-08T10:15:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let fired = alerts::evaluate_alert_rules(db, &devs_snap, &HashMap::new(), false, alert_ts);
        assert_eq!(fired.len(), 1);
        assert!(fired[0].measured_value.starts_with("31.47 MB"));
    }

    #[rocket::async_test]
    async fn discovery_provisions_distinct_sensor_attachments_idempotently_and_edits_delete_cleanly() {
        let client = test_client().await;
        client
            .post("/api/login")
            .json(&json!({"username":"admin","password_hash":db::TEST_LOGIN}))
            .dispatch()
            .await;

        // Bind a real ephemeral TCP port so one provisioned port-service sensor is Up and a second is Down
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((_sock, _)) = listener.accept().await {}
        });
        let dead_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let down_port = dead_l.local_addr().unwrap().port();
        drop(dead_l);

        let prov_payload = json!({
            "device_name": "Switch-Core-01",
            "ip": "127.0.0.1",
            "category": "Network",
            "objects": [
                {
                    "object_id": "iface:snmp:1",
                    "kind": "interface",
                    "name": "Uplink-Eth0 (if1)",
                    "status": "up",
                    "detail": "1G",
                    "metric_hint": "Mbps",
                    "recommended_sensor_kind": "prtg",
                    "recommended_sensor_id": "snmp_traffic_v2",
                    "port": 161,
                    "target": "127.0.0.1",
                    "param": "1.3.6.1.2.1.31.1.1.1.6.1",
                    "selected": true
                },
                {
                    "object_id": "iface:snmp:2",
                    "kind": "interface",
                    "name": "WAN-Eth1 (if2)",
                    "status": "up",
                    "detail": "10G",
                    "metric_hint": "Mbps",
                    "recommended_sensor_kind": "prtg",
                    "recommended_sensor_id": "snmp_traffic_v2",
                    "port": 161,
                    "target": "127.0.0.1",
                    "param": "1.3.6.1.2.1.31.1.1.1.6.2",
                    "selected": true
                },
                {
                    "object_id": format!("svc:{up_port}"),
                    "kind": "service",
                    "name": "Service Up Port",
                    "status": "up",
                    "detail": "Open",
                    "metric_hint": "tcp",
                    "recommended_sensor_kind": "core",
                    "recommended_sensor_id": "Port",
                    "port": up_port,
                    "target": "127.0.0.1",
                    "selected": true
                },
                {
                    "object_id": format!("svc:{down_port}"),
                    "kind": "service",
                    "name": "Service Closed Port",
                    "status": "up",
                    "detail": "Closed",
                    "metric_hint": "tcp",
                    "recommended_sensor_kind": "core",
                    "recommended_sensor_id": "Port",
                    "port": down_port,
                    "target": "127.0.0.1",
                    "selected": true
                }
            ]
        });

        let p1 = client.post("/api/discovery/provision").json(&prov_payload).dispatch().await;
        assert_eq!(p1.status(), Status::Ok);
        let p1_json: serde_json::Value = p1.into_json().await.unwrap();
        let dev_id = p1_json["device_id"].as_str().unwrap().to_string();

        // Rediscovering/re-provisioning the exact same objects must remain idempotent (still 4 instances!)
        let p2 = client.post("/api/discovery/provision").json(&prov_payload).dispatch().await;
        assert_eq!(p2.status(), Status::Ok);

        let devs: Vec<ModelDevice> = client.get("/devices").dispatch().await.into_json().await.unwrap();
        let dev = devs.into_iter().find(|d| d.id.as_deref() == Some(&dev_id)).unwrap();
        assert_eq!(dev.sensor_instances.len(), 4);
        assert_eq!(
            dev.sensor_settings.get("prtg:snmp_traffic_v2@iface_snmp_1").and_then(|s| s.param.as_deref()),
            Some("1.3.6.1.2.1.31.1.1.1.6.1")
        );
        assert_eq!(
            dev.sensor_settings.get("prtg:snmp_traffic_v2@iface_snmp_2").and_then(|s| s.param.as_deref()),
            Some("1.3.6.1.2.1.31.1.1.1.6.2")
        );

        // Execute probe check -> verifies BOTH same-type core:Port instances poll independently!
        let cfg = probe_agent::device_to_probe_config(&dev);
        let stores = sensor_lab::SensorRuntimeStores::new();
        let res = probe_agent::execute_probe_device_checks_with_interval(&cfg, &stores, 1, Some(5.0)).await;
        assert_eq!(res.sensor_readings.get(&format!("core:Port@svc_{up_port}")).map(String::as_str), Some("Up"));
        assert_eq!(res.sensor_readings.get(&format!("core:Port@svc_{down_port}")).map(String::as_str), Some("Down"));

        // Preserve history & edit ONE snmp_traffic_v2 instance -> sibling stays intact!
        let db = client.rocket().state::<Database>().unwrap();
        db.add_sensor_log(Some(&dev_id), "Switch-Core-01", "127.0.0.1", "Up", "N/A", "N/A", "2026-12-09 10:00:00", Some("Up"))
            .unwrap();

        assert_eq!(
            client
                .put(format!("/devices/{dev_id}/sensors/prtg%3Asnmp_traffic_v2%40iface_snmp_1"))
                .json(&json!({"label": "Primary Uplink Edited", "param": "1.3.6.1.2.1.31.1.1.1.6.11"}))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        // Deleting iface_snmp_1 leaves iface_snmp_2, device, and history intact!
        assert_eq!(
            client
                .delete(format!("/devices/{dev_id}/sensors/prtg%3Asnmp_traffic_v2%40iface_snmp_1"))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );

        let after_devs: Vec<ModelDevice> = client.get("/devices").dispatch().await.into_json().await.unwrap();
        let after = after_devs.into_iter().find(|d| d.id.as_deref() == Some(&dev_id)).unwrap();
        assert_eq!(after.sensor_instances.len(), 3);
        assert!(after.sensor_instances.iter().any(|a| a.id == "prtg:snmp_traffic_v2@iface_snmp_2"));
        assert!(!after.sensor_instances.iter().any(|a| a.id == "prtg:snmp_traffic_v2@iface_snmp_1"));
        assert_eq!(
            after.sensor_settings.get("prtg:snmp_traffic_v2@iface_snmp_2").and_then(|s| s.param.as_deref()),
            Some("1.3.6.1.2.1.31.1.1.1.6.2")
        );
        assert_eq!(db.get_sensor_logs(10).unwrap().len(), 1);
    }

    #[rocket::async_test]
    async fn custom_dashboard_publication_matches_builder_widgets_positions_access_and_security() {
        let client = test_client().await;
        client
            .post("/api/login")
            .json(&json!({"username":"admin","password_hash":db::TEST_LOGIN}))
            .dispatch()
            .await;

        assert_eq!(
            client
                .post("/devices")
                .json(&json!({
                    "name": "Board-Core-Rtr",
                    "ip": "10.77.88.99",
                    "category": "NOC",
                    "sensors": ["Ping"]
                }))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        let devs: Vec<ModelDevice> = client.get("/devices").dispatch().await.into_json().await.unwrap();
        let dev = devs.into_iter().find(|d| d.name == "Board-Core-Rtr").unwrap();
        let dev_id = dev.id.clone().unwrap();

        let db = client.rocket().state::<Database>().unwrap();
        db.add_channel_sample_for_device(Some(&dev_id), "Board-Core-Rtr", "Ping RTT", 4.2, "ms", "Up", "2026-12-09T10:00:00Z").unwrap();
        db.add_channel_sample_for_device(Some(&dev_id), "Board-Core-Rtr", "Ping RTT", 6.8, "ms", "Up", "2026-12-09T10:01:00Z").unwrap();
        db.record_traffic_volume_sample(&dev_id, "Board-Core-Rtr", "core:Bandwidth", 50.0, 10 * 1_048_576, &chrono::Utc::now().to_rfc3339(), Some("board-t1"), None, None, 10.0, "measured_counter", false).unwrap();

        // Reject unsafe javascript: external_url
        assert_eq!(
            client
                .post("/api/dashboards")
                .json(&json!({
                    "title": "Unsafe",
                    "slug": "unsafe-board",
                    "kind": "dashboard",
                    "widgets": [{"id":"w1","widget_type":"external_object","title":"XSS","external_url":"javascript:alert(1)"}]
                }))
                .dispatch()
                .await
                .status(),
            Status::BadRequest
        );

        // Create private spatial map board with moved & resized widgets + all 6 widget types
        let created: CustomDashboard = client
            .post("/api/dashboards")
            .json(&json!({
                "title": "NOC Core Topology",
                "slug": "noc-topo-test",
                "description": "Private then published parity check",
                "kind": "map",
                "is_public": false,
                "refresh_seconds": 15,
                "widgets": [
                    {"id":"w-kpi","widget_type":"kpi_summary","title":"Fleet Health","x":60,"y":80,"w":320,"h":160,"col_span":12},
                    {"id":"w-list","widget_type":"device_list","title":"NOC Hosts","category":"NOC","x":420,"y":80,"w":280,"h":160,"col_span":6},
                    {"id":"w-chart","widget_type":"metric_chart","title":"RTT Chart","device_id":dev_id,"channel_name":"Ping RTT","x":60,"y":270,"w":320,"h":140,"col_span":6},
                    {"id":"w-alert","widget_type":"alert_feed","title":"Alerts Feed","x":420,"y":270,"w":260,"h":130,"col_span":6},
                    {"id":"w-vol","widget_type":"traffic_volume","title":"24h Volume","x":710,"y":80,"w":260,"h":140,"col_span":6},
                    {"id":"w-ext","widget_type":"external_object","title":"Runbook Link","external_url":"https://runbooks.example.com/noc","notes":"<script>x</script> Escalation","x":710,"y":270,"w":260,"h":130,"col_span":6}
                ],
                "connections": [
                    {"id":"c1","from_widget_id":"w-kpi","to_widget_id":"w-chart","label":"Telemetry Link","style":"solid"}
                ]
            }))
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();

        // While private (is_public=false): signed-in admin gets 200; logged-out user gets 404
        assert_eq!(client.get("/dashboard/noc-topo-test").dispatch().await.status(), Status::Ok);
        client.post("/api/logout").dispatch().await;
        assert_eq!(client.get("/dashboard/noc-topo-test").dispatch().await.status(), Status::NotFound);
        assert_eq!(client.get("/api/dashboards/noc-topo-test/public-data").dispatch().await.status(), Status::NotFound);

        // Publish dashboard (re-login admin, PUT update is_public=true) -> log out -> verify public SSR + IP redaction + responsiveness
        client.post("/api/login").json(&json!({"username":"admin","password_hash":db::TEST_LOGIN})).dispatch().await;
        let mut pub_dash = created.clone();
        pub_dash.is_public = true;
        assert_eq!(
            client.put(format!("/api/dashboards/{}", pub_dash.id)).json(&pub_dash).dispatch().await.status(),
            Status::Ok
        );
        client.post("/api/logout").dispatch().await;

        let html = client.get("/dashboard/noc-topo-test").dispatch().await.into_string().await.unwrap();
        assert!(html.contains("left:60px;top:80px;width:320px;min-height:160px"));
        assert!(html.contains("Telemetry Link"));
        assert!(html.contains("<polyline"));
        assert!(html.contains("Board-Core-Rtr"));
        assert!(html.contains("10.00 MB"));
        assert!(html.contains("No active alert rule breaches."));
        assert!(html.contains("https://runbooks.example.com/noc"));
        assert!(!html.contains("<script>x</script>")); // Escaped!
        assert!(!html.contains("10.77.88.99")); // Internal IP hidden on public page!
        assert!(!html.contains("Live Telemetry Widget")); // No placeholders!
        assert!(html.contains("@media (max-width:780px)"));

        let pub_data: serde_json::Value = client
            .get("/api/dashboards/noc-topo-test/public-data")
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        let pub_dev = pub_data["devices"].as_array().unwrap().iter().find(|d| d["name"] == "Board-Core-Rtr").unwrap();
        assert_eq!(pub_dev["ip"], "Protected");
    }

    #[rocket::async_test]
    async fn scheduled_delivery_outcomes_retry_partial_failure_and_concurrency_safety() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let client = test_client().await;
        client
            .post("/api/login")
            .json(&json!({"username":"admin","password_hash":db::TEST_LOGIN}))
            .dispatch()
            .await;

        // Spin up local mock webhook server that initially returns 502, then switches to 200
        let mode = Arc::new(AtomicUsize::new(502));
        let hits = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mode_c = mode.clone();
        let hits_c = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                hits_c.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let code = mode_c.load(Ordering::SeqCst);
                let resp = if code == 200 {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                } else {
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 7\r\n\r\nupstream"
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let wh_url = format!("http://127.0.0.1:{port}/hook");
        {
            let db = client.rocket().state::<Database>().unwrap();
            db.set_cluster_kv("webhook_url", &wh_url).unwrap();
        }
        let tpls: Vec<ReportTemplate> = client.get("/api/report-templates").dispatch().await.into_json().await.unwrap();
        let netops_id = tpls.into_iter().find(|t| t.team == "NetOps").unwrap().id;

        // 1. Webhook-only schedule hits 502 -> archive report MUST still be created & downloadable, recording failure cleanly
        let sched_wh: ReportSchedule = client
            .post("/api/report-schedules")
            .json(&json!({
                "name": "Webhook Test",
                "template_id": netops_id,
                "frequency": "monthly",
                "timezone": "+05:30",
                "period_days": 30,
                "max_retries": 3,
                "deliver_email": false,
                "deliver_webhook": true,
                "enabled": true
            }))
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        let run1: GeneratedReport = client
            .post(format!("/api/report-schedules/{}/run", sched_wh.id))
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert_eq!(run1.delivery_state, "failed");
        assert_eq!(run1.email_status, "disabled");
        assert_eq!(run1.webhook_status, "failed");
        assert!(run1.webhook_error.as_deref().unwrap().contains("502"));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        // Downloadable despite delivery failure
        assert_eq!(
            client.get(format!("/api/generated-reports/{}/download?format=html", run1.id)).dispatch().await.status(),
            Status::Ok
        );

        // 2. Flip webhook to 200 -> retry delivery -> succeeds WITHOUT duplicating archived report!
        mode.store(200, Ordering::SeqCst);
        let retried: GeneratedReport = client
            .post(format!("/api/generated-reports/{}/retry-delivery", run1.id))
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert_eq!(retried.delivery_state, "delivered");
        assert_eq!(retried.webhook_status, "sent");
        assert!(retried.webhook_error.is_none());
        assert_eq!(retried.delivery_attempts, 2);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        let archive_len = client
            .get("/api/generated-reports")
            .dispatch()
            .await
            .into_json::<Vec<GeneratedReport>>()
            .await
            .unwrap()
            .len();
        assert_eq!(archive_len, 1);

        // 3. Partial failure fixture: email already "sent", webhook "failed" -> retry only retries webhook, NOT email!
        {
            let db = client.rocket().state::<Database>().unwrap();
            let sched_both = db
                .save_report_schedule(&ReportSchedule {
                    id: "sched-partial".into(),
                    name: "Both Channels".into(),
                    template_id: netops_id.clone(),
                    team: "NetOps".into(),
                    frequency: "daily".into(),
                    timezone: "UTC".into(),
                    period_days: 1,
                    recipients: "oncall@example.com".into(),
                    deliver_email: true,
                    deliver_webhook: true,
                    enabled: true,
                    next_run_at: "2099-01-01T00:00:00Z".into(),
                    max_retries: 3,
                    ..Default::default()
                })
                .unwrap();
            let mut partial = GeneratedReport {
                schedule_id: Some(sched_both.id),
                template_id: netops_id.clone(),
                template_name: "Partial Check".into(),
                team: "NetOps".into(),
                period_start: "2026-12-08".into(),
                period_end: "2026-12-08".into(),
                format: "html".into(),
                email_status: "sent".into(),
                webhook_status: "failed".into(),
                webhook_error: Some("HTTP 502".into()),
                delivery_state: "partial_failure".into(),
                delivery_attempts: 1,
                ..Default::default()
            };
            partial = db.save_generated_report(&partial).unwrap();
            let after_partial: GeneratedReport = client
                .post(format!("/api/generated-reports/{}/retry-delivery", partial.id))
                .dispatch()
                .await
                .into_json()
                .await
                .unwrap();
            // Even with no SMTP configured in test env, email was NOT re-attempted because it was already "sent"!
            assert_eq!(after_partial.email_status, "sent");
            assert_eq!(after_partial.webhook_status, "sent");
            assert_eq!(after_partial.delivery_state, "delivered");
            assert_eq!(hits.load(Ordering::SeqCst), 3);
        }

        // 4. Concurrent auto + manual due trigger creates ONLY 1 generated report for that scheduled slot!
        let due_sched: ReportSchedule = client
            .post("/api/report-schedules")
            .json(&json!({
                "name": "Concurrent Slot Test",
                "template_id": netops_id,
                "frequency": "daily",
                "timezone": "UTC",
                "period_days": 1,
                "deliver_email": false,
                "deliver_webhook": true,
                "enabled": true,
                "next_run_at": "2026-01-01T00:00:00Z"
            }))
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        let db = client.rocket().state::<Database>().unwrap();
        let email = client.rocket().state::<EmailService>().unwrap();
        let (_, manual_res) = tokio::join!(
            reports_engine::run_due_scheduled_reports(db, &[], email, Some(&wh_url)),
            client.post(format!("/api/report-schedules/{}/run", due_sched.id)).dispatch(),
        );
        let generated_for_concurrent = db
            .get_generated_reports(20)
            .unwrap()
            .into_iter()
            .filter(|r| r.schedule_id.as_deref() == Some(&due_sched.id))
            .count();
        assert_eq!(generated_for_concurrent, 1);
        let st = manual_res.status();
        assert!(st == Status::Ok || st == Status::Conflict);
    }
}
