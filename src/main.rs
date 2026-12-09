// src/main.rs
extern crate rocket;

mod db;
mod email;
mod models;
mod sensor_lab;
mod sensors;
mod traffic;

use db::Database;
use log::{debug, error, info};
use models::{
    AuditLog, Device as ModelDevice, DeviceGroup, DeviceTemplate, IncidentTicket,
    MaintenanceWindow, RemoteProbe, SensorSettings, SensorType, StatusPage, User, UserPermissions,
    UserRole,
};
use rocket::fs::{relative, FileServer, NamedFile};
use rocket::serde::json::Json;
use rocket::{catch, catchers, delete, get, post, put, routes, State};
use sensors::*;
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
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::Mutex;
type SharedDevices = Arc<Mutex<Vec<ModelDevice>>>;
static LOG_FILE: &str = "rustPing_running.log";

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

#[get("/api/session")]
fn current_session(auth: Auth) -> Json<User> {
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
    ] {
        *value = value.take().map(|value| value.trim().to_owned());
    }
    if input.port == Some(0)
        || input
            .target
            .as_deref()
            .is_some_and(|target| target.starts_with('-') || sensors::clean_hostname(target).starts_with('-'))
        || [&input.label, &input.target, &input.param, &input.community]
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
            // A missing community leaves the existing secret intact, while an empty string restores inheritance.
            input.community = input
                .community
                .or_else(|| device.sensor_settings.get(key)?.community.clone())
                .filter(|value| !value.is_empty());
            input.label = input.label.filter(|value| !value.is_empty());
            input.target = input.target.filter(|value| !value.is_empty());
            input.param = input.param.filter(|value| !value.is_empty());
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
            jar.add(
                Cookie::build(("auth", token))
                    .path("/")
                    .http_only(true)
                    .same_site(rocket::http::SameSite::Strict),
            );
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

#[get("/api/probes")]
async fn get_remote_probes_api(_auth: Auth, db: &State<Database>) -> Json<Vec<RemoteProbe>> {
    Json(db.get_remote_probes().unwrap_or_default())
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
    _auth: ManageDevices,
    req: Json<ProbeHeartbeatReq>,
    db: &State<Database>,
) -> Result<Json<RemoteProbe>, Status> {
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
    // Map core probes to their corresponding sensor_lab IDs if no explicit PRTG sensors attached
    for s in &dev.sensors {
        let mapped = match s {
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
        };
        probes.push((s.attachment_key(), mapped));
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
                if sid.starts_with("http") || sid.contains("ssl") {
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
            ..Default::default()
        };
        Some(async move {
            let result = sensor_lab::run_sensor_probe(&req, stores_ref, total_devices).await;
            let mut result = serde_json::to_value(result).expect("probe results are serializable");
            result["attachment_key"] = json!(key);
            result
        })
    });
    let results = futures::future::join_all(futs).await;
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
    rocket::build()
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
                probe_heartbeat_api,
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
    env_logger::init();
    info!("Starting RustPing Enterprise Infrastructure Monitor...");

    let db = Database::new("rustping_enterprise.db").expect("Failed to initialize database engine");
    let initial_devices = db.get_devices().expect("Failed to load monitored devices");
    let devices: SharedDevices = Arc::new(Mutex::new(initial_devices));
    let email_service = EmailService::new();
    let sensor_stores = sensor_lab::SensorRuntimeStores::new();
    sensor_lab::spawn_udp_flow_listeners(sensor_stores.clone());
    let _ = db.ensure_default_templates();

    let rocket_instance = build_rocket(
        devices.clone(),
        db.clone(),
        email_service.clone(),
        sensor_stores,
    );

    let history = rocket_instance.state::<HostTraffic>().expect("managed traffic history").clone();
    tokio::spawn(traffic::sample_forever(history));

    // Spawn Background Multi-Protocol Synthetic Monitoring Engine Loop
    let devices_clone = devices.clone();
    let email_service_clone = email_service.clone();
    let db_clone = db.clone();

    tokio::spawn(async move {
        let mut alerted_down_devices = HashSet::new();
        let mut monitor_interval = tokio::time::interval(Duration::from_secs(5));
        monitor_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            monitor_interval.tick().await;

            let devices_to_monitor: Vec<ModelDevice> = {
                let locked = devices_clone.lock().await;
                locked.clone()
            };

            use futures::StreamExt;
            let check_results = futures::stream::iter(devices_to_monitor)
                .map(|dev| async move {
                    if dev.paused {
                        return (
                            dev,
                            "Paused",
                            None,
                            None,
                            None,
                            None,
                            None,
                            None,
                            None,
                            None,
                            None,
                            None,
                            None,
                            None,
                            None,
                            None,
                            None,
                            None,
                            None,
                            None,
                            HashMap::new(),
                        );
                    }

                    let (ping, ping_rtt_ms) = if dev.sensor_enabled(SensorType::Ping) {
                        let (ok, rtt) = sensors::monitor_ping_with_rtt(
                            dev.sensor_target(SensorType::Ping, &dev.ip),
                        )
                        .await;
                        (Some(if ok { "Up" } else { "Down" }), rtt)
                    } else {
                        (None, None)
                    };
                    let port = if dev.sensor_enabled(SensorType::Port) {
                        let ok = match dev.sensor_port(SensorType::Port) {
                            Some(port) => {
                                monitor_tcp_port(dev.sensor_target(SensorType::Port, &dev.ip), port)
                                    .await
                            }
                            None => false,
                        };
                        Some(if ok { "Up" } else { "Down" })
                    } else {
                        None
                    };
                    let mut readings = HashMap::new();
                    for (sensor, scheme) in
                        [(SensorType::Http, "http"), (SensorType::Https, "https")]
                    {
                        if dev.sensor_enabled(sensor) {
                            let target = dev
                                .sensor_target(sensor, dev.http_path.as_deref().unwrap_or(&dev.ip));
                            let target = if target.contains("://") {
                                target.to_owned()
                            } else {
                                format!("{scheme}://{target}")
                            };
                            let status = if monitor_http(&target).await {
                                "Up"
                            } else {
                                "Down"
                            };
                            readings.insert(sensor.attachment_key(), status.to_owned());
                        }
                    }
                    let http_status = readings
                        .get("core:Http")
                        .or_else(|| readings.get("core:Https"))
                        .cloned();
                    let mut bandwidth_usage = None;
                    for sensor in [SensorType::Snmp, SensorType::Bandwidth] {
                        if dev.sensor_enabled(sensor) {
                            let community = dev
                                .sensor_settings
                                .get(&sensor.attachment_key())
                                .and_then(|settings| settings.community.as_deref())
                                .or(dev.snmp_community.as_deref());
                            let bandwidth = match community {
                                Some(community) => {
                                    monitor_snmp_bandwidth(
                                        dev.sensor_target(sensor, &dev.ip),
                                        community,
                                    )
                                    .await
                                }
                                None => None,
                            };
                            let reading = bandwidth.map_or_else(
                                || "FAIL (SNMP unavailable)".into(),
                                |value| format!("{value:.2} Mbps"),
                            );
                            readings.insert(sensor.attachment_key(), reading);
                            bandwidth_usage = bandwidth.or(bandwidth_usage);
                        }
                    }

                    // Synthetic SSL Expiration Probe (Feature 5)
                    let ssl_status = if dev.sensor_enabled(SensorType::SslCert) {
                        Some(
                            monitor_ssl_cert(dev.sensor_target(SensorType::SslCert, &dev.ip)).await,
                        )
                    } else {
                        None
                    };

                    // Synthetic DNS Resolution Probe (Feature 5)
                    let dns_status = if dev.sensor_enabled(SensorType::Dns) {
                        Some(
                            monitor_dns_resolution(dev.sensor_target(SensorType::Dns, &dev.ip))
                                .await,
                        )
                    } else {
                        None
                    };

                    // Database Response Probe (Feature 5)
                    let db_status = if dev.sensor_enabled(SensorType::Database) {
                        let port = dev.sensor_port(SensorType::Database).unwrap_or(5432);
                        Some(
                            monitor_database_port(
                                dev.sensor_target(SensorType::Database, &dev.ip),
                                port,
                            )
                            .await,
                        )
                    } else {
                        None
                    };

                    let ssh_status = if dev.sensor_enabled(SensorType::Ssh) {
                        Some(
                            monitor_ssh(
                                dev.sensor_target(SensorType::Ssh, &dev.ip),
                                dev.sensor_port(SensorType::Ssh).unwrap_or(22),
                            )
                            .await,
                        )
                    } else {
                        None
                    };
                    let smtp_status = if dev.sensor_enabled(SensorType::Smtp) {
                        Some(
                            monitor_smtp(
                                dev.sensor_target(SensorType::Smtp, &dev.ip),
                                dev.sensor_port(SensorType::Smtp).unwrap_or(25),
                            )
                            .await,
                        )
                    } else {
                        None
                    };
                    let ntp_status = if dev.sensor_enabled(SensorType::Ntp) {
                        Some(monitor_ntp(dev.sensor_target(SensorType::Ntp, &dev.ip)).await)
                    } else {
                        None
                    };
                    let ftp_status = if dev.sensor_enabled(SensorType::Ftp) {
                        Some(
                            monitor_ftp(
                                dev.sensor_target(SensorType::Ftp, &dev.ip),
                                dev.sensor_port(SensorType::Ftp).unwrap_or(21),
                            )
                            .await,
                        )
                    } else {
                        None
                    };
                    let jitter_status = if dev.sensor_enabled(SensorType::Jitter) {
                        Some(monitor_jitter(dev.sensor_target(SensorType::Jitter, &dev.ip)).await)
                    } else {
                        None
                    };
                    let http_latency = if dev.sensor_enabled(SensorType::HttpLatency) {
                        Some(
                            monitor_http_latency(dev.sensor_target(
                                SensorType::HttpLatency,
                                dev.http_path.as_deref().unwrap_or(&dev.ip),
                            ))
                            .await,
                        )
                    } else {
                        None
                    };
                    let packet_loss = if dev.sensor_enabled(SensorType::PacketLoss) {
                        Some(
                            monitor_packet_loss(dev.sensor_target(SensorType::PacketLoss, &dev.ip))
                                .await,
                        )
                    } else {
                        None
                    };
                    let cpu_load = if dev.sensor_enabled(SensorType::CpuLoad) {
                        Some(
                            monitor_cpu_load(dev.sensor_target(SensorType::CpuLoad, &dev.ip)).await,
                        )
                    } else {
                        None
                    };
                    let disk_space = if dev.sensor_enabled(SensorType::DiskSpace) {
                        Some(
                            monitor_disk_space(dev.sensor_target(SensorType::DiskSpace, &dev.ip))
                                .await,
                        )
                    } else {
                        None
                    };
                    let ws_status = if dev.sensor_enabled(SensorType::WebSocket) {
                        Some(
                            monitor_websocket(dev.sensor_target(
                                SensorType::WebSocket,
                                dev.http_path.as_deref().unwrap_or(&dev.ip),
                            ))
                            .await,
                        )
                    } else {
                        None
                    };

                    let health = scheduled_health(
                        [
                            ping,
                            port,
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
                        .chain(readings.values().map(|reading| Some(reading.as_str()))),
                    );
                    (
                        dev,
                        health,
                        ping,
                        port,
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
                        readings,
                    )
                })
                .buffer_unordered(64)
                .collect::<Vec<_>>()
                .await;

            let alerts_suppressed = db_clone
                .alerts_suppressed(&chrono::Utc::now().to_rfc3339())
                .unwrap_or(true);
            let site_cfg = db_clone.get_site_settings().unwrap_or_default();
            let email_enabled = site_cfg.alert_emails_enabled;
            let webhook_target = site_cfg.webhook_url.clone().filter(|u| !u.trim().is_empty());

            // Build parent failure lookup (by parent name or IP) for dependency suppression
            let mut down_parents: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            for (d, health, ..) in &check_results {
                if *health == "Down" {
                    down_parents.insert(d.name.clone());
                    down_parents.insert(d.ip.clone());
                }
            }

            let sample_ts = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
            let mut alerted_transitions: HashMap<String, bool> = HashMap::new();
            let mut devices_locked = devices_clone.lock().await;
            let device_index: HashMap<String, usize> = devices_locked
                .iter()
                .enumerate()
                .filter_map(|(i, d)| d.id.clone().map(|id| (id, i)))
                .collect();
            alerted_down_devices.retain(|id| device_index.contains_key(id));
            for (
                dev,
                health,
                ping,
                port,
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
                readings,
            ) in check_results
            {
                let parent_down = dev
                    .parent_device
                    .as_deref()
                    .map(|p| !p.trim().is_empty() && down_parents.contains(p.trim()))
                    .unwrap_or(false);
                let health = if parent_down && !dev.paused {
                    "Paused (Dependency)"
                } else {
                    health
                };
                let Some(id) = dev.id.as_ref() else {
                    continue;
                };
                let Some(device) = device_index
                    .get(id)
                    .and_then(|index| devices_locked.get_mut(*index))
                else {
                    continue;
                };
                if !device.same_monitor_config(&dev) {
                    continue;
                }

                if !alerts_suppressed {
                    match health {
                        "Down" if alerted_down_devices.insert(id.clone()) => {
                            alerted_transitions.insert(id.clone(), true);
                        }
                        "Up" if alerted_down_devices.remove(id) => {
                            alerted_transitions.insert(id.clone(), false);
                        }
                        _ => {}
                    }
                }

                // Persist channel metrics for rolling baseline & anomaly math
                if let Some(rtt) = ping_rtt_ms {
                    let _ = db_clone.add_channel_sample(
                        &dev.name,
                        "Ping RTT",
                        rtt,
                        "ms",
                        ping.unwrap_or("Checking"),
                        &sample_ts,
                    );
                }
                if let Some(bw) = bandwidth_usage {
                    let _ = db_clone.add_channel_sample(
                        &dev.name,
                        "Bandwidth",
                        bw,
                        "Mbps",
                        ping.unwrap_or("Checking"),
                        &sample_ts,
                    );
                }
                if let Some(lat_s) = &http_latency {
                    let num_s: String = lat_s.chars().skip_while(|c| !c.is_ascii_digit()).take_while(|c| c.is_ascii_digit() || *c == '.').collect();
                    if let Ok(val) = num_s.parse::<f64>() {
                        let _ = db_clone.add_channel_sample(
                            &dev.name,
                            "HTTP TTFB",
                            val,
                            "ms",
                            ping.unwrap_or("Checking"),
                            &sample_ts,
                        );
                    }
                }
                if let Some(jit_s) = &jitter_status {
                    let num_s: String = jit_s.chars().skip_while(|c| !c.is_ascii_digit()).take_while(|c| c.is_ascii_digit() || *c == '.').collect();
                    if let Ok(val) = num_s.parse::<f64>() {
                        let _ = db_clone.add_channel_sample(
                            &dev.name,
                            "Ping Jitter",
                            val,
                            "ms",
                            ping.unwrap_or("Checking"),
                            &sample_ts,
                        );
                    }
                }

                device.ping_status = ping.map(str::to_owned);
                device.port_status = port.map(str::to_owned);
                device.health_status = Some(health.to_owned());
                device.http_status = http_status.clone();
                device.bandwidth_usage = bandwidth_usage;
                device.ssl_status = ssl_status.clone();
                device.dns_status = dns_status.clone();
                device.db_status = db_status.clone();
                device.ssh_status = ssh_status.clone();
                device.smtp_status = smtp_status.clone();
                device.ntp_status = ntp_status.clone();
                device.ftp_status = ftp_status.clone();
                device.jitter_status = jitter_status.clone();
                device.http_latency = http_latency.clone();
                device.packet_loss = packet_loss.clone();
                device.cpu_load = cpu_load.clone();
                device.disk_space = disk_space.clone();
                device.ws_status = ws_status.clone();
                device.sensor_readings = readings;

                let _ = db_clone.update_device_statuses(
                    id,
                    ping,
                    http_status.as_deref(),
                    bandwidth_usage,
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
                    port,
                    health,
                    &device.sensor_readings,
                );
            }
            let now = Local::now();
            let ts_str = now.format("%Y-%m-%d %H:%M:%S").to_string();

            {
                let mut file = OpenOptions::new()
                    .append(true)
                    .create(true)
                    .open(LOG_FILE)
                    .map_err(|e| error!("Failed to open monitoring log: {}", e))
                    .ok();
                for dev in devices_locked.iter() {
                    let Some(health) = dev.health_status.as_deref() else {
                        continue;
                    };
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
                        ts_str, dev.name, dev.ip, ping_status_str, http_status, bandwidth
                    );

                    if let Some(log) = &mut file {
                        if let Err(e) = log.write_all(log_entry.as_bytes()) {
                            error!("Failed to write log entry: {}", e);
                        }
                    }

                    if let Err(e) = db_clone.add_sensor_log(
                        dev.id.as_deref(),
                        &dev.name,
                        &dev.ip,
                        ping_status_str,
                        http_status,
                        &bandwidth,
                        &ts_str,
                        Some(health),
                    ) {
                        error!("Failed to persist sensor history: {}", e);
                    }

                    if let Some(down) = alerted_transitions.get(dev.id.as_deref().unwrap_or("")) {
                        let state = if *down { "down" } else { "recovered" };
                        let _ = db_clone.add_notification(
                            &dev.name,
                            &dev.ip,
                            &format!("{} ({}) is {}", dev.name, dev.ip, state),
                            &format!(
                                "Health: {} · Ping: {} · HTTP: {}",
                                health, ping_status_str, http_status
                            ),
                            if *down { "critical" } else { "info" },
                            &ts_str,
                        );

                        if *down {
                            let _ = db_clone.open_incident_ticket(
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
                            let payload = serde_json::json!({
                                "text": format!("[RustPing] {} ({}) is {} · PING: {} · HTTP: {}", dev.name, dev.ip, state, ping_status_str, http_status),
                                "device": dev.name,
                                "ip": dev.ip,
                                "state": state,
                                "health": health,
                                "ping": ping_status_str,
                                "http": http_status,
                                "timestamp": ts_str,
                            });
                            tokio::spawn(async move {
                                if let Ok(client) = reqwest::Client::builder().timeout(Duration::from_secs(5)).build() {
                                    let _ = client.post(wh_url_c).json(&payload).send().await;
                                }
                            });
                        }

                        if !email_enabled {
                            continue;
                        }
                        let log_data = email::LogData {
                            recovered: !down,
                            device_ip: dev.ip.clone(),
                            category: dev.category.clone(),
                            date: now.format("%Y-%m-%d").to_string(),
                            time: now.format("%H:%M:%S").to_string(),
                            ping_status: ping_status_str.to_string(),
                            http_status: http_status.to_string(),
                            bandwidth: bandwidth.clone(),
                        };

                        let device_name = dev.name.clone();
                        let email_service_clone = email_service_clone.clone();
                        tokio::spawn(async move {
                            if let Err(e) = email_service_clone
                                .send_email(&device_name, &log_data)
                                .await
                            {
                                debug!("Alert email skipped/failed for {}: {}", device_name, e);
                            }
                        });
                    }
                }
            }
        }
    });

    if let Err(e) = rocket_instance.launch().await {
        error!("Failed to launch the web server: {}", e);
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
