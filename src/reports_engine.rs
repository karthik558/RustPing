// src/reports_engine.rs
//! Customizable report template builder, scheduled periodic report generator,
//! HTML/CSV rendering, and recoverable SMTP/Webhook delivery.

use crate::alerts::parse_first_number;
use crate::db::Database;
use crate::email::{html_escape, rustping_logo_data_uri, EmailService};
use crate::models::{Device as ModelDevice, GeneratedReport, ReportSchedule, ReportTemplate};
use chrono::{
    DateTime, Duration as ChronoDuration, FixedOffset, Local, Months, NaiveDate, NaiveDateTime,
    TimeZone, Utc,
};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Parses a schedule/report timezone specification into a fixed offset.
/// Supports `"UTC"`, `"Z"`, `"Local"`, `"+HH:MM"` / `"-HH:MM"` / `"UTC+HH:MM"`,
/// and common IANA names. Unrecognized strings default to UTC.
pub fn parse_fixed_timezone(tz: &str) -> FixedOffset {
    crate::tz::offset_at_utc(tz, Utc::now())
}

pub fn normalize_timezone_label(tz: &str) -> String {
    let raw = tz.trim();
    if raw.is_empty() {
        "UTC".to_string()
    } else {
        raw.to_string()
    }
}

/// Advances `from` to the next scheduled occurrence preserving wall-clock time across DST
/// via `crate::tz` (spring-forward gap shifts forward; fall-back fold picks earliest occurrence).
pub fn compute_next_run_iso_in_tz(
    frequency: &str,
    timezone: &str,
    from: DateTime<Utc>,
) -> String {
    let tz_norm = normalize_timezone_label(timezone);
    let offset = crate::tz::offset_at_utc(&tz_norm, from);
    let local_dt = from.with_timezone(&offset);
    let freq = frequency.trim().to_ascii_lowercase();
    let next_utc = match freq.as_str() {
        "hourly" => from + ChronoDuration::hours(1),
        "weekly" => {
            let next_date = local_dt.date_naive() + ChronoDuration::days(7);
            let ndt = NaiveDateTime::new(next_date, local_dt.time());
            crate::tz::resolve_local_datetime(&tz_norm, ndt).0
        }
        "monthly" => {
            let next_date = local_dt
                .date_naive()
                .checked_add_months(Months::new(1))
                .unwrap_or_else(|| local_dt.date_naive() + ChronoDuration::days(30));
            let ndt = NaiveDateTime::new(next_date, local_dt.time());
            crate::tz::resolve_local_datetime(&tz_norm, ndt).0
        }
        _ => {
            let next_date = local_dt.date_naive() + ChronoDuration::days(1);
            let ndt = NaiveDateTime::new(next_date, local_dt.time());
            crate::tz::resolve_local_datetime(&tz_norm, ndt).0
        }
    };
    next_utc.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

pub fn compute_next_run_iso(frequency: &str, from: DateTime<Utc>) -> String {
    compute_next_run_iso_in_tz(frequency, "UTC", from)
}

fn csv_escape(cell: &str) -> String {
    let safe = if cell.trim_start().starts_with(['=', '+', '@', '-']) {
        format!("'{cell}")
    } else {
        cell.to_string()
    };
    format!("\"{}\"", safe.replace('"', "\"\""))
}

pub fn sanitize_delivery_error(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(220));
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' || c == '\n' || c == '\t' {
            cleaned.push(' ');
        } else {
            cleaned.push(c);
        }
        if cleaned.len() >= 220 {
            break;
        }
    }
    // Strip embedded URL userinfo (scheme://user:pass@host -> scheme://[redacted]@host)
    if let Some(scheme_end) = cleaned.find("://") {
        let after_scheme = scheme_end + 3;
        let tail = &cleaned[after_scheme..];
        let host_sep = tail.find(['/', ' ', '?']).unwrap_or(tail.len());
        let auth = &tail[..host_sep];
        if let Some(at_pos) = auth.rfind('@') {
            let mut masked = String::new();
            masked.push_str(&cleaned[..after_scheme]);
            masked.push_str("[redacted]@");
            masked.push_str(&tail[at_pos + 1..]);
            return masked.trim().to_string();
        }
    }
    cleaned.trim().to_string()
}

fn parse_entry_date_in_tz(entry: &serde_json::Value, tz_label: &str) -> Option<NaiveDate> {
    if let Some(utc_s) = entry["timestamp_utc"].as_str().filter(|s| !s.trim().is_empty()) {
        if let Ok(dt) = DateTime::parse_from_rfc3339(utc_s.trim()) {
            return Some(crate::tz::local_date_for_utc(tz_label, dt.with_timezone(&Utc)));
        }
    }
    let ts = entry["timestamp"].as_str()?.trim();
    if ts.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(ts) {
        return Some(crate::tz::local_date_for_utc(tz_label, dt.with_timezone(&Utc)));
    }
    // Legacy naive "YYYY-MM-DD HH:MM:SS" assumed in server-local time and converted into target timezone.
    if let Ok(ndt) = NaiveDateTime::parse_from_str(ts, "%Y-%m-%d %H:%M:%S") {
        if let Some(loc_dt) = Local.from_local_datetime(&ndt).earliest() {
            return Some(crate::tz::local_date_for_utc(tz_label, loc_dt.with_timezone(&Utc)));
        }
    }
    if ts.len() >= 10 {
        return NaiveDate::parse_from_str(&ts[..10], "%Y-%m-%d").ok();
    }
    None
}

fn period_utc_bounds_in_tz(start_date: NaiveDate, end_date: NaiveDate, tz_label: &str) -> (String, String) {
    let (s, e) = crate::tz::day_bounds_utc(tz_label, start_date, end_date);
    (s.to_rfc3339(), e.to_rfc3339())
}

fn format_duration_compact(secs: u64) -> String {
    if secs == 0 {
        return "0s".to_string();
    }
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    let rem = secs % 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else if mins > 0 {
        format!("{mins}m {rem}s")
    } else {
        format!("{rem}s")
    }
}

fn format_timestamp_short(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "—" {
        return "—".to_string();
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return dt.with_timezone(&Utc).format("%Y-%m-%d %H:%M UTC").to_string();
    }
    trimmed.to_string()
}

fn email_status_pill(label: &str, bg: &str, fg: &str, border: &str) -> String {
    format!(
        "<span style=\"display:inline-block;padding:2px 7px;font-family:'Courier New',monospace;font-size:10px;font-weight:700;letter-spacing:0.6px;text-transform:uppercase;background-color:{bg};color:{fg};border:1px solid {border};white-space:nowrap;\">{}</span>",
        html_escape(label)
    )
}

fn email_status_dot(health: &str) -> String {
    let lower = health.trim().to_ascii_lowercase();
    let color = if lower == "up" || lower == "ok" {
        "#15803d"
    } else if lower == "down" || lower == "critical" || lower == "breach" || lower == "unreachable" {
        "#dc2626"
    } else if lower.starts_with("paused") {
        "#64748b"
    } else {
        "#d97706"
    };
    format!(
        "<span style=\"font-family:'DM Mono','Courier New',monospace;font-size:10px;font-weight:700;color:{color};text-transform:uppercase;white-space:nowrap;\">&#9679; {}</span>",
        html_escape(health)
    )
}

fn email_progress_bar(pct: Option<f64>, bar_color: &str, width_px: u32) -> String {
    let fill_px = match pct {
        Some(v) if v.is_finite() => ((v.clamp(0.0, 100.0) / 100.0) * f64::from(width_px)).round() as u32,
        _ => 0,
    };
    let track_bg = "#f1f5f9";
    format!(
        "<table role=\"presentation\" cellspacing=\"0\" cellpadding=\"0\" style=\"width:{width_px}px;border-collapse:collapse;background-color:{track_bg};\"><tr><td style=\"height:7px;line-height:7px;font-size:0;padding:0;background-color:{bar_color};width:{fill_px}px;\">&nbsp;</td><td style=\"height:7px;line-height:7px;font-size:0;padding:0;\">&nbsp;</td></tr></table>"
    )
}

fn email_panel(kicker: &str, title: &str, right_meta: &str, inner_html: &str) -> String {
    let right_cell = if right_meta.is_empty() {
        String::new()
    } else {
        format!(
            "<td align=\"right\" style=\"vertical-align:top;\"><span style=\"display:inline-block;padding:4px 8px;border:1px solid #e2e8f0;background-color:#f8fafc;color:#475569;font-family:'DM Mono','Courier New',monospace;font-size:10px;text-transform:uppercase;letter-spacing:0.06em;white-space:nowrap;\">{}</span></td>",
            html_escape(right_meta)
        )
    };
    format!(
        "<table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"background-color:#ffffff;border:1px solid #e2e8f0;margin-bottom:16px;\">\
         <tr><td class=\"rp-panel-pad\" style=\"padding:20px;\">\
           <table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"margin-bottom:14px;\"><tr>\
             <td style=\"vertical-align:top;\"><div style=\"font-family:'DM Mono','Courier New',monospace;font-size:9px;color:#64748b;text-transform:uppercase;letter-spacing:0.08em;margin-bottom:4px;\">{}</div><h2 style=\"margin:0;font-size:16px;font-weight:600;color:#0f172a;letter-spacing:-0.02em;\">{}</h2></td>\
             {right_cell}\
           </tr></table>\
           {inner_html}\
         </td></tr></table>",
        html_escape(kicker),
        html_escape(title)
    )
}

fn core_sensor_status_label(dev: &ModelDevice, sensor_id: &str) -> Option<String> {
    match sensor_id {
        "Ping" => dev.ping_status.clone(),
        "Http" | "Https" => dev.http_status.clone(),
        "Bandwidth" => dev.bandwidth_usage.map(|b| format!("{b:.2} Mbps")),
        "Port" => dev.port_status.clone(),
        "SslCert" => dev.ssl_status.clone(),
        "Dns" => dev.dns_status.clone(),
        "Database" => dev.db_status.clone(),
        "Ssh" => dev.ssh_status.clone(),
        "Smtp" => dev.smtp_status.clone(),
        "Ntp" => dev.ntp_status.clone(),
        "Ftp" => dev.ftp_status.clone(),
        "Jitter" => dev.jitter_status.clone(),
        "HttpLatency" => dev.http_latency.clone(),
        "PacketLoss" => dev.packet_loss.clone(),
        "CpuLoad" => dev.cpu_load.clone(),
        "DiskSpace" => dev.disk_space.clone(),
        "WebSocket" => dev.ws_status.clone(),
        _ => None,
    }
}

pub fn generate_report_from_template(
    db: &Database,
    devices: &[ModelDevice],
    tpl: &ReportTemplate,
    period_days: u32,
    schedule_id: Option<&str>,
    recipients: &str,
) -> anyhow::Result<GeneratedReport> {
    generate_report_from_template_in_tz(
        db,
        devices,
        tpl,
        period_days,
        "UTC",
        false,
        schedule_id,
        recipients,
    )
}

pub fn generate_report_from_template_in_tz(
    db: &Database,
    devices: &[ModelDevice],
    tpl: &ReportTemplate,
    period_days: u32,
    timezone: &str,
    calendar_month: bool,
    schedule_id: Option<&str>,
    recipients: &str,
) -> anyhow::Result<GeneratedReport> {
    let tz_label = normalize_timezone_label(timezone);
    let end_date = crate::tz::local_date_for_utc(&tz_label, Utc::now());
    let start_date = if calendar_month && (period_days == 30 || period_days == 0) {
        let prev = end_date
            .checked_sub_months(Months::new(1))
            .unwrap_or_else(|| end_date - ChronoDuration::days(30));
        if prev < end_date {
            prev + ChronoDuration::days(1)
        } else {
            end_date
        }
    } else {
        let days = period_days.max(1).min(365) as i64;
        end_date - ChronoDuration::days(days - 1)
    };
    let start_str = start_date.format("%Y-%m-%d").to_string();
    let end_str = end_date.format("%Y-%m-%d").to_string();
    generate_report_for_dates_with_tz(
        db,
        devices,
        tpl,
        &start_str,
        &end_str,
        timezone,
        schedule_id,
        recipients,
    )
}

pub fn generate_report_for_dates(
    db: &Database,
    devices: &[ModelDevice],
    tpl: &ReportTemplate,
    start_date_str: &str,
    end_date_str: &str,
    schedule_id: Option<&str>,
    recipients: &str,
) -> anyhow::Result<GeneratedReport> {
    generate_report_for_dates_with_tz(
        db,
        devices,
        tpl,
        start_date_str,
        end_date_str,
        "UTC",
        schedule_id,
        recipients,
    )
}

pub fn generate_report_for_dates_with_tz(
    db: &Database,
    devices: &[ModelDevice],
    tpl: &ReportTemplate,
    start_date_str: &str,
    end_date_str: &str,
    timezone: &str,
    schedule_id: Option<&str>,
    recipients: &str,
) -> anyhow::Result<GeneratedReport> {
    let tz_label = normalize_timezone_label(timezone);
    let today = crate::tz::local_date_for_utc(&tz_label, Utc::now());
    let start_date =
        NaiveDate::parse_from_str(start_date_str.trim(), "%Y-%m-%d").unwrap_or(today);
    let end_date = NaiveDate::parse_from_str(end_date_str.trim(), "%Y-%m-%d").unwrap_or(today);
    let (start_date, end_date) = if end_date < start_date {
        (end_date, start_date)
    } else {
        (start_date, end_date)
    };
    let start_str = start_date.format("%Y-%m-%d").to_string();
    let end_str = end_date.format("%Y-%m-%d").to_string();
    let (start_utc_iso, end_exclusive_utc_iso) =
        period_utc_bounds_in_tz(start_date, end_date, &tz_label);

    let cat_filters: Vec<String> = tpl
        .categories
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        .collect();
    let dev_filters: Vec<String> = tpl
        .device_ids
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let scoped_devices: Vec<&ModelDevice> = devices
        .iter()
        .filter(|d| {
            let cat_ok = cat_filters.is_empty()
                || cat_filters
                    .iter()
                    .any(|c| d.category.eq_ignore_ascii_case(c));
            let dev_ok = dev_filters.is_empty()
                || dev_filters.iter().any(|fid| {
                    d.id.as_deref() == Some(fid.as_str()) || d.name == *fid
                });
            cat_ok && dev_ok
        })
        .collect();

    let scope_desc = {
        let c_part = if cat_filters.is_empty() {
            "all categories".to_string()
        } else {
            format!("categories [{}]", cat_filters.join(", "))
        };
        let d_part = if dev_filters.is_empty() {
            "all devices".to_string()
        } else {
            format!("device filter ({})", dev_filters.join(", "))
        };
        format!("{c_part}, {d_part} ({} matched)", scoped_devices.len())
    };

    let mut allowed_ids: HashSet<String> = HashSet::new();
    let mut names_by_id: BTreeMap<String, String> = BTreeMap::new();
    let mut by_id: HashMap<String, usize> = HashMap::new();
    let mut scoped_legacy_pairs: HashSet<(String, String)> = HashSet::new();

    // Count global (lowercase_name, ip) occurrences to conservatively handle legacy rows without device_id.
    let mut global_name_ip_counts: HashMap<(String, String), usize> = HashMap::new();
    for d in devices {
        *global_name_ip_counts
            .entry((d.name.to_lowercase(), d.ip.clone()))
            .or_default() += 1;
    }

    let mut scoped_unique_name_ip: HashMap<(String, String), usize> = HashMap::new();
    for (idx, d) in scoped_devices.iter().enumerate() {
        if let Some(ref did) = d.id {
            allowed_ids.insert(did.clone());
            names_by_id.insert(did.clone(), d.name.clone());
            by_id.insert(did.clone(), idx);
        }
        let key = (d.name.to_lowercase(), d.ip.clone());
        if global_name_ip_counts.get(&key) == Some(&1) {
            scoped_unique_name_ip.insert(key.clone(), idx);
            scoped_legacy_pairs.insert(key);
        }
    }

    #[derive(Default)]
    struct Acc {
        total: u64,
        failed: u64,
        bw_sum: f64,
        bw_cnt: u64,
        last_checked: String,
    }
    #[derive(Default)]
    struct DailyAcc {
        total: u64,
        failed: u64,
        bw_sum: f64,
        bw_cnt: u64,
        bw_peak: Option<f64>,
    }
    let mut per_device: Vec<Acc> = (0..scoped_devices.len()).map(|_| Acc::default()).collect();
    let mut daily_acc: BTreeMap<NaiveDate, DailyAcc> = BTreeMap::new();

    // Expand SQL pre-filter slightly by +/- 1 day if non-UTC timezone is used, then filter strictly in Rust.
    let sql_start = (start_date - ChronoDuration::days(1)).format("%Y-%m-%d").to_string();
    let sql_end = (end_date + ChronoDuration::days(1)).format("%Y-%m-%d").to_string();

    if !scoped_devices.is_empty() {
        db.visit_sensor_logs_by_date_range(Some(&sql_start), Some(&sql_end), |entry| {
            let Some(log_date) = parse_entry_date_in_tz(&entry, &tz_label) else {
                return;
            };
            if log_date < start_date || log_date > end_date {
                return;
            }
            let ts = entry["timestamp_utc"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| entry["timestamp"].as_str())
                .unwrap_or("");
            let target_idx = if let Some(did) = entry["device_id"].as_str().filter(|s| !s.trim().is_empty()) {
                by_id.get(did).copied()
            } else {
                let dname = entry["device_name"].as_str().unwrap_or("").to_lowercase();
                let dip = entry["device_ip"].as_str().unwrap_or("").to_string();
                scoped_unique_name_ip.get(&(dname, dip)).copied()
            };
            let Some(idx) = target_idx else {
                return;
            };
            let is_down = entry["down"].as_bool().unwrap_or(false);
            let acc = &mut per_device[idx];
            acc.total += 1;
            if is_down {
                acc.failed += 1;
            }
            let day = daily_acc.entry(log_date).or_default();
            day.total += 1;
            if is_down {
                day.failed += 1;
            }
            if let Some(bw) = entry["bandwidth"]
                .as_str()
                .filter(|s| !s.trim().eq_ignore_ascii_case("N/A") && !s.trim().is_empty())
                .and_then(parse_first_number)
                .filter(|v| v.is_finite() && *v >= 0.0)
            {
                acc.bw_sum += bw;
                acc.bw_cnt += 1;
                day.bw_sum += bw;
                day.bw_cnt += 1;
                day.bw_peak = Some(day.bw_peak.map_or(bw, |p| p.max(bw)));
            }
            if !ts.is_empty() && ts > acc.last_checked.as_str() {
                acc.last_checked = ts.to_string();
            }
        })
        .map_err(|e| anyhow::anyhow!(e))?;
    }

    let mut section_errors: BTreeMap<String, String> = BTreeMap::new();
    let mut section_status: BTreeMap<String, String> = BTreeMap::new();

    let volume_rows = match db.get_traffic_volume_summary_bounded(
        &start_utc_iso,
        &end_exclusive_utc_iso,
        Some(&allowed_ids),
        Some(&names_by_id),
        true,
    ) {
        Ok(rows) => {
            section_status.insert(
                "traffic_volume".into(),
                if rows.is_empty() { "empty" } else { "ok" }.into(),
            );
            rows
        }
        Err(e) => {
            section_status.insert("traffic_volume".into(), "error".into());
            section_errors.insert("traffic_volume".into(), sanitize_delivery_error(&e.to_string()));
            Vec::new()
        }
    };
    let tickets_in_period = match db.get_tickets_bounded(
        &start_utc_iso,
        &end_exclusive_utc_iso,
        Some(&allowed_ids),
        Some(&scoped_legacy_pairs),
        true,
    ) {
        Ok(rows) => {
            section_status.insert(
                "incidents".into(),
                if rows.is_empty() { "empty" } else { "ok" }.into(),
            );
            rows
        }
        Err(e) => {
            section_status.insert("incidents".into(), "error".into());
            section_errors.insert("incidents".into(), sanitize_delivery_error(&e.to_string()));
            Vec::new()
        }
    };
    let baselines = match db.get_channel_baselines_bounded(
        Some(&start_str),
        Some(&end_str),
        Some(&allowed_ids),
        Some(&names_by_id),
        true,
    ) {
        Ok(rows) => {
            section_status.insert(
                "baselines".into(),
                if rows.is_empty() { "empty" } else { "ok" }.into(),
            );
            rows
        }
        Err(e) => {
            section_status.insert("baselines".into(), "error".into());
            section_errors.insert("baselines".into(), sanitize_delivery_error(&e.to_string()));
            Vec::new()
        }
    };
    let has_incomplete_sections = !section_errors.is_empty();

    let mut series_coverage: Vec<serde_json::Value> = Vec::new();
    if let (Some(sdt), Some(edt)) = (
        crate::tz::parse_observation_utc(&start_utc_iso),
        crate::tz::parse_observation_utc(&end_exclusive_utc_iso),
    ) {
        let span_secs = (edt - sdt).num_seconds().max(1) as u64;
        let bucket_secs = if span_secs > 48 * 3600 { 3600 } else { 300 };
        for b in baselines.iter().take(50) {
            let did = b["device_id"].as_str().unwrap_or("");
            let cid = b["channel_id"].as_str().or_else(|| b["channel_name"].as_str()).unwrap_or("");
            if !did.is_empty() && !cid.is_empty() {
                if let Ok(cov) = db.query_channel_series_with_coverage(did, cid, sdt, edt, 60, bucket_secs) {
                    series_coverage.push(json!({
                        "device_id": did,
                        "device_name": b["device_name"].as_str().unwrap_or(did),
                        "channel_id": cid,
                        "channel_name": cov.channel_name,
                        "expected_buckets": cov.expected_buckets,
                        "observed_buckets": cov.observed_buckets,
                        "coverage_pct": cov.coverage_pct,
                        "raw_samples": cov.raw_samples,
                        "rollup_buckets": cov.rollup_buckets,
                    }));
                }
            }
        }
    }

    let mut volume_by_dev_id: HashMap<String, (f64, f64, f64)> = HashMap::new();
    for vr in &volume_rows {
        let did = vr["device_id"].as_str().unwrap_or("").to_string();
        if !did.is_empty() {
            let e = volume_by_dev_id.entry(did).or_default();
            e.0 += vr["total_mb"].as_f64().unwrap_or(0.0);
            e.1 += vr["measured_mb"].as_f64().unwrap_or(0.0);
            e.2 += vr["estimated_mb"].as_f64().unwrap_or(0.0);
        }
    }

    let mut total_checks: u64 = 0;
    let mut failed_checks: u64 = 0;
    let mut bw_sum_all: f64 = 0.0;
    let mut bw_cnt_all: u64 = 0;

    for acc in &per_device {
        total_checks += acc.total;
        failed_checks += acc.failed;
        bw_sum_all += acc.bw_sum;
        bw_cnt_all += acc.bw_cnt;
    }

    let successful_checks = total_checks.saturating_sub(failed_checks);
    let insufficient_data = total_checks == 0;
    let check_success_pct: Option<f64> = if total_checks > 0 {
        Some(((successful_checks as f64 / total_checks as f64) * 10000.0).round() / 100.0)
    } else {
        None
    };
    let avg_bw_opt: Option<f64> = if bw_cnt_all > 0 {
        Some(((bw_sum_all / bw_cnt_all as f64) * 100.0).round() / 100.0)
    } else {
        None
    };

    let sla_start_dt = crate::tz::parse_observation_utc(&start_utc_iso).unwrap_or_else(Utc::now);
    let sla_end_dt = crate::tz::parse_observation_utc(&end_exclusive_utc_iso)
        .unwrap_or_else(Utc::now)
        .min(Utc::now());
    let sla_summary = db
        .compute_sla_summary(sla_start_dt, sla_end_dt, None, None, 300)
        .unwrap_or_default();
    let sla_by_device: HashMap<String, crate::models::DeviceSlaReport> = sla_summary
        .devices
        .into_iter()
        .map(|r| (r.device_id.clone(), r))
        .collect();

    let sla_target = tpl.sla_target_pct;
    let sla_met = check_success_pct.is_some_and(|pct| pct >= sla_target);
    let sla_status = if check_success_pct.is_none() {
        "insufficient_data"
    } else if sla_met {
        "met"
    } else {
        "breached"
    };
    let sla_status_label = match sla_status {
        "insufficient_data" => "Insufficient data",
        "met" => "SLA TARGET MET",
        _ => "SLA BREACH",
    };

    let snapshot_now = Utc::now();
    let snapshot_captured_at = snapshot_now.to_rfc3339();
    let snapshot_display = snapshot_now.format("%Y-%m-%d %H:%M:%S UTC").to_string();
    let mut device_rows = Vec::with_capacity(scoped_devices.len());
    let mut csv_lines = vec![
        format!(
            "# Summary: period={}..{} ({}), scope={}, checks={}, failed={}, check_success={}, sla_target={:.2}%, sla_status={}, snapshot_at={}",
            start_str,
            end_str,
            tz_label,
            scope_desc,
            total_checks,
            failed_checks,
            check_success_pct.map_or_else(|| "Insufficient data".to_string(), |u| format!("{u:.2}%")),
            sla_target,
            sla_status_label,
            snapshot_captured_at
        ),
        [
            "Device",
            "Address",
            "Category",
            "Current Snapshot",
            "Checks",
            "Failed",
            "Check Success %",
            "Avg BW Mbps",
            "Traffic Total MB",
            "Traffic Measured MB",
            "Traffic Estimated MB",
            "SLA Status",
            "Last Checked",
        ]
        .into_iter()
        .map(csv_escape)
        .collect::<Vec<_>>()
        .join(","),
    ];

    let mut hosts_up = 0usize;
    let mut hosts_down = 0usize;
    let mut hosts_paused = 0usize;
    // (total, online, down) per scoped category
    let mut category_counts: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    let mut device_table_html = String::new();

    for (idx, dev) in scoped_devices.iter().enumerate() {
        let acc = &per_device[idx];
        let t = acc.total;
        let f = acc.failed;
        let passed = t.saturating_sub(f);
        let dev_success_pct: Option<f64> = if t > 0 {
            Some(((passed as f64 / t as f64) * 10000.0).round() / 100.0)
        } else {
            None
        };
        let dev_bw: Option<f64> = if acc.bw_cnt > 0 {
            Some(((acc.bw_sum / acc.bw_cnt as f64) * 100.0).round() / 100.0)
        } else {
            None
        };
        let dev_sla_label = match dev_success_pct {
            None => "Insufficient data",
            Some(u) if u >= sla_target => "MET",
            _ => "BREACH",
        };
        let snapshot_health = if dev.paused {
            "Paused"
        } else {
            dev.health_status.as_deref().unwrap_or("Checking")
        };
        let lower_snap = snapshot_health.to_ascii_lowercase();
        let cat_entry = category_counts
            .entry(if dev.category.trim().is_empty() {
                "Uncategorized".to_string()
            } else {
                dev.category.clone()
            })
            .or_insert((0, 0, 0));
        cat_entry.0 += 1;
        if dev.paused || lower_snap.starts_with("paused") {
            hosts_paused += 1;
        } else if lower_snap == "up" || lower_snap == "ok" {
            hosts_up += 1;
            cat_entry.1 += 1;
        } else if lower_snap == "down" || lower_snap == "unreachable" || lower_snap == "critical" {
            hosts_down += 1;
            cat_entry.2 += 1;
        }

        let last = if acc.last_checked.is_empty() {
            "—"
        } else {
            acc.last_checked.as_str()
        };
        let (vol_total, vol_measured, vol_est) = dev
            .id
            .as_ref()
            .and_then(|id| volume_by_dev_id.get(id).copied())
            .unwrap_or((0.0, 0.0, 0.0));

        let pct_str = dev_success_pct
            .map_or_else(|| "Insufficient data".to_string(), |u| format!("{u:.2}%"));
        let bw_str = dev_bw.map_or_else(|| "No readings".to_string(), |b| format!("{b:.2} Mbps"));
        let bw_csv = dev_bw.map_or_else(|| "No readings".to_string(), |b| format!("{b:.2}"));

        let dev_sla = dev.id.as_ref().and_then(|id| sla_by_device.get(id));
        let dev_tw_pct = dev_sla.and_then(|s| s.time_weighted_availability_pct);
        let dev_tw_cov = dev_sla.map(|s| s.coverage_pct).unwrap_or(0.0);

        device_rows.push(json!({
            "device_id": dev.id,
            "name": dev.name,
            "ip": dev.ip,
            "category": dev.category,
            "current_health_snapshot": snapshot_health,
            "snapshot_captured_at": snapshot_captured_at,
            "checks": t,
            "passed": passed,
            "failed": f,
            "uptime_pct": dev_success_pct,
            "check_success_pct": dev_success_pct,
            "time_weighted_availability_pct": dev_tw_pct,
            "sla_coverage_pct": dev_tw_cov,
            "up_secs": dev_sla.map(|s| s.up_secs).unwrap_or(0),
            "down_secs": dev_sla.map(|s| s.down_secs).unwrap_or(0),
            "maintenance_secs": dev_sla.map(|s| s.maintenance_secs).unwrap_or(0),
            "unknown_secs": dev_sla.map(|s| s.unknown_secs).unwrap_or(0),
            "insufficient_data": t == 0,
            "availability_basis": if t == 0 { "insufficient_data" } else { "check_success" },
            "avg_bandwidth_mbps": dev_bw,
            "traffic_total_mb": (vol_total * 100.0).round() / 100.0,
            "traffic_measured_mb": (vol_measured * 100.0).round() / 100.0,
            "traffic_estimated_mb": (vol_est * 100.0).round() / 100.0,
            "last_checked": last,
        }));

        csv_lines.push(
            [
                dev.name.as_str(),
                dev.ip.as_str(),
                dev.category.as_str(),
                snapshot_health,
                &t.to_string(),
                &f.to_string(),
                &pct_str,
                &bw_csv,
                &format!("{vol_total:.2}"),
                &format!("{vol_measured:.2}"),
                &format!("{vol_est:.2}"),
                dev_sla_label,
                last,
            ]
            .into_iter()
            .map(csv_escape)
            .collect::<Vec<_>>()
            .join(","),
        );

        let bar_color = match dev_success_pct {
            None => "#cbd5e1",
            Some(u) if u >= sla_target => "#16a34a",
            Some(u) if u >= 80.0 => "#d97706",
            _ => "#dc2626",
        };
        let pct_bar = email_progress_bar(dev_success_pct, bar_color, 58);
        let snap_dot = email_status_dot(snapshot_health);
        let tw_label = dev_tw_pct
            .map(|p| format!("{p:.2}%"))
            .unwrap_or_else(|| "—".to_string());
        let vol_label = if vol_total > 0.0 {
            format!("{vol_total:.2} MB")
        } else {
            "0.00 MB".to_string()
        };
        let fail_color = if f > 0 { "#dc2626" } else { "#64748b" };

        device_table_html.push_str(&format!(
            "<tr style=\"background-color:#ffffff;\">\
             <td style=\"padding:11px 10px;border-bottom:1px solid #f1f5f9;\"><div style=\"font-weight:600;color:#0f172a;font-size:12px;\">{}</div><div style=\"font-family:'DM Mono','Courier New',monospace;font-size:11px;color:#64748b;\">{}</div></td>\
             <td style=\"padding:11px 10px;border-bottom:1px solid #f1f5f9;color:#334155;\">{}</td>\
             <td style=\"padding:11px 10px;border-bottom:1px solid #f1f5f9;\">{snap_dot}</td>\
             <td style=\"padding:11px 10px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;\"><span style=\"color:#15803d;font-weight:700;\">{passed}</span> / <span style=\"color:{fail_color};font-weight:700;\">{f}</span><div style=\"font-size:10px;color:#64748b;\">{t} total</div></td>\
             <td style=\"padding:11px 10px;border-bottom:1px solid #f1f5f9;\"><div style=\"font-family:'DM Mono','Courier New',monospace;font-weight:600;color:#0f172a;margin-bottom:4px;\">{}</div>{pct_bar}</td>\
             <td style=\"padding:11px 10px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;\"><strong style=\"color:#0f172a;\">{}</strong><div style=\"font-size:10px;color:#64748b;\">cov {dev_tw_cov:.0}%</div></td>\
             <td style=\"padding:11px 10px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;\"><div style=\"color:#0f172a;font-weight:600;\">{}</div><div style=\"font-size:10px;color:#64748b;\">{vol_label} · {}</div></td>\
             </tr>",
            html_escape(&dev.name),
            html_escape(&dev.ip),
            html_escape(&dev.category),
            html_escape(&pct_str),
            html_escape(&tw_label),
            html_escape(&bw_str),
            html_escape(&format_timestamp_short(last)),
        ));
    }

    if scoped_devices.is_empty() {
        device_table_html.push_str(
            "<tr><td colspan=\"7\" style=\"padding:18px;text-align:center;color:#64748b;background:#ffffff;\">Zero matching records for the requested filter scope.</td></tr>",
        );
    }

    let scoped_tw_up: u64 = device_rows.iter().filter_map(|r| r["up_secs"].as_u64()).sum();
    let scoped_tw_down: u64 = device_rows.iter().filter_map(|r| r["down_secs"].as_u64()).sum();
    let scoped_tw_maint: u64 = device_rows.iter().filter_map(|r| r["maintenance_secs"].as_u64()).sum();
    let scoped_tw_unknown: u64 = device_rows.iter().filter_map(|r| r["unknown_secs"].as_u64()).sum();
    let scoped_tw_obs = scoped_tw_up + scoped_tw_down;
    let scoped_tw_total = scoped_tw_obs + scoped_tw_maint + scoped_tw_unknown;
    let scoped_tw_pct = if scoped_tw_obs > 0 {
        Some(((scoped_tw_up as f64 / scoped_tw_obs as f64) * 10000.0).round() / 100.0)
    } else {
        None
    };
    let scoped_tw_cov = if scoped_tw_total > 0 {
        (((scoped_tw_obs + scoped_tw_maint) as f64 / scoped_tw_total as f64) * 10000.0).round() / 100.0
    } else {
        0.0
    };
    let (total_vol_mb, measured_vol_mb, estimated_vol_mb) = volume_by_dev_id.values().fold(
        (0.0f64, 0.0f64, 0.0f64),
        |acc, v| (acc.0 + v.0, acc.1 + v.1, acc.2 + v.2),
    );

    let has_sec = |s: &str| {
        tpl.include_sections.is_empty() || tpl.include_sections.iter().any(|x| x == s)
    };

    let mut summary_section_html = String::new();
    let mut extra_sections = String::new();

    if has_sec("summary") {
        let tw_str = scoped_tw_pct.map_or_else(|| "Insufficient data".to_string(), |v| format!("{v:.2}%"));
        let tw_bar_color = match scoped_tw_pct {
            None => "#cbd5e1",
            Some(v) if v >= sla_target => "#16a34a",
            Some(v) if v >= 80.0 => "#d97706",
            _ => "#dc2626",
        };
        let tw_bar = email_progress_bar(scoped_tw_pct, tw_bar_color, 150);

        let mut cat_rows_html = String::new();
        let scoped_total = scoped_devices.len().max(1);
        for (cat, (cnt, online, down)) in &category_counts {
            let share = (*cnt as f64 / scoped_total as f64) * 100.0;
            let bar = email_progress_bar(Some(share), if *down > 0 { "#d97706" } else { "#16a34a" }, 84);
            cat_rows_html.push_str(&format!(
                "<tr><td style=\"padding:7px 0;border-bottom:1px solid #f1f5f9;font-size:12px;color:#0f172a;font-weight:500;\">{}</td>\
                 <td style=\"padding:7px 8px;border-bottom:1px solid #f1f5f9;\">{bar}</td>\
                 <td align=\"right\" style=\"padding:7px 0;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;font-size:11px;color:#334155;white-space:nowrap;\">{online}/{cnt} up</td></tr>",
                html_escape(cat)
            ));
        }
        if category_counts.is_empty() {
            cat_rows_html.push_str(
                "<tr><td colspan=\"3\" style=\"padding:10px 0;font-size:12px;color:#64748b;\">No scoped hosts in inventory filter.</td></tr>",
            );
        }

        let up_dur = format_duration_compact(scoped_tw_up);
        let down_dur = format_duration_compact(scoped_tw_down);
        let maint_dur = format_duration_compact(scoped_tw_maint);
        let unk_dur = format_duration_compact(scoped_tw_unknown);

        let summary_inner = format!(
            "<table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"border-collapse:collapse;\"><tr>\
             <td class=\"rp-split-cell rp-split-left\" width=\"56%\" valign=\"top\" style=\"padding-right:10px;\">\
               <table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"border:1px solid #e2e8f0;background-color:#ffffff;\">\
                 <tr><td colspan=\"2\" style=\"padding:9px 12px;background-color:#f8fafc;border-bottom:1px solid #e2e8f0;font-family:'DM Mono','Courier New',monospace;font-size:10px;font-weight:700;color:#64748b;text-transform:uppercase;letter-spacing:0.08em;\">Elapsed SLA Telemetry ({scoped_tw_cov:.1}% observed)</td></tr>\
                 <tr><td style=\"padding:8px 12px;font-size:12px;color:#334155;border-bottom:1px solid #f1f5f9;\">Time-Weighted SLA</td><td align=\"right\" style=\"padding:8px 12px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;font-weight:700;color:#0f172a;\">{}<div style=\"margin-top:4px;\">{tw_bar}</div></td></tr>\
                 <tr><td style=\"padding:8px 12px;font-size:12px;color:#334155;border-bottom:1px solid #f1f5f9;\">Up / Down Duration</td><td align=\"right\" style=\"padding:8px 12px;font-family:'DM Mono','Courier New',monospace;font-size:12px;border-bottom:1px solid #f1f5f9;\"><span style=\"color:#15803d;font-weight:700;\">{up_dur}</span> / <span style=\"color:{};font-weight:700;\">{down_dur}</span></td></tr>\
                 <tr><td style=\"padding:8px 12px;font-size:12px;color:#334155;\">Maint / Unobserved</td><td align=\"right\" style=\"padding:8px 12px;font-family:'DM Mono','Courier New',monospace;font-size:12px;color:#475569;\">{maint_dur} / {unk_dur}</td></tr>\
               </table>\
             </td>\
             <td class=\"rp-split-cell rp-split-right\" width=\"44%\" valign=\"top\" style=\"padding-left:10px;\">\
               <table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"border:1px solid #e2e8f0;background-color:#ffffff;\">\
                 <tr><td style=\"padding:9px 12px;background-color:#f8fafc;border-bottom:1px solid #e2e8f0;font-family:'DM Mono','Courier New',monospace;font-size:10px;font-weight:700;color:#64748b;text-transform:uppercase;letter-spacing:0.08em;\">Category Distribution ({} hosts)</td></tr>\
                 <tr><td style=\"padding:4px 12px 8px 12px;\"><table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\">{cat_rows_html}</table></td></tr>\
               </table>\
             </td>\
             </tr></table>",
            html_escape(&tw_str),
            if scoped_tw_down > 0 { "#dc2626" } else { "#64748b" },
            scoped_devices.len()
        );
        summary_section_html = email_panel(
            "EXECUTIVE SUMMARY",
            "Time-Weighted Availability & Scope Breakdown",
            &format!("Target {sla_target:.2}%"),
            &summary_inner,
        );
    }

    if has_sec("daily_trends") {
        let mut inner = String::new();
        if daily_acc.is_empty() {
            inner.push_str("<p style=\"font-size:12px;color:#64748b;margin:0;padding:12px;border:1px solid #e2e8f0;background:#f8fafc;\">No daily check records logged in this reporting period and scope.</p>");
        } else {
            inner.push_str("<div class=\"rp-scroll\" style=\"width:100%;overflow-x:auto;\"><table width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"border-collapse:collapse;font-size:12px;\"><thead><tr style=\"background:#f8fafc;border-top:1px solid #e2e8f0;border-bottom:1px solid #e2e8f0;\"><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Date</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Passed / Fail</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Check Success</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">BW Samples</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Avg Rate</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Peak Rate</th></tr></thead><tbody>");
            for (day, dacc) in &daily_acc {
                let d_passed = dacc.total.saturating_sub(dacc.failed);
                let d_pct = if dacc.total > 0 {
                    Some(((d_passed as f64 / dacc.total as f64) * 10000.0).round() / 100.0)
                } else {
                    None
                };
                let d_avg = if dacc.bw_cnt > 0 {
                    format!("{:.2} Mbps", dacc.bw_sum / dacc.bw_cnt as f64)
                } else {
                    "—".into()
                };
                let d_peak = dacc
                    .bw_peak
                    .map(|p| format!("{p:.2} Mbps"))
                    .unwrap_or_else(|| "—".into());
                let bar_c = match d_pct {
                    None => "#cbd5e1",
                    Some(v) if v >= sla_target => "#16a34a",
                    Some(v) if v >= 80.0 => "#d97706",
                    _ => "#dc2626",
                };
                let bar = email_progress_bar(d_pct, bar_c, 64);
                let pct_txt = d_pct.map_or_else(|| "Insufficient data".to_string(), |v| format!("{v:.2}%"));
                inner.push_str(&format!(
                    "<tr style=\"background-color:#ffffff;\">\
                     <td style=\"padding:10px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;font-weight:700;color:#0f172a;\">{day}</td>\
                     <td style=\"padding:10px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;\"><span style=\"color:#15803d;font-weight:700;\">{d_passed}</span> / <span style=\"color:{};font-weight:700;\">{}</span></td>\
                     <td style=\"padding:10px;border-bottom:1px solid #f1f5f9;\"><div style=\"font-family:'DM Mono','Courier New',monospace;font-weight:600;margin-bottom:4px;\">{pct_txt}</div>{bar}</td>\
                     <td style=\"padding:10px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;\">{}</td>\
                     <td style=\"padding:10px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;\">{d_avg}</td>\
                     <td style=\"padding:10px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;\">{d_peak}</td></tr>",
                    if dacc.failed > 0 { "#dc2626" } else { "#64748b" },
                    dacc.failed,
                    dacc.bw_cnt,
                ));
            }
            inner.push_str("</tbody></table></div>");
        }
        extra_sections.push_str(&email_panel(
            "DAILY TELEMETRY",
            "Daily Check Success & Bandwidth Trends",
            &format!("{} active days", daily_acc.len()),
            &inner,
        ));
    }

    if has_sec("sensors") {
        let mut inner = String::new();
        if scoped_devices.is_empty() {
            inner.push_str("<p style=\"font-size:12px;color:#64748b;margin:0;padding:12px;border:1px solid #e2e8f0;background:#f8fafc;\">Zero devices match the requested filter scope.</p>");
        } else {
            inner.push_str("<div class=\"rp-scroll\" style=\"width:100%;overflow-x:auto;\"><table width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"border-collapse:collapse;font-size:12px;\"><thead><tr style=\"background:#f8fafc;border-top:1px solid #e2e8f0;border-bottom:1px solid #e2e8f0;\"><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Device</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Snapshot</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Attached Sensors &amp; Latest Readings</th></tr></thead><tbody>");
            for dev in scoped_devices.iter().take(40) {
                let attachments = ModelDevice::effective_attachments_from(
                    &dev.sensors,
                    &dev.prtg_sensors,
                    &dev.sensor_instances,
                );
                let mut sensor_chips = String::new();
                for att in attachments.iter().take(12) {
                    let reading = dev
                        .sensor_readings
                        .get(&att.id)
                        .cloned()
                        .or_else(|| {
                            if att.kind == "core" {
                                core_sensor_status_label(dev, &att.sensor_id)
                            } else {
                                None
                            }
                        })
                        .unwrap_or_else(|| "Scheduled".to_string());
                    let r_low = reading.to_ascii_lowercase();
                    let (c_bg, c_fg, c_bd) = if r_low.contains("down")
                        || r_low.contains("fail")
                        || r_low.contains("error")
                        || r_low.contains("expired")
                    {
                        ("#fef2f2", "#dc2626", "#fecaca")
                    } else if r_low == "up" || r_low.starts_with("up ") || r_low == "ok" || r_low.contains("valid") {
                        ("#ecfdf5", "#15803d", "#bbf7d0")
                    } else {
                        ("#f8fafc", "#334155", "#e2e8f0")
                    };
                    let label = format!("{}: {}", att.sensor_id, reading);
                    sensor_chips.push_str(&format!(
                        "<span style=\"display:inline-block;margin:2px 4px 2px 0;padding:3px 7px;font-family:'DM Mono','Courier New',monospace;font-size:10px;background:{c_bg};color:{c_fg};border:1px solid {c_bd};\">{}</span>",
                        html_escape(&label)
                    ));
                }
                if attachments.len() > 12 {
                    sensor_chips.push_str(&format!(
                        "<span style=\"display:inline-block;margin:2px 0;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;\">+{} more</span>",
                        attachments.len() - 12
                    ));
                }
                if sensor_chips.is_empty() {
                    sensor_chips.push_str("<span style=\"color:#64748b;font-size:11px;\">No sensors attached</span>");
                }
                let snap = if dev.paused {
                    "Paused"
                } else {
                    dev.health_status.as_deref().unwrap_or("Checking")
                };
                inner.push_str(&format!(
                    "<tr style=\"background-color:#ffffff;\"><td style=\"padding:10px;border-bottom:1px solid #f1f5f9;font-weight:600;color:#0f172a;white-space:nowrap;\">{}</td><td style=\"padding:10px;border-bottom:1px solid #f1f5f9;\">{}</td><td style=\"padding:10px;border-bottom:1px solid #f1f5f9;\">{sensor_chips}</td></tr>",
                    html_escape(&dev.name),
                    email_status_dot(snap),
                ));
            }
            inner.push_str("</tbody></table></div>");
        }
        extra_sections.push_str(&email_panel(
            "SENSOR AUDIT",
            "Configured Probes, TLS & Check Inventory",
            &format!("{} scoped devices", scoped_devices.len()),
            &inner,
        ));
    }

    if has_sec("traffic_volume") {
        let mut inner = String::new();
        if volume_rows.is_empty() {
            inner.push_str("<p style=\"font-size:12px;color:#64748b;margin:0;padding:12px;border:1px solid #e2e8f0;background:#f8fafc;\">No traffic volume records in this reporting period and scope.</p>");
        } else {
            let max_mb = volume_rows
                .iter()
                .filter_map(|v| v["total_mb"].as_f64())
                .fold(0.0f64, f64::max)
                .max(0.01);
            inner.push_str("<div class=\"rp-scroll\" style=\"width:100%;overflow-x:auto;\"><table width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"border-collapse:collapse;font-size:12px;\"><thead><tr style=\"background:#f8fafc;border-top:1px solid #e2e8f0;border-bottom:1px solid #e2e8f0;\"><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Device</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Total (MB)</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Measured / Estimated</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Avg Rate</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Peak Rate</th></tr></thead><tbody>");
            for vr in volume_rows.iter().take(20) {
                let dname = vr["device_name"].as_str().unwrap_or("");
                let total_mb = vr["total_mb"].as_f64().unwrap_or(0.0);
                let meas_mb = vr["measured_mb"].as_f64().unwrap_or(0.0);
                let est_mb = vr["estimated_mb"].as_f64().unwrap_or(0.0);
                let avg = vr["avg_mbps"].as_f64().unwrap_or(0.0);
                let peak = vr["peak_mbps"].as_f64().unwrap_or(0.0);
                let share_bar = email_progress_bar(Some((total_mb / max_mb) * 100.0), "#16a34a", 68);
                inner.push_str(&format!(
                    "<tr style=\"background-color:#ffffff;\"><td style=\"padding:10px;border-bottom:1px solid #f1f5f9;font-weight:600;color:#0f172a;\">{}</td><td style=\"padding:10px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;\"><div style=\"font-weight:700;margin-bottom:4px;\">{total_mb:.2} MB</div>{share_bar}</td><td style=\"padding:10px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;\">{meas_mb:.2} MB meas / {est_mb:.2} MB est</td><td style=\"padding:10px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;\">{avg:.2} Mbps</td><td style=\"padding:10px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;\">{peak:.2} Mbps</td></tr>",
                    html_escape(dname)
                ));
            }
            inner.push_str("</tbody></table></div>");
        }
        extra_sections.push_str(&email_panel(
            "TRAFFIC LEDGER",
            "Transferred Volume & Bandwidth Ledger (Period Bounded)",
            &format!("{total_vol_mb:.2} MB total"),
            &inner,
        ));
    }

    if has_sec("incidents") || has_sec("tickets") {
        let mut inner = String::new();
        if tickets_in_period.is_empty() {
            inner.push_str("<p style=\"font-size:12px;color:#64748b;margin:0;padding:12px;border:1px solid #e2e8f0;background:#f8fafc;\">No incidents recorded in this reporting period and scope.</p>");
        } else {
            inner.push_str("<div class=\"rp-scroll\" style=\"width:100%;overflow-x:auto;\"><table width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"border-collapse:collapse;font-size:12px;\"><thead><tr style=\"background:#f8fafc;border-top:1px solid #e2e8f0;border-bottom:1px solid #e2e8f0;\"><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Device</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Title</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Severity</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Status</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Created At</th></tr></thead><tbody>");
            for tk in tickets_in_period.iter().take(20) {
                let sev_lower = tk.severity.to_ascii_lowercase();
                let sev_pill = if sev_lower == "critical" || sev_lower == "high" {
                    email_status_pill(&tk.severity, "#fef2f2", "#dc2626", "#fecaca")
                } else if sev_lower == "warning" || sev_lower == "medium" {
                    email_status_pill(&tk.severity, "#fffbeb", "#b45309", "#fde68a")
                } else {
                    email_status_pill(&tk.severity, "#f1f5f9", "#475569", "#cbd5e1")
                };
                let st_dot = email_status_dot(&tk.status);
                inner.push_str(&format!(
                    "<tr style=\"background-color:#ffffff;\"><td style=\"padding:10px;border-bottom:1px solid #f1f5f9;font-weight:600;color:#0f172a;\">{}</td><td style=\"padding:10px;border-bottom:1px solid #f1f5f9;color:#334155;\">{}</td><td style=\"padding:10px;border-bottom:1px solid #f1f5f9;\">{sev_pill}</td><td style=\"padding:10px;border-bottom:1px solid #f1f5f9;\">{st_dot}</td><td style=\"padding:10px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;color:#475569;white-space:nowrap;\">{}</td></tr>",
                    html_escape(&tk.device_name),
                    html_escape(&tk.title),
                    html_escape(&format_timestamp_short(&tk.created_at)),
                ));
            }
            inner.push_str("</tbody></table></div>");
        }
        extra_sections.push_str(&email_panel(
            "INCIDENT TIMELINE",
            "Incidents & Tickets in Period",
            &format!("{} logged", tickets_in_period.len()),
            &inner,
        ));
    }

    if has_sec("baselines") {
        let mut inner = String::new();
        if baselines.is_empty() {
            inner.push_str("<p style=\"font-size:12px;color:#64748b;margin:0;padding:12px;border:1px solid #e2e8f0;background:#f8fafc;\">Insufficient channel baseline samples in this reporting period and scope.</p>");
        } else {
            inner.push_str("<div class=\"rp-scroll\" style=\"width:100%;overflow-x:auto;\"><table width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"border-collapse:collapse;font-size:12px;\"><thead><tr style=\"background:#f8fafc;border-top:1px solid #e2e8f0;border-bottom:1px solid #e2e8f0;\"><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Device</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Channel</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Mean</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Latest</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Coverage</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">State</th></tr></thead><tbody>");
            for b in baselines.iter().take(20) {
                let anom = b["anomaly"].as_bool().unwrap_or(false);
                let did = b["device_id"].as_str().unwrap_or("");
                let cid = b["channel_id"].as_str().or_else(|| b["channel_name"].as_str()).unwrap_or("");
                let cov_opt = series_coverage
                    .iter()
                    .find(|c| c["device_id"].as_str() == Some(did) && c["channel_id"].as_str() == Some(cid))
                    .and_then(|c| c["coverage_pct"].as_f64());
                let cov_pct = cov_opt.map(|v| format!("{v:.1}%")).unwrap_or_else(|| "N/A".into());
                let cov_bar = email_progress_bar(cov_opt, "#16a34a", 52);
                let state_pill = if anom {
                    email_status_pill("ANOMALY", "#fef2f2", "#dc2626", "#fecaca")
                } else {
                    email_status_pill("NORMAL", "#ecfdf5", "#15803d", "#bbf7d0")
                };
                inner.push_str(&format!(
                    "<tr style=\"background-color:#ffffff;\"><td style=\"padding:10px;border-bottom:1px solid #f1f5f9;font-weight:600;color:#0f172a;\">{}</td><td style=\"padding:10px;border-bottom:1px solid #f1f5f9;\">{}</td><td style=\"padding:10px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;\">{:.2} {}</td><td style=\"padding:10px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;\">{:.2} {}</td><td style=\"padding:10px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;\">{}<div style=\"margin-top:4px;\">{cov_bar}</div></td><td style=\"padding:10px;border-bottom:1px solid #f1f5f9;\">{state_pill}</td></tr>",
                    html_escape(b["device_name"].as_str().unwrap_or("")),
                    html_escape(b["channel_name"].as_str().unwrap_or("")),
                    b["mean"].as_f64().unwrap_or(0.0),
                    html_escape(b["unit"].as_str().unwrap_or("")),
                    b["latest"].as_f64().unwrap_or(0.0),
                    html_escape(b["unit"].as_str().unwrap_or("")),
                    html_escape(&cov_pct),
                ));
            }
            inner.push_str("</tbody></table></div>");
        }
        extra_sections.push_str(&email_panel(
            "PERFORMANCE BASELINES",
            "Channel Anomaly Baselines & Series Coverage (Period Bounded)",
            &format!("{} baselines", baselines.len()),
            &inner,
        ));
    }

    if !series_coverage.is_empty() {
        let cov_txt = series_coverage
            .iter()
            .take(10)
            .map(|c| {
                format!(
                    "{}/{}: {:.1}%",
                    c["device_name"].as_str().unwrap_or(""),
                    c["channel_name"].as_str().unwrap_or(""),
                    c["coverage_pct"].as_f64().unwrap_or(0.0)
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        csv_lines.insert(1, format!("# Series-Coverage: {cov_txt}"));
    }

    if has_incomplete_sections {
        let errs = section_errors
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect::<Vec<_>>()
            .join("; ");
        extra_sections.insert_str(
            0,
            &format!(
                "<div style=\"margin:14px 0;padding:10px 14px;background:#fef2f2;border:1px solid #fecaca;color:#991b1b;font-size:12px;\"><strong>Incomplete Report Sections:</strong> Some sections failed to load and are retryable: {}</div>",
                html_escape(&errs)
            ),
        );
        csv_lines.insert(
            1,
            format!(
                "# Incomplete-Sections: {}",
                section_errors
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        );
    }

    csv_lines.push(format!(
        "# Time-Weighted SLA: availability={}, coverage={:.2}%, up_secs={}, down_secs={}, maintenance_secs={}, unknown_secs={}",
        scoped_tw_pct.map_or_else(|| "Insufficient data".to_string(), |v| format!("{v:.2}%")),
        scoped_tw_cov,
        scoped_tw_up,
        scoped_tw_down,
        scoped_tw_maint,
        scoped_tw_unknown
    ));

    let (sla_badge_bg, sla_badge_fg, sla_badge_bd, sla_badge_txt) = match sla_status {
        "insufficient_data" => ("#fffbeb", "#92400e", "#fde68a", "INSUFFICIENT DATA"),
        "met" => ("#ecfdf5", "#15803d", "#86efac", "SLA TARGET MET"),
        _ => ("#fef2f2", "#dc2626", "#fecaca", "SLA BREACH"),
    };

    let availability_card_val =
        check_success_pct.map_or_else(|| "Insufficient data".to_string(), |u| format!("{u:.2}%"));
    let tw_card_val =
        scoped_tw_pct.map_or_else(|| "Insufficient data".to_string(), |u| format!("{u:.2}%"));
    let avg_bw_card_val =
        avg_bw_opt.map_or_else(|| "No readings".to_string(), |b| format!("{b:.2} Mbps"));

    let sla_table_block = if has_sec("sla_table") || has_sec("bandwidth") {
        let inner = format!(
            "<div class=\"rp-scroll\" style=\"width:100%;overflow-x:auto;\">\
             <table width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"border-collapse:collapse;font-size:12px;\">\
             <thead><tr style=\"background:#f8fafc;border-top:1px solid #e2e8f0;border-bottom:1px solid #e2e8f0;\"><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Device &amp; Address</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Category</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Snapshot</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Passed / Fail</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Check Success</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">TW SLA</th><th align=\"left\" style=\"padding:9px 10px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;\">Avg BW &amp; Volume</th></tr></thead>\
             <tbody>{device_table_html}</tbody></table></div>"
        );
        email_panel(
            "DEVICE AVAILABILITY BREAKDOWN",
            "Device Check Success, SLA & Throughput",
            &format!("{} hosts", scoped_devices.len()),
            &inner,
        )
    } else {
        String::new()
    };

    let daily_trends_json: Vec<serde_json::Value> = daily_acc
        .iter()
        .map(|(day, dacc)| {
            let passed = dacc.total.saturating_sub(dacc.failed);
            let pct = if dacc.total > 0 {
                Some(((passed as f64 / dacc.total as f64) * 10000.0).round() / 100.0)
            } else {
                None
            };
            json!({
                "date": day.to_string(),
                "total_checks": dacc.total,
                "passed_checks": passed,
                "failed_checks": dacc.failed,
                "check_success_pct": pct,
                "bandwidth_samples": dacc.bw_cnt,
                "avg_bandwidth_mbps": (dacc.bw_cnt > 0).then(|| ((dacc.bw_sum / dacc.bw_cnt as f64) * 100.0).round() / 100.0),
                "peak_bandwidth_mbps": dacc.bw_peak.map(|p| (p * 100.0).round() / 100.0),
            })
        })
        .collect();

    let summary_json = json!({
        "team": tpl.team,
        "template_name": tpl.name,
        "period_start": start_str,
        "period_end": end_str,
        "timezone": tz_label,
        "scope_filter": scope_desc,
        "snapshot_scope": scope_desc,
        "snapshot_captured_at": snapshot_captured_at,
        "scoped_devices": scoped_devices.len(),
        "total_checks": total_checks,
        "successful_checks": successful_checks,
        "failed_checks": failed_checks,
        "insufficient_data": insufficient_data,
        "uptime_pct": check_success_pct,
        "check_success_pct": check_success_pct,
        "time_weighted_availability_pct": scoped_tw_pct,
        "sla_coverage_pct": scoped_tw_cov,
        "up_secs": scoped_tw_up,
        "down_secs": scoped_tw_down,
        "maintenance_secs": scoped_tw_maint,
        "unknown_secs": scoped_tw_unknown,
        "availability_basis": if insufficient_data { "insufficient_data" } else { "check_success" },
        "availability_note": "Check-success ratio over logged polls in the requested period",
        "sla_target_pct": sla_target,
        "sla_met": sla_met,
        "sla_status": sla_status,
        "avg_bandwidth_mbps": avg_bw_opt,
        "total_volume_mb": (total_vol_mb * 100.0).round() / 100.0,
        "measured_volume_mb": (measured_vol_mb * 100.0).round() / 100.0,
        "estimated_volume_mb": (estimated_vol_mb * 100.0).round() / 100.0,
        "daily_trends": daily_trends_json,
        "devices": device_rows,
        "volume_summary": volume_rows,
        "tickets": tickets_in_period,
        "baselines": baselines,
        "series_coverage": series_coverage,
        "section_status": section_status,
        "section_errors": section_errors,
        "has_incomplete_sections": has_incomplete_sections,
        "timezone_policy": "dst_aware_gap_shift_fold_earliest",
    });

    let logo_uri = rustping_logo_data_uri();
    let console_cta_btn = std::env::var("RUSTPING_PUBLIC_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
        .map(|base| format!(
            "<a href=\"{}/#/reports\" style=\"display:inline-block;background-color:#15803d;color:#ffffff;text-decoration:none;font-size:11px;font-weight:700;padding:8px 14px;border:1px solid #15803d;white-space:nowrap;\">Open Console</a>",
            html_escape(&base)
        ))
        .unwrap_or_default();

    let header_subtitle = if tpl.header_note.trim().is_empty() {
        format!("Scheduled SLA, uptime, and telemetry digest for the {} team.", tpl.team)
    } else {
        tpl.header_note.clone()
    };
    let footer_note_display = if tpl.footer_note.trim().is_empty() {
        "Generated by RustPing Scheduled Reporting Engine".to_string()
    } else {
        tpl.footer_note.clone()
    };
    let host_summary_line = format!("{hosts_up} Up · {hosts_down} Down · {hosts_paused} Paused");
    let sla_pill_html = email_status_pill(sla_badge_txt, sla_badge_bg, sla_badge_fg, sla_badge_bd);
    let team_pill_html = email_status_pill(&format!("{} Team", tpl.team), "#f8fafc", "#475569", "#e2e8f0");
    let fail_card_color = if failed_checks > 0 { "#dc2626" } else { "#0f172a" };
    let fail_sub_color = if failed_checks > 0 || !tickets_in_period.is_empty() { "#dc2626" } else { "#64748b" };
    let fail_sub_text = if failed_checks > 0 || !tickets_in_period.is_empty() {
        format!("{} incidents recorded in period", tickets_in_period.len())
    } else {
        "Zero incidents recorded in period".to_string()
    };

    let rendered_html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>RustPing | {team_esc} Report: {tpl_name}</title>
<style>
  @media only screen and (max-width: 680px) {{
    html, body {{ overflow-x: hidden !important; width: 100% !important; }}
    .rp-outer-pad {{ padding: 0 !important; }}
    .rp-outer-pad, .rp-outer-pad > tbody, .rp-outer-pad > tbody > tr, .rp-outer-pad > tbody > tr > td {{ display: block !important; width: 100% !important; box-sizing: border-box !important; }}
    .rp-card, .rp-card > tbody, .rp-card > tbody > tr, .rp-card > tbody > tr > td {{ display: block !important; width: 100% !important; max-width: 100% !important; box-sizing: border-box !important; }}
    .rp-body-pad {{ padding: 14px 10px !important; }}
    .rp-panel-pad {{ padding: 14px !important; }}
    .rp-hdr-brand {{ display: block !important; width: 100% !important; }}
    .rp-hdr-meta {{ display: block !important; width: 100% !important; text-align: left !important; padding-top: 8px !important; }}
    .rp-title-actions {{ display: block !important; width: 100% !important; text-align: left !important; padding-top: 10px !important; }}
    .rp-ctx-row td {{ display: block !important; width: 100% !important; box-sizing: border-box !important; white-space: normal !important; }}
    .rp-kpi-cell {{ display: block !important; width: 100% !important; box-sizing: border-box !important; border-right: 0 !important; border-bottom: 1px solid #e2e8f0 !important; }}
    .rp-kpi-cell:last-child {{ border-bottom: 0 !important; }}
    .rp-split-cell {{ display: block !important; width: 100% !important; box-sizing: border-box !important; padding-left: 0 !important; padding-right: 0 !important; margin-bottom: 10px !important; }}
    .rp-scroll {{ width: 100% !important; max-width: 100% !important; overflow-x: auto !important; -webkit-overflow-scrolling: touch !important; }}
  }}
</style>
</head>
<body style="margin:0;padding:0;background-color:#f5f7fa;font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#0f172a;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" class="rp-outer-pad" style="background-color:#f5f7fa;padding:24px 12px;">
    <tr>
      <td align="center">
        <table role="presentation" width="840" cellspacing="0" cellpadding="0" class="rp-card" style="max-width:840px;width:100%;background-color:#f5f7fa;">
          <!-- White Software-Matched Topbar -->
          <tr>
            <td style="background-color:#ffffff;border:1px solid #e2e8f0;padding:14px 22px;">
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0">
                <tr>
                  <td class="rp-hdr-brand" style="vertical-align:middle;white-space:nowrap;">
                    <img src="{logo_uri}" width="26" height="26" alt="RustPing" style="display:inline-block;width:26px;height:26px;vertical-align:middle;margin-right:10px;border:0;" />
                    <span style="font-family:'DM Mono','Courier New',monospace;font-size:14px;font-weight:700;letter-spacing:0.14em;color:#0f172a;vertical-align:middle;">RUST</span><span style="font-family:'DM Mono','Courier New',monospace;font-size:14px;font-weight:500;letter-spacing:0.14em;color:#64748b;vertical-align:middle;">PING</span>
                  </td>
                  <td class="rp-hdr-meta" align="right" style="vertical-align:middle;">
                    <span style="font-family:'DM Mono','Courier New',monospace;font-size:10px;letter-spacing:0.1em;color:#64748b;text-transform:uppercase;">RUSTPING &gt; <strong style="color:#0f172a;">REPORTS</strong></span>
                    &nbsp;&nbsp;{sla_pill_html}
                  </td>
                </tr>
              </table>
            </td>
          </tr>

          <!-- Main Software Canvas Body -->
          <tr>
            <td class="rp-body-pad" style="padding:20px 0 0 0;">
              <!-- Page Title Bar (identical to Reports view header) -->
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="margin-bottom:16px;">
                <tr>
                  <td style="vertical-align:bottom;">
                    <div style="margin-bottom:6px;">{team_pill_html}</div>
                    <h1 style="margin:0 0 4px 0;font-size:26px;line-height:1.15;font-weight:700;letter-spacing:-0.03em;color:#0f172a;">{tpl_name}</h1>
                    <p style="margin:0;font-size:13px;color:#64748b;">{header_sub}</p>
                  </td>
                  <td class="rp-title-actions" align="right" style="vertical-align:bottom;white-space:nowrap;">
                    {console_cta_btn}
                  </td>
                </tr>
              </table>

              <!-- Compact White Filter & Scope Bar -->
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background-color:#ffffff;border:1px solid #e2e8f0;margin-bottom:16px;">
                <tr class="rp-ctx-row">
                  <td style="padding:10px 14px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;width:13%;">Period</td>
                  <td style="padding:10px 14px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;font-size:12px;font-weight:600;color:#0f172a;width:41%;white-space:nowrap;">{start_str} &rarr; {end_str} ({tz_label})</td>
                  <td style="padding:10px 14px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;width:14%;">SLA Target</td>
                  <td style="padding:10px 14px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;font-size:12px;font-weight:700;color:#15803d;width:32%;">{sla_target:.2}%</td>
                </tr>
                <tr class="rp-ctx-row">
                  <td style="padding:10px 14px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;">Scope</td>
                  <td style="padding:10px 14px;font-size:12px;color:#334155;">{scope_desc}</td>
                  <td style="padding:10px 14px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;">Captured</td>
                  <td style="padding:10px 14px;font-family:'DM Mono','Courier New',monospace;font-size:11px;color:#475569;white-space:nowrap;">{snapshot_captured_at}</td>
                </tr>
              </table>

              <!-- Connected 4-Column .metric-grid (Exact Console KPI Strip) -->
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background-color:#ffffff;border:1px solid #e2e8f0;border-collapse:collapse;table-layout:fixed;margin-bottom:16px;">
                <tr>
                  <td class="rp-kpi-cell" width="25%" valign="top" style="padding:16px 18px;border-right:1px solid #e2e8f0;">
                    <div style="font-family:'DM Mono','Courier New',monospace;font-size:9px;color:#64748b;text-transform:uppercase;letter-spacing:0.08em;margin-bottom:8px;">Hosts In Scope</div>
                    <div style="font-size:24px;font-weight:600;letter-spacing:-0.03em;color:#0f172a;line-height:1.1;margin-bottom:10px;">{scoped_cnt}</div>
                    <div style="font-size:11px;color:#64748b;"><strong style="color:#15803d;">{hosts_up}</strong> online · {host_summary_line}</div>
                  </td>
                  <td class="rp-kpi-cell" width="25%" valign="top" style="padding:16px 18px;border-right:1px solid #e2e8f0;">
                    <div style="font-family:'DM Mono','Courier New',monospace;font-size:9px;color:#64748b;text-transform:uppercase;letter-spacing:0.08em;margin-bottom:8px;">Check Success Rate</div>
                    <div style="font-size:24px;font-weight:600;letter-spacing:-0.03em;color:#0f172a;line-height:1.1;margin-bottom:10px;">{avail_val}</div>
                    <div style="font-size:11px;color:#64748b;"><strong style="color:#15803d;">{successful_checks}</strong> of {total_checks} checks passed</div>
                  </td>
                  <td class="rp-kpi-cell" width="25%" valign="top" style="padding:16px 18px;border-right:1px solid #e2e8f0;">
                    <div style="font-family:'DM Mono','Courier New',monospace;font-size:9px;color:#64748b;text-transform:uppercase;letter-spacing:0.08em;margin-bottom:8px;">Failed Checks</div>
                    <div style="font-size:24px;font-weight:600;letter-spacing:-0.03em;color:{fail_card_color};line-height:1.1;margin-bottom:10px;">{failed_checks}</div>
                    <div style="font-size:11px;color:{fail_sub_color};">{fail_sub_text}</div>
                  </td>
                  <td class="rp-kpi-cell" width="25%" valign="top" style="padding:16px 18px;">
                    <div style="font-family:'DM Mono','Courier New',monospace;font-size:9px;color:#64748b;text-transform:uppercase;letter-spacing:0.08em;margin-bottom:8px;">Time-Weighted &amp; BW</div>
                    <div style="font-size:24px;font-weight:600;letter-spacing:-0.03em;color:#0f172a;line-height:1.1;margin-bottom:10px;">{tw_val}</div>
                    <div style="font-size:11px;color:#64748b;"><strong style="color:#15803d;">{avg_bw_val}</strong> · {total_vol_mb:.2} MB ({measured_vol_mb:.2} MB meas)</div>
                  </td>
                </tr>
              </table>

              <!-- Separate White Panel Cards Matching Software UI -->
              {summary_section_html}
              {sla_table_block}
              {extra_sections}

              <!-- White Console Footer -->
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background-color:#ffffff;border:1px solid #e2e8f0;">
                <tr>
                  <td style="padding:14px 20px;">
                    <table role="presentation" width="100%" cellspacing="0" cellpadding="0">
                      <tr>
                        <td style="vertical-align:middle;font-size:11px;color:#334155;font-weight:500;">
                          <img src="{logo_uri}" width="16" height="16" alt="" style="display:inline-block;width:16px;height:16px;vertical-align:middle;margin-right:8px;border:0;" />
                          <span style="vertical-align:middle;">&copy; 2026 RustPing. All rights reserved.</span>
                        </td>
                        <td align="right" style="vertical-align:middle;font-size:11px;color:#64748b;">
                          {footer_note}
                        </td>
                      </tr>
                    </table>
                    <div style="margin-top:6px;padding-top:6px;border-top:1px solid #f1f5f9;font-size:10px;color:#64748b;">
                      Check-success % reflects logged poll pass ratio in the requested window; Time-weighted SLA measures elapsed interval coverage.
                    </div>
                  </td>
                </tr>
              </table>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"#,
        logo_uri = logo_uri,
        team_esc = html_escape(&tpl.team),
        sla_pill_html = sla_pill_html,
        team_pill_html = team_pill_html,
        tpl_name = html_escape(&tpl.name),
        header_sub = html_escape(&header_subtitle),
        console_cta_btn = console_cta_btn,
        start_str = html_escape(&start_str),
        end_str = html_escape(&end_str),
        tz_label = html_escape(&tz_label),
        sla_target = sla_target,
        scope_desc = html_escape(&scope_desc),
        snapshot_captured_at = html_escape(&snapshot_display),
        scoped_cnt = scoped_devices.len(),
        hosts_up = hosts_up,
        host_summary_line = html_escape(&host_summary_line),
        avail_val = html_escape(&availability_card_val),
        successful_checks = successful_checks,
        total_checks = total_checks,
        fail_card_color = fail_card_color,
        failed_checks = failed_checks,
        fail_sub_color = fail_sub_color,
        fail_sub_text = html_escape(&fail_sub_text),
        tw_val = html_escape(&tw_card_val),
        avg_bw_val = html_escape(&avg_bw_card_val),
        total_vol_mb = total_vol_mb,
        measured_vol_mb = measured_vol_mb,
        summary_section_html = summary_section_html,
        sla_table_block = sla_table_block,
        extra_sections = extra_sections,
        footer_note = html_escape(&footer_note_display),
    );

    let report = GeneratedReport {
        id: String::new(),
        schedule_id: schedule_id.map(ToOwned::to_owned),
        template_id: tpl.id.clone(),
        template_name: tpl.name.clone(),
        team: tpl.team.clone(),
        period_start: start_str,
        period_end: end_str,
        format: tpl.format.clone(),
        summary_json,
        rendered_html,
        rendered_csv: csv_lines.join("\r\n"),
        sla_met,
        recipients_notified: if schedule_id.is_some() {
            String::new()
        } else {
            recipients.to_string()
        },
        email_status: if schedule_id.is_some() { "pending" } else { "skipped" }.to_string(),
        email_error: None,
        email_attempted_at: None,
        webhook_status: if schedule_id.is_some() { "pending" } else { "skipped" }.to_string(),
        webhook_error: None,
        webhook_attempted_at: None,
        delivery_attempts: 0,
        delivery_state: if schedule_id.is_some() { "pending" } else { "manual" }.to_string(),
        generated_at: Utc::now().to_rfc3339(),
    };
    db.save_generated_report(&report)
        .map_err(|e| anyhow::anyhow!(e))
}

fn recompute_delivery_state(report: &GeneratedReport) -> String {
    let any_failed = report.email_status == "failed" || report.webhook_status == "failed";
    let any_sent = report.email_status == "sent" || report.webhook_status == "sent";
    if any_failed && any_sent {
        "partial_failure".to_string()
    } else if any_failed {
        "failed".to_string()
    } else if any_sent {
        "delivered".to_string()
    } else if report.schedule_id.is_some() {
        "skipped".to_string()
    } else {
        "manual".to_string()
    }
}

pub async fn deliver_generated_report_with_outcome(
    db: &Database,
    report: &mut GeneratedReport,
    sched: &ReportSchedule,
    email_service: &EmailService,
    webhook_url: Option<&str>,
    retry_failed_only: bool,
) {
    let now_iso = Utc::now().to_rfc3339();
    let do_email = sched.deliver_email
        && (!retry_failed_only || report.email_status == "failed");
    let do_webhook = sched.deliver_webhook
        && (!retry_failed_only || report.webhook_status == "failed");

    if !sched.deliver_email && report.email_status == "pending" {
        report.email_status = "disabled".to_string();
        report.email_error = None;
    } else if do_email {
        if !email_service.is_enabled().await {
            report.email_status = "disabled".to_string();
            report.email_error = Some("SMTP email sending is disabled in Settings".to_string());
        } else {
            report.email_attempted_at = Some(now_iso.clone());
            let to_addrs: Vec<String> = sched
                .recipients
                .split([',', ';'])
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.contains('@'))
                .map(ToOwned::to_owned)
                .collect();
            if !sched.recipients.trim().is_empty() && to_addrs.is_empty() {
                report.email_status = "failed".to_string();
                report.email_error = Some("No valid recipient email addresses configured".to_string());
            } else {
                let subject = format!(
                    "RustPing | {} Report: {} ({} to {})",
                    report.team, report.template_name, report.period_start, report.period_end
                );
                match email_service
                    .send_custom_html(&to_addrs, &subject, &report.rendered_html)
                    .await
                {
                    Ok(()) => {
                        report.email_status = "sent".to_string();
                        report.email_error = None;
                        if !to_addrs.is_empty() {
                            report.recipients_notified = to_addrs.join(", ");
                        }
                    }
                    Err(e) => {
                        report.email_status = "failed".to_string();
                        report.email_error = Some(sanitize_delivery_error(&e.to_string()));
                    }
                }
            }
        }
    }

    if !sched.deliver_webhook && report.webhook_status == "pending" {
        report.webhook_status = "disabled".to_string();
        report.webhook_error = None;
    } else if do_webhook {
        report.webhook_attempted_at = Some(now_iso);
        let url = webhook_url.map(str::trim).unwrap_or("");
        if url.is_empty() {
            report.webhook_status = "failed".to_string();
            report.webhook_error = Some("Webhook URL not configured".to_string());
        } else {
            let payload = json!({
                "text": format!(
                    "[RustPing Scheduled Report] {} ({}) · SLA met: {}",
                    report.template_name, report.team, report.sla_met
                ),
                "report_id": report.id,
                "team": report.team,
                "period_start": report.period_start,
                "period_end": report.period_end,
                "sla_met": report.sla_met,
                "summary": report.summary_json,
                "generated_at": report.generated_at,
            });
            match reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(5))
                .build()
            {
                Ok(c) => match c.post(url).json(&payload).send().await {
                    Ok(resp) if resp.status().is_success() => {
                        report.webhook_status = "sent".to_string();
                        report.webhook_error = None;
                    }
                    Ok(resp) => {
                        report.webhook_status = "failed".to_string();
                        report.webhook_error =
                            Some(format!("Webhook returned HTTP {}", resp.status().as_u16()));
                    }
                    Err(e) => {
                        report.webhook_status = "failed".to_string();
                        report.webhook_error = Some(sanitize_delivery_error(&e.to_string()));
                    }
                },
                Err(e) => {
                    report.webhook_status = "failed".to_string();
                    report.webhook_error = Some(sanitize_delivery_error(&e.to_string()));
                }
            }
        }
    }

    report.delivery_attempts = report.delivery_attempts.saturating_add(1);
    report.delivery_state = recompute_delivery_state(report);
    let _ = db.update_generated_report_delivery(report);
}

pub async fn deliver_generated_report(
    report: &GeneratedReport,
    sched: &ReportSchedule,
    email_service: &EmailService,
    webhook_url: Option<&str>,
) -> GeneratedReport {
    // Kept compatible signature returning updated outcome without requiring DB caller if unused.
    let mem = report.clone();
    if !sched.deliver_email && !sched.deliver_webhook {
        return mem;
    }
    if let Ok(tmp) = Database::new(":memory:") {
        let mut copy = mem;
        deliver_generated_report_with_outcome(&tmp, &mut copy, sched, email_service, webhook_url, false).await;
        return copy;
    }
    mem
}

pub fn schedule_delivery_error_summary(rep: &GeneratedReport) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(ref e) = rep.email_error {
        parts.push(format!("email: {e}"));
    }
    if let Some(ref w) = rep.webhook_error {
        parts.push(format!("webhook: {w}"));
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

pub async fn run_due_scheduled_reports(
    db: &Database,
    devices: &[ModelDevice],
    email_service: &EmailService,
    webhook_url: Option<&str>,
) {
    let now = Utc::now();
    let now_iso = now.to_rfc3339();
    let Ok(schedules) = db.get_report_schedules() else {
        return;
    };
    let templates = db.get_report_templates().unwrap_or_default();

    for mut sched in schedules {
        if !sched.enabled {
            continue;
        }
        let is_due = if sched.next_run_at.trim().is_empty() {
            true
        } else if let Ok(next_dt) = DateTime::parse_from_rfc3339(sched.next_run_at.trim()) {
            next_dt.with_timezone(&Utc) <= now
        } else {
            false
        };
        if !is_due {
            continue;
        }
        let Some(tpl) = templates.iter().find(|t| t.id == sched.template_id) else {
            continue;
        };
        let slot_key = if sched.next_run_at.trim().is_empty() {
            now.format("%Y-%m-%dT%H:%M").to_string()
        } else {
            sched.next_run_at.trim().to_string()
        };
        let next_run_iso = compute_next_run_iso_in_tz(&sched.frequency, &sched.timezone, now);
        match db.claim_report_schedule_slot(&sched.id, &slot_key, &next_run_iso, &now_iso, false) {
            Ok(true) => {}
            _ => continue,
        }
        let calendar_month = sched.frequency.eq_ignore_ascii_case("monthly");
        if let Ok(mut rep) = generate_report_from_template_in_tz(
            db,
            devices,
            tpl,
            sched.period_days,
            &sched.timezone,
            calendar_month,
            Some(&sched.id),
            "",
        ) {
            deliver_generated_report_with_outcome(
                db,
                &mut rep,
                &sched,
                email_service,
                webhook_url,
                false,
            )
            .await;
            sched.last_run_at = Some(now_iso.clone());
            sched.next_run_at = next_run_iso;
            sched.last_claimed_slot = Some(slot_key);
            sched.last_delivery_status = Some(rep.delivery_state.clone());
            sched.last_delivery_error = schedule_delivery_error_summary(&rep);
            sched.retry_count = rep.delivery_attempts.saturating_sub(1);
            let _ = db.save_report_schedule(&sched);

            let (notif_sev, notif_msg) = if rep.delivery_state == "failed" || rep.delivery_state == "partial_failure" {
                (
                    "warning",
                    format!(
                        "Period {} to {} · Delivery {}: {}",
                        rep.period_start,
                        rep.period_end,
                        rep.delivery_state,
                        sched.last_delivery_error.as_deref().unwrap_or("error"),
                    ),
                )
            } else {
                (
                    "info",
                    format!(
                        "Period {} to {} · Delivery {} · SLA met: {}",
                        rep.period_start, rep.period_end, rep.delivery_state, rep.sla_met
                    ),
                )
            };
            let _ = db.add_notification(
                &tpl.team,
                "Scheduler",
                &format!("Scheduled report generated: {}", tpl.name),
                &notif_msg,
                notif_sev,
                &Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            );
        }
    }

    // Automatic bounded retry of previously failed scheduled deliveries (without duplicating reports)
    if let Ok(retry_candidates) = db.get_retryable_generated_reports(10) {
        let latest_schedules = db.get_report_schedules().unwrap_or_default();
        for mut rep in retry_candidates {
            let Some(ref sid) = rep.schedule_id else {
                continue;
            };
            let Some(mut sched) = latest_schedules.iter().find(|s| s.id == *sid).cloned() else {
                continue;
            };
            if sched.max_retries == 0 {
                continue;
            }
            let max_attempts = sched.max_retries.saturating_add(1);
            if rep.delivery_attempts >= max_attempts {
                continue;
            }
            deliver_generated_report_with_outcome(
                db,
                &mut rep,
                &sched,
                email_service,
                webhook_url,
                true,
            )
            .await;
            sched.last_delivery_status = Some(rep.delivery_state.clone());
            sched.last_delivery_error = schedule_delivery_error_summary(&rep);
            sched.retry_count = rep.delivery_attempts.saturating_sub(1);
            let _ = db.save_report_schedule(&sched);
        }
    }
}

pub fn validate_date_or_default(input: Option<&str>, fallback: NaiveDate) -> String {
    input
        .and_then(|s| NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d").ok())
        .unwrap_or(fallback)
        .format("%Y-%m-%d")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::SensorType;

    #[test]
    fn custom_team_template_and_scheduled_generation_work_end_to_end() {
        let db = Database::new(":memory:").unwrap();
        let templates = db.get_report_templates().unwrap();
        assert!(templates.len() >= 4);

        db.save_device(&ModelDevice {
            id: Some("d-core".into()),
            name: "Core Router".into(),
            ip: "10.0.0.1".into(),
            category: "Network".into(),
            sensors: vec![SensorType::Ping, SensorType::Bandwidth],
            health_status: Some("Up".into()),
            ping_status: Some("Up".into()),
            bandwidth_usage: Some(85.2),
            ..Default::default()
        })
        .unwrap();

        let today = Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
        db.add_sensor_log(
            Some("d-core"),
            "Core Router",
            "10.0.0.1",
            "Up",
            "N/A",
            "85.20 Mbps",
            &today,
            Some("Up"),
        )
        .unwrap();
        db.record_traffic_volume(
            "d-core",
            "Core Router",
            "core:Bandwidth",
            85.2,
            25 * 1_048_576,
            &Utc::now().to_rfc3339(),
        )
        .unwrap();

        let devices = db.get_devices().unwrap();
        let netops_tpl = templates.iter().find(|t| t.team == "NetOps").unwrap();
        let generated =
            generate_report_from_template(&db, &devices, netops_tpl, 7, None, "netops@example.com")
                .unwrap();
        assert_eq!(generated.team, "NetOps");
        assert!(generated.sla_met);
        assert!(generated.rendered_html.contains("Core Router"));
        assert!(generated.rendered_html.contains("25.00 MB"));
        assert!(generated.rendered_csv.contains("Core Router"));
        assert_eq!(db.get_generated_reports(10).unwrap().len(), 1);
    }

    #[test]
    fn report_accuracy_zero_match_insufficient_data_renames_shared_ip_and_bounds() {
        let db = Database::new(":memory:").unwrap();
        db.save_device(&ModelDevice {
            id: Some("d-1".into()),
            name: "Edge A".into(),
            ip: "10.10.10.1".into(),
            category: "Network".into(),
            sensors: vec![SensorType::Ping],
            health_status: Some("Up".into()),
            ..Default::default()
        })
        .unwrap();
        db.save_device(&ModelDevice {
            id: Some("d-2".into()),
            name: "Edge B".into(),
            ip: "10.10.10.1".into(), // Shared IP!
            category: "Network".into(),
            sensors: vec![SensorType::Ping],
            health_status: Some("Down".into()),
            ..Default::default()
        })
        .unwrap();

        // Add checks for Edge A on 2026-12-07 before rename, and traffic inside vs outside 2026-12-07
        db.add_sensor_log(
            Some("d-1"),
            "Edge A",
            "10.10.10.1",
            "Up",
            "N/A",
            "12.00 Mbps",
            "2026-12-07 08:00:00",
            Some("Up"),
        )
        .unwrap();
        db.record_traffic_volume_sample(
            "d-1",
            "Edge A",
            "core:Bandwidth",
            12.0,
            10 * 1_048_576,
            "2026-12-07T12:00:00Z",
            Some("k-in"),
            Some("2026-12-07T11:59:00Z"),
            Some("2026-12-07T12:00:00Z"),
            60.0,
            "measured_delta",
            false,
        )
        .unwrap();
        // Out of period bounds (before start and after end)
        db.record_traffic_volume_sample(
            "d-1",
            "Edge A",
            "core:Bandwidth",
            99.0,
            50 * 1_048_576,
            "2026-12-06T23:59:59Z",
            Some("k-before"),
            None,
            None,
            60.0,
            "measured_delta",
            false,
        )
        .unwrap();
        db.record_traffic_volume_sample(
            "d-1",
            "Edge A",
            "core:Bandwidth",
            99.0,
            70 * 1_048_576,
            "2026-12-08T00:00:00Z",
            Some("k-after"),
            None,
            None,
            60.0,
            "measured_delta",
            false,
        )
        .unwrap();
        // Edge B traffic must remain isolated from Edge A
        db.record_traffic_volume_sample(
            "d-2",
            "Edge B",
            "core:Bandwidth",
            5.0,
            3 * 1_048_576,
            "2026-12-07T12:00:00Z",
            Some("k-b"),
            None,
            None,
            60.0,
            "measured_delta",
            false,
        )
        .unwrap();

        // Rename Edge A -> Edge A Renamed
        db.save_device(&ModelDevice {
            id: Some("d-1".into()),
            name: "Edge A Renamed".into(),
            ip: "10.10.10.1".into(),
            category: "Network".into(),
            sensors: vec![SensorType::Ping],
            health_status: Some("Up".into()),
            ..Default::default()
        })
        .unwrap();

        let devices = db.get_devices().unwrap();

        // 1. Zero-match category filter yields zero records
        let zero_tpl = ReportTemplate {
            id: "tpl-zero".into(),
            name: "Zero Filter".into(),
            team: "QA".into(),
            categories: vec!["NoSuchCategory".into()],
            sla_target_pct: 99.0,
            format: "html".into(),
            ..Default::default()
        };
        let zero_rep =
            generate_report_for_dates(&db, &devices, &zero_tpl, "2026-12-07", "2026-12-07", None, "")
                .unwrap();
        assert_eq!(zero_rep.summary_json["scoped_devices"], 0);
        assert_eq!(zero_rep.summary_json["total_checks"], 0);
        assert!(!zero_rep.sla_met);
        assert!(zero_rep.summary_json["uptime_pct"].is_null());
        assert!(!zero_rep.rendered_html.contains("Edge A"));
        assert!(!zero_rep.rendered_csv.contains("Edge A"));

        // 2. Period with zero checks -> Insufficient data, no SLA pass claim (even for device Up)
        let nodata_tpl = ReportTemplate {
            id: "tpl-nodata".into(),
            name: "Empty Day".into(),
            team: "QA".into(),
            device_ids: vec!["d-1".into()],
            sla_target_pct: 99.0,
            format: "html".into(),
            ..Default::default()
        };
        let nodata_rep =
            generate_report_for_dates(&db, &devices, &nodata_tpl, "2026-12-09", "2026-12-09", None, "")
                .unwrap();
        assert!(!nodata_rep.sla_met);
        assert_eq!(nodata_rep.summary_json["insufficient_data"], true);
        assert!(nodata_rep.summary_json["uptime_pct"].is_null());
        assert!(nodata_rep.rendered_html.contains("INSUFFICIENT DATA"));
        assert!(nodata_rep.rendered_csv.contains("Insufficient data"));

        // 3. Renamed device preserves history and bounds traffic to [2026-12-07, 2026-12-08)
        let d1_rep =
            generate_report_for_dates(&db, &devices, &nodata_tpl, "2026-12-07", "2026-12-07", None, "")
                .unwrap();
        assert_eq!(d1_rep.summary_json["total_checks"], 1);
        assert_eq!(d1_rep.summary_json["devices"][0]["name"], "Edge A Renamed");
        assert_eq!(d1_rep.summary_json["devices"][0]["traffic_total_mb"], 10.0);
        assert!(d1_rep.rendered_html.contains("10.00 MB"));
        assert!(d1_rep.rendered_csv.contains("10.00"));
        assert!(!d1_rep.rendered_html.contains("50.00 MB"));
        assert!(!d1_rep.rendered_html.contains("70.00 MB"));
        assert!(!d1_rep.rendered_html.contains("Edge B"));
    }

    #[test]
    fn monthly_calendar_recurrence_handles_month_ends_and_timezone() {
        let jan31 = Utc.with_ymd_and_hms(2026, 1, 31, 4, 30, 0).unwrap();
        // +05:30 -> 2026-01-31 10:00:00 -> +1 calendar month -> 2026-02-28 10:00:00+05:30 -> 2026-02-28T04:30:00Z
        let next = compute_next_run_iso_in_tz("monthly", "+05:30", jan31);
        let parsed = DateTime::parse_from_rfc3339(&next).unwrap().with_timezone(&Utc);
        assert_eq!(parsed, Utc.with_ymd_and_hms(2026, 2, 28, 4, 30, 0).unwrap());
    }

    #[tokio::test]
    async fn scheduled_delivery_tracks_missing_config_and_atomic_slot_claim() {
        let db = Database::new(":memory:").unwrap();
        let tpl_id = db
            .get_report_templates()
            .unwrap()
            .into_iter()
            .find(|t| t.team == "NetOps")
            .unwrap()
            .id;
        let email = EmailService::new();
        let sched = ReportSchedule {
            id: "sched-1".into(),
            name: "Daily Ops".into(),
            template_id: tpl_id,
            team: "Ops".into(),
            frequency: "daily".into(),
            timezone: "UTC".into(),
            period_days: 1,
            deliver_email: true,
            deliver_webhook: true,
            enabled: true,
            next_run_at: "2026-01-01T00:00:00Z".into(),
            max_retries: 3,
            ..Default::default()
        };
        db.save_report_schedule(&sched).unwrap();
        run_due_scheduled_reports(&db, &[], &email, None).await;
        // Archive report is still saved & downloadable despite delivery failure
        let reps = db.get_generated_reports(10).unwrap();
        assert_eq!(reps.len(), 1);
        assert_eq!(reps[0].delivery_state, "failed");
        assert_eq!(reps[0].email_status, "failed");
        assert_eq!(reps[0].webhook_status, "failed");
        assert!(reps[0].webhook_error.is_some());
        // Atomic claim prevents duplicate execution on same slot
        assert!(
            !db.claim_report_schedule_slot(
                "sched-1",
                "2026-01-01T00:00:00Z",
                "2026-01-02T00:00:00Z",
                &Utc::now().to_rfc3339(),
                false
            )
            .unwrap()
        );
    }

    #[test]
    fn smtp_report_html_renders_predefined_brand_and_all_informative_sections() {
        let db = Database::new(":memory:").unwrap();
        let dev_core = ModelDevice {
            id: Some("d-core".into()),
            name: "Core Edge FW".into(),
            ip: "10.0.1.1".into(),
            category: "Perimeter".into(),
            sensors: vec![SensorType::Ping, SensorType::Http, SensorType::SslCert],
            health_status: Some("Up".into()),
            ping_status: Some("Up".into()),
            http_status: Some("Up (200)".into()),
            ssl_status: Some("Valid (45d)".into()),
            ..Default::default()
        };
        let dev_other = ModelDevice {
            id: Some("d-other".into()),
            name: "OutOfScopeSwitch".into(),
            ip: "10.0.2.2".into(),
            category: "Access".into(),
            sensors: vec![SensorType::Ping],
            health_status: Some("Down".into()),
            ..Default::default()
        };
        db.save_device(&dev_core).unwrap();
        db.save_device(&dev_other).unwrap();

        db.add_sensor_log(
            Some("d-core"),
            "Core Edge FW",
            "10.0.1.1",
            "Up",
            "Up",
            "42.50 Mbps",
            "2026-12-09 10:00:00",
            Some("Up"),
        )
        .unwrap();
        db.add_sensor_log(
            Some("d-core"),
            "Core Edge FW",
            "10.0.1.1",
            "Up",
            "Down",
            "18.00 Mbps",
            "2026-12-09 11:00:00",
            Some("Down"),
        )
        .unwrap();
        db.record_traffic_volume_sample(
            "d-core",
            "Core Edge FW",
            "core:Bandwidth",
            42.5,
            12 * 1_048_576,
            "2026-12-09T10:30:00Z",
            Some("vol-1"),
            Some("2026-12-09T10:29:00Z"),
            Some("2026-12-09T10:30:00Z"),
            60.0,
            "measured_delta",
            false,
        )
        .unwrap();

        let tpl = ReportTemplate {
            id: "tpl-full".into(),
            name: "Executive & NOC Full Brief".into(),
            team: "Executive".into(),
            include_sections: vec![
                "summary".into(),
                "daily_trends".into(),
                "sla_table".into(),
                "sensors".into(),
                "traffic_volume".into(),
                "incidents".into(),
                "baselines".into(),
            ],
            categories: vec!["Perimeter".into()],
            sla_target_pct: 99.0,
            format: "html".into(),
            header_note: "Predefined brand executive & telemetry summary".into(),
            footer_note: "Confidential Operations Report".into(),
            ..Default::default()
        };

        let devices = vec![dev_core, dev_other];
        let rep = generate_report_for_dates(
            &db,
            &devices,
            &tpl,
            "2026-12-09",
            "2026-12-09",
            None,
            "noc@example.com",
        )
        .unwrap();

        // Software-matched light UI design + inline RustPing icon + email-safe table layout
        assert!(rep.rendered_html.contains("#f5f7fa"));
        assert!(rep.rendered_html.contains("#ffffff"));
        assert!(rep.rendered_html.contains("#15803d"));
        assert!(rep.rendered_html.contains(&rustping_logo_data_uri()));
        assert!(rep.rendered_html.contains("RUSTPING &gt; <strong"));
        assert!(rep.rendered_html.contains("&copy; 2026 RustPing. All rights reserved."));
        assert!(!rep.rendered_html.contains("display:grid"));
        assert!(!rep.rendered_html.contains("display:flex"));

        // All requested informative sections present
        assert!(rep.rendered_html.contains("Time-Weighted Availability &amp; Scope Breakdown"));
        assert!(rep.rendered_html.contains("Category Distribution"));
        assert!(rep.rendered_html.contains("Daily Check Success &amp; Bandwidth Trends"));
        assert!(rep.rendered_html.contains("Device Check Success, SLA &amp; Throughput"));
        assert!(rep.rendered_html.contains("Configured Probes, TLS &amp; Check Inventory"));
        assert!(rep.rendered_html.contains("Valid (45d)"));
        assert!(rep.rendered_html.contains("Transferred Volume &amp; Bandwidth Ledger"));
        assert!(rep.rendered_html.contains("12.00 MB"));
        assert!(rep.rendered_html.contains("Incidents &amp; Tickets in Period"));
        assert!(rep.rendered_html.contains("Channel Anomaly Baselines &amp; Series Coverage"));
        assert!(rep.rendered_html.contains("Confidential Operations Report"));
        assert_eq!(rep.summary_json["daily_trends"].as_array().unwrap().len(), 1);

        // Strict category scope isolation across new sections
        assert!(rep.rendered_html.contains("Core Edge FW"));
        assert!(!rep.rendered_html.contains("OutOfScopeSwitch"));
        assert!(!rep.rendered_html.contains("Access"));
    }
}
