// src/reports_engine.rs
//! Customizable report template builder, scheduled periodic report generator,
//! HTML/CSV rendering, and recoverable SMTP/Webhook delivery.

use crate::alerts::parse_first_number;
use crate::db::Database;
use crate::email::{html_escape, EmailService};
use crate::models::{Device as ModelDevice, GeneratedReport, ReportSchedule, ReportTemplate};
use chrono::{
    DateTime, Duration as ChronoDuration, FixedOffset, Local, Months, NaiveDate, NaiveDateTime,
    NaiveTime, TimeZone, Utc,
};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Parses a schedule/report timezone specification into a fixed offset.
/// Supports `"UTC"`, `"Z"`, `"Local"`, `"+HH:MM"` / `"-HH:MM"` / `"UTC+HH:MM"`,
/// and common IANA names. Unrecognized strings default to UTC.
pub fn parse_fixed_timezone(tz: &str) -> FixedOffset {
    let raw = tz.trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("utc") || raw.eq_ignore_ascii_case("z") || raw.eq_ignore_ascii_case("gmt") {
        return FixedOffset::east_opt(0).unwrap();
    }
    if raw.eq_ignore_ascii_case("local") {
        return *Local::now().offset();
    }
    let named = match raw {
        "Asia/Kolkata" | "Asia/Calcutta" => Some(5 * 3600 + 30 * 60),
        "Asia/Tokyo" => Some(9 * 3600),
        "Asia/Singapore" => Some(8 * 3600),
        "Europe/London" => Some(0),
        "Europe/Berlin" | "Europe/Paris" => Some(3600),
        "America/New_York" => Some(-5 * 3600),
        "America/Chicago" => Some(-6 * 3600),
        "America/Denver" => Some(-7 * 3600),
        "America/Los_Angeles" => Some(-8 * 3600),
        "Australia/Sydney" => Some(10 * 3600),
        _ => None,
    };
    if let Some(secs) = named {
        return FixedOffset::east_opt(secs).unwrap_or_else(|| FixedOffset::east_opt(0).unwrap());
    }
    let stripped = raw
        .strip_prefix("UTC")
        .or_else(|| raw.strip_prefix("utc"))
        .or_else(|| raw.strip_prefix("GMT"))
        .or_else(|| raw.strip_prefix("gmt"))
        .unwrap_or(raw)
        .trim();
    if let Some(sign) = stripped.chars().next().filter(|c| *c == '+' || *c == '-') {
        let rest = &stripped[1..];
        let mut parts = rest.split(':');
        if let (Some(h_s), m_s) = (parts.next(), parts.next()) {
            if let Ok(hours) = h_s.parse::<i32>() {
                let mins = m_s.and_then(|s| s.parse::<i32>().ok()).unwrap_or(0);
                if hours <= 14 && mins < 60 {
                    let total = (hours * 3600 + mins * 60) * if sign == '-' { -1 } else { 1 };
                    if let Some(off) = FixedOffset::east_opt(total) {
                        return off;
                    }
                }
            }
        }
    }
    FixedOffset::east_opt(0).unwrap()
}

pub fn normalize_timezone_label(tz: &str) -> String {
    let raw = tz.trim();
    if raw.is_empty() {
        "UTC".to_string()
    } else {
        raw.to_string()
    }
}

/// Advances `from` to the next scheduled occurrence in the requested timezone.
/// `"monthly"` advances one exact calendar month (e.g. Jan 31 -> Feb 28/29).
pub fn compute_next_run_iso_in_tz(
    frequency: &str,
    timezone: &str,
    from: DateTime<Utc>,
) -> String {
    let offset = parse_fixed_timezone(timezone);
    let local_dt = from.with_timezone(&offset);
    let freq = frequency.trim().to_ascii_lowercase();
    let next_utc = match freq.as_str() {
        "hourly" => from + ChronoDuration::hours(1),
        "weekly" => {
            let next_date = local_dt.date_naive() + ChronoDuration::days(7);
            let ndt = NaiveDateTime::new(next_date, local_dt.time());
            offset
                .from_local_datetime(&ndt)
                .single()
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or(from + ChronoDuration::days(7))
        }
        "monthly" => {
            let next_date = local_dt
                .date_naive()
                .checked_add_months(Months::new(1))
                .unwrap_or_else(|| local_dt.date_naive() + ChronoDuration::days(30));
            let ndt = NaiveDateTime::new(next_date, local_dt.time());
            offset
                .from_local_datetime(&ndt)
                .single()
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or(from + ChronoDuration::days(30))
        }
        _ => {
            let next_date = local_dt.date_naive() + ChronoDuration::days(1);
            let ndt = NaiveDateTime::new(next_date, local_dt.time());
            offset
                .from_local_datetime(&ndt)
                .single()
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or(from + ChronoDuration::days(1))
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

fn parse_naive_or_rfc3339_date(ts: &str, tz: FixedOffset) -> Option<NaiveDate> {
    let trimmed = ts.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&tz).date_naive());
    }
    if trimmed.len() >= 10 {
        return NaiveDate::parse_from_str(&trimmed[..10], "%Y-%m-%d").ok();
    }
    None
}

fn period_utc_bounds(start_date: NaiveDate, end_date: NaiveDate, tz: FixedOffset) -> (String, String) {
    let start_ndt = NaiveDateTime::new(start_date, NaiveTime::from_hms_opt(0, 0, 0).unwrap());
    let end_next = end_date + ChronoDuration::days(1);
    let end_ndt = NaiveDateTime::new(end_next, NaiveTime::from_hms_opt(0, 0, 0).unwrap());
    let start_utc = offset_or_utc(tz, start_ndt);
    let end_utc = offset_or_utc(tz, end_ndt);
    (start_utc.to_rfc3339(), end_utc.to_rfc3339())
}

fn offset_or_utc(tz: FixedOffset, ndt: NaiveDateTime) -> DateTime<Utc> {
    tz.from_local_datetime(&ndt)
        .single()
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|| Utc.from_utc_datetime(&ndt))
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
    let tz = parse_fixed_timezone(timezone);
    let end_date = Utc::now().with_timezone(&tz).date_naive();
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
    let tz = parse_fixed_timezone(timezone);
    let tz_label = normalize_timezone_label(timezone);
    let today = Utc::now().with_timezone(&tz).date_naive();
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
    let (start_utc_iso, end_exclusive_utc_iso) = period_utc_bounds(start_date, end_date, tz);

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
    let mut per_device: Vec<Acc> = (0..scoped_devices.len()).map(|_| Acc::default()).collect();

    // Expand SQL pre-filter slightly by +/- 1 day if non-UTC timezone is used, then filter strictly in Rust.
    let sql_start = (start_date - ChronoDuration::days(1)).format("%Y-%m-%d").to_string();
    let sql_end = (end_date + ChronoDuration::days(1)).format("%Y-%m-%d").to_string();

    if !scoped_devices.is_empty() {
        db.visit_sensor_logs_by_date_range(Some(&sql_start), Some(&sql_end), |entry| {
            let ts = entry["timestamp"].as_str().unwrap_or("");
            let Some(log_date) = parse_naive_or_rfc3339_date(ts, tz) else {
                return;
            };
            if log_date < start_date || log_date > end_date {
                return;
            }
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
            let acc = &mut per_device[idx];
            acc.total += 1;
            if entry["down"].as_bool().unwrap_or(false) {
                acc.failed += 1;
            }
            if let Some(bw) = entry["bandwidth"]
                .as_str()
                .filter(|s| !s.trim().eq_ignore_ascii_case("N/A") && !s.trim().is_empty())
                .and_then(parse_first_number)
                .filter(|v| v.is_finite() && *v >= 0.0)
            {
                acc.bw_sum += bw;
                acc.bw_cnt += 1;
            }
            if !ts.is_empty() && ts > acc.last_checked.as_str() {
                acc.last_checked = ts.to_string();
            }
        })
        .map_err(|e| anyhow::anyhow!(e))?;
    }

    let volume_rows = db
        .get_traffic_volume_summary_bounded(
            &start_utc_iso,
            &end_exclusive_utc_iso,
            Some(&allowed_ids),
            Some(&names_by_id),
            true,
        )
        .unwrap_or_default();
    let tickets_in_period = db
        .get_tickets_bounded(
            &start_utc_iso,
            &end_exclusive_utc_iso,
            Some(&allowed_ids),
            Some(&scoped_legacy_pairs),
            true,
        )
        .unwrap_or_default();
    let baselines = db
        .get_channel_baselines_bounded(
            Some(&start_str),
            Some(&end_str),
            Some(&allowed_ids),
            Some(&names_by_id),
            true,
        )
        .unwrap_or_default();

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

    let snapshot_captured_at = Utc::now().to_rfc3339();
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
        let snapshot_health = dev.health_status.as_deref().unwrap_or("Checking");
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

        let badge_color = if snapshot_health == "Up" {
            "#15803d"
        } else if snapshot_health == "Down" {
            "#dc2626"
        } else {
            "#d97706"
        };
        device_table_html.push_str(&format!(
            "<tr><td style='padding:8px 10px;border-bottom:1px solid #e2e8f0;font-weight:600'>{}</td>\
             <td style='padding:8px 10px;border-bottom:1px solid #e2e8f0;font-family:monospace'>{}</td>\
             <td style='padding:8px 10px;border-bottom:1px solid #e2e8f0'>{}</td>\
             <td style='padding:8px 10px;border-bottom:1px solid #e2e8f0;color:{badge_color};font-weight:700'>{}</td>\
             <td style='padding:8px 10px;border-bottom:1px solid #e2e8f0'>{t} / {f}</td>\
             <td style='padding:8px 10px;border-bottom:1px solid #e2e8f0'>{}</td>\
             <td style='padding:8px 10px;border-bottom:1px solid #e2e8f0'>{}</td></tr>",
            html_escape(&dev.name),
            html_escape(&dev.ip),
            html_escape(&dev.category),
            html_escape(snapshot_health),
            html_escape(&pct_str),
            html_escape(&bw_str),
        ));
    }

    if scoped_devices.is_empty() {
        device_table_html.push_str(
            "<tr><td colspan='7' style='padding:12px;text-align:center;color:#64748b'>Zero matching records for the requested filter scope.</td></tr>",
        );
    }

    let has_sec = |s: &str| {
        tpl.include_sections.is_empty() || tpl.include_sections.iter().any(|x| x == s)
    };

    let mut extra_sections = String::new();
    if has_sec("traffic_volume") {
        extra_sections.push_str("<h3 style='margin:20px 0 8px;font-size:14px;color:#0f172a'>Transferred Volume &amp; Bandwidth Ledger (Period Bounded)</h3>");
        if volume_rows.is_empty() {
            extra_sections.push_str("<p style='font-size:12px;color:#64748b;margin:4px 0 12px'>No traffic volume records in this reporting period and scope.</p>");
        } else {
            extra_sections.push_str("<table width='100%' cellspacing='0' style='border-collapse:collapse;border:1px solid #e2e8f0;font-size:12px'><tr style='background:#f8fafc'><th align='left' style='padding:8px 10px'>Device</th><th align='left' style='padding:8px 10px'>Total (MB)</th><th align='left' style='padding:8px 10px'>Measured / Estimated</th><th align='left' style='padding:8px 10px'>Avg Rate</th><th align='left' style='padding:8px 10px'>Peak Rate</th></tr>");
            for vr in volume_rows.iter().take(20) {
                let dname = vr["device_name"].as_str().unwrap_or("");
                let total_mb = vr["total_mb"].as_f64().unwrap_or(0.0);
                let meas_mb = vr["measured_mb"].as_f64().unwrap_or(0.0);
                let est_mb = vr["estimated_mb"].as_f64().unwrap_or(0.0);
                let avg = vr["avg_mbps"].as_f64().unwrap_or(0.0);
                let peak = vr["peak_mbps"].as_f64().unwrap_or(0.0);
                extra_sections.push_str(&format!(
                    "<tr><td style='padding:7px 10px;border-top:1px solid #e2e8f0'>{}</td><td style='padding:7px 10px;border-top:1px solid #e2e8f0'>{total_mb:.2} MB</td><td style='padding:7px 10px;border-top:1px solid #e2e8f0'>{meas_mb:.2} MB meas / {est_mb:.2} MB est</td><td style='padding:7px 10px;border-top:1px solid #e2e8f0'>{avg:.2} Mbps</td><td style='padding:7px 10px;border-top:1px solid #e2e8f0'>{peak:.2} Mbps</td></tr>",
                    html_escape(dname)
                ));
            }
            extra_sections.push_str("</table>");
        }
    }

    if has_sec("incidents") || has_sec("tickets") {
        extra_sections.push_str("<h3 style='margin:20px 0 8px;font-size:14px;color:#0f172a'>Incidents &amp; Tickets in Period</h3>");
        if tickets_in_period.is_empty() {
            extra_sections.push_str("<p style='font-size:12px;color:#64748b;margin:4px 0 12px'>No incidents recorded in this reporting period and scope.</p>");
        } else {
            extra_sections.push_str("<table width='100%' cellspacing='0' style='border-collapse:collapse;border:1px solid #e2e8f0;font-size:12px'><tr style='background:#f8fafc'><th align='left' style='padding:8px 10px'>Device</th><th align='left' style='padding:8px 10px'>Title</th><th align='left' style='padding:8px 10px'>Severity</th><th align='left' style='padding:8px 10px'>Status</th><th align='left' style='padding:8px 10px'>Created At</th></tr>");
            for tk in tickets_in_period.iter().take(20) {
                extra_sections.push_str(&format!(
                    "<tr><td style='padding:7px 10px;border-top:1px solid #e2e8f0'>{}</td><td style='padding:7px 10px;border-top:1px solid #e2e8f0'>{}</td><td style='padding:7px 10px;border-top:1px solid #e2e8f0'>{}</td><td style='padding:7px 10px;border-top:1px solid #e2e8f0'>{}</td><td style='padding:7px 10px;border-top:1px solid #e2e8f0;font-family:monospace'>{}</td></tr>",
                    html_escape(&tk.device_name),
                    html_escape(&tk.title),
                    html_escape(&tk.severity),
                    html_escape(&tk.status),
                    html_escape(&tk.created_at),
                ));
            }
            extra_sections.push_str("</table>");
        }
    }

    if has_sec("baselines") {
        extra_sections.push_str("<h3 style='margin:20px 0 8px;font-size:14px;color:#0f172a'>Channel Anomaly Baselines (Period Bounded)</h3>");
        if baselines.is_empty() {
            extra_sections.push_str("<p style='font-size:12px;color:#64748b;margin:4px 0 12px'>Insufficient channel baseline samples in this reporting period and scope.</p>");
        } else {
            extra_sections.push_str("<table width='100%' cellspacing='0' style='border-collapse:collapse;border:1px solid #e2e8f0;font-size:12px'><tr style='background:#f8fafc'><th align='left' style='padding:8px 10px'>Device</th><th align='left' style='padding:8px 10px'>Channel</th><th align='left' style='padding:8px 10px'>Mean</th><th align='left' style='padding:8px 10px'>Latest</th><th align='left' style='padding:8px 10px'>State</th></tr>");
            for b in baselines.iter().take(20) {
                let anom = b["anomaly"].as_bool().unwrap_or(false);
                extra_sections.push_str(&format!(
                    "<tr><td style='padding:7px 10px;border-top:1px solid #e2e8f0'>{}</td><td style='padding:7px 10px;border-top:1px solid #e2e8f0'>{}</td><td style='padding:7px 10px;border-top:1px solid #e2e8f0'>{} {}</td><td style='padding:7px 10px;border-top:1px solid #e2e8f0'>{} {}</td><td style='padding:7px 10px;border-top:1px solid #e2e8f0;font-weight:700;color:{}'>{}</td></tr>",
                    html_escape(b["device_name"].as_str().unwrap_or("")),
                    html_escape(b["channel_name"].as_str().unwrap_or("")),
                    b["mean"].as_f64().unwrap_or(0.0),
                    html_escape(b["unit"].as_str().unwrap_or("")),
                    b["latest"].as_f64().unwrap_or(0.0),
                    html_escape(b["unit"].as_str().unwrap_or("")),
                    if anom { "#dc2626" } else { "#15803d" },
                    if anom { "ANOMALY" } else { "NORMAL" }
                ));
            }
            extra_sections.push_str("</table>");
        }
    }

    let (sla_badge_bg, sla_badge_fg, sla_badge_txt) = match sla_status {
        "insufficient_data" => ("#fef3c7", "#92400e", "INSUFFICIENT DATA"),
        "met" => ("#dcfce7", "#15803d", "SLA TARGET MET"),
        _ => ("#fee2e2", "#dc2626", "SLA BREACH"),
    };

    let availability_card_val =
        check_success_pct.map_or_else(|| "Insufficient data".to_string(), |u| format!("{u:.2}%"));
    let avg_bw_card_val =
        avg_bw_opt.map_or_else(|| "No readings".to_string(), |b| format!("{b:.2} Mbps"));

    let sla_table_block = if has_sec("sla_table") || has_sec("bandwidth") {
        format!(
            "<h3 style='margin:18px 0 8px;font-size:14px;color:#0f172a'>Device Check Success &amp; Throughput</h3>\
             <table width='100%' cellspacing='0' style='border-collapse:collapse;border:1px solid #e2e8f0;font-size:12px'>\
             <thead><tr style='background:#f8fafc'><th align='left' style='padding:8px 10px'>Device</th><th align='left' style='padding:8px 10px'>Address</th><th align='left' style='padding:8px 10px'>Group</th><th align='left' style='padding:8px 10px'>Current Snapshot</th><th align='left' style='padding:8px 10px'>Checks / Fail</th><th align='left' style='padding:8px 10px'>Check Success %</th><th align='left' style='padding:8px 10px'>Avg Bandwidth</th></tr></thead>\
             <tbody>{device_table_html}</tbody></table>"
        )
    } else {
        String::new()
    };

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
        "availability_basis": if insufficient_data { "insufficient_data" } else { "check_success" },
        "availability_note": "Check-success ratio over logged polls in the requested period",
        "sla_target_pct": sla_target,
        "sla_met": sla_met,
        "sla_status": sla_status,
        "avg_bandwidth_mbps": avg_bw_opt,
        "devices": device_rows,
        "volume_summary": volume_rows,
        "tickets": tickets_in_period,
        "baselines": baselines,
    });

    let rendered_html = format!(
        "<!DOCTYPE html><html><body style='margin:0;padding:24px;background:#f5f7fa;font-family:-apple-system,Segoe UI,Roboto,sans-serif;color:#0f172a'>\
        <div style='max-width:820px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0'>\
          <div style='background:#0b0e0d;color:#ffffff;padding:18px 24px;border-bottom:3px solid #cfff33;display:flex;justify-content:space-between;align-items:center'>\
            <div><strong style='font-family:monospace;letter-spacing:1.5px'>RUST<span style='color:#cfff33'>PING</span></strong> · <span style='font-size:12px;color:#cbd5e1'>{} Team Report</span></div>\
            <span style='background:{sla_badge_bg};color:{sla_badge_fg};padding:4px 10px;font-size:11px;font-weight:700'>{sla_badge_txt}</span>\
          </div>\
          <div style='padding:22px 24px'>\
            <h1 style='margin:0 0 6px;font-size:20px'>{}</h1>\
            <p style='margin:0 0 6px;color:#475569;font-size:13px'>Period: {} &rarr; {} ({}) · Target Check Success: {:.2}% · {}</p>\
            <p style='margin:0 0 14px;color:#64748b;font-size:11px'>Scope: {} · Current Snapshot Captured: {}</p>\
            <div style='display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:18px'>\
              <div style='border:1px solid #e2e8f0;padding:10px'><small style='color:#64748b;display:block;font-size:10px'>HOSTS IN SCOPE</small><strong style='font-size:18px'>{}</strong></div>\
              <div style='border:1px solid #e2e8f0;padding:10px'><small style='color:#64748b;display:block;font-size:10px'>CHECK SUCCESS</small><strong style='font-size:18px'>{}</strong></div>\
              <div style='border:1px solid #e2e8f0;padding:10px'><small style='color:#64748b;display:block;font-size:10px'>CHECKS / FAIL</small><strong style='font-size:18px'>{total_checks} / {failed_checks}</strong></div>\
              <div style='border:1px solid #e2e8f0;padding:10px'><small style='color:#64748b;display:block;font-size:10px'>AVG BANDWIDTH</small><strong style='font-size:18px'>{}</strong></div>\
            </div>\
            {sla_table_block}\
            {extra_sections}\
            <p style='margin-top:20px;padding-top:12px;border-top:1px solid #e2e8f0;font-size:11px;color:#64748b'>{}</p>\
          </div>\
        </div></body></html>",
        html_escape(&tpl.team),
        html_escape(&tpl.name),
        html_escape(&start_str),
        html_escape(&end_str),
        html_escape(&tz_label),
        sla_target,
        html_escape(&tpl.header_note),
        html_escape(&scope_desc),
        html_escape(&snapshot_captured_at),
        scoped_devices.len(),
        html_escape(&availability_card_val),
        html_escape(&avg_bw_card_val),
        html_escape(&tpl.footer_note),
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
                "[RustPing {} Report] {} ({} to {})",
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
}
