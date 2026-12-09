// src/reports_engine.rs
//! Customizable report template builder, scheduled periodic report generator,
//! HTML/CSV rendering, and automatic SMTP/Webhook delivery.

use crate::alerts::parse_first_number;
use crate::db::Database;
use crate::email::{html_escape, EmailService};
use crate::models::{Device as ModelDevice, GeneratedReport, ReportSchedule, ReportTemplate};
use chrono::{Duration as ChronoDuration, Local, NaiveDate, Utc};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};

pub fn compute_next_run_iso(frequency: &str, from: chrono::DateTime<Utc>) -> String {
    let delta = match frequency.trim().to_ascii_lowercase().as_str() {
        "hourly" => ChronoDuration::hours(1),
        "weekly" => ChronoDuration::days(7),
        "monthly" => ChronoDuration::days(30),
        _ => ChronoDuration::days(1),
    };
    (from + delta).to_rfc3339()
}

fn csv_escape(cell: &str) -> String {
    let safe = if cell.trim_start().starts_with(['=', '+', '@', '-']) {
        format!("'{cell}")
    } else {
        cell.to_string()
    };
    format!("\"{}\"", safe.replace('"', "\"\""))
}

pub fn generate_report_from_template(
    db: &Database,
    devices: &[ModelDevice],
    tpl: &ReportTemplate,
    period_days: u32,
    schedule_id: Option<&str>,
    recipients: &str,
) -> anyhow::Result<GeneratedReport> {
    let days = period_days.max(1).min(365) as i64;
    let end_date = Local::now().date_naive();
    let start_date = end_date - ChronoDuration::days(days - 1);
    let start_str = start_date.format("%Y-%m-%d").to_string();
    let end_str = end_date.format("%Y-%m-%d").to_string();
    generate_report_for_dates(db, devices, tpl, &start_str, &end_str, schedule_id, recipients)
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
    let today = Local::now().date_naive();
    let mut start_str = validate_date_or_default(Some(start_date_str), today);
    let mut end_str = validate_date_or_default(Some(end_date_str), today);
    if start_str > end_str {
        std::mem::swap(&mut start_str, &mut end_str);
    }

    let scoped_devices: Vec<&ModelDevice> = devices
        .iter()
        .filter(|d| {
            let cat_ok = tpl.categories.is_empty()
                || tpl.categories.iter().any(|c| c.eq_ignore_ascii_case("all") || d.category.eq_ignore_ascii_case(c));
            let dev_ok = tpl.device_ids.is_empty()
                || tpl.device_ids.iter().any(|id| d.id.as_deref() == Some(id.as_str()) || d.name == *id);
            cat_ok && dev_ok
        })
        .collect();

    let device_names: HashMap<String, &ModelDevice> = scoped_devices
        .iter()
        .map(|d| (d.name.clone(), *d))
        .collect();

    #[derive(Default)]
    struct Acc {
        total: usize,
        failed: usize,
        bw_sum: f64,
        bw_cnt: usize,
        peak_bw: f64,
        last_checked: String,
    }
    let mut per_device: BTreeMap<String, Acc> = BTreeMap::new();
    let mut per_day: BTreeMap<String, Acc> = BTreeMap::new();
    let mut total_checks = 0usize;
    let mut failed_checks = 0usize;
    let mut bw_total_sum = 0.0f64;
    let mut bw_total_cnt = 0usize;

    db.visit_sensor_logs_by_date_range(Some(&start_str), Some(&end_str), |entry| {
        let name = entry["device_name"].as_str().unwrap_or("").to_string();
        if !scoped_devices.is_empty() && !device_names.contains_key(&name) {
            return;
        }
        let down = entry["down"].as_bool().unwrap_or(false);
        let ts = entry["timestamp"].as_str().unwrap_or("").to_string();
        let date = entry["date"].as_str().unwrap_or("").to_string();
        let bw = entry["bandwidth"]
            .as_str()
            .and_then(|s| (!s.eq_ignore_ascii_case("N/A")).then(|| parse_first_number(s)).flatten());

        total_checks += 1;
        if down {
            failed_checks += 1;
        }
        let d_acc = per_device.entry(name).or_default();
        d_acc.total += 1;
        if down {
            d_acc.failed += 1;
        }
        if d_acc.last_checked.is_empty() || ts > d_acc.last_checked {
            d_acc.last_checked = ts.clone();
        }
        if let Some(v) = bw {
            d_acc.bw_sum += v;
            d_acc.bw_cnt += 1;
            if v > d_acc.peak_bw {
                d_acc.peak_bw = v;
            }
            bw_total_sum += v;
            bw_total_cnt += 1;
        }

        if !date.is_empty() {
            let day_acc = per_day.entry(date).or_default();
            day_acc.total += 1;
            if down {
                day_acc.failed += 1;
            }
            if let Some(v) = bw {
                day_acc.bw_sum += v;
                day_acc.bw_cnt += 1;
                if v > day_acc.peak_bw {
                    day_acc.peak_bw = v;
                }
            }
        }
    })?;

    let uptime_pct = if total_checks > 0 {
        ((total_checks - failed_checks) as f64 / total_checks as f64 * 10000.0).round() / 100.0
    } else if !scoped_devices.is_empty() {
        let up = scoped_devices
            .iter()
            .filter(|d| d.health_status.as_deref() == Some("Up"))
            .count();
        (up as f64 / scoped_devices.len() as f64 * 10000.0).round() / 100.0
    } else {
        100.0
    };
    let avg_bw = if bw_total_cnt > 0 {
        (bw_total_sum / bw_total_cnt as f64 * 100.0).round() / 100.0
    } else {
        0.0
    };
    let sla_target = if tpl.sla_target_pct > 0.0 {
        tpl.sla_target_pct
    } else {
        99.9
    };
    let sla_met = uptime_pct >= sla_target;

    let start_naive = NaiveDate::parse_from_str(&start_str, "%Y-%m-%d").unwrap_or(today);
    let since_iso = start_naive
        .and_hms_opt(0, 0, 0)
        .map(|dt| chrono::DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc).to_rfc3339())
        .unwrap_or_else(|| (Utc::now() - ChronoDuration::days(7)).to_rfc3339());
    let volume_rows = db.get_traffic_volume_summary(&since_iso).unwrap_or_default();
    let tickets = db.get_tickets().unwrap_or_default();
    let baselines = db.get_channel_baselines().unwrap_or_default();

    let summary_json = json!({
        "template": tpl.name,
        "team": tpl.team,
        "period_start": start_str,
        "period_end": end_str,
        "device_count": scoped_devices.len(),
        "total_checks": total_checks,
        "failed_checks": failed_checks,
        "uptime_pct": uptime_pct,
        "sla_target_pct": sla_target,
        "sla_met": sla_met,
        "avg_bandwidth_mbps": avg_bw,
        "open_tickets": tickets.iter().filter(|t| t.status != "resolved").count(),
    });

    // Build HTML & CSV rows
    let mut csv_lines = vec![
        [
            "Device",
            "IP",
            "Category",
            "Current Health",
            "Checks",
            "Failed",
            "Uptime %",
            "Avg BW Mbps",
            "Last Checked",
        ]
        .into_iter()
        .map(csv_escape)
        .collect::<Vec<_>>()
        .join(","),
    ];

    let mut device_table_html = String::new();
    for dev in &scoped_devices {
        let acc = per_device.get(&dev.name);
        let t = acc.map(|a| a.total).unwrap_or(0);
        let f = acc.map(|a| a.failed).unwrap_or(0);
        let u = if t > 0 {
            ((t - f) as f64 / t as f64 * 10000.0).round() / 100.0
        } else if dev.health_status.as_deref() == Some("Up") {
            100.0
        } else {
            0.0
        };
        let dev_bw = acc
            .and_then(|a| (a.bw_cnt > 0).then(|| (a.bw_sum / a.bw_cnt as f64 * 100.0).round() / 100.0))
            .or(dev.bandwidth_usage)
            .unwrap_or(0.0);
        let st = dev.health_status.as_deref().unwrap_or("Checking");
        let last = acc.map(|a| a.last_checked.as_str()).unwrap_or("—");

        csv_lines.push(
            [
                dev.name.as_str(),
                dev.ip.as_str(),
                dev.category.as_str(),
                st,
                &t.to_string(),
                &f.to_string(),
                &format!("{u:.2}"),
                &format!("{dev_bw:.2}"),
                last,
            ]
            .into_iter()
            .map(csv_escape)
            .collect::<Vec<_>>()
            .join(","),
        );

        let badge_color = if st == "Up" {
            "#15803d"
        } else if st == "Down" {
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
             <td style='padding:8px 10px;border-bottom:1px solid #e2e8f0'>{u:.2}%</td>\
             <td style='padding:8px 10px;border-bottom:1px solid #e2e8f0'>{dev_bw:.2} Mbps</td></tr>",
            html_escape(&dev.name),
            html_escape(&dev.ip),
            html_escape(&dev.category),
            html_escape(st),
        ));
    }

    let has_sec = |s: &str| tpl.include_sections.is_empty() || tpl.include_sections.iter().any(|x| x == s);

    let mut extra_sections = String::new();
    if has_sec("traffic_volume") && !volume_rows.is_empty() {
        extra_sections.push_str("<h3 style='margin:20px 0 8px;font-size:14px;color:#0f172a'>Transferred Volume &amp; Bandwidth Ledger</h3><table width='100%' cellspacing='0' style='border-collapse:collapse;border:1px solid #e2e8f0;font-size:12px'><tr style='background:#f8fafc'><th align='left' style='padding:8px 10px'>Device</th><th align='left' style='padding:8px 10px'>Volume (MB)</th><th align='left' style='padding:8px 10px'>Avg Rate</th><th align='left' style='padding:8px 10px'>Peak Rate</th></tr>");
        for vr in volume_rows.iter().take(15) {
            let dname = vr["device_name"].as_str().unwrap_or("");
            let mb = vr["total_mb"].as_f64().unwrap_or(0.0);
            let avg = vr["avg_mbps"].as_f64().unwrap_or(0.0);
            let peak = vr["peak_mbps"].as_f64().unwrap_or(0.0);
            extra_sections.push_str(&format!(
                "<tr><td style='padding:7px 10px;border-top:1px solid #e2e8f0'>{}</td><td style='padding:7px 10px;border-top:1px solid #e2e8f0'>{mb:.2} MB</td><td style='padding:7px 10px;border-top:1px solid #e2e8f0'>{avg:.2} Mbps</td><td style='padding:7px 10px;border-top:1px solid #e2e8f0'>{peak:.2} Mbps</td></tr>",
                html_escape(dname)
            ));
        }
        extra_sections.push_str("</table>");
    }
    if has_sec("baselines") && !baselines.is_empty() {
        extra_sections.push_str("<h3 style='margin:20px 0 8px;font-size:14px;color:#0f172a'>Channel Anomaly Baselines</h3><table width='100%' cellspacing='0' style='border-collapse:collapse;border:1px solid #e2e8f0;font-size:12px'><tr style='background:#f8fafc'><th align='left' style='padding:8px 10px'>Device</th><th align='left' style='padding:8px 10px'>Channel</th><th align='left' style='padding:8px 10px'>Mean</th><th align='left' style='padding:8px 10px'>Latest</th><th align='left' style='padding:8px 10px'>State</th></tr>");
        for b in baselines.iter().take(12) {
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

    let sla_badge_bg = if sla_met { "#dcfce7" } else { "#fee2e2" };
    let sla_badge_fg = if sla_met { "#15803d" } else { "#dc2626" };
    let sla_badge_txt = if sla_met { "SLA TARGET MET" } else { "SLA BREACH" };
    let sla_table_block = if has_sec("sla_table") || has_sec("bandwidth") {
        format!(
            "<h3 style='margin:18px 0 8px;font-size:14px;color:#0f172a'>Device SLA &amp; Throughput</h3>\
             <table width='100%' cellspacing='0' style='border-collapse:collapse;border:1px solid #e2e8f0;font-size:12px'>\
             <thead><tr style='background:#f8fafc'><th align='left' style='padding:8px 10px'>Device</th><th align='left' style='padding:8px 10px'>Address</th><th align='left' style='padding:8px 10px'>Group</th><th align='left' style='padding:8px 10px'>Health</th><th align='left' style='padding:8px 10px'>Checks / Fail</th><th align='left' style='padding:8px 10px'>SLA %</th><th align='left' style='padding:8px 10px'>Bandwidth</th></tr></thead>\
             <tbody>{device_table_html}</tbody></table>"
        )
    } else {
        String::new()
    };

    let rendered_html = format!(
        "<!DOCTYPE html><html><body style='margin:0;padding:24px;background:#f5f7fa;font-family:-apple-system,Segoe UI,Roboto,sans-serif;color:#0f172a'>\
        <div style='max-width:780px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0'>\
          <div style='background:#0b0e0d;color:#ffffff;padding:18px 24px;border-bottom:3px solid #cfff33;display:flex;justify-content:space-between;align-items:center'>\
            <div><strong style='font-family:monospace;letter-spacing:1.5px'>RUST<span style='color:#cfff33'>PING</span></strong> · <span style='font-size:12px;color:#cbd5e1'>{} Team Report</span></div>\
            <span style='background:{sla_badge_bg};color:{sla_badge_fg};padding:4px 10px;font-size:11px;font-weight:700'>{sla_badge_txt}</span>\
          </div>\
          <div style='padding:22px 24px'>\
            <h1 style='margin:0 0 6px;font-size:20px'>{}</h1>\
            <p style='margin:0 0 14px;color:#475569;font-size:13px'>Period: {} &rarr; {} · Target SLA: {:.2}% · {}</p>\
            <div style='display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:18px'>\
              <div style='border:1px solid #e2e8f0;padding:10px'><small style='color:#64748b;display:block;font-size:10px'>HOSTS IN SCOPE</small><strong style='font-size:18px'>{}</strong></div>\
              <div style='border:1px solid #e2e8f0;padding:10px'><small style='color:#64748b;display:block;font-size:10px'>AVAILABILITY</small><strong style='font-size:18px'>{uptime_pct:.2}%</strong></div>\
              <div style='border:1px solid #e2e8f0;padding:10px'><small style='color:#64748b;display:block;font-size:10px'>FAILED CHECKS</small><strong style='font-size:18px'>{failed_checks}</strong></div>\
              <div style='border:1px solid #e2e8f0;padding:10px'><small style='color:#64748b;display:block;font-size:10px'>AVG BANDWIDTH</small><strong style='font-size:18px'>{avg_bw:.2} Mbps</strong></div>\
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
        sla_target,
        html_escape(&tpl.header_note),
        scoped_devices.len(),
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
        recipients_notified: recipients.to_string(),
        generated_at: Utc::now().to_rfc3339(),
    };
    db.save_generated_report(&report).map_err(|e| anyhow::anyhow!(e))
}

pub async fn deliver_generated_report(
    report: &GeneratedReport,
    sched: &ReportSchedule,
    email_service: &EmailService,
    webhook_url: Option<&str>,
) {
    if sched.deliver_email && !sched.recipients.trim().is_empty() {
        let to_addrs: Vec<String> = sched
            .recipients
            .split([',', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.contains('@'))
            .map(ToOwned::to_owned)
            .collect();
        if !to_addrs.is_empty() {
            let subject = format!(
                "[RustPing {} Report] {} ({} to {})",
                report.team, report.template_name, report.period_start, report.period_end
            );
            let _ = email_service
                .send_custom_html(&to_addrs, &subject, &report.rendered_html)
                .await;
        }
    }
    if sched.deliver_webhook {
        if let Some(url) = webhook_url.filter(|u| !u.trim().is_empty()) {
            let payload = json!({
                "text": format!("[RustPing Scheduled Report] {} ({}) · SLA met: {}", report.template_name, report.team, report.sla_met),
                "report_id": report.id,
                "team": report.team,
                "summary": report.summary_json,
                "generated_at": report.generated_at,
            });
            if let Ok(c) = reqwest::Client::builder().timeout(std::time::Duration::from_secs(5)).build() {
                let _ = c.post(url).json(&payload).send().await;
            }
        }
    }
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
        if !sched.enabled || sched.next_run_at > now_iso {
            continue;
        }
        let Some(tpl) = templates.iter().find(|t| t.id == sched.template_id) else {
            continue;
        };
        if let Ok(rep) = generate_report_from_template(
            db,
            devices,
            tpl,
            sched.period_days,
            Some(&sched.id),
            &sched.recipients,
        ) {
            deliver_generated_report(&rep, &sched, email_service, webhook_url).await;
            sched.last_run_at = Some(now_iso.clone());
            sched.next_run_at = compute_next_run_iso(&sched.frequency, now);
            let _ = db.save_report_schedule(&sched);
            let _ = db.add_notification(
                &tpl.team,
                "Scheduler",
                &format!("Scheduled report ready: {}", tpl.name),
                &format!(
                    "Period {} to {} · SLA met: {}",
                    rep.period_start, rep.period_end, rep.sla_met
                ),
                "info",
                &Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            );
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
            prtg_sensors: vec![],
            sensor_settings: HashMap::new(),
            sensor_readings: HashMap::new(),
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
            bandwidth_usage: Some(85.2),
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
        })
        .unwrap();

        let today = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        db.add_sensor_log(Some("d-core"), "Core Router", "10.0.0.1", "Up", "N/A", "85.20 Mbps", &today, Some("Up")).unwrap();
        db.record_traffic_volume("d-core", "Core Router", "core:Bandwidth", 85.2, 25 * 1_048_576, &Utc::now().to_rfc3339()).unwrap();

        let devices = db.get_devices().unwrap();
        let netops_tpl = templates.iter().find(|t| t.team == "NetOps").unwrap();
        let generated = generate_report_from_template(&db, &devices, netops_tpl, 7, None, "netops@example.com").unwrap();
        assert_eq!(generated.team, "NetOps");
        assert!(generated.sla_met);
        assert!(generated.rendered_html.contains("Core Router"));
        assert!(generated.rendered_html.contains("25.00 MB"));
        assert!(generated.rendered_csv.contains("Core Router"));
        assert_eq!(db.get_generated_reports(10).unwrap().len(), 1);
    }
}
