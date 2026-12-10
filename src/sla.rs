// src/sla.rs
//! Service Assurance engine:
//! - Time-weighted availability calculation (`observed_time` policy + `max_stale_secs` + coverage %)
//! - Scoped and DST-aware recurring MaintenanceWindow evaluation
//! - Historical Service Paths (NetPath) traceroute parser, live probe runner, and hop-diff comparison

use crate::models::{
    Device, DeviceSlaReport, MaintenanceWindow, ServicePathCompareResponse, ServicePathHop,
    ServicePathHopDiff, ServicePathTrace,
};
use crate::tz;
use chrono::{DateTime, Datelike, Duration as ChronoDuration, Utc, Weekday};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

pub fn maintenance_scope_matches_device(win: &MaintenanceWindow, dev: Option<&Device>) -> bool {
    let stype = win.scope_type.trim().to_ascii_lowercase();
    if stype.is_empty() || stype == "global" {
        return true;
    }
    let Some(val) = win.scope_value.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let Some(d) = dev else {
        return false;
    };
    match stype.as_str() {
        "device" => {
            d.id.as_deref() == Some(val)
                || d.name.eq_ignore_ascii_case(val)
                || d.ip == val
        }
        "category" => d.category.eq_ignore_ascii_case(val),
        "site" => d
            .observing_site
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case(val)),
        "probe" => d
            .probe_id
            .as_deref()
            .or(d.last_observing_probe.as_deref())
            .is_some_and(|p| p.eq_ignore_ascii_case(val)),
        _ => false,
    }
}

fn parse_weekday_token(tok: &str) -> Option<Weekday> {
    match tok.trim().to_ascii_lowercase().as_str() {
        "mon" | "monday" => Some(Weekday::Mon),
        "tue" | "tuesday" => Some(Weekday::Tue),
        "wed" | "wednesday" => Some(Weekday::Wed),
        "thu" | "thursday" => Some(Weekday::Thu),
        "fri" | "friday" => Some(Weekday::Fri),
        "sat" | "saturday" => Some(Weekday::Sat),
        "sun" | "sunday" => Some(Weekday::Sun),
        _ => None,
    }
}

pub fn window_occurrences_in_range(
    win: &MaintenanceWindow,
    range_start: DateTime<Utc>,
    range_end: DateTime<Utc>,
) -> Vec<(DateTime<Utc>, DateTime<Utc>)> {
    if range_end <= range_start {
        return Vec::new();
    }
    let Some(w_start) = tz::parse_observation_utc(&win.start_time) else {
        return Vec::new();
    };
    let Some(w_end) = tz::parse_observation_utc(&win.end_time) else {
        return Vec::new();
    };
    if w_end <= w_start {
        return Vec::new();
    }
    let dur = w_end - w_start;
    let rec = win
        .recurrence_rule
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "once" && s != "none");

    let Some(rule) = rec else {
        let s = w_start.max(range_start);
        let e = w_end.min(range_end);
        return if e > s { vec![(s, e)] } else { Vec::new() };
    };

    let tz_spec = if win.timezone.trim().is_empty() {
        "UTC"
    } else {
        win.timezone.trim()
    };
    let anchor_off = tz::offset_at_utc(tz_spec, w_start);
    let anchor_local = w_start.with_timezone(&anchor_off);
    let anchor_date = anchor_local.date_naive();
    let anchor_time = anchor_local.time();

    let scan_from_date = tz::local_date_for_utc(tz_spec, range_start - dur - ChronoDuration::days(1))
        .max(anchor_date);
    let scan_to_date = tz::local_date_for_utc(tz_spec, range_end + ChronoDuration::days(1));

    let weekly_days: Vec<Weekday> = if let Some(rest) = rule.strip_prefix("weekly:") {
        rest.split(',').filter_map(parse_weekday_token).collect()
    } else if rule == "weekly" {
        vec![anchor_date.weekday()]
    } else {
        Vec::new()
    };

    let mut out = Vec::new();
    let mut d = scan_from_date;
    let mut guard = 0usize;
    while d <= scan_to_date && guard < 1200 {
        guard += 1;
        let match_day = match rule.as_str() {
            "daily" => true,
            "monthly" => d.day() == anchor_date.day(),
            r if r == "weekly" || r.starts_with("weekly:") => weekly_days.contains(&d.weekday()),
            _ => d == anchor_date,
        };
        if match_day {
            let (occ_start, _, _) = tz::resolve_local_datetime(tz_spec, d.and_time(anchor_time));
            let occ_end = occ_start + dur;
            if occ_start >= w_start {
                let cs = occ_start.max(range_start);
                let ce = occ_end.min(range_end);
                if ce > cs {
                    out.push((cs, ce));
                }
            }
        }
        d += ChronoDuration::days(1);
    }
    out
}

pub fn maintenance_window_active_at(
    win: &MaintenanceWindow,
    dev: Option<&Device>,
    at: DateTime<Utc>,
) -> bool {
    if !win.suppress_alerts || !maintenance_scope_matches_device(win, dev) {
        return false;
    }
    !window_occurrences_in_range(win, at, at + ChronoDuration::seconds(1)).is_empty()
}

fn overlap_seconds(intervals: &[(i64, i64)], seg_start: i64, seg_end: i64) -> u64 {
    if seg_end <= seg_start || intervals.is_empty() {
        return 0;
    }
    let mut clipped: Vec<(i64, i64)> = intervals
        .iter()
        .filter_map(|&(s, e)| {
            let cs = s.max(seg_start);
            let ce = e.min(seg_end);
            (ce > cs).then_some((cs, ce))
        })
        .collect();
    if clipped.is_empty() {
        return 0;
    }
    clipped.sort_by_key(|x| x.0);
    let mut total = 0i64;
    let (mut cur_s, mut cur_e) = clipped[0];
    for (ns, ne) in clipped.into_iter().skip(1) {
        if ns <= cur_e {
            cur_e = cur_e.max(ne);
        } else {
            total += cur_e - cur_s;
            cur_s = ns;
            cur_e = ne;
        }
    }
    total += cur_e - cur_s;
    total.max(0) as u64
}

pub fn status_is_up(status_raw: &str) -> bool {
    let s = status_raw.trim().to_ascii_lowercase();
    !s.is_empty()
        && !s.contains("down")
        && !s.contains("fail")
        && !s.contains("timeout")
        && !s.contains("offline")
        && !s.contains("error")
        && !s.contains("unreachable")
}

pub fn compute_device_sla_window(
    device_id: &str,
    device_name: &str,
    device_ip: &str,
    device_opt: Option<&Device>,
    samples: &[(DateTime<Utc>, bool)],
    windows: &[MaintenanceWindow],
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
    max_stale_secs: i64,
) -> DeviceSlaReport {
    let w_start_ts = window_start.timestamp();
    let w_end_ts = window_end.timestamp();
    if w_end_ts <= w_start_ts {
        return DeviceSlaReport {
            device_id: device_id.to_string(),
            device_name: device_name.to_string(),
            device_ip: device_ip.to_string(),
            insufficient_data: true,
            ..Default::default()
        };
    }

    let stale = max_stale_secs.max(1);
    let total_window_secs = (w_end_ts - w_start_ts) as u64;

    let mut maint_intervals: Vec<(i64, i64)> = Vec::new();
    for win in windows {
        if maintenance_scope_matches_device(win, device_opt) {
            for (s, e) in window_occurrences_in_range(win, window_start, window_end) {
                maint_intervals.push((s.timestamp(), e.timestamp()));
            }
        }
    }

    let mut sorted: Vec<(i64, bool)> = samples.iter().map(|(dt, up)| (dt.timestamp(), *up)).collect();
    sorted.sort_by_key(|x| x.0);

    let in_window: Vec<(i64, bool)> = sorted
        .iter()
        .copied()
        .filter(|(ts, _)| *ts >= w_start_ts && *ts <= w_end_ts)
        .collect();
    let prior = sorted.iter().copied().rfind(|(ts, _)| *ts < w_start_ts);

    let mut up_secs = 0u64;
    let mut down_secs = 0u64;
    let mut maint_secs = 0u64;
    let mut unknown_secs = 0u64;

    let mut attribute_span = |s: i64, e: i64, state_known: Option<bool>| {
        if e <= s {
            return;
        }
        let span = (e - s) as u64;
        let m = overlap_seconds(&maint_intervals, s, e);
        let rem = span.saturating_sub(m);
        maint_secs += m;
        match state_known {
            Some(true) => up_secs += rem,
            Some(false) => down_secs += rem,
            None => unknown_secs += rem,
        }
    };

    if in_window.is_empty() && prior.is_none() {
        attribute_span(w_start_ts, w_end_ts, None);
    } else {
        let mut cursor = w_start_ts;
        let mut current_state: Option<(i64, bool)> = prior;

        for (ts, up) in &in_window {
            let next_ts = (*ts).min(w_end_ts);
            if next_ts > cursor {
                if let Some((st_ts, is_up)) = current_state {
                    let valid_until = (st_ts + stale).min(next_ts).max(cursor);
                    if valid_until > cursor {
                        attribute_span(cursor, valid_until, Some(is_up));
                    }
                    if next_ts > valid_until {
                        attribute_span(valid_until, next_ts, None);
                    }
                } else {
                    attribute_span(cursor, next_ts, None);
                }
                cursor = next_ts;
            }
            current_state = Some((*ts, *up));
        }

        if cursor < w_end_ts {
            if let Some((st_ts, is_up)) = current_state {
                let valid_until = (st_ts + stale).min(w_end_ts).max(cursor);
                if valid_until > cursor {
                    attribute_span(cursor, valid_until, Some(is_up));
                }
                if w_end_ts > valid_until {
                    attribute_span(valid_until, w_end_ts, None);
                }
            } else {
                attribute_span(cursor, w_end_ts, None);
            }
        }
    }

    let observed_secs = up_secs + down_secs;
    let insufficient_data = observed_secs == 0;
    let round2 = |v: f64| (v * 100.0).round() / 100.0;
    let time_weighted_availability_pct = if observed_secs > 0 {
        Some(round2((up_secs as f64 / observed_secs as f64) * 100.0))
    } else {
        None
    };
    let strict_availability_pct = if observed_secs > 0 {
        Some(round2((up_secs as f64 / total_window_secs as f64) * 100.0))
    } else {
        None
    };
    let coverage_pct = round2(((observed_secs + maint_secs) as f64 / total_window_secs as f64) * 100.0);

    DeviceSlaReport {
        device_id: device_id.to_string(),
        device_name: device_name.to_string(),
        device_ip: device_ip.to_string(),
        up_secs,
        down_secs,
        maintenance_secs: maint_secs,
        unknown_secs,
        observed_secs,
        total_window_secs,
        time_weighted_availability_pct,
        strict_availability_pct,
        coverage_pct,
        insufficient_data,
        sample_count: in_window.len() as u64,
    }
}

pub fn parse_traceroute_output(text: &str, target_host: &str) -> Vec<ServicePathHop> {
    let mut hops = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("traceroute") {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(ttl_tok) = parts.next() else {
            continue;
        };
        let Ok(hop_ttl) = ttl_tok.parse::<u8>() else {
            continue;
        };
        let rest: Vec<&str> = parts.collect();
        if rest.is_empty() || rest.iter().all(|p| *p == "*") {
            hops.push(ServicePathHop {
                hop_ttl,
                hop_ip: None,
                hostname: None,
                rtt_ms: None,
                status: "timeout".into(),
            });
            continue;
        }
        let hop_ip = rest
            .iter()
            .find(|p| p.parse::<std::net::IpAddr>().is_ok() || (p.starts_with('(') && p.ends_with(')')))
            .map(|p| p.trim_matches(&['(', ')'][..]).to_string());
        let rtt_ms = rest.windows(2).find_map(|w| {
            if w[1].eq_ignore_ascii_case("ms") {
                w[0].parse::<f64>().ok()
            } else {
                None
            }
        });
        let status = if hop_ip.as_deref() == Some(target_host) {
            "dest"
        } else {
            "ok"
        };
        hops.push(ServicePathHop {
            hop_ttl,
            hop_ip,
            hostname: None,
            rtt_ms,
            status: status.into(),
        });
    }
    hops
}

pub async fn run_live_service_path_probe(
    device_id: Option<String>,
    target_host: &str,
    source_probe_id: &str,
    protocol: &str,
    target_port: Option<u16>,
) -> ServicePathTrace {
    let now_iso = Utc::now().to_rfc3339();
    let proto_norm = if protocol.trim().is_empty() {
        "icmp".to_string()
    } else {
        protocol.trim().to_ascii_lowercase()
    };

    let mut args = vec![
        "-n".to_string(),
        "-w".to_string(),
        "1".to_string(),
        "-q".to_string(),
        "1".to_string(),
        "-m".to_string(),
        "12".to_string(),
    ];
    if proto_norm == "tcp" {
        if let Some(p) = target_port {
            args.push("-P".to_string());
            args.push("tcp".to_string());
            args.push("-p".to_string());
            args.push(p.to_string());
        }
    }
    args.push(target_host.to_string());

    let cmd_out = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::process::Command::new("traceroute").args(&args).output(),
    )
    .await;

    let mut hops = match cmd_out {
        Ok(Ok(out)) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            parse_traceroute_output(&stdout, target_host)
        }
        _ => Vec::new(),
    };

    // Fallback when traceroute binary/raw-socket isn't permitted: single-hop TCP reachability measurement
    if hops.is_empty() && proto_norm == "tcp" {
        if let Some(port) = target_port {
            let start = Instant::now();
            match tokio::time::timeout(
                Duration::from_secs(2),
                tokio::net::TcpStream::connect(format!("{target_host}:{port}")),
            )
            .await
            {
                Ok(Ok(_stream)) => {
                    hops.push(ServicePathHop {
                        hop_ttl: 1,
                        hop_ip: Some(target_host.to_string()),
                        hostname: None,
                        rtt_ms: Some((start.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0),
                        status: "dest".into(),
                    });
                }
                _ => {
                    hops.push(ServicePathHop {
                        hop_ttl: 1,
                        hop_ip: None,
                        hostname: None,
                        rtt_ms: None,
                        status: "timeout".into(),
                    });
                }
            }
        }
    }

    let timeout_hops = hops.iter().filter(|h| h.status == "timeout").count();
    let total_hops = hops.len() as u8;
    let reached = hops.iter().any(|h| {
        h.status == "dest" || h.hop_ip.as_deref() == Some(target_host)
    });
    let total_rtt_ms = hops
        .iter()
        .rev()
        .find_map(|h| h.rtt_ms);
    let packet_loss_pct = if total_hops > 0 {
        ((timeout_hops as f64 / total_hops as f64) * 100.0 * 100.0).round() / 100.0
    } else {
        100.0
    };

    ServicePathTrace {
        id: uuid::Uuid::new_v4().to_string(),
        device_id,
        target_host: target_host.to_string(),
        source_probe_id: source_probe_id.to_string(),
        protocol: proto_norm,
        target_port,
        observed_at_utc: now_iso,
        total_hops,
        reached_destination: reached,
        total_rtt_ms,
        packet_loss_pct,
        path_changed_from_prev: false,
        hops,
    }
}

pub fn compare_service_paths(
    left: &ServicePathTrace,
    right: &ServicePathTrace,
) -> ServicePathCompareResponse {
    let mut by_ttl: BTreeMap<u8, (Option<&ServicePathHop>, Option<&ServicePathHop>)> =
        BTreeMap::new();
    for h in &left.hops {
        by_ttl.entry(h.hop_ttl).or_default().0 = Some(h);
    }
    for h in &right.hops {
        by_ttl.entry(h.hop_ttl).or_default().1 = Some(h);
    }
    let mut hop_diffs = Vec::new();
    let mut hops_changed = 0usize;
    for (ttl, (l_opt, r_opt)) in by_ttl {
        let l_ip = l_opt.and_then(|h| h.hop_ip.clone());
        let r_ip = r_opt.and_then(|h| h.hop_ip.clone());
        let l_rtt = l_opt.and_then(|h| h.rtt_ms);
        let r_rtt = r_opt.and_then(|h| h.rtt_ms);
        let l_st = l_opt.map(|h| h.status.as_str());
        let r_st = r_opt.map(|h| h.status.as_str());
        let changed = l_ip != r_ip || l_st != r_st;
        if changed {
            hops_changed += 1;
        }
        let delta_rtt_ms = match (l_rtt, r_rtt) {
            (Some(a), Some(b)) => Some(((b - a) * 100.0).round() / 100.0),
            _ => None,
        };
        hop_diffs.push(ServicePathHopDiff {
            hop_ttl: ttl,
            left_ip: l_ip,
            right_ip: r_ip,
            left_rtt_ms: l_rtt,
            right_rtt_ms: r_rtt,
            delta_rtt_ms,
            changed,
        });
    }
    ServicePathCompareResponse {
        left: left.clone(),
        right: right.clone(),
        hops_changed,
        hop_diffs,
    }
}
