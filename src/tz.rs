// src/tz.rs
//! DST-aware IANA timezone and fixed-offset resolver supporting TZif zoneinfo
//! files (v1/v2/v3) on Unix plus embedded POSIX TZ rules for offline portability.

use chrono::{
    DateTime, Datelike, Duration as ChronoDuration, FixedOffset, Local, NaiveDate, NaiveDateTime,
    NaiveTime, TimeZone, Utc, Weekday,
};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DstResolutionStatus {
    Normal,
    GapShifted,
    FoldEarliest,
    Fixed,
}

#[derive(Debug, Clone)]
pub struct TzifData {
    transitions: Vec<i64>, // sorted UTC epoch seconds
    type_indices: Vec<u8>,
    tt_offsets: Vec<i32>, // UTC offset seconds east
    posix_tz: Option<String>,
}

static TZIF_CACHE: OnceLock<Mutex<HashMap<String, Option<TzifData>>>> = OnceLock::new();

fn embedded_posix_rule(iana: &str) -> Option<&'static str> {
    match iana {
        "UTC" | "Etc/UTC" | "GMT" | "Etc/GMT" | "Z" => Some("UTC0"),
        "Asia/Kolkata" | "Asia/Calcutta" => Some("IST-5:30"),
        "Asia/Tokyo" => Some("JST-9"),
        "Asia/Singapore" | "Asia/Shanghai" => Some("CST-8"),
        "America/New_York" | "US/Eastern" => Some("EST5EDT,M3.2.0,M11.1.0"),
        "America/Chicago" | "US/Central" => Some("CST6CDT,M3.2.0,M11.1.0"),
        "America/Denver" | "US/Mountain" => Some("MST7MDT,M3.2.0,M11.1.0"),
        "America/Los_Angeles" | "US/Pacific" => Some("PST8PDT,M3.2.0,M11.1.0"),
        "Europe/London" | "GB" => Some("GMT0BST,M3.5.0/1,M10.5.0"),
        "Europe/Berlin" | "Europe/Paris" | "CET" => Some("CET-1CEST,M3.5.0,M10.5.0/3"),
        "Australia/Sydney" => Some("AEST-10AEDT,M10.1.0,M4.1.0/3"),
        _ => None,
    }
}

fn parse_tzif_bytes(data: &[u8]) -> Option<TzifData> {
    if data.len() < 44 || &data[0..4] != b"TZif" {
        return None;
    }
    let version = data[4];
    let read_u32 = |off: usize| -> Option<usize> {
        let bytes: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
        Some(u32::from_be_bytes(bytes) as usize)
    };
    let isut_cnt1 = read_u32(20)?;
    let isstd_cnt1 = read_u32(24)?;
    let leap_cnt1 = read_u32(28)?;
    let time_cnt1 = read_u32(32)?;
    let type_cnt1 = read_u32(36)?;
    let char_cnt1 = read_u32(40)?;

    let v1_body_len = time_cnt1 * 4 + time_cnt1 + type_cnt1 * 6 + char_cnt1 + leap_cnt1 * 8 + isstd_cnt1 + isut_cnt1;
    let use_64 = (version == b'2' || version == b'3') && data.get(44 + v1_body_len..44 + v1_body_len + 4) == Some(b"TZif".as_slice());

    if use_64 {
        let h2 = 44 + v1_body_len;
        let isut_cnt = read_u32(h2 + 20)?;
        let isstd_cnt = read_u32(h2 + 24)?;
        let leap_cnt = read_u32(h2 + 28)?;
        let time_cnt = read_u32(h2 + 32)?;
        let type_cnt = read_u32(h2 + 36)?;
        let char_cnt = read_u32(h2 + 40)?;
        let mut off = h2 + 44;

        let mut transitions = Vec::with_capacity(time_cnt);
        for _ in 0..time_cnt {
            let b: [u8; 8] = data.get(off..off + 8)?.try_into().ok()?;
            transitions.push(i64::from_be_bytes(b));
            off += 8;
        }
        let type_indices = data.get(off..off + time_cnt)?.to_vec();
        off += time_cnt;

        let mut tt_offsets = Vec::with_capacity(type_cnt);
        for _ in 0..type_cnt {
            let b: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
            tt_offsets.push(i32::from_be_bytes(b));
            off += 6;
        }
        off += char_cnt + leap_cnt * 12 + isstd_cnt + isut_cnt;
        let posix_tz = data
            .get(off..)
            .and_then(|s| std::str::from_utf8(s).ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        Some(TzifData {
            transitions,
            type_indices,
            tt_offsets,
            posix_tz,
        })
    } else {
        let mut off = 44;
        let mut transitions = Vec::with_capacity(time_cnt1);
        for _ in 0..time_cnt1 {
            let b: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
            transitions.push(i32::from_be_bytes(b) as i64);
            off += 4;
        }
        let type_indices = data.get(off..off + time_cnt1)?.to_vec();
        off += time_cnt1;
        let mut tt_offsets = Vec::with_capacity(type_cnt1);
        for _ in 0..type_cnt1 {
            let b: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
            tt_offsets.push(i32::from_be_bytes(b));
            off += 6;
        }
        Some(TzifData {
            transitions,
            type_indices,
            tt_offsets,
            posix_tz: embedded_posix_rule("UTC").map(str::to_string),
        })
    }
}

fn load_tzif(iana: &str) -> Option<TzifData> {
    if iana.contains("..") || iana.starts_with('/') {
        return None;
    }
    let cache = TZIF_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(g) = cache.lock() {
        if let Some(hit) = g.get(iana) {
            return hit.clone();
        }
    }
    let candidates = [
        format!("/usr/share/zoneinfo/{iana}"),
        format!("/var/db/timezone/zoneinfo/{iana}"),
    ];
    let parsed = candidates
        .iter()
        .find_map(|p| std::fs::read(p).ok().and_then(|b| parse_tzif_bytes(&b)));
    if let Ok(mut g) = cache.lock() {
        g.insert(iana.to_string(), parsed.clone());
    }
    parsed
}

fn parse_posix_offset_secs(raw: &str) -> Option<(i32, &str)> {
    // POSIX offset sign is inverted vs ISO: EST5 means UTC-5 (-18000s east).
    let (sign_posix, rest) = if let Some(r) = raw.strip_prefix('-') {
        (-1i32, r)
    } else if let Some(r) = raw.strip_prefix('+') {
        (1i32, r)
    } else {
        (1i32, raw)
    };
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != ':')
        .unwrap_or(rest.len());
    let num_part = &rest[..end];
    if num_part.is_empty() {
        return None;
    }
    let mut parts = num_part.split(':');
    let h: i32 = parts.next()?.parse().ok()?;
    let m: i32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let s: i32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let mag = h * 3600 + m * 60 + s;
    let east_secs = -(sign_posix * mag);
    Some((east_secs, &rest[end..]))
}

fn consume_tz_abbr(raw: &str) -> Option<(&str, &str)> {
    if let Some(after) = raw.strip_prefix('<') {
        let close = after.find('>')?;
        Some((&after[..close], &after[close + 1..]))
    } else {
        let end = raw
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(raw.len());
        if end < 3 {
            return None;
        }
        Some((&raw[..end], &raw[end..]))
    }
}

fn nth_weekday_of_month(year: i32, month: u32, week_n: u32, weekday: u32) -> NaiveDate {
    let target_wd = match weekday % 7 {
        0 => Weekday::Sun,
        1 => Weekday::Mon,
        2 => Weekday::Tue,
        3 => Weekday::Wed,
        4 => Weekday::Thu,
        5 => Weekday::Fri,
        _ => Weekday::Sat,
    };
    let first = NaiveDate::from_ymd_opt(year, month, 1).unwrap();
    let last_day = (1..=31)
        .rev()
        .find_map(|d| NaiveDate::from_ymd_opt(year, month, d))
        .unwrap();
    let mut matches = Vec::new();
    let mut d = first;
    while d <= last_day {
        if d.weekday() == target_wd {
            matches.push(d);
        }
        d += ChronoDuration::days(1);
    }
    if week_n >= 5 {
        *matches.last().unwrap()
    } else {
        matches[(week_n.saturating_sub(1) as usize).min(matches.len() - 1)]
    }
}

fn parse_m_rule(spec: &str, year: i32, wall_offset_east: i32) -> Option<i64> {
    let body = spec.strip_prefix('M')?;
    let (m_part, time_part) = match body.split_once('/') {
        Some((a, b)) => (a, b),
        None => (body, "2"),
    };
    let mut nums = m_part.split('.');
    let month: u32 = nums.next()?.parse().ok()?;
    let week: u32 = nums.next()?.parse().ok()?;
    let wday: u32 = nums.next()?.parse().ok()?;
    let date = nth_weekday_of_month(year, month, week, wday);
    let mut tp = time_part.split(':');
    let h: i32 = tp.next()?.parse().ok()?;
    let m: i32 = tp.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let s: i32 = tp.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let wall_secs = date.and_hms_opt(0, 0, 0)?.and_utc().timestamp() + (h * 3600 + m * 60 + s) as i64;
    Some(wall_secs - wall_offset_east as i64)
}

fn eval_posix_rule(posix: &str, utc_ts: i64) -> Option<i32> {
    let (_, rest) = consume_tz_abbr(posix.trim())?;
    let (std_offset, rest) = parse_posix_offset_secs(rest)?;
    if rest.is_empty() {
        return Some(std_offset);
    }
    let (_, after_dst_abbr) = consume_tz_abbr(rest)?;
    let (dst_offset, rule_part) = if after_dst_abbr.starts_with(',') {
        (std_offset + 3600, after_dst_abbr)
    } else if let Some((off, r)) = parse_posix_offset_secs(after_dst_abbr) {
        (off, r)
    } else {
        return Some(std_offset);
    };
    let rules = rule_part.strip_prefix(',')?;
    let (start_rule, end_rule) = rules.split_once(',')?;
    let year = DateTime::from_timestamp(utc_ts, 0)?.year();
    let dst_start_utc = parse_m_rule(start_rule, year, std_offset)?;
    let dst_end_utc = parse_m_rule(end_rule, year, dst_offset)?;
    let in_dst = if dst_start_utc < dst_end_utc {
        utc_ts >= dst_start_utc && utc_ts < dst_end_utc
    } else {
        utc_ts >= dst_start_utc || utc_ts < dst_end_utc
    };
    Some(if in_dst { dst_offset } else { std_offset })
}

fn parse_explicit_fixed_offset(tz: &str) -> Option<i32> {
    let raw = tz.trim();
    if raw.is_empty()
        || raw.eq_ignore_ascii_case("utc")
        || raw.eq_ignore_ascii_case("z")
        || raw.eq_ignore_ascii_case("gmt")
    {
        return Some(0);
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
                if hours <= 14 && mins < 60 && parts.next().is_none() {
                    return Some((hours * 3600 + mins * 60) * if sign == '-' { -1 } else { 1 });
                }
            }
        }
    }
    None
}

/// Computes the exact UTC offset at `utc_dt` for an IANA zone (`America/New_York`),
/// `"Local"`, or a fixed offset string (`"+05:30"`, `"UTC"`).
pub fn offset_at_utc(tz_spec: &str, utc_dt: DateTime<Utc>) -> FixedOffset {
    let raw = tz_spec.trim();
    if let Some(secs) = parse_explicit_fixed_offset(raw) {
        return FixedOffset::east_opt(secs).unwrap_or_else(|| FixedOffset::east_opt(0).unwrap());
    }
    if raw.eq_ignore_ascii_case("local") {
        let ldt = Local.from_utc_datetime(&utc_dt.naive_utc());
        return *ldt.offset();
    }
    let utc_ts = utc_dt.timestamp();
    if let Some(tzif) = load_tzif(raw) {
        let idx = tzif.transitions.partition_point(|&t| t <= utc_ts);
        if idx > 0 && idx < tzif.transitions.len() {
            let ti = tzif.type_indices[idx - 1] as usize;
            if let Some(&secs) = tzif.tt_offsets.get(ti) {
                return FixedOffset::east_opt(secs)
                    .unwrap_or_else(|| FixedOffset::east_opt(0).unwrap());
            }
        } else if let Some(ref posix) = tzif.posix_tz {
            if let Some(secs) = eval_posix_rule(posix, utc_ts) {
                return FixedOffset::east_opt(secs)
                    .unwrap_or_else(|| FixedOffset::east_opt(0).unwrap());
            }
        } else if let Some(last_ti) = tzif.type_indices.last().copied() {
            if let Some(&secs) = tzif.tt_offsets.get(last_ti as usize) {
                return FixedOffset::east_opt(secs)
                    .unwrap_or_else(|| FixedOffset::east_opt(0).unwrap());
            }
        }
    }
    if let Some(posix) = embedded_posix_rule(raw) {
        if let Some(secs) = eval_posix_rule(posix, utc_ts) {
            return FixedOffset::east_opt(secs)
                .unwrap_or_else(|| FixedOffset::east_opt(0).unwrap());
        }
    }
    FixedOffset::east_opt(0).unwrap()
}

/// Resolves a wall-clock `NaiveDateTime` in `tz_spec` to a UTC instant using explicit DST policies:
/// - Normal: single valid offset
/// - Fold (autumn fallback, e.g. 01:30 occurs twice): picks earliest occurrence (`FoldEarliest`)
/// - Gap (spring forward, e.g. 02:30 nonexistent): shifts forward into the post-transition offset (`GapShifted`)
pub fn resolve_local_datetime(
    tz_spec: &str,
    local_ndt: NaiveDateTime,
) -> (DateTime<Utc>, FixedOffset, DstResolutionStatus) {
    let raw = tz_spec.trim();
    if let Some(secs) = parse_explicit_fixed_offset(raw) {
        let off = FixedOffset::east_opt(secs).unwrap_or_else(|| FixedOffset::east_opt(0).unwrap());
        let utc = DateTime::from_naive_utc_and_offset(local_ndt - ChronoDuration::seconds(secs as i64), Utc);
        return (utc, off, DstResolutionStatus::Fixed);
    }
    // Probe offsets around naive wall clock timestamp (-14h..+14h window covered by checking -6h and +6h UTC).
    let naive_epoch = local_ndt.and_utc().timestamp();
    let cand_early = DateTime::from_timestamp(naive_epoch - 43200, 0).unwrap_or_else(Utc::now);
    let cand_late = DateTime::from_timestamp(naive_epoch + 43200, 0).unwrap_or_else(Utc::now);
    let off_before = offset_at_utc(raw, cand_early);
    let off_after = offset_at_utc(raw, cand_late);

    let mut matches: Vec<(DateTime<Utc>, FixedOffset)> = Vec::new();
    for off in [off_before, off_after] {
        let utc_cand = DateTime::from_naive_utc_and_offset(
            local_ndt - ChronoDuration::seconds(off.local_minus_utc() as i64),
            Utc,
        );
        if offset_at_utc(raw, utc_cand) == off
            && !matches.iter().any(|(_, o)| *o == off)
        {
            matches.push((utc_cand, off));
        }
    }
    matches.sort_by_key(|(u, _)| *u);
    match matches.len() {
        1 => (matches[0].0, matches[0].1, DstResolutionStatus::Normal),
        2.. => (matches[0].0, matches[0].1, DstResolutionStatus::FoldEarliest),
        0 => {
            // Spring-forward gap: use the new post-transition offset (`off_after`) shifted forward past the gap.
            let shifted_utc = DateTime::from_naive_utc_and_offset(
                local_ndt - ChronoDuration::seconds(off_before.local_minus_utc() as i64),
                Utc,
            );
            let actual_off = offset_at_utc(raw, shifted_utc);
            (shifted_utc, actual_off, DstResolutionStatus::GapShifted)
        }
    }
}

pub fn local_date_for_utc(tz_spec: &str, utc_dt: DateTime<Utc>) -> NaiveDate {
    let off = offset_at_utc(tz_spec, utc_dt);
    utc_dt.with_timezone(&off).date_naive()
}

pub fn day_bounds_utc(tz_spec: &str, start_date: NaiveDate, end_date: NaiveDate) -> (DateTime<Utc>, DateTime<Utc>) {
    let start_ndt = start_date.and_time(NaiveTime::MIN);
    let end_excl_ndt = (end_date + ChronoDuration::days(1)).and_time(NaiveTime::MIN);
    let (start_utc, _, _) = resolve_local_datetime(tz_spec, start_ndt);
    let (end_utc, _, _) = resolve_local_datetime(tz_spec, end_excl_ndt);
    (start_utc, end_utc)
}

pub fn parse_observation_utc(raw: &str) -> Option<DateTime<Utc>> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    let clean = s.strip_suffix(" UTC").unwrap_or(s);
    if let Ok(ndt) = chrono::NaiveDateTime::parse_from_str(clean, "%Y-%m-%d %H:%M:%S") {
        return Some(DateTime::from_naive_utc_and_offset(ndt, Utc));
    }
    if let Ok(ndt) = chrono::NaiveDateTime::parse_from_str(clean, "%Y-%m-%dT%H:%M:%S") {
        return Some(DateTime::from_naive_utc_and_offset(ndt, Utc));
    }
    if let Ok(nd) = chrono::NaiveDate::parse_from_str(clean, "%Y-%m-%d") {
        return nd.and_hms_opt(0, 0, 0).map(|ndt| DateTime::from_naive_utc_and_offset(ndt, Utc));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_york_respects_est_and_edt_across_spring_and_fall_dst() {
        let winter = Utc.with_ymd_and_hms(2026, 1, 15, 14, 0, 0).unwrap();
        let summer = Utc.with_ymd_and_hms(2026, 7, 15, 13, 0, 0).unwrap();
        assert_eq!(offset_at_utc("America/New_York", winter).local_minus_utc(), -5 * 3600);
        assert_eq!(offset_at_utc("America/New_York", summer).local_minus_utc(), -4 * 3600);

        // Spring forward: 2026-03-08 02:00 EST -> EDT
        let gap_ndt = NaiveDate::from_ymd_opt(2026, 3, 8).unwrap().and_hms_opt(2, 30, 0).unwrap();
        let (_, gap_off, gap_status) = resolve_local_datetime("America/New_York", gap_ndt);
        assert_eq!(gap_status, DstResolutionStatus::GapShifted);
        assert_eq!(gap_off.local_minus_utc(), -4 * 3600);

        // Fall back: 2026-11-01 01:30 occurs twice (EDT then EST)
        let fold_ndt = NaiveDate::from_ymd_opt(2026, 11, 1).unwrap().and_hms_opt(1, 30, 0).unwrap();
        let (fold_utc, fold_off, fold_status) = resolve_local_datetime("America/New_York", fold_ndt);
        assert_eq!(fold_status, DstResolutionStatus::FoldEarliest);
        assert_eq!(fold_off.local_minus_utc(), -4 * 3600);
        assert_eq!(fold_utc, Utc.with_ymd_and_hms(2026, 11, 1, 5, 30, 0).unwrap());

        // Fixed numeric offsets remain fixed year-round
        assert_eq!(offset_at_utc("-05:00", summer).local_minus_utc(), -5 * 3600);
        assert_eq!(offset_at_utc("Asia/Kolkata", summer).local_minus_utc(), 5 * 3600 + 1800);
    }
}
