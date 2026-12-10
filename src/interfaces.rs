// src/interfaces.rs
//! Stable Interface Inventory, Bidirectional Counters, Discontinuity Handling,
//! LLDP Neighbor Correlation, and Site-Aware Transitive Dependency Suppression.

use crate::db::Database;
use crate::models::{
    DependencyEdgeView, DependencyGraphResponse, Device, InterfaceSample, LldpLink,
    NetworkInterface,
};
use crate::snmpv3::{snmp_get, snmp_walk, SnmpCredentials, SnmpValue};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use uuid::Uuid;

#[derive(Debug, Clone, Default)]
pub struct InterfacePollReport {
    pub device_id: String,
    pub interfaces: Vec<NetworkInterface>,
    pub lldp_links: Vec<LldpLink>,
}

pub fn normalize_mac(val: &SnmpValue) -> String {
    match val {
        SnmpValue::OctetString(b) if b.len() == 6 => {
            if b.iter().all(|x| *x == 0) {
                return String::new();
            }
            b.iter()
                .map(|x| format!("{x:02X}"))
                .collect::<Vec<_>>()
                .join(":")
        }
        SnmpValue::OctetString(b) => {
            let s = String::from_utf8_lossy(b).trim().to_string();
            let upper = s.to_ascii_uppercase();
            if upper.replace(':', "").chars().all(|c| c == '0') && !upper.is_empty() {
                String::new()
            } else if upper.len() >= 11 && upper.contains(':') {
                upper
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}

pub fn decode_chassis_or_port(val: &SnmpValue) -> String {
    match val {
        SnmpValue::OctetString(b) => {
            // LLDP chassisId/portId are often MAC-subtype bytes OR printable strings
            if b.len() == 6 && !b.iter().all(|c| c.is_ascii_graphic() || *c == b' ') {
                return b
                    .iter()
                    .map(|x| format!("{x:02X}"))
                    .collect::<Vec<_>>()
                    .join(":");
            }
            if b.len() == 7 && b[0] == 4 {
                return b[1..]
                    .iter()
                    .map(|x| format!("{x:02X}"))
                    .collect::<Vec<_>>()
                    .join(":");
            }
            String::from_utf8_lossy(b).trim().to_string()
        }
        other => other.display().trim().to_string(),
    }
}

pub fn stable_interface_key(
    if_name: &str,
    if_descr: &str,
    mac_address: &str,
    if_index: u32,
) -> String {
    let name_clean = if !if_name.trim().is_empty() {
        if_name.trim()
    } else {
        if_descr.trim()
    };
    let mac_clean = mac_address.trim().to_ascii_uppercase();
    if !mac_clean.is_empty() && !name_clean.is_empty() {
        format!("mac:{mac_clean}|name:{name_clean}")
    } else if !name_clean.is_empty() {
        format!("name:{name_clean}")
    } else if !mac_clean.is_empty() {
        format!("mac:{mac_clean}")
    } else {
        format!("idx:{if_index}")
    }
}

pub fn deterministic_interface_id(device_id: &str, stable_key: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"rustping-iface-v1:");
    h.update(device_id.as_bytes());
    h.update(b"|");
    h.update(stable_key.as_bytes());
    let digest = h.finalize();
    format!(
        "if-{}",
        digest[..12]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

fn find_prior_interface<'a>(
    existing: &'a [NetworkInterface],
    stable_key: &str,
    mac: &str,
    if_name: &str,
    if_descr: &str,
    if_index: u32,
) -> Option<&'a NetworkInterface> {
    if let Some(m) = existing.iter().find(|e| e.stable_key == stable_key) {
        return Some(m);
    }
    let name_match = if !if_name.trim().is_empty() {
        if_name.trim()
    } else {
        if_descr.trim()
    };
    if !mac.is_empty() && !name_match.is_empty() {
        if let Some(m) = existing.iter().find(|e| {
            e.mac_address.eq_ignore_ascii_case(mac)
                && (e.if_name.trim() == name_match || e.if_descr.trim() == name_match)
        }) {
            return Some(m);
        }
    }
    if !name_match.is_empty() {
        if let Some(m) = existing
            .iter()
            .find(|e| e.if_name.trim() == name_match || e.if_descr.trim() == name_match)
        {
            return Some(m);
        }
    }
    if !mac.is_empty() {
        let mac_hits: Vec<_> = existing
            .iter()
            .filter(|e| e.mac_address.eq_ignore_ascii_case(mac))
            .collect();
        if mac_hits.len() == 1 {
            return Some(mac_hits[0]);
        }
    }
    existing.iter().find(|e| e.if_index == if_index)
}

fn map_if_status(val: Option<u64>) -> String {
    match val {
        Some(1) => "up".to_string(),
        Some(2) => "down".to_string(),
        Some(3) => "testing".to_string(),
        Some(4) => "unknown".to_string(),
        Some(5) => "dormant".to_string(),
        Some(6) => "notPresent".to_string(),
        Some(7) => "lowerLayerDown".to_string(),
        _ => "unknown".to_string(),
    }
}

fn compute_counter_bps(
    prev: Option<u64>,
    curr: Option<u64>,
    elapsed_secs: f64,
    discontinuity: bool,
    used_32bit: bool,
    speed_mbps: Option<f64>,
) -> (Option<f64>, bool) {
    let (Some(p), Some(c)) = (prev, curr) else {
        return (None, false);
    };
    if discontinuity || elapsed_secs <= 0.05 {
        return (None, discontinuity);
    }
    let delta_bytes = if c >= p {
        c - p
    } else if used_32bit && p <= u32::MAX as u64 {
        let wrapped = (u32::MAX as u64 - p) + 1 + c;
        // Sanity check wrap against interface capacity if speed is known (avoid false wrap on counter reset)
        if let Some(sp) = speed_mbps.filter(|s| *s > 0.0) {
            let max_plausible = ((sp * 1_000_000.0 / 8.0) * elapsed_secs * 1.25) as u64;
            if wrapped <= max_plausible {
                wrapped
            } else {
                return (None, true);
            }
        } else {
            return (None, true);
        }
    } else {
        // 64-bit drop or reset -> counter discontinuity
        return (None, true);
    };
    let bps = (delta_bytes as f64 * 8.0) / elapsed_secs;
    (Some((bps * 100.0).round() / 100.0), false)
}

pub fn device_site_key(dev: &Device) -> String {
    if let Some(pid) = dev.probe_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !pid.eq_ignore_ascii_case("local") {
            return format!("probe:{pid}");
        }
    }
    if let Some(site) = dev.observing_site.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !site.eq_ignore_ascii_case("central") && !site.eq_ignore_ascii_case("local") {
            return format!("site:{site}");
        }
    }
    "central".to_string()
}

fn match_remote_device(
    devices: &[Device],
    local_site: &str,
    rem_sys_name: &str,
    rem_chassis: &str,
) -> Option<String> {
    let rname = rem_sys_name.trim().to_ascii_lowercase();
    let rchas = rem_chassis.trim().to_ascii_uppercase();
    let candidates: Vec<&Device> = devices
        .iter()
        .filter(|d| {
            (!rname.is_empty() && d.name.trim().eq_ignore_ascii_case(&rname))
                || (!rchas.is_empty() && d.ip.trim().eq_ignore_ascii_case(&rchas))
        })
        .collect();
    if candidates.is_empty() {
        return None;
    }
    if let Some(same_site) = candidates
        .iter()
        .find(|d| device_site_key(d) == local_site)
    {
        return same_site.id.clone();
    }
    if candidates.len() == 1 {
        return candidates[0].id.clone();
    }
    None
}

/// Polls SNMP interfaces, counters, errors/discards, speed, oper/admin state, and LLDP neighbors
/// for a device, reconciling indices against durable `interface_id`s and saving samples + LLDP links.
pub async fn poll_and_reconcile_interfaces(
    db: &Database,
    device: &Device,
    port: u16,
    creds: &SnmpCredentials,
    now: DateTime<Utc>,
) -> Result<InterfacePollReport, String> {
    let device_id = device
        .id
        .clone()
        .ok_or_else(|| "Device has no persisted ID".to_string())?;
    let target = device.ip.trim();
    let now_iso = now.to_rfc3339();

    let sys_uptime_ticks = snmp_get(target, port, creds, &[1, 3, 6, 1, 2, 1, 1, 3, 0])
        .await
        .ok()
        .and_then(|v| v.as_u64());

    let walk_idx_str = |oid: &[u32]| {
        let base = oid.to_vec();
        async move {
            let mut m = BTreeMap::new();
            if let Ok(rows) = snmp_walk(target, port, creds, &base, 128).await {
                for (o, v) in rows {
                    if let Some(&idx) = o.last() {
                        m.insert(idx, v);
                    }
                }
            }
            m
        }
    };

    let (
        descr_m,
        name_m,
        alias_m,
        mac_m,
        admin_m,
        oper_m,
        speed_m,
        hspeed_m,
        hc_in_m,
        hc_out_m,
        in32_m,
        out32_m,
        in_err_m,
        out_err_m,
        in_disc_m,
        out_disc_m,
        disc_time_m,
    ) = tokio::join!(
        walk_idx_str(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2]),
        walk_idx_str(&[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1]),
        walk_idx_str(&[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 18]),
        walk_idx_str(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 6]),
        walk_idx_str(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 7]),
        walk_idx_str(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 8]),
        walk_idx_str(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 5]),
        walk_idx_str(&[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 15]),
        walk_idx_str(&[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6]),
        walk_idx_str(&[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 10]),
        walk_idx_str(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 10]),
        walk_idx_str(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 16]),
        walk_idx_str(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 14]),
        walk_idx_str(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 20]),
        walk_idx_str(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 13]),
        walk_idx_str(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 19]),
        walk_idx_str(&[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 19]),
    );

    let mut indices: HashSet<u32> = HashSet::new();
    indices.extend(descr_m.keys().copied());
    indices.extend(name_m.keys().copied());
    if indices.is_empty() {
        return Err(format!("SNMP interface table empty on {target}:{port}"));
    }

    let existing = db.get_device_interfaces(Some(&device_id)).unwrap_or_default();
    let mut out_ifaces = Vec::new();
    let mut out_samples = Vec::new();

    let mut sorted_idx: Vec<u32> = indices.into_iter().collect();
    sorted_idx.sort_unstable();

    for idx in sorted_idx {
        let if_descr = descr_m.get(&idx).map(SnmpValue::display).unwrap_or_default();
        let if_name = name_m
            .get(&idx)
            .map(SnmpValue::display)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| if_descr.clone());
        let if_alias = alias_m.get(&idx).map(SnmpValue::display).unwrap_or_default();
        let mac = mac_m.get(&idx).map(normalize_mac).unwrap_or_default();
        let skey = stable_interface_key(&if_name, &if_descr, &mac, idx);

        let prior = find_prior_interface(&existing, &skey, &mac, &if_name, &if_descr, idx);
        let iface_id = prior
            .map(|p| p.interface_id.clone())
            .unwrap_or_else(|| deterministic_interface_id(&device_id, &skey));

        let admin_status = map_if_status(admin_m.get(&idx).and_then(SnmpValue::as_u64));
        let oper_status = map_if_status(oper_m.get(&idx).and_then(SnmpValue::as_u64));

        // Prefer 64-bit high speed (Mbps) when non-zero; fall back to ifSpeed (bps); 0 => Unknown capacity (`None`).
        let hspeed = hspeed_m.get(&idx).and_then(SnmpValue::as_u64).unwrap_or(0);
        let lspeed = speed_m.get(&idx).and_then(SnmpValue::as_u64).unwrap_or(0);
        let speed_mbps: Option<f64> = if hspeed > 0 {
            Some(hspeed as f64)
        } else if lspeed > 0 {
            Some(((lspeed as f64 / 1_000_000.0) * 100.0).round() / 100.0)
        } else {
            None
        };

        let (curr_in, in_32) = match hc_in_m.get(&idx).and_then(SnmpValue::as_u64) {
            Some(v) => (Some(v), false),
            None => (in32_m.get(&idx).and_then(SnmpValue::as_u64), true),
        };
        let (curr_out, out_32) = match hc_out_m.get(&idx).and_then(SnmpValue::as_u64) {
            Some(v) => (Some(v), false),
            None => (out32_m.get(&idx).and_then(SnmpValue::as_u64), true),
        };
        let curr_in_err = in_err_m.get(&idx).and_then(SnmpValue::as_u64).unwrap_or(0);
        let curr_out_err = out_err_m.get(&idx).and_then(SnmpValue::as_u64).unwrap_or(0);
        let curr_in_disc = in_disc_m.get(&idx).and_then(SnmpValue::as_u64).unwrap_or(0);
        let curr_out_disc = out_disc_m.get(&idx).and_then(SnmpValue::as_u64).unwrap_or(0);
        let curr_disc_ts = disc_time_m.get(&idx).map(SnmpValue::display);

        let elapsed_secs = prior
            .and_then(|p| DateTime::parse_from_rfc3339(&p.last_polled_utc).ok())
            .map(|dt| (now - dt.with_timezone(&Utc)).num_milliseconds() as f64 / 1000.0)
            .filter(|s| *s > 0.05)
            .unwrap_or(0.0);

        let sys_reset = matches!((prior.and_then(|p| p.sys_uptime_ticks), sys_uptime_ticks), (Some(pt), Some(ct)) if ct < pt);
        let disc_ts_changed = matches!(
            (prior.and_then(|p| p.discontinuity_ts.as_deref()), curr_disc_ts.as_deref()),
            (Some(pt), Some(ct)) if pt != ct
        );
        let index_reassigned_without_counter_continuity = false;
        let base_discontinuity =
            sys_reset || disc_ts_changed || index_reassigned_without_counter_continuity;

        let (in_bps, in_disc) = compute_counter_bps(
            prior.and_then(|p| p.last_in_octets),
            curr_in,
            elapsed_secs,
            base_discontinuity,
            in_32,
            speed_mbps,
        );
        let (out_bps, out_disc) = compute_counter_bps(
            prior.and_then(|p| p.last_out_octets),
            curr_out,
            elapsed_secs,
            base_discontinuity,
            out_32,
            speed_mbps,
        );
        let discontinuity = base_discontinuity || in_disc || out_disc;

        let calc_util = |bps: Option<f64>| -> Option<f64> {
            match (bps, speed_mbps) {
                (Some(b), Some(sp)) if sp > 0.0 => {
                    let pct = (b / (sp * 1_000_000.0)) * 100.0;
                    Some((pct.clamp(0.0, 100.0) * 100.0).round() / 100.0)
                }
                _ => None,
            }
        };
        let in_util_pct = calc_util(in_bps);
        let out_util_pct = calc_util(out_bps);

        let flap_inc = if let Some(p) = prior {
            u64::from(p.oper_status != oper_status)
        } else {
            0
        };
        let flap_count = prior.map(|p| p.flap_count).unwrap_or(0) + flap_inc;

        let in_errors_delta = if discontinuity {
            0
        } else {
            prior
                .map(|p| curr_in_err.saturating_sub(p.last_in_errors))
                .unwrap_or(0)
        };
        let out_errors_delta = if discontinuity {
            0
        } else {
            prior
                .map(|p| curr_out_err.saturating_sub(p.last_out_errors))
                .unwrap_or(0)
        };
        let in_discards_delta = if discontinuity {
            0
        } else {
            prior
                .map(|p| curr_in_disc.saturating_sub(p.last_in_discards))
                .unwrap_or(0)
        };
        let out_discards_delta = if discontinuity {
            0
        } else {
            prior
                .map(|p| curr_out_disc.saturating_sub(p.last_out_discards))
                .unwrap_or(0)
        };

        out_ifaces.push(NetworkInterface {
            interface_id: iface_id.clone(),
            device_id: device_id.clone(),
            stable_key: skey,
            if_index: idx,
            if_name,
            if_descr,
            if_alias,
            mac_address: mac,
            admin_status: admin_status.clone(),
            oper_status: oper_status.clone(),
            speed_mbps,
            last_in_octets: curr_in,
            last_out_octets: curr_out,
            last_in_errors: curr_in_err,
            last_out_errors: curr_out_err,
            last_in_discards: curr_in_disc,
            last_out_discards: curr_out_disc,
            in_bps,
            out_bps,
            in_util_pct,
            out_util_pct,
            discontinuity_ts: curr_disc_ts,
            discontinuity_detected: discontinuity,
            flap_count,
            sys_uptime_ticks,
            last_polled_utc: now_iso.clone(),
        });

        out_samples.push(InterfaceSample {
            id: Uuid::new_v4().to_string(),
            interface_id: iface_id,
            device_id: device_id.clone(),
            timestamp_utc: now_iso.clone(),
            if_index: idx,
            admin_status,
            oper_status,
            speed_mbps,
            in_bps,
            out_bps,
            in_util_pct,
            out_util_pct,
            in_errors_delta,
            out_errors_delta,
            in_discards_delta,
            out_discards_delta,
            discontinuity,
        });
    }

    // Walk LLDP local ports & remote neighbor tables (1.0.8802.1.1.2.1.3 / 1.4)
    let mut loc_port_id: HashMap<u32, String> = HashMap::new();
    let mut loc_port_desc: HashMap<u32, String> = HashMap::new();
    if let Ok(rows) = snmp_walk(target, port, creds, &[1, 0, 8802, 1, 1, 2, 1, 3, 7, 1, 3], 128).await {
        for (o, v) in rows {
            if let Some(&lp) = o.last() {
                loc_port_id.insert(lp, decode_chassis_or_port(&v));
            }
        }
    }
    if let Ok(rows) = snmp_walk(target, port, creds, &[1, 0, 8802, 1, 1, 2, 1, 3, 7, 1, 4], 128).await {
        for (o, v) in rows {
            if let Some(&lp) = o.last() {
                loc_port_desc.insert(lp, decode_chassis_or_port(&v));
            }
        }
    }

    #[derive(Default)]
    struct RemAcc {
        local_port_num: u32,
        chassis_id: String,
        port_id: String,
        port_desc: String,
        sys_name: String,
    }
    let mut rem_map: BTreeMap<(u32, u32), RemAcc> = BTreeMap::new();
    for (col_oid, kind) in [
        ([1u32, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 5], "chassis"),
        ([1u32, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 7], "port_id"),
        ([1u32, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 8], "port_desc"),
        ([1u32, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 9], "sys_name"),
    ] {
        if let Ok(rows) = snmp_walk(target, port, creds, &col_oid, 128).await {
            for (o, v) in rows {
                if o.len() >= 14 {
                    // lldpRemEntry indexed by (timeMark, localPortNum, remIndex)
                    let lp = o[o.len() - 2];
                    let ridx = o[o.len() - 1];
                    let entry = rem_map.entry((lp, ridx)).or_insert_with(|| RemAcc {
                        local_port_num: lp,
                        ..Default::default()
                    });
                    let txt = decode_chassis_or_port(&v);
                    match kind {
                        "chassis" => entry.chassis_id = txt,
                        "port_id" => entry.port_id = txt,
                        "port_desc" => entry.port_desc = txt,
                        "sys_name" => entry.sys_name = txt,
                        _ => {}
                    }
                }
            }
        }
    }

    let all_devs = db.get_devices().unwrap_or_default();
    let local_site = device_site_key(device);
    let mut links = Vec::new();
    for ((_lp, _ridx), rem) in rem_map {
        if rem.sys_name.is_empty() && rem.chassis_id.is_empty() && rem.port_id.is_empty() {
            continue;
        }
        let local_port_name = loc_port_id
            .get(&rem.local_port_num)
            .cloned()
            .or_else(|| loc_port_desc.get(&rem.local_port_num).cloned())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                out_ifaces
                    .iter()
                    .find(|i| i.if_index == rem.local_port_num)
                    .map(|i| i.if_name.clone())
            })
            .unwrap_or_else(|| format!("port-{}", rem.local_port_num));

        let local_iface = out_ifaces.iter().find(|i| {
            i.if_index == rem.local_port_num
                || i.if_name.eq_ignore_ascii_case(&local_port_name)
                || i.if_descr.eq_ignore_ascii_case(&local_port_name)
        });
        let link_state = match local_iface.map(|i| i.oper_status.as_str()) {
            Some("down" | "lowerLayerDown" | "notPresent") => "down".to_string(),
            _ => "up".to_string(),
        };
        let remote_device_id =
            match_remote_device(&all_devs, &local_site, &rem.sys_name, &rem.chassis_id);
        let confidence = if remote_device_id.is_some() {
            "verified_inventory_match"
        } else {
            "lldp_neighbor_only"
        };
        let mut h = Sha256::new();
        h.update(b"lldp-v1:");
        h.update(device_id.as_bytes());
        h.update(b"|");
        h.update(local_port_name.as_bytes());
        h.update(b"|");
        h.update(rem.chassis_id.as_bytes());
        h.update(b"|");
        h.update(rem.port_id.as_bytes());
        let ldigest = h.finalize();
        let link_id = format!(
            "lldp-{}",
            ldigest[..10]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );

        links.push(LldpLink {
            link_id,
            local_device_id: device_id.clone(),
            local_device_name: device.name.clone(),
            local_interface_id: local_iface.map(|i| i.interface_id.clone()),
            local_port_name,
            remote_device_id,
            remote_sys_name: rem.sys_name,
            remote_chassis_id: rem.chassis_id,
            remote_port_id: rem.port_id,
            remote_port_desc: rem.port_desc,
            evidence_source: "lldp".to_string(),
            link_state,
            confidence: confidence.to_string(),
            last_observed_utc: now_iso.clone(),
        });
    }

    db.upsert_device_interfaces_and_samples(&out_ifaces, &out_samples)
        .map_err(|e| e.to_string())?;
    let stale_cutoff = (now - chrono::Duration::seconds(300)).to_rfc3339();
    db.upsert_lldp_links(&device_id, &links, &stale_cutoff)
        .map_err(|e| e.to_string())?;

    Ok(InterfacePollReport {
        device_id,
        interfaces: out_ifaces,
        lldp_links: links,
    })
}

/// Resolves a child's `parent_device` preference with site-isolation first:
/// - Matches `id` directly if unique
/// - Otherwise prefers same `site_key` (`probe:<id>` / `site:<loc>` / `central`) for `name` or `ip`
/// - Only crosses sites for unique `name` match (never cross-site ambiguous `ip` collisions!)
pub fn resolve_parent_device_id<'a>(
    child: &Device,
    devices: &'a [Device],
) -> Option<&'a Device> {
    let pref = child.parent_device.as_deref().map(str::trim).filter(|s| !s.is_empty())?;
    let child_id = child.id.as_deref().unwrap_or("");
    let child_site = device_site_key(child);

    if let Some(by_id) = devices
        .iter()
        .find(|d| d.id.as_deref().is_some_and(|id| id == pref && id != child_id))
    {
        return Some(by_id);
    }

    let same_site_matches: Vec<&Device> = devices
        .iter()
        .filter(|d| {
            d.id.as_deref() != Some(child_id)
                && device_site_key(d) == child_site
                && (d.name.eq_ignore_ascii_case(pref) || d.ip == pref)
        })
        .collect();
    if !same_site_matches.is_empty() {
        return same_site_matches
            .into_iter()
            .find(|d| d.name.eq_ignore_ascii_case(pref))
            .or_else(|| {
                devices
                    .iter()
                    .find(|d| d.id.as_deref() != Some(child_id) && device_site_key(d) == child_site && d.ip == pref)
            });
    }

    // Cross-site fallback allowed ONLY by unambiguous name match (NOT shared RFC1918 IP)
    let name_matches: Vec<&Device> = devices
        .iter()
        .filter(|d| d.id.as_deref() != Some(child_id) && d.name.eq_ignore_ascii_case(pref))
        .collect();
    if name_matches.len() == 1 {
        return Some(name_matches[0]);
    }
    None
}

/// Computes full cycle-safe transitive dependency suppressions.
/// An ancestor with health in `{"Down", "Unreachable"}` transitively suppresses ALL reachable
/// children, grandchildren, etc. (`suppressed_by = Some(root_failed_ancestor_id)`), even across
/// intermediate `"Paused (Dependency)"` / `"Unknown"` hops, and breaks cycles cleanly.
pub fn compute_transitive_suppressions(
    devices: &[Device],
    projected_health: &HashMap<String, String>,
) -> HashMap<String, String> {
    let graph = compute_dependency_graph_with_health(devices, projected_health);
    let mut suppressed = HashMap::new();
    for edge in graph.edges {
        if let Some(root) = edge.suppressed_by {
            suppressed.insert(edge.child_id, root);
        }
    }
    suppressed
}

pub fn compute_dependency_graph_with_health(
    devices: &[Device],
    projected_health: &HashMap<String, String>,
) -> DependencyGraphResponse {
    let mut parent_of: HashMap<String, String> = HashMap::new();
    let mut dev_by_id: HashMap<String, &Device> = HashMap::new();
    for d in devices {
        if let Some(ref did) = d.id {
            dev_by_id.insert(did.clone(), d);
        }
    }
    for d in devices {
        let Some(ref cid) = d.id else { continue; };
        if let Some(p) = resolve_parent_device_id(d, devices) {
            if let Some(ref pid) = p.id {
                parent_of.insert(cid.clone(), pid.clone());
            }
        }
    }

    let effective_health = |did: &str| -> String {
        projected_health
            .get(did)
            .cloned()
            .or_else(|| dev_by_id.get(did).and_then(|d| d.health_status.clone()))
            .unwrap_or_else(|| "Checking".into())
    };

    let mut edges = Vec::new();
    let mut suppressed_device_ids = Vec::new();

    for d in devices {
        let Some(ref cid) = d.id else { continue; };
        let Some(ref pref) = d.parent_device.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let resolved_pid = parent_of.get(cid).cloned();
        let resolved_pname = resolved_pid
            .as_deref()
            .and_then(|pid| dev_by_id.get(pid))
            .map(|p| p.name.clone());

        let mut chain = Vec::new();
        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(cid.clone());
        let mut cur_opt = resolved_pid.clone();
        let mut suppressed_by = None;
        let mut cycle_detected = false;

        while let Some(cur) = cur_opt {
            if !visited.insert(cur.clone()) {
                cycle_detected = true;
                break;
            }
            chain.push(cur.clone());
            let h = effective_health(&cur);
            if matches!(h.as_str(), "Down" | "Unreachable") {
                suppressed_by = Some(cur.clone());
            }
            cur_opt = parent_of.get(&cur).cloned();
        }
        let suppressed = suppressed_by.is_some();
        if suppressed {
            suppressed_device_ids.push(cid.clone());
        }
        edges.push(DependencyEdgeView {
            child_id: cid.clone(),
            child_name: d.name.clone(),
            parent_ref: pref.to_string(),
            resolved_parent_id: resolved_pid,
            resolved_parent_name: resolved_pname,
            site_key: device_site_key(d),
            suppressed,
            suppressed_by,
            dependency_chain: chain,
            cycle_detected,
        });
    }

    DependencyGraphResponse {
        edges,
        suppressed_device_ids,
    }
}
