// src/infra_extensions.rs
//! Milestone 7 Infrastructure Extensions:
//! - IPAM IPv4 CIDR validation, host capacity & dynamic DHCP churn protection
//! - Switch-Port MAC FDB parsing/normalization & trunk/uplink correlation
//! - Device configuration secret redaction & line-level diff engine
//! - Optional consented read-only Intune / MECM endpoint telemetry sync

use crate::models::{
    ConfigDiffLine, ConfigDiffResponse, DeviceConfigRevision, EndpointLink, IpamSubnet,
    SwitchPortMapping,
};
use chrono::Utc;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;

pub fn parse_ipv4_cidr(cidr: &str) -> Result<(u32, u32, u64), String> {
    let parts: Vec<&str> = cidr.trim().split('/').collect();
    if parts.len() != 2 {
        return Err("Invalid CIDR notation (expected a.b.c.d/prefix)".into());
    }
    let ip: Ipv4Addr = parts[0]
        .parse()
        .map_err(|_| format!("Invalid IPv4 network address '{}'", parts[0]))?;
    let prefix: u32 = parts[1]
        .parse()
        .map_err(|_| format!("Invalid prefix length '{}'", parts[1]))?;
    if prefix > 32 {
        return Err("IPv4 CIDR prefix must be between 0 and 32".into());
    }
    let mask = if prefix == 0 { 0u32 } else { (!0u32) << (32 - prefix) };
    let net = u32::from(ip) & mask;
    let total_addrs = 1u64 << (32 - prefix);
    let usable = if prefix >= 31 {
        total_addrs
    } else {
        total_addrs.saturating_sub(2)
    };
    Ok((net, mask, usable))
}

pub fn normalize_cidr(cidr: &str) -> Result<(String, u64), String> {
    let (net, mask, usable) = parse_ipv4_cidr(cidr)?;
    let prefix = mask.count_ones();
    Ok((format!("{}/{}", Ipv4Addr::from(net), prefix), usable))
}

pub fn ip_in_cidr(ip_str: &str, cidr: &str) -> bool {
    let Ok(ip) = ip_str.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let Ok((net, mask, _)) = parse_ipv4_cidr(cidr) else {
        return false;
    };
    (u32::from(ip) & mask) == net
}

pub fn summarize_subnet_counts(
    subnet: &mut IpamSubnet,
    leases: &[crate::models::IpamLease],
) {
    let mut active_ips = HashSet::new();
    let mut churn = 0u64;
    for l in leases {
        if l.subnet_id != subnet.id {
            continue;
        }
        if l.state != "expired" {
            active_ips.insert(l.ip_address.clone());
        }
        churn += l.dhcp_churn_count;
    }
    subnet.assigned_count = active_ips.len() as u64;
    subnet.churn_count = churn;
    subnet.utilization_pct = if subnet.total_usable_hosts > 0 {
        ((subnet.assigned_count as f64 / subnet.total_usable_hosts as f64) * 10000.0).round()
            / 100.0
    } else {
        0.0
    };
}

pub fn normalize_mac(raw: &str) -> String {
    let hex_only: String = raw
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if hex_only.len() == 12 {
        hex_only
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap_or("00"))
            .collect::<Vec<_>>()
            .join(":")
    } else {
        raw.trim().to_ascii_lowercase()
    }
}

pub fn correlate_switch_port_entries(
    switch_id: &str,
    switch_name: &str,
    entries: Vec<(u32, String, Option<u32>, String, String)>, // (if_index, port_name, vlan, mac, evidence)
    arp_ip_by_mac: &HashMap<String, (String, Option<String>, Option<String>)>, // mac -> (ip, host, dev_id)
    now_iso: &str,
) -> Vec<SwitchPortMapping> {
    let mut macs_per_port: HashMap<(u32, String), HashSet<String>> = HashMap::new();
    for (if_idx, pname, _, mac_raw, _) in &entries {
        let mac = normalize_mac(mac_raw);
        macs_per_port
            .entry((*if_idx, pname.clone()))
            .or_default()
            .insert(mac);
    }

    let mut out = Vec::with_capacity(entries.len());
    for (if_idx, pname, vlan, mac_raw, evidence) in entries {
        let mac = normalize_mac(&mac_raw);
        let port_mac_cnt = macs_per_port
            .get(&(if_idx, pname.clone()))
            .map(|s| s.len())
            .unwrap_or(1);
        let is_uplink = port_mac_cnt > 1;
        let resolved = arp_ip_by_mac.get(&mac);
        let confidence = if is_uplink {
            "uplink_multi_mac"
        } else if resolved.is_some() {
            "exact_mac"
        } else {
            "mac_only"
        };
        let id = format!(
            "spm_{}",
            &crate::auth_crypto::sha256_hex(
                format!("{switch_id}|{if_idx}|{pname}|{mac}|{}", vlan.unwrap_or(0)).as_bytes()
            )[..24]
        );
        out.push(SwitchPortMapping {
            id,
            switch_device_id: switch_id.to_string(),
            switch_device_name: switch_name.to_string(),
            if_index: if_idx,
            port_name: pname,
            vlan_id: vlan,
            mac_address: mac,
            resolved_ip: resolved.map(|r| r.0.clone()),
            resolved_hostname: resolved.and_then(|r| r.1.clone()),
            resolved_device_id: resolved.and_then(|r| r.2.clone()),
            evidence_source: if evidence.is_empty() {
                "fdb_table".into()
            } else {
                evidence
            },
            confidence: confidence.into(),
            is_uplink,
            observed_at_utc: now_iso.to_string(),
        });
    }
    out
}

/// Redacts plaintext credentials, PSKs, SNMP communities, private keys, and bearer tokens
/// before any device config snapshot is persisted or displayed.
pub fn redact_device_config(raw: &str) -> (String, usize) {
    let mut redactions = 0usize;
    let mut out_lines = Vec::new();
    let mut in_pem_block = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        let low = trimmed.to_ascii_lowercase();

        if low.starts_with("-----begin ") && low.contains("private key") {
            in_pem_block = true;
            redactions += 1;
            out_lines.push("[REDACTED PRIVATE KEY BLOCK]".to_string());
            continue;
        }
        if in_pem_block {
            if low.starts_with("-----end ") {
                in_pem_block = false;
            }
            continue;
        }

        // Cisco/Aruba/Juniper/Linux style secret patterns
        let mut redacted_line = line.to_string();
        if low.starts_with("snmp-server community ") {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 3 {
                let tail = parts[3..].join(" ");
                redacted_line = if tail.is_empty() {
                    "snmp-server community [REDACTED]".to_string()
                } else {
                    format!("snmp-server community [REDACTED] {tail}")
                };
                redactions += 1;
            }
        } else if low.starts_with("enable secret ") || low.starts_with("enable password ") {
            let keyword = if low.starts_with("enable secret") {
                "enable secret"
            } else {
                "enable password"
            };
            redacted_line = format!("{keyword} [REDACTED]");
            redactions += 1;
        } else if (low.contains(" secret ") || low.contains(" password ") || low.contains(" wpa-psk ") || low.contains(" pre-shared-key "))
            && !low.starts_with('#')
            && !low.starts_with('!')
        {
            if let Some((prefix, _)) = split_after_sensitive_kw(line) {
                redacted_line = format!("{prefix}[REDACTED]");
                redactions += 1;
            }
        } else if let Some((k, sep)) = detect_kv_secret_prefix(line) {
            redacted_line = format!("{k}{sep}[REDACTED]");
            redactions += 1;
        }

        out_lines.push(redacted_line);
    }

    (out_lines.join("\n"), redactions)
}

fn split_after_sensitive_kw(line: &str) -> Option<(&str, &str)> {
    let low = line.to_ascii_lowercase();
    for kw in [" secret ", " password ", " wpa-psk ", " pre-shared-key ", " key "] {
        if let Some(idx) = low.find(kw) {
            let end = idx + kw.len();
            return Some((&line[..end], &line[end..]));
        }
    }
    None
}

fn detect_kv_secret_prefix(line: &str) -> Option<(String, &'static str)> {
    let low = line.to_ascii_lowercase();
    for key in ["client_secret", "api_key", "auth_password", "priv_password", "bearer ", "token", "password_hash"] {
        if let Some(pos) = low.find(key) {
            let after = &line[pos + key.len()..];
            if key == "bearer " {
                return Some((line[..pos + key.len()].to_string(), ""));
            }
            if let Some(eq) = after.find('=') {
                return Some((line[..pos + key.len() + eq].to_string(), "="));
            }
            if let Some(col) = after.find(':') {
                return Some((line[..pos + key.len() + col].to_string(), ": "));
            }
        }
    }
    None
}

pub fn build_config_revision(
    device_id: &str,
    device_name: &str,
    retrieved_via: &str,
    outcome: Result<String, String>,
    retrieved_by: &str,
) -> DeviceConfigRevision {
    let now_iso = Utc::now().to_rfc3339();
    match outcome {
        Err(err_msg) => DeviceConfigRevision {
            id: uuid::Uuid::new_v4().to_string(),
            device_id: device_id.to_string(),
            device_name: device_name.to_string(),
            retrieved_via: retrieved_via.to_string(),
            status: "backup_unavailable".into(),
            content_redacted: String::new(),
            content_sha256: String::new(),
            line_count: 0,
            secret_redactions_count: 0,
            retrieved_by: retrieved_by.to_string(),
            error_detail: Some(err_msg),
            retrieved_at_utc: now_iso,
        },
        Ok(raw) => {
            let (redacted, count) = redact_device_config(&raw);
            let lines = if redacted.trim().is_empty() {
                0
            } else {
                redacted.lines().count()
            };
            let status = if lines == 0 { "empty_config" } else { "ok" };
            let sha = crate::auth_crypto::sha256_hex(redacted.as_bytes());
            DeviceConfigRevision {
                id: uuid::Uuid::new_v4().to_string(),
                device_id: device_id.to_string(),
                device_name: device_name.to_string(),
                retrieved_via: retrieved_via.to_string(),
                status: status.into(),
                content_redacted: redacted,
                content_sha256: sha,
                line_count: lines,
                secret_redactions_count: count,
                retrieved_by: retrieved_by.to_string(),
                error_detail: None,
                retrieved_at_utc: now_iso,
            }
        }
    }
}

/// Computes an LCS line-level diff between two stored config revisions cleanly.
pub fn compute_config_diff(
    left: &DeviceConfigRevision,
    right: &DeviceConfigRevision,
) -> ConfigDiffResponse {
    let a: Vec<&str> = left.content_redacted.lines().collect();
    let b: Vec<&str> = right.content_redacted.lines().collect();
    let n = a.len();
    let m = b.len();

    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            if a[i] == b[j] {
                dp[i][j] = dp[i + 1][j + 1] + 1;
            } else {
                dp[i][j] = dp[i + 1][j].max(dp[i][j + 1]);
            }
        }
    }

    let mut lines = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    let (mut added, mut removed, mut unchanged) = (0usize, 0usize, 0usize);
    while i < n && j < m {
        if a[i] == b[j] {
            unchanged += 1;
            lines.push(ConfigDiffLine {
                kind: "ctx".into(),
                left_line: Some(i + 1),
                right_line: Some(j + 1),
                text: a[i].to_string(),
            });
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            removed += 1;
            lines.push(ConfigDiffLine {
                kind: "del".into(),
                left_line: Some(i + 1),
                right_line: None,
                text: a[i].to_string(),
            });
            i += 1;
        } else {
            added += 1;
            lines.push(ConfigDiffLine {
                kind: "add".into(),
                left_line: None,
                right_line: Some(j + 1),
                text: b[j].to_string(),
            });
            j += 1;
        }
    }
    while i < n {
        removed += 1;
        lines.push(ConfigDiffLine {
            kind: "del".into(),
            left_line: Some(i + 1),
            right_line: None,
            text: a[i].to_string(),
        });
        i += 1;
    }
    while j < m {
        added += 1;
        lines.push(ConfigDiffLine {
            kind: "add".into(),
            left_line: None,
            right_line: Some(j + 1),
            text: b[j].to_string(),
        });
        j += 1;
    }

    ConfigDiffResponse {
        left_id: left.id.clone(),
        right_id: right.id.clone(),
        left_status: left.status.clone(),
        right_status: right.status.clone(),
        added_lines: added,
        removed_lines: removed,
        unchanged_lines: unchanged,
        lines,
    }
}

/// Strictly read-only consented sync from Intune / MECM endpoint telemetry APIs.
pub async fn sync_endpoint_connector_readonly(
    cfg: &crate::models::EndpointConnectorConfig,
    bearer_token: &str,
    known_devices: &[crate::models::Device],
) -> Result<Vec<EndpointLink>, String> {
    if !cfg.consent_confirmed {
        return Err("Read-only integration consent has not been confirmed".into());
    }
    if !cfg.enabled {
        return Err("Endpoint connector is disabled".into());
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(6))
        .build()
        .map_err(|e| e.to_string())?;
    let base = cfg.base_url.trim_end_matches('/');
    let url = if cfg.provider.eq_ignore_ascii_case("mecm") {
        format!("{base}/AdminService/v1.0/Device")
    } else {
        format!("{base}/deviceManagement/managedDevices")
    };
    let mut req = client.get(&url);
    if !bearer_token.is_empty() {
        req = req.bearer_auth(bearer_token);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("Endpoint API request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Endpoint API returned HTTP {}", resp.status().as_u16()));
    }
    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid Endpoint JSON: {e}"))?;
    let arr = body["value"]
        .as_array()
        .or_else(|| body["devices"].as_array())
        .or_else(|| body.as_array())
        .cloned()
        .unwrap_or_default();

    let mut name_counts: BTreeMap<String, usize> = BTreeMap::new();
    for d in known_devices {
        *name_counts.entry(d.name.to_ascii_lowercase()).or_default() += 1;
    }

    let now_iso = Utc::now().to_rfc3339();
    let mut links = Vec::with_capacity(arr.len());
    for item in arr {
        let ext_id = item["id"]
            .as_str()
            .or_else(|| item["ResourceId"].as_str())
            .unwrap_or("")
            .to_string();
        if ext_id.is_empty() {
            continue;
        }
        let dname = item["deviceName"]
            .as_str()
            .or_else(|| item["Name"].as_str())
            .unwrap_or("")
            .to_string();
        let serial = item["serialNumber"].as_str().unwrap_or("").to_string();
        let mac = normalize_mac(item["wiFiMacAddress"].as_str().or_else(|| item["ethernetMacAddress"].as_str()).unwrap_or(""));
        let os_ver = item["osVersion"]
            .as_str()
            .or_else(|| item["OperatingSystem"].as_str())
            .unwrap_or("")
            .to_string();
        let comp = item["complianceState"]
            .as_str()
            .unwrap_or("unknown")
            .to_string();
        let upn = item["userPrincipalName"].as_str().unwrap_or("").to_string();

        let matched_by_name: Vec<&crate::models::Device> = known_devices
            .iter()
            .filter(|d| !dname.is_empty() && d.name.eq_ignore_ascii_case(&dname))
            .collect();
        let (linked_device_id, match_confidence) = if matched_by_name.len() == 1 {
            (matched_by_name[0].id.clone(), "exact_name".to_string())
        } else if matched_by_name.len() > 1 {
            (None, "ambiguous".to_string())
        } else {
            (None, "unmatched".to_string())
        };

        links.push(EndpointLink {
            id: format!(
                "ep_{}",
                &crate::auth_crypto::sha256_hex(format!("{}|{}", cfg.id, ext_id).as_bytes())[..20]
            ),
            connector_id: cfg.id.clone(),
            provider: cfg.provider.clone(),
            external_device_id: ext_id,
            device_name: dname,
            serial_number: serial,
            mac_address: mac,
            os_version: os_ver,
            compliance_state: comp,
            user_principal: upn,
            linked_device_id,
            match_confidence,
            last_sync_utc: now_iso.clone(),
        });
    }
    Ok(links)
}
