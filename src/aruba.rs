// src/aruba.rs
//! Read-only Aruba Central Wireless REST API connector (`monitoring/v2/...`):
//! - Strictly read-only GET telemetry collection (OAuth POST permitted solely on oauth_token_url)
//! - Paginated fetch across sites, APs, radios, and wireless clients
//! - HTTP 429 Retry-After backoff handling & OAuth2 refresh flow
//! - Distinguishes `telemetry_unavailable` / `expired_auth` from genuine stage failures
//!   across `association`, `auth`, `dhcp`, and `dns`
//! - Reconciles client roaming history (`site -> AP -> client`) across sync cycles

use crate::db::Database;
use crate::models::{
    ArubaConnectorSecrets, WirelessAp, WirelessClient, WirelessClientEvent, WirelessRadio,
    WirelessSite,
};
use chrono::{Duration as ChronoDuration, Utc};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ArubaSyncSummary {
    pub connector_id: String,
    pub status: String, // "ok" | "auth_expired" | "rate_limited" | "telemetry_unavailable" | "error"
    pub error: Option<String>,
    pub retry_after_secs: Option<u64>,
    pub sites_synced: usize,
    pub aps_synced: usize,
    pub radios_synced: usize,
    pub clients_synced: usize,
    pub roaming_events_recorded: usize,
}

enum FetchOutcome {
    Json(Value),
    AuthExpired,
    NotFoundOrUnavailable,
    RateLimited(u64),
    HttpError(String),
}

async fn get_with_rate_limit(
    client: &reqwest::Client,
    url: &str,
    bearer: &str,
    max_wait_per_retry_secs: u64,
) -> FetchOutcome {
    for attempt in 0..=2u8 {
        let mut req = client.get(url);
        if !bearer.is_empty() {
            req = req.bearer_auth(bearer);
        }
        match req.send().await {
            Ok(resp) => {
                let st = resp.status();
                if st == StatusCode::UNAUTHORIZED || st == StatusCode::FORBIDDEN {
                    return FetchOutcome::AuthExpired;
                }
                if st == StatusCode::NOT_FOUND
                    || st == StatusCode::SERVICE_UNAVAILABLE
                    || st == StatusCode::NOT_IMPLEMENTED
                {
                    return FetchOutcome::NotFoundOrUnavailable;
                }
                if st == StatusCode::TOO_MANY_REQUESTS {
                    let retry_secs = resp
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .unwrap_or(1)
                        .max(1);
                    if attempt < 2 && retry_secs <= max_wait_per_retry_secs {
                        tokio::time::sleep(Duration::from_secs(retry_secs)).await;
                        continue;
                    }
                    return FetchOutcome::RateLimited(retry_secs);
                }
                if !st.is_success() {
                    return FetchOutcome::HttpError(format!("Aruba API returned HTTP {}", st.as_u16()));
                }
                match resp.json::<Value>().await {
                    Ok(v) => return FetchOutcome::Json(v),
                    Err(e) => return FetchOutcome::HttpError(format!("Invalid Aruba JSON: {e}")),
                }
            }
            Err(e) => return FetchOutcome::HttpError(format!("Connection error: {e}")),
        }
    }
    FetchOutcome::RateLimited(1)
}

async fn refresh_oauth_token(
    client: &reqwest::Client,
    sec: &mut ArubaConnectorSecrets,
) -> Result<(), String> {
    let token_url = sec.connector.oauth_token_url.trim();
    if token_url.is_empty() {
        return Err("OAuth token URL is not configured".into());
    }
    if sec.refresh_token.is_empty() && sec.client_secret.is_empty() {
        return Err("No refresh_token or client_secret configured for OAuth refresh".into());
    }

    let mut form = BTreeMap::new();
    form.insert("client_id", sec.connector.client_id.clone());
    if !sec.client_secret.is_empty() {
        form.insert("client_secret", sec.client_secret.clone());
    }
    if !sec.refresh_token.is_empty() {
        form.insert("grant_type", "refresh_token".into());
        form.insert("refresh_token", sec.refresh_token.clone());
    } else {
        form.insert("grant_type", "client_credentials".into());
    }

    let resp = client
        .post(token_url)
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("OAuth refresh request failed: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("OAuth refresh rejected (HTTP {})", resp.status().as_u16()));
    }
    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid OAuth JSON response: {e}"))?;
    let Some(new_access) = body["access_token"].as_str().map(str::trim).filter(|s| !s.is_empty()) else {
        return Err("OAuth response omitted access_token".into());
    };
    sec.access_token = new_access.to_string();
    if let Some(new_ref) = body["refresh_token"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
        sec.refresh_token = new_ref.to_string();
    }
    let exp_secs = body["expires_in"].as_i64().unwrap_or(7200).max(60);
    sec.connector.token_expires_at = Some((Utc::now() + ChronoDuration::seconds(exp_secs)).to_rfc3339());
    sec.connector.access_token_configured = true;
    Ok(())
}

async fn fetch_paginated_collection(
    client: &reqwest::Client,
    sec: &mut ArubaConnectorSecrets,
    endpoint_path: &str,
    array_keys: &[&str],
    db: &Database,
) -> Result<(Vec<Value>, bool), ArubaSyncSummary> {
    let base = sec.connector.base_url.trim_end_matches('/').to_string();
    let limit = 50usize;
    let mut offset = 0usize;
    let mut all_items = Vec::new();
    let mut refreshed_once = false;
    let mut unavailable = false;

    for _page in 0..50u8 {
        let sep = if endpoint_path.contains('?') { '&' } else { '?' };
        let url = format!("{base}/{endpoint_path}{sep}limit={limit}&offset={offset}");
        let mut outcome = get_with_rate_limit(client, &url, &sec.access_token, 2).await;

        if matches!(outcome, FetchOutcome::AuthExpired) && !refreshed_once {
            refreshed_once = true;
            if let Err(err_msg) = refresh_oauth_token(client, sec).await {
                return Err(ArubaSyncSummary {
                    connector_id: sec.connector.id.clone(),
                    status: "auth_expired".into(),
                    error: Some(err_msg),
                    ..Default::default()
                });
            }
            let _ = db.save_aruba_connector_secrets(sec);
            outcome = get_with_rate_limit(client, &url, &sec.access_token, 2).await;
        }

        match outcome {
            FetchOutcome::Json(val) => {
                let mut page_items = Vec::new();
                for key in array_keys {
                    if let Some(arr) = val.get(*key).and_then(|v| v.as_array()) {
                        page_items = arr.clone();
                        break;
                    }
                }
                if page_items.is_empty() && val.is_array() {
                    page_items = val.as_array().cloned().unwrap_or_default();
                }
                let page_len = page_items.len();
                all_items.extend(page_items);
                let total = val
                    .get("total")
                    .or_else(|| val.get("count"))
                    .and_then(|v| v.as_u64())
                    .map(|u| u as usize);
                offset += page_len;
                if page_len < limit || total.is_some_and(|t| offset >= t) || page_len == 0 {
                    break;
                }
            }
            FetchOutcome::AuthExpired => {
                return Err(ArubaSyncSummary {
                    connector_id: sec.connector.id.clone(),
                    status: "auth_expired".into(),
                    error: Some("Aruba Central token unauthorized/expired".into()),
                    ..Default::default()
                });
            }
            FetchOutcome::RateLimited(retry_secs) => {
                return Err(ArubaSyncSummary {
                    connector_id: sec.connector.id.clone(),
                    status: "rate_limited".into(),
                    retry_after_secs: Some(retry_secs),
                    error: Some(format!("Aruba Central HTTP 429 (Retry-After={retry_secs}s)")),
                    ..Default::default()
                });
            }
            FetchOutcome::NotFoundOrUnavailable => {
                unavailable = true;
                break;
            }
            FetchOutcome::HttpError(e) => {
                return Err(ArubaSyncSummary {
                    connector_id: sec.connector.id.clone(),
                    status: "error".into(),
                    error: Some(e),
                    ..Default::default()
                });
            }
        }
    }

    Ok((all_items, unavailable))
}

fn s(v: &Value, keys: &[&str]) -> String {
    for k in keys {
        if let Some(val) = v.get(*k).and_then(|x| x.as_str()) {
            if !val.trim().is_empty() {
                return val.trim().to_string();
            }
        }
    }
    String::new()
}

fn classify_client_stage(v: &Value) -> (String, String, String, String, Option<String>, String) {
    let explicit_stage = s(v, &["failure_stage", "onboarding_stage", "failed_stage"]).to_ascii_lowercase();
    let explicit_avail = s(v, &["telemetry_state"]).to_ascii_lowercase();

    let assoc = s(v, &["association_state", "assoc_state"]);
    let auth = s(v, &["auth_state", "authentication_state"]);
    let dhcp = s(v, &["dhcp_state"]);
    let dns = s(v, &["dns_state"]);

    if explicit_avail == "telemetry_unavailable" {
        return (
            if auth.is_empty() { "unknown".into() } else { auth },
            if assoc.is_empty() { "unknown".into() } else { assoc },
            if dhcp.is_empty() { "unknown".into() } else { dhcp },
            if dns.is_empty() { "unknown".into() } else { dns },
            None,
            "telemetry_unavailable".into(),
        );
    }

    let is_fail = |val: &str| {
        let low = val.to_ascii_lowercase();
        low.contains("fail") || low.contains("timeout") || low.contains("reject") || low.contains("denied")
    };

    let failure_stage = if matches!(explicit_stage.as_str(), "association" | "auth" | "dhcp" | "dns") {
        Some(explicit_stage)
    } else if is_fail(&assoc) {
        Some("association".into())
    } else if is_fail(&auth) {
        Some("auth".into())
    } else if is_fail(&dhcp) {
        Some("dhcp".into())
    } else if is_fail(&dns) {
        Some("dns".into())
    } else {
        None
    };

    let any_stage_present = !assoc.is_empty() || !auth.is_empty() || !dhcp.is_empty() || !dns.is_empty();
    let status_field = s(v, &["status", "client_status", "health"]).to_ascii_lowercase();
    let telemetry_state = if failure_stage.is_some() {
        "stage_failure".into()
    } else if !any_stage_present && matches!(status_field.as_str(), "unknown" | "unavailable" | "") {
        "telemetry_unavailable".into()
    } else {
        "ok".into()
    };

    (
        if auth.is_empty() { "unknown".into() } else { auth },
        if assoc.is_empty() { "unknown".into() } else { assoc },
        if dhcp.is_empty() { "unknown".into() } else { dhcp },
        if dns.is_empty() { "unknown".into() } else { dns },
        failure_stage,
        telemetry_state,
    )
}

pub async fn sync_aruba_connector(db: &Database, connector_id: &str) -> ArubaSyncSummary {
    let Ok(Some(mut sec)) = db.get_aruba_connector_with_secrets(connector_id) else {
        return ArubaSyncSummary {
            connector_id: connector_id.to_string(),
            status: "error".into(),
            error: Some("Connector not found".into()),
            ..Default::default()
        };
    };

    if !sec.connector.enabled {
        return ArubaSyncSummary {
            connector_id: connector_id.to_string(),
            status: "idle".into(),
            error: Some("Connector disabled".into()),
            ..Default::default()
        };
    }

    let client = match reqwest::Client::builder().timeout(Duration::from_secs(8)).build() {
        Ok(c) => c,
        Err(e) => {
            return ArubaSyncSummary {
                connector_id: connector_id.to_string(),
                status: "error".into(),
                error: Some(e.to_string()),
                ..Default::default()
            };
        }
    };

    let now_utc = Utc::now();
    let now_iso = now_utc.to_rfc3339();
    // Proactive OAuth refresh if token is empty or already expired
    let token_expired = sec
        .connector
        .token_expires_at
        .as_deref()
        .and_then(crate::tz::parse_observation_utc)
        .is_some_and(|exp| exp <= now_utc + ChronoDuration::seconds(30));

    if (sec.access_token.is_empty() || token_expired) && !sec.connector.oauth_token_url.trim().is_empty() {
        if let Err(err_msg) = refresh_oauth_token(&client, &mut sec).await {
            let _ = db.update_aruba_connector_sync_status(
                connector_id,
                "auth_expired",
                Some(&err_msg),
                None,
                &now_iso,
            );
            return ArubaSyncSummary {
                connector_id: connector_id.to_string(),
                status: "auth_expired".into(),
                error: Some(err_msg),
                ..Default::default()
            };
        }
        let _ = db.save_aruba_connector_secrets(&sec);
    }

    let ver = if sec.connector.api_version.trim().is_empty() {
        "v2".to_string()
    } else {
        sec.connector.api_version.trim().to_string()
    };

    let (raw_aps, aps_unavail) = match fetch_paginated_collection(
        &client,
        &mut sec,
        &format!("monitoring/{ver}/aps"),
        &["aps", "items"],
        db,
    )
    .await
    {
        Ok(v) => v,
        Err(sum) => {
            let _ = db.update_aruba_connector_sync_status(
                connector_id,
                &sum.status,
                sum.error.as_deref(),
                sum.retry_after_secs,
                &now_iso,
            );
            return sum;
        }
    };

    let (raw_clients, clients_unavail) = match fetch_paginated_collection(
        &client,
        &mut sec,
        &format!("monitoring/{ver}/clients"),
        &["clients", "items"],
        db,
    )
    .await
    {
        Ok(v) => v,
        Err(sum) => {
            let _ = db.update_aruba_connector_sync_status(
                connector_id,
                &sum.status,
                sum.error.as_deref(),
                sum.retry_after_secs,
                &now_iso,
            );
            return sum;
        }
    };

    let (raw_sites, _sites_unavail) = match fetch_paginated_collection(
        &client,
        &mut sec,
        &format!("monitoring/{ver}/sites"),
        &["sites", "items"],
        db,
    )
    .await
    {
        Ok(v) => v,
        Err(_) => (Vec::new(), true),
    };

    let mut aps = Vec::new();
    let mut radios = Vec::new();
    let mut clients = Vec::new();

    for ap_val in &raw_aps {
        let serial = s(ap_val, &["serial", "ap_serial", "id"]);
        if serial.is_empty() {
            continue;
        }
        let site_name = {
            let sn = s(ap_val, &["site", "site_name"]);
            if sn.is_empty() { "Unassigned".into() } else { sn }
        };
        let status_raw = s(ap_val, &["status", "ap_status"]);
        let status = match status_raw.to_ascii_lowercase().as_str() {
            "up" | "online" => "Up".into(),
            "down" | "offline" => "Down".into(),
            "" => "telemetry_unavailable".into(),
            _ => status_raw,
        };
        aps.push(WirelessAp {
            serial: serial.clone(),
            connector_id: connector_id.to_string(),
            site_name: site_name.clone(),
            ap_name: {
                let n = s(ap_val, &["name", "ap_name"]);
                if n.is_empty() { serial.clone() } else { n }
            },
            mac_address: s(ap_val, &["macaddr", "mac_address", "mac"]),
            ip_address: s(ap_val, &["ip_address", "ipaddr", "ip"]),
            model: s(ap_val, &["model", "ap_model"]),
            status: status.clone(),
            cpu_pct: ap_val["cpu_utilization"].as_f64().or_else(|| ap_val["cpu_pct"].as_f64()),
            mem_free_pct: ap_val["mem_free_pct"].as_f64().or_else(|| ap_val["free_mem_pct"].as_f64()),
            client_count: ap_val["client_count"].as_u64().unwrap_or(0),
            updated_at_utc: now_iso.clone(),
        });

        if let Some(r_arr) = ap_val.get("radios").and_then(|v| v.as_array()) {
            for (idx, rv) in r_arr.iter().enumerate() {
                let band = {
                    let b = s(rv, &["band", "radio_band"]);
                    if b.is_empty() { format!("radio-{idx}") } else { b }
                };
                let radio_id = format!("{serial}:{band}:{idx}");
                let rstatus = {
                    let rs = s(rv, &["status"]);
                    if rs.is_empty() { status.clone() } else { rs }
                };
                radios.push(WirelessRadio {
                    radio_id,
                    ap_serial: serial.clone(),
                    connector_id: connector_id.to_string(),
                    site_name: site_name.clone(),
                    band,
                    channel: rv["channel"].as_u64().map(|c| c as u32),
                    tx_power_dbm: rv["tx_power"].as_i64().or_else(|| rv["tx_power_dbm"].as_i64()).map(|t| t as i32),
                    utilization_pct: rv["utilization"].as_f64().or_else(|| rv["utilization_pct"].as_f64()),
                    noise_floor_dbm: rv["noise_floor"].as_i64().or_else(|| rv["noise_floor_dbm"].as_i64()).map(|n| n as i32),
                    client_count: rv["client_count"].as_u64().unwrap_or(0),
                    status: rstatus,
                    updated_at_utc: now_iso.clone(),
                });
            }
        }
    }

    for cv in &raw_clients {
        let mac = s(cv, &["macaddr", "mac_address", "mac"]);
        if mac.is_empty() {
            continue;
        }
        let site_name = {
            let sn = s(cv, &["site", "site_name"]);
            if sn.is_empty() { "Unassigned".into() } else { sn }
        };
        let ssid = s(cv, &["network", "ssid"]);
        let raw_key = format!("{connector_id}|{mac}|{site_name}|{ssid}");
        let digest = crate::auth_crypto::sha256_hex(raw_key.as_bytes());
        let client_key = format!("wc_{}", &digest[..24]);
        let (auth_state, association_state, dhcp_state, dns_state, failure_stage, telemetry_state) =
            classify_client_stage(cv);
        clients.push(WirelessClient {
            client_key,
            connector_id: connector_id.to_string(),
            site_name,
            mac_address: mac,
            username: s(cv, &["username", "user"]),
            ip_address: s(cv, &["ip_address", "ipaddr", "ip"]),
            ap_serial: s(cv, &["associated_device", "ap_serial"]),
            ap_name: s(cv, &["associated_device_name", "ap_name"]),
            ssid,
            band: s(cv, &["band", "radio_band"]),
            rssi_dbm: cv["rssi"].as_i64().or_else(|| cv["signal_strength"].as_i64()).map(|v| v as i32),
            snr_db: cv["snr"].as_i64().map(|v| v as i32),
            auth_state,
            association_state,
            dhcp_state,
            dns_state,
            failure_stage,
            telemetry_state,
            last_seen_utc: {
                let ls = s(cv, &["last_connection_time", "last_seen_utc"]);
                if ls.is_empty() { now_iso.clone() } else { ls }
            },
        });
    }

    // Aggregate WirelessSite summaries from APs + Clients + explicit /sites
    let mut site_map: BTreeMap<String, WirelessSite> = BTreeMap::new();
    for sv in &raw_sites {
        let sname = s(sv, &["site_name", "name"]);
        if sname.is_empty() {
            continue;
        }
        site_map.entry(sname.clone()).or_insert_with(|| WirelessSite {
            site_id: format!("{connector_id}:{sname}"),
            connector_id: connector_id.to_string(),
            site_name: sname,
            status: "healthy".into(),
            updated_at_utc: now_iso.clone(),
            ..Default::default()
        });
    }
    for ap in &aps {
        let st = site_map.entry(ap.site_name.clone()).or_insert_with(|| WirelessSite {
            site_id: format!("{connector_id}:{}", ap.site_name),
            connector_id: connector_id.to_string(),
            site_name: ap.site_name.clone(),
            status: "healthy".into(),
            updated_at_utc: now_iso.clone(),
            ..Default::default()
        });
        st.total_aps += 1;
        if ap.status.eq_ignore_ascii_case("down") {
            st.down_aps += 1;
        }
    }
    for cl in &clients {
        let st = site_map.entry(cl.site_name.clone()).or_insert_with(|| WirelessSite {
            site_id: format!("{connector_id}:{}", cl.site_name),
            connector_id: connector_id.to_string(),
            site_name: cl.site_name.clone(),
            status: "healthy".into(),
            updated_at_utc: now_iso.clone(),
            ..Default::default()
        });
        if cl.failure_stage.is_some() {
            st.failed_clients += 1;
        } else {
            st.connected_clients += 1;
        }
    }
    for st in site_map.values_mut() {
        st.status = if st.total_aps > 0 && st.down_aps == st.total_aps {
            "down".into()
        } else if st.down_aps > 0 || st.failed_clients > 0 {
            "degraded".into()
        } else if aps_unavail && clients_unavail {
            "telemetry_unavailable".into()
        } else {
            "healthy".into()
        };
    }
    let sites: Vec<WirelessSite> = site_map.into_values().collect();

    let roaming_events = db
        .apply_aruba_sync_snapshot(connector_id, &sites, &aps, &radios, &clients, &now_iso)
        .unwrap_or(0);

    let overall_status: &str = if aps_unavail && clients_unavail {
        "telemetry_unavailable"
    } else {
        "ok"
    };
    let _ = db.update_aruba_connector_sync_status(
        connector_id,
        overall_status,
        if overall_status == "telemetry_unavailable" {
            Some("Monitoring endpoints returned 404/503; telemetry unavailable")
        } else {
            None
        },
        None,
        &now_iso,
    );

    ArubaSyncSummary {
        connector_id: connector_id.to_string(),
        status: overall_status.to_string(),
        error: None,
        retry_after_secs: None,
        sites_synced: sites.len(),
        aps_synced: aps.len(),
        radios_synced: radios.len(),
        clients_synced: clients.len(),
        roaming_events_recorded: roaming_events,
    }
}

pub fn new_client_event(
    connector_id: &str,
    cl: &WirelessClient,
    event_type: &str,
    stage: Option<String>,
    detail: String,
    occurred_at_utc: &str,
) -> WirelessClientEvent {
    WirelessClientEvent {
        id: uuid::Uuid::new_v4().to_string(),
        connector_id: connector_id.to_string(),
        client_key: cl.client_key.clone(),
        mac_address: cl.mac_address.clone(),
        site_name: cl.site_name.clone(),
        ap_serial: cl.ap_serial.clone(),
        ap_name: cl.ap_name.clone(),
        event_type: event_type.to_string(),
        stage,
        detail,
        occurred_at_utc: occurred_at_utc.to_string(),
    }
}
