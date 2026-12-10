// src/aruba.rs
//! Universal Multi-Vendor Read-Only Wireless Controller Telemetry Engine:
//! Supports HPE Aruba Central, TP-Link Omada, Ubiquiti UniFi, Cisco Meraki,
//! Cisco Catalyst / WLC, Ruckus SmartZone / RUCKUS One, Juniper Mist, and
//! Generic REST JSON wireless controllers.
//!
//! - Strictly read-only GET telemetry collection (OAuth POST permitted solely on oauth_token_url)
//! - Vendor-aware auth headers (`Bearer`, `X-Cisco-Meraki-API-Key`, `X-API-KEY`, `AccessToken=`, `Token`)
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

fn apply_vendor_auth(
    mut req: reqwest::RequestBuilder,
    vendor: &str,
    auth_header_name: &str,
    token: &str,
) -> reqwest::RequestBuilder {
    let tok = token.trim();
    if tok.is_empty() {
        return req;
    }
    let hdr = auth_header_name.trim();
    if !hdr.is_empty() && !hdr.eq_ignore_ascii_case("authorization") {
        return req.header(hdr, tok);
    }
    match vendor {
        "cisco_meraki" => req.header("X-Cisco-Meraki-API-Key", tok),
        "juniper_mist" => {
            if tok.starts_with("Token ") || tok.starts_with("Bearer ") {
                req.header("Authorization", tok)
            } else {
                req.header("Authorization", format!("Token {tok}"))
            }
        }
        "tplink_omada" => {
            if tok.starts_with("AccessToken=") || tok.starts_with("Bearer ") {
                req.header("Authorization", tok)
            } else if hdr.eq_ignore_ascii_case("authorization") && !tok.contains('.') {
                req.header("Authorization", format!("AccessToken={tok}"))
            } else {
                req.bearer_auth(tok)
            }
        }
        "cisco_wlc" => {
            req = req.header("Accept", "application/yang-data+json, application/json");
            req.bearer_auth(tok)
        }
        _ => {
            if tok.starts_with("Bearer ") || tok.starts_with("Token ") || tok.starts_with("AccessToken=") {
                req.header("Authorization", tok)
            } else {
                req.bearer_auth(tok)
            }
        }
    }
}

async fn get_with_rate_limit(
    client: &reqwest::Client,
    url: &str,
    vendor: &str,
    auth_header_name: &str,
    bearer: &str,
    max_wait_per_retry_secs: u64,
) -> FetchOutcome {
    for attempt in 0..=2u8 {
        let req = apply_vendor_auth(client.get(url), vendor, auth_header_name, bearer);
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
                    return FetchOutcome::HttpError(format!(
                        "Controller API ({vendor}) returned HTTP {}",
                        st.as_u16()
                    ));
                }
                match resp.json::<Value>().await {
                    Ok(v) => return FetchOutcome::Json(v),
                    Err(e) => return FetchOutcome::HttpError(format!("Invalid controller JSON: {e}")),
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
    let Some(new_access) = body["access_token"]
        .as_str()
        .or_else(|| body["result"]["accessToken"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err("OAuth response omitted access_token".into());
    };
    sec.access_token = new_access.to_string();
    if let Some(new_ref) = body["refresh_token"]
        .as_str()
        .or_else(|| body["result"]["refreshToken"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        sec.refresh_token = new_ref.to_string();
    }
    let exp_secs = body["expires_in"]
        .as_i64()
        .or_else(|| body["result"]["expiresIn"].as_i64())
        .unwrap_or(7200)
        .max(60);
    sec.connector.token_expires_at =
        Some((Utc::now() + ChronoDuration::seconds(exp_secs)).to_rfc3339());
    sec.connector.access_token_configured = true;
    Ok(())
}

fn extract_collection_items(val: &Value, array_keys: &[&str]) -> (Vec<Value>, Option<usize>) {
    // Direct top-level keys (Aruba, UniFi `data`, Ruckus `list`, Mist arrays, etc.)
    for key in array_keys {
        if let Some(arr) = val.get(*key).and_then(|v| v.as_array()) {
            let total = val
                .get("total")
                .or_else(|| val.get("count"))
                .or_else(|| val.get("totalCount"))
                .or_else(|| val.get("totalRows"))
                .and_then(|v| v.as_u64())
                .map(|u| u as usize);
            return (arr.clone(), total);
        }
    }
    // Nested `result` (TP-Link Omada OpenAPI & v2 controllers `{ errorCode: 0, result: { data: [...], totalRows: N } }`)
    if let Some(res_obj) = val.get("result") {
        if let Some(arr) = res_obj.as_array() {
            return (arr.clone(), Some(arr.len()));
        }
        for key in array_keys {
            if let Some(arr) = res_obj.get(*key).and_then(|v| v.as_array()) {
                let total = res_obj
                    .get("totalRows")
                    .or_else(|| res_obj.get("total"))
                    .or_else(|| res_obj.get("count"))
                    .and_then(|v| v.as_u64())
                    .map(|u| u as usize);
                return (arr.clone(), total);
            }
        }
    }
    // Nested Cisco RESTCONF / generic wrapper object -> take first array inside first subobject
    if let Some(obj) = val.as_object() {
        for sub in obj.values() {
            if let Some(arr) = sub.as_array() {
                return (arr.clone(), Some(arr.len()));
            }
            if let Some(sub_obj) = sub.as_object() {
                for inner in sub_obj.values() {
                    if let Some(arr) = inner.as_array() {
                        return (arr.clone(), Some(arr.len()));
                    }
                }
            }
        }
    }
    if let Some(arr) = val.as_array() {
        return (arr.clone(), None);
    }
    (Vec::new(), None)
}

async fn fetch_paginated_collection(
    client: &reqwest::Client,
    sec: &mut ArubaConnectorSecrets,
    endpoint_path: &str,
    array_keys: &[&str],
    db: &Database,
) -> Result<(Vec<Value>, bool), ArubaSyncSummary> {
    let base = sec.connector.base_url.trim_end_matches('/').to_string();
    let vendor = sec.connector.vendor.clone();
    let auth_header = sec.connector.auth_header_name.clone();
    let limit = 50usize;
    let mut offset = 0usize;
    let mut page_num = 1usize;
    let mut all_items = Vec::new();
    let mut refreshed_once = false;
    let mut unavailable = false;

    for _page in 0..50u8 {
        let sep = if endpoint_path.contains('?') { '&' } else { '?' };
        let clean_path = endpoint_path.trim_start_matches('/');
        let url = match vendor.as_str() {
            "tplink_omada" => {
                format!("{base}/{clean_path}{sep}currentPage={page_num}&currentPageSize={limit}&page={page_num}&pageSize={limit}")
            }
            "cisco_meraki" => {
                if endpoint_path.contains("perPage=") {
                    format!("{base}/{clean_path}")
                } else {
                    format!("{base}/{clean_path}{sep}perPage={limit}")
                }
            }
            "unifi" | "cisco_wlc" => format!("{base}/{clean_path}"),
            _ => format!("{base}/{clean_path}{sep}limit={limit}&offset={offset}"),
        };
        let mut outcome = get_with_rate_limit(
            client,
            &url,
            &vendor,
            &auth_header,
            &sec.access_token,
            2,
        )
        .await;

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
            outcome = get_with_rate_limit(
                client,
                &url,
                &vendor,
                &auth_header,
                &sec.access_token,
                2,
            )
            .await;
        }

        match outcome {
            FetchOutcome::Json(val) => {
                let (page_items, total) = extract_collection_items(&val, array_keys);
                let page_len = page_items.len();
                all_items.extend(page_items);
                offset += page_len;
                page_num += 1;
                if matches!(vendor.as_str(), "unifi" | "cisco_wlc" | "cisco_meraki")
                    || page_len < limit
                    || total.is_some_and(|t| offset >= t)
                    || page_len == 0
                {
                    break;
                }
            }
            FetchOutcome::AuthExpired => {
                return Err(ArubaSyncSummary {
                    connector_id: sec.connector.id.clone(),
                    status: "auth_expired".into(),
                    error: Some(format!("{vendor} controller token unauthorized/expired")),
                    ..Default::default()
                });
            }
            FetchOutcome::RateLimited(retry_secs) => {
                return Err(ArubaSyncSummary {
                    connector_id: sec.connector.id.clone(),
                    status: "rate_limited".into(),
                    retry_after_secs: Some(retry_secs),
                    error: Some(format!("{vendor} controller HTTP 429 (Retry-After={retry_secs}s)")),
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

fn resolve_vendor_paths(c: &crate::models::ArubaConnector) -> (String, String, String) {
    let ver = if c.api_version.trim().is_empty() {
        match c.vendor.as_str() {
            "aruba_central" => "v2",
            _ => "v1",
        }
    } else {
        c.api_version.trim()
    };
    let site = if c.controller_site_id.trim().is_empty() {
        "default"
    } else {
        c.controller_site_id.trim()
    };

    let (def_aps, def_clients, def_sites) = match c.vendor.as_str() {
        "tplink_omada" => {
            if let Some((omada_id, omada_site)) = site.split_once('/') {
                (
                    format!("openapi/{ver}/{omada_id}/sites/{omada_site}/aps"),
                    format!("openapi/{ver}/{omada_id}/sites/{omada_site}/clients"),
                    format!("openapi/{ver}/{omada_id}/sites"),
                )
            } else {
                (
                    format!("api/v2/sites/{site}/eaps"),
                    format!("api/v2/sites/{site}/clients"),
                    "api/v2/sites".to_string(),
                )
            }
        }
        "unifi" => (
            format!("proxy/network/api/s/{site}/stat/device"),
            format!("proxy/network/api/s/{site}/stat/sta"),
            "proxy/network/api/self/sites".to_string(),
        ),
        "cisco_meraki" => (
            format!("api/{ver}/networks/{site}/devices"),
            format!("api/{ver}/networks/{site}/clients"),
            format!("api/{ver}/organizations/{site}/networks"),
        ),
        "cisco_wlc" => (
            "restconf/data/Cisco-IOS-XE-wireless-access-point-oper:access-point-oper-data/ap-name-mac-map".to_string(),
            "restconf/data/Cisco-IOS-XE-wireless-client-oper:client-oper-data/common-oper-data".to_string(),
            "restconf/data/Cisco-IOS-XE-wireless-site-cfg:site-cfg-data/site-tag-configs".to_string(),
        ),
        "ruckus" => (
            "wsg/api/public/v11_1/aps".to_string(),
            "wsg/api/public/v11_1/clients".to_string(),
            "wsg/api/public/v11_1/domains".to_string(),
        ),
        "juniper_mist" => (
            format!("api/{ver}/sites/{site}/stats/devices?type=ap"),
            format!("api/{ver}/sites/{site}/stats/clients"),
            format!("api/{ver}/sites/{site}"),
        ),
        "generic_json" => (
            "aps".to_string(),
            "clients".to_string(),
            "sites".to_string(),
        ),
        _ => (
            format!("monitoring/{ver}/aps"),
            format!("monitoring/{ver}/clients"),
            format!("monitoring/{ver}/sites"),
        ),
    };

    (
        if c.custom_aps_path.trim().is_empty() {
            def_aps
        } else {
            c.custom_aps_path.trim().trim_start_matches('/').to_string()
        },
        if c.custom_clients_path.trim().is_empty() {
            def_clients
        } else {
            c.custom_clients_path.trim().trim_start_matches('/').to_string()
        },
        if c.custom_sites_path.trim().is_empty() {
            def_sites
        } else {
            c.custom_sites_path.trim().trim_start_matches('/').to_string()
        },
    )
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

fn f64_at(v: &Value, keys: &[&str]) -> Option<f64> {
    for k in keys {
        if let Some(n) = v.get(*k).and_then(|x| x.as_f64()) {
            return Some(n);
        }
    }
    None
}

fn u64_at(v: &Value, keys: &[&str]) -> Option<u64> {
    for k in keys {
        if let Some(n) = v.get(*k).and_then(|x| x.as_u64()) {
            return Some(n);
        }
    }
    None
}

fn i64_at(v: &Value, keys: &[&str]) -> Option<i64> {
    for k in keys {
        if let Some(n) = v.get(*k).and_then(|x| x.as_i64()) {
            return Some(n);
        }
    }
    None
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
    let status_field = s(v, &["status", "client_status", "health", "co_state"]).to_ascii_lowercase();
    let active_bool = v.get("active").and_then(|x| x.as_bool()).unwrap_or(false)
        || v.get("online").and_then(|x| x.as_bool()).unwrap_or(false)
        || v.get("authorized").and_then(|x| x.as_bool()).unwrap_or(false);
    let telemetry_state = if failure_stage.is_some() {
        "stage_failure".into()
    } else if matches!(status_field.as_str(), "unavailable" | "unknown")
        || (!any_stage_present
            && !active_bool
            && status_field.is_empty()
            && i64_at(v, &["rssi", "signal_strength", "rx_dbm"]).is_none())
    {
        "telemetry_unavailable".into()
    } else {
        "ok".into()
    };

    (
        if auth.is_empty() {
            if active_bool { "ok".into() } else { "unknown".into() }
        } else {
            auth
        },
        if assoc.is_empty() {
            if active_bool { "ok".into() } else { "unknown".into() }
        } else {
            assoc
        },
        if dhcp.is_empty() {
            if !s(v, &["ip_address", "ipaddr", "ip"]).is_empty() {
                "ok".into()
            } else {
                "unknown".into()
            }
        } else {
            dhcp
        },
        if dns.is_empty() { "unknown".into() } else { dns },
        failure_stage,
        telemetry_state,
    )
}

fn push_radio_entry(
    radios: &mut Vec<WirelessRadio>,
    connector_id: &str,
    serial: &str,
    site_name: &str,
    default_status: &str,
    idx: usize,
    band_hint: Option<&str>,
    rv: &Value,
    now_iso: &str,
) {
    let band = {
        let b = s(rv, &["band", "radio_band", "radio"]);
        if !b.is_empty() {
            match b.to_ascii_lowercase().as_str() {
                "ng" => "2.4GHz".into(),
                "na" => "5GHz".into(),
                "6e" => "6GHz".into(),
                _ => b,
            }
        } else if let Some(h) = band_hint {
            h.to_string()
        } else {
            format!("radio-{idx}")
        }
    };
    let radio_id = format!("{serial}:{band}:{idx}");
    let rstatus = {
        let rs = s(rv, &["status", "state"]);
        if rs.is_empty() { default_status.to_string() } else { rs }
    };
    radios.push(WirelessRadio {
        radio_id,
        ap_serial: serial.to_string(),
        connector_id: connector_id.to_string(),
        site_name: site_name.to_string(),
        band,
        channel: u64_at(rv, &["channel", "currentChannel"]).map(|c| c as u32),
        tx_power_dbm: i64_at(rv, &["tx_power", "tx_power_dbm", "txPower", "max_txpower"])
            .map(|t| t as i32),
        utilization_pct: f64_at(rv, &["utilization", "utilization_pct", "cu_total", "txUtilization"]),
        noise_floor_dbm: i64_at(rv, &["noise_floor", "noise_floor_dbm", "noiseFloor"])
            .map(|n| n as i32),
        client_count: u64_at(rv, &["client_count", "num_sta", "userCount"]).unwrap_or(0),
        status: rstatus,
        updated_at_utc: now_iso.to_string(),
    });
}

pub async fn sync_wireless_connector(db: &Database, connector_id: &str) -> ArubaSyncSummary {
    sync_aruba_connector(db, connector_id).await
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

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .danger_accept_invalid_certs(sec.connector.insecure_tls)
        .build()
    {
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

    let (aps_path, clients_path, sites_path) = resolve_vendor_paths(&sec.connector);

    let (raw_aps, aps_unavail) = match fetch_paginated_collection(
        &client,
        &mut sec,
        &aps_path,
        &["aps", "items", "data", "devices", "list", "eaps"],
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
        &clients_path,
        &["clients", "items", "data", "users", "list", "stations"],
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
        &sites_path,
        &["sites", "items", "data", "networks", "list"],
        db,
    )
    .await
    {
        Ok(v) => v,
        Err(_) => (Vec::new(), true),
    };

    let default_site_name = if sec.connector.controller_site_id.trim().is_empty() {
        sec.connector.name.clone()
    } else {
        sec.connector.controller_site_id.clone()
    };

    let mut aps = Vec::new();
    let mut radios = Vec::new();
    let mut clients = Vec::new();

    for ap_val in &raw_aps {
        // UniFi /dev returns switches & gateways alongside APs (`type: "uap"` vs `"usw"` / `"ugw"`)
        let dev_type = s(ap_val, &["type", "deviceType", "productType"]).to_ascii_lowercase();
        if sec.connector.vendor == "unifi"
            && !dev_type.is_empty()
            && !matches!(dev_type.as_str(), "uap" | "ap" | "wireless")
        {
            continue;
        }

        let serial = s(ap_val, &["serial", "ap_serial", "id", "_id", "mac", "macaddr", "wtp-mac"]);
        if serial.is_empty() {
            continue;
        }
        let site_name = {
            let sn = s(ap_val, &["site", "site_name", "siteName", "networkId", "site_id"]);
            if sn.is_empty() {
                default_site_name.clone()
            } else {
                sn
            }
        };
        let status = if let Some(n) = ap_val.get("state").or_else(|| ap_val.get("status")).and_then(|v| v.as_i64()) {
            // UniFi `state == 1` online, TP-Link Omada `status == 1` connected
            if n == 1 { "Up".into() } else { "Down".into() }
        } else {
            let status_raw = s(ap_val, &["status", "ap_status", "connectionState", "oper_state"]);
            match status_raw.to_ascii_lowercase().as_str() {
                "up" | "online" | "connected" | "dormant" | "up_associated" => "Up".into(),
                "down" | "offline" | "disconnected" | "alerting" => "Down".into(),
                "" => "telemetry_unavailable".into(),
                _ => status_raw,
            }
        };
        let cpu_pct = f64_at(ap_val, &["cpu_utilization", "cpu_pct", "cpuUtil"])
            .or_else(|| ap_val.get("system-stats").and_then(|st| f64_at(st, &["cpu"])));
        let mem_free_pct = f64_at(ap_val, &["mem_free_pct", "free_mem_pct"])
            .or_else(|| f64_at(ap_val, &["memUtil"]).map(|used| (100.0 - used).max(0.0)));

        aps.push(WirelessAp {
            serial: serial.clone(),
            connector_id: connector_id.to_string(),
            site_name: site_name.clone(),
            ap_name: {
                let n = s(ap_val, &["name", "ap_name", "hostname", "wtp-name"]);
                if n.is_empty() { serial.clone() } else { n }
            },
            mac_address: s(ap_val, &["macaddr", "mac_address", "mac"]),
            ip_address: s(ap_val, &["ip_address", "ipaddr", "ip", "lanIp"]),
            model: s(ap_val, &["model", "ap_model", "showModel"]),
            status: status.clone(),
            cpu_pct,
            mem_free_pct,
            client_count: u64_at(ap_val, &["client_count", "num_sta", "clientCount", "userCount"]).unwrap_or(0),
            updated_at_utc: now_iso.clone(),
        });

        // Aruba `radios`, UniFi `radio_table` / `radio_table_stats`, Ruckus `radios`
        if let Some(r_arr) = ap_val
            .get("radios")
            .or_else(|| ap_val.get("radio_table_stats"))
            .or_else(|| ap_val.get("radio_table"))
            .and_then(|v| v.as_array())
        {
            for (idx, rv) in r_arr.iter().enumerate() {
                push_radio_entry(
                    &mut radios,
                    connector_id,
                    &serial,
                    &site_name,
                    &status,
                    idx,
                    None,
                    rv,
                    &now_iso,
                );
            }
        }
        // TP-Link Omada radio objects (`radio2g`, `radio5g`, `radio5g2`, `radio6g`)
        for (idx, (field, band_label)) in [
            ("radio2g", "2.4GHz"),
            ("radio5g", "5GHz"),
            ("radio5g2", "5GHz-2"),
            ("radio6g", "6GHz"),
        ]
        .iter()
        .enumerate()
        {
            if let Some(rv) = ap_val.get(*field).filter(|v| v.is_object()) {
                push_radio_entry(
                    &mut radios,
                    connector_id,
                    &serial,
                    &site_name,
                    &status,
                    idx,
                    Some(band_label),
                    rv,
                    &now_iso,
                );
            }
        }
    }

    for cv in &raw_clients {
        let mac = s(cv, &["macaddr", "mac_address", "mac", "clientMac", "client-mac"]);
        if mac.is_empty() {
            continue;
        }
        let site_name = {
            let sn = s(cv, &["site", "site_name", "siteName", "networkId", "site_id"]);
            if sn.is_empty() {
                default_site_name.clone()
            } else {
                sn
            }
        };
        let ssid = s(cv, &["network", "ssid", "essid", "wlan"]);
        let raw_key = format!("{connector_id}|{mac}|{site_name}|{ssid}");
        let digest = crate::auth_crypto::sha256_hex(raw_key.as_bytes());
        let client_key = format!("wc_{}", &digest[..24]);
        let (auth_state, association_state, dhcp_state, dns_state, failure_stage, telemetry_state) =
            classify_client_stage(cv);
        let ap_serial = s(cv, &["associated_device", "ap_serial", "apMac", "ap_mac", "recentDeviceSerial"]);
        clients.push(WirelessClient {
            client_key,
            connector_id: connector_id.to_string(),
            site_name,
            mac_address: mac,
            username: s(cv, &["username", "user", "hostname", "name", "description"]),
            ip_address: s(cv, &["ip_address", "ipaddr", "ip"]),
            ap_serial: ap_serial.clone(),
            ap_name: {
                let an = s(cv, &["associated_device_name", "ap_name", "apName", "recentDeviceName"]);
                if an.is_empty() { ap_serial } else { an }
            },
            ssid,
            band: {
                let b = s(cv, &["band", "radio_band", "radio"]);
                match b.to_ascii_lowercase().as_str() {
                    "ng" => "2.4GHz".into(),
                    "na" => "5GHz".into(),
                    "6e" => "6GHz".into(),
                    _ => b,
                }
            },
            rssi_dbm: i64_at(cv, &["rssi", "signal_strength", "rx_dbm", "signal"]).map(|v| v as i32),
            snr_db: i64_at(cv, &["snr", "signal_snr"]).map(|v| v as i32),
            auth_state,
            association_state,
            dhcp_state,
            dns_state,
            failure_stage,
            telemetry_state,
            last_seen_utc: {
                let ls = s(cv, &["last_connection_time", "last_seen_utc", "lastSeen"]);
                if ls.is_empty() { now_iso.clone() } else { ls }
            },
        });
    }

    // Aggregate WirelessSite summaries from APs + Clients + explicit /sites
    let mut site_map: BTreeMap<String, WirelessSite> = BTreeMap::new();
    for sv in &raw_sites {
        let sname = s(sv, &["site_name", "name", "desc"]);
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
            Some("Controller monitoring endpoints returned 404/503; telemetry unavailable")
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
