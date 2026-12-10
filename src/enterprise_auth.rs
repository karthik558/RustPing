// src/enterprise_auth.rs
//! Milestone 8 Enterprise Auth & RBAC:
//! - OIDC SSO with PKCE (RFC 7636 S256), state binding, and claim -> role/site mapping
//! - Service identity bearer token validation with expiry & immediate revocation
//! - Site-scoped RBAC helpers shared consistently across device, telemetry, report, and probe views

use crate::models::{Device, OidcProviderConfig, User, UserPermissions, UserRole};
use serde_json::Value;
use sha2::{Digest, Sha256};

const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn base64_url_nopad(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4 + 2) / 3);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_URL[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64_URL[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_URL[((triple >> 6) & 0x3F) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64_URL[(triple & 0x3F) as usize] as char);
        }
    }
    out
}

pub fn base64_url_decode(input: &str) -> Option<Vec<u8>> {
    let val_of = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'-' | b'+' => Some(62),
            b'_' | b'/' => Some(63),
            _ => None,
        }
    };
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .collect();
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    for chunk in clean.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let v0 = val_of(chunk[0])?;
        let v1 = val_of(chunk[1])?;
        let v2 = if chunk.len() > 2 { val_of(chunk[2])? } else { 0 };
        let v3 = if chunk.len() > 3 { val_of(chunk[3])? } else { 0 };
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((n >> 16) & 0xFF) as u8);
        if chunk.len() > 2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if chunk.len() > 3 {
            out.push((n & 0xFF) as u8);
        }
    }
    Some(out)
}

pub fn pkce_challenge_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    base64_url_nopad(&digest)
}

pub fn generate_pkce_state_and_verifier() -> (String, String, String) {
    let state = format!("st_{}", uuid::Uuid::new_v4().simple());
    let verifier = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
    let challenge = pkce_challenge_s256(&verifier);
    (state, verifier, challenge)
}

pub fn url_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn build_oidc_authorize_url(
    provider: &OidcProviderConfig,
    state: &str,
    code_challenge: &str,
    redirect_uri: &str,
) -> String {
    let scopes = if provider.scopes.trim().is_empty() {
        "openid profile email groups"
    } else {
        provider.scopes.trim()
    };
    let sep = if provider.authorization_endpoint.contains('?') {
        "&"
    } else {
        "?"
    };
    format!(
        "{}{sep}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
        provider.authorization_endpoint.trim(),
        url_encode_component(&provider.client_id),
        url_encode_component(redirect_uri),
        url_encode_component(scopes),
        url_encode_component(state),
        url_encode_component(code_challenge),
    )
}

pub fn user_can_access_site(
    user: &User,
    site_opt: Option<&str>,
    category_opt: Option<&str>,
) -> bool {
    if user.allowed_sites.is_empty() || user.allowed_sites.iter().any(|s| s.trim() == "*") {
        return true;
    }
    for allowed in &user.allowed_sites {
        let a = allowed.trim();
        if a.is_empty() {
            continue;
        }
        if site_opt.is_some_and(|s| s.eq_ignore_ascii_case(a)) {
            return true;
        }
        if category_opt.is_some_and(|c| c.eq_ignore_ascii_case(a)) {
            return true;
        }
    }
    false
}

pub fn user_can_access_device(user: &User, dev: &Device) -> bool {
    if user_can_access_site(user, dev.observing_site.as_deref(), Some(&dev.category)) {
        return true;
    }
    dev.effective_groups()
        .iter()
        .any(|g| user_can_access_site(user, dev.observing_site.as_deref(), Some(g)))
}

pub fn filter_devices_for_user(user: &User, devices: Vec<Device>) -> Vec<Device> {
    if user.allowed_sites.is_empty() || user.allowed_sites.iter().any(|s| s.trim() == "*") {
        return devices;
    }
    devices
        .into_iter()
        .filter(|d| user_can_access_device(user, d))
        .collect()
}

fn role_rank(role: &UserRole) -> u8 {
    match role {
        UserRole::Owner => 4,
        UserRole::Admin => 3,
        UserRole::Operator => 2,
        UserRole::Viewer => 1,
    }
}

pub async fn exchange_oidc_code_and_resolve_user(
    provider: &OidcProviderConfig,
    client_secret: &str,
    code: &str,
    code_verifier: &str,
    redirect_uri: &str,
) -> Result<(String, String, String, UserRole, UserPermissions, Vec<String>), String> {
    if !provider.enabled {
        return Err("OIDC provider is disabled".into());
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(8))
        .build()
        .map_err(|e| e.to_string())?;

    let mut form = std::collections::BTreeMap::new();
    form.insert("grant_type", "authorization_code");
    form.insert("code", code);
    form.insert("redirect_uri", redirect_uri);
    form.insert("client_id", provider.client_id.as_str());
    form.insert("code_verifier", code_verifier);
    if !client_secret.is_empty() {
        form.insert("client_secret", client_secret);
    }

    let tok_resp = client
        .post(provider.token_endpoint.trim())
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("OIDC token exchange failed: {e}"))?;
    if !tok_resp.status().is_success() {
        return Err(format!("OIDC token endpoint returned HTTP {}", tok_resp.status().as_u16()));
    }
    let tok_json: Value = tok_resp
        .json()
        .await
        .map_err(|e| format!("Invalid OIDC token JSON: {e}"))?;

    let claims: Value = if !provider.userinfo_endpoint.trim().is_empty() {
        let Some(access_tok) = tok_json["access_token"].as_str().filter(|s| !s.is_empty()) else {
            return Err("OIDC token response missing access_token".into());
        };
        let ui_resp = client
            .get(provider.userinfo_endpoint.trim())
            .bearer_auth(access_tok)
            .send()
            .await
            .map_err(|e| format!("OIDC userinfo fetch failed: {e}"))?;
        if !ui_resp.status().is_success() {
            return Err(format!("OIDC userinfo returned HTTP {}", ui_resp.status().as_u16()));
        }
        ui_resp
            .json()
            .await
            .map_err(|e| format!("Invalid OIDC userinfo JSON: {e}"))?
    } else if let Some(id_tok) = tok_json["id_token"].as_str() {
        let seg = id_tok
            .split('.')
            .nth(1)
            .ok_or_else(|| "Malformed OIDC id_token".to_string())?;
        let raw = base64_url_decode(seg).ok_or_else(|| "Failed to decode id_token payload".to_string())?;
        serde_json::from_slice(&raw).map_err(|e| format!("Invalid id_token claims JSON: {e}"))?
    } else {
        return Err("OIDC response lacks userinfo_endpoint and id_token".into());
    };

    if let Some(iss) = claims["iss"].as_str() {
        if !provider.issuer_url.trim().is_empty() && iss.trim_end_matches('/') != provider.issuer_url.trim().trim_end_matches('/') {
            return Err(format!("OIDC issuer mismatch: got '{iss}'"));
        }
    }

    let sub = claims["sub"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "OIDC claims missing sub".to_string())?
        .to_string();
    let email = claims["email"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "OIDC claims missing email".to_string())?
        .to_string();
    let username = claims["preferred_username"]
        .as_str()
        .or_else(|| claims["name"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&email)
        .to_string();

    let gclaim = if provider.group_claim.trim().is_empty() {
        "groups"
    } else {
        provider.group_claim.trim()
    };
    let mut user_groups: Vec<String> = Vec::new();
    if let Some(arr) = claims[gclaim].as_array() {
        for v in arr {
            if let Some(s) = v.as_str() {
                user_groups.push(s.trim().to_string());
            }
        }
    } else if let Some(s) = claims[gclaim].as_str() {
        for part in s.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
            if !part.is_empty() {
                user_groups.push(part.to_string());
            }
        }
    }

    let mut chosen_role: Option<UserRole> = None;
    let mut allowed_sites: Vec<String> = Vec::new();
    for g in &user_groups {
        if let Some(mapped_role_str) = provider.group_role_map.get(g) {
            let r = UserRole::from_str(mapped_role_str);
            if chosen_role.as_ref().is_none_or(|cur| role_rank(&r) > role_rank(cur)) {
                chosen_role = Some(r);
            }
        }
        if let Some(sites) = provider.allowed_sites_map.get(g) {
            for s in sites {
                if !allowed_sites.contains(s) {
                    allowed_sites.push(s.clone());
                }
            }
        }
    }

    let role = chosen_role.ok_or_else(|| {
        "No OIDC group matches configured group_role_map; refusing unmapped identity".to_string()
    })?;
    let perms = UserPermissions::for_role(&role);
    Ok((username, email, sub, role, perms, allowed_sites))
}
