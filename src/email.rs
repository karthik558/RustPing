use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64_STD, Engine as _};
use chrono::Utc;
use hmac::{Hmac, Mac};
use lettre::{
    message::{header, Attachment, MessageBuilder, MultiPart, SinglePart},
    transport::smtp::authentication::Credentials,
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};
use log::{debug, error, info, warn};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tokio::time::timeout;

const CONFIG_FILE: &str = "email_config.json";
const CONFIG_ENVELOPE_VERSION: u32 = 1;
const CONFIG_ENVELOPE_ALG: &str = "AES-256-CTR-HMAC-SHA256";
const EMAIL_CONFIG_ENV: &str = "RUSTPING_EMAIL_CONFIG";
const EMAIL_KEY_ENV: &str = "RUSTPING_EMAIL_KEY";
pub(crate) const RUSTPING_FAVICON_PNG: &[u8] = include_bytes!("../logo/favicon.png");
const RUSTPING_LOGO_CID: &str = "rustping-logo@rustping.local";
const SMTP_TIMEOUT: Duration = Duration::from_secs(20);
#[allow(dead_code)]
const NOTIFICATION_INTERVAL: Duration = Duration::from_secs(1800);
#[allow(dead_code)]
const LOG_COLLECTION_PERIOD: Duration = Duration::from_secs(1800);

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct EmailConfig {
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub smtp_server: String,
    pub smtp_port: u16,
    #[serde(default)]
    pub smtp_username: String,
    pub sender_email: String,
    pub sender_password: String,
    pub recipients: Vec<String>,
    #[serde(default = "default_subject")]
    pub email_subject: String,
    #[serde(default = "default_body")]
    pub email_body: String,
}

fn default_enabled() -> bool {
    true
}

fn default_subject() -> String {
    "RustPing Alert | Host Unreachable: {device_name}".to_string()
}

fn default_body() -> String {
    "Device {device_name} is unreachable at {date} {time}. Ping: {ping_status}, HTTP: {http_status}.".to_string()
}

impl Default for EmailConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            smtp_server: "smtp.gmail.com".to_string(),
            smtp_port: 587,
            smtp_username: String::new(),
            sender_email: String::new(),
            sender_password: String::new(),
            recipients: Vec::new(),
            email_subject: default_subject(),
            email_body: default_body(),
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct DeviceStatus {
    pub name: String,
    pub status: String,
    pub timestamp: String,
    pub ping_status: String,
    pub http_status: String,
    pub bandwidth: String,
    pub failure_count: u32,
    pub last_failure: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedEmailConfigEnvelope {
    version: u32,
    algorithm: String,
    salt: String,
    iv: String,
    ciphertext: String,
    hmac: String,
}

#[allow(dead_code)]
#[derive(Clone)]
pub struct EmailService {
    config_path: Option<PathBuf>,
    db: Option<crate::db::Database>,
    config: Arc<RwLock<EmailConfig>>,
    mailer: Arc<RwLock<Option<AsyncSmtpTransport<Tokio1Executor>>>>,
    pending_notifications: Arc<RwLock<Vec<DeviceStatus>>>,
    last_notification: Arc<RwLock<chrono::DateTime<Utc>>>,
    device_status_history: Arc<RwLock<HashMap<String, Vec<DeviceStatus>>>>,
}

pub(crate) fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub(crate) fn rustping_logo_data_uri() -> String {
    format!("data:image/png;base64,{}", B64_STD.encode(RUSTPING_FAVICON_PNG))
}

fn build_html_email_message(builder: MessageBuilder, html_body: &str) -> Result<Message> {
    let data_uri = rustping_logo_data_uri();
    if html_body.contains(&data_uri) {
        let cid_uri = format!("cid:{RUSTPING_LOGO_CID}");
        let html_with_cid = html_body.replace(&data_uri, &cid_uri);
        let logo_part = Attachment::new_inline(RUSTPING_LOGO_CID.to_string())
            .body(RUSTPING_FAVICON_PNG.to_vec(), header::ContentType::parse("image/png")?);
        let related = MultiPart::related()
            .singlepart(SinglePart::html(html_with_cid))
            .singlepart(logo_part);
        Ok(builder.multipart(related)?)
    } else {
        Ok(builder
            .header(header::ContentType::TEXT_HTML)
            .body(html_body.to_string())?)
    }
}

pub(crate) fn build_rustping_alert_html(
    badge_text: &str,
    badge_bg: &str,
    badge_fg: &str,
    headline: &str,
    subtext: &str,
    device_name: &str,
    device_ip: &str,
    category: &str,
    date: &str,
    time: &str,
    ping_status: &str,
    http_status: &str,
    bandwidth: &str,
) -> String {
    let ping_color =
        if ping_status.eq_ignore_ascii_case("Up") || ping_status.eq_ignore_ascii_case("OK") {
            "#15803d"
        } else if ping_status == "N/A" {
            "#64748b"
        } else {
            "#dc2626"
        };

    let http_color = if http_status.eq_ignore_ascii_case("Up")
        || http_status.contains("200")
        || http_status.eq_ignore_ascii_case("OK")
    {
        "#15803d"
    } else if http_status == "N/A" {
        "#64748b"
    } else {
        "#dc2626"
    };

    let logo_uri = rustping_logo_data_uri();
    let badge_trimmed = badge_text.trim();
    let badge_block = if badge_trimmed.is_empty() {
        String::new()
    } else {
        let badge_bd = if badge_fg.eq_ignore_ascii_case("#dc2626") {
            "#fecaca"
        } else if badge_fg.eq_ignore_ascii_case("#b45309") || badge_fg.eq_ignore_ascii_case("#92400e") {
            "#fde68a"
        } else {
            "#86efac"
        };
        format!(
            r#"<div style="margin-bottom:10px;"><span style="display:inline-block;padding:4px 10px;border-radius:2px;font-family:'DM Mono','Courier New',monospace;font-size:10px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase;background-color:{badge_bg};color:{badge_fg};border:1px solid {badge_bd};">&#9679;&nbsp;{}</span></div>"#,
            html_escape(badge_trimmed)
        )
    };

    let console_cta = std::env::var("RUSTPING_PUBLIC_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
        .map(|base| format!(
            r#"<tr><td class="rp-alert-cta" style="padding:0 24px 22px 24px;"><a href="{}/#/devices" style="display:inline-block;background-color:#15803d;color:#ffffff;text-decoration:none;font-size:12px;font-weight:700;padding:10px 18px;border:1px solid #15803d;">Open Devices in Console</a></td></tr>"#,
            html_escape(&base)
        ))
        .unwrap_or_default();

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>{headline}</title>
<style>
  @media only screen and (max-width: 680px) {{
    html, body {{ overflow-x: hidden !important; width: 100% !important; }}
    .rp-alert-wrap {{ padding: 0 !important; }}
    .rp-alert-card {{ width: 100% !important; max-width: 100% !important; border-left: 0 !important; border-right: 0 !important; }}
    .rp-alert-pad, .rp-alert-cta {{ padding-left: 16px !important; padding-right: 16px !important; }}
  }}
</style>
</head>
<body style="margin:0;padding:0;background-color:#f5f7fa;font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#0f172a;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" class="rp-alert-wrap" style="background-color:#f5f7fa;padding:28px 16px;">
    <tr>
      <td align="center">
        <table role="presentation" width="640" cellspacing="0" cellpadding="0" class="rp-alert-card" style="max-width:640px;width:100%;background-color:#ffffff;border:1px solid #e2e8f0;">
          <!-- Website-Matched Top Bar -->
          <tr>
            <td class="rp-alert-pad" style="background-color:#ffffff;padding:16px 24px;border-bottom:1px solid #e2e8f0;">
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0">
                <tr>
                  <td style="vertical-align:middle;">
                    <img src="{logo_uri}" width="26" height="26" alt="RustPing" style="display:inline-block;width:26px;height:26px;vertical-align:middle;margin-right:10px;border:0;" />
                    <span style="font-family:'DM Mono','Courier New',monospace;font-size:14px;font-weight:700;letter-spacing:0.14em;color:#0f172a;vertical-align:middle;">RUST</span><span style="font-family:'DM Mono','Courier New',monospace;font-size:14px;font-weight:500;letter-spacing:0.14em;color:#64748b;vertical-align:middle;">PING</span>
                  </td>
                  <td align="right" style="vertical-align:middle;">
                    <span style="font-family:'DM Mono','Courier New',monospace;font-size:10px;letter-spacing:0.12em;color:#64748b;text-transform:uppercase;">RUSTPING &gt; <strong style="color:#0f172a;">ALERTS</strong></span>
                  </td>
                </tr>
              </table>
            </td>
          </tr>

          <!-- Status Banner -->
          <tr>
            <td class="rp-alert-pad" style="padding:24px 24px 16px 24px;">
              {badge_block}
              <h1 style="margin:0 0 6px 0;font-size:22px;line-height:1.25;font-weight:700;letter-spacing:-0.02em;color:#0f172a;">{headline}</h1>
              <p style="margin:0;font-size:13px;line-height:1.6;color:#64748b;">{subtext}</p>
            </td>
          </tr>

          <!-- Host Detail Panel Card -->
          <tr>
            <td class="rp-alert-pad" style="padding:4px 24px 20px 24px;">
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="border:1px solid #e2e8f0;background-color:#ffffff;">
                <tr>
                  <td colspan="2" style="padding:10px 14px;background-color:#f8fafc;border-bottom:1px solid #e2e8f0;font-family:'DM Mono','Courier New',monospace;font-size:10px;font-weight:700;color:#64748b;text-transform:uppercase;letter-spacing:0.08em;">Monitored Target Telemetry</td>
                </tr>
                <tr>
                  <td style="padding:11px 14px;border-bottom:1px solid #f1f5f9;width:36%;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;letter-spacing:0.06em;">Host Name</td>
                  <td style="padding:11px 14px;border-bottom:1px solid #f1f5f9;font-size:13px;font-weight:700;color:#0f172a;">{device_name}</td>
                </tr>
                <tr>
                  <td style="padding:11px 14px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;letter-spacing:0.06em;">Address / Target</td>
                  <td style="padding:11px 14px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;font-size:13px;color:#475569;">{device_ip}</td>
                </tr>
                <tr>
                  <td style="padding:11px 14px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;letter-spacing:0.06em;">Category</td>
                  <td style="padding:11px 14px;border-bottom:1px solid #f1f5f9;font-size:13px;color:#334155;">{category}</td>
                </tr>
                <tr>
                  <td style="padding:11px 14px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;letter-spacing:0.06em;">ICMP Ping</td>
                  <td style="padding:11px 14px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;font-size:13px;font-weight:700;color:{ping_color};">{ping_status}</td>
                </tr>
                <tr>
                  <td style="padding:11px 14px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;letter-spacing:0.06em;">HTTP / Web Probe</td>
                  <td style="padding:11px 14px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;font-size:13px;font-weight:700;color:{http_color};">{http_status}</td>
                </tr>
                <tr>
                  <td style="padding:11px 14px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;letter-spacing:0.06em;">Throughput</td>
                  <td style="padding:11px 14px;border-bottom:1px solid #f1f5f9;font-family:'DM Mono','Courier New',monospace;font-size:13px;color:#334155;">{bandwidth}</td>
                </tr>
                <tr>
                  <td style="padding:11px 14px;font-family:'DM Mono','Courier New',monospace;font-size:10px;color:#64748b;text-transform:uppercase;letter-spacing:0.06em;">Timestamp</td>
                  <td style="padding:11px 14px;font-family:'DM Mono','Courier New',monospace;font-size:13px;color:#334155;">{date} {time}</td>
                </tr>
              </table>
            </td>
          </tr>

          <!-- Action Button -->
          {console_cta}

          <!-- Website-Matched Footer -->
          <tr>
            <td style="background-color:#ffffff;border-top:1px solid #e2e8f0;padding:14px 24px;">
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0">
                <tr>
                  <td style="vertical-align:middle;font-size:11px;color:#334155;font-weight:500;">
                    <img src="{logo_uri}" width="16" height="16" alt="" style="display:inline-block;width:16px;height:16px;vertical-align:middle;margin-right:8px;border:0;" />
                    <span style="vertical-align:middle;">&copy; 2026 RustPing. All rights reserved.</span>
                  </td>
                  <td align="right" style="vertical-align:middle;font-size:11px;color:#64748b;">
                    Automated Infrastructure Notification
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
        badge_block = badge_block,
        headline = html_escape(headline),
        subtext = html_escape(subtext),
        device_name = html_escape(device_name),
        device_ip = html_escape(device_ip),
        category = html_escape(category),
        ping_status = html_escape(ping_status),
        http_status = html_escape(http_status),
        bandwidth = html_escape(bandwidth),
        date = html_escape(date),
        time = html_escape(time),
        ping_color = ping_color,
        http_color = http_color,
        console_cta = console_cta,
    )
}

fn default_config_path() -> PathBuf {
    std::env::var(EMAIL_CONFIG_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(CONFIG_FILE))
}

fn key_path_for(config_path: &Path) -> PathBuf {
    let stem = config_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("email_config");
    let file_name = format!(".{stem}.key");
    match config_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(file_name),
        _ => PathBuf::from(file_name),
    }
}

fn ensure_restrictive_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn write_atomic_secret_file(target: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp_name = format!(
        "{}.{}.tmp",
        target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("email_config"),
        uuid::Uuid::new_v4()
    );
    let tmp_path = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp_path)?;
    if let Err(error) = file
        .write_all(bytes)
        .and_then(|_| file.sync_all())
        .and_then(|_| fs::rename(&tmp_path, target))
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(error.into());
    }
    ensure_restrictive_permissions(target);
    Ok(())
}

fn load_or_create_master_key(config_path: &Path, create_if_missing: bool) -> Result<[u8; 32]> {
    if let Ok(env_secret) = std::env::var(EMAIL_KEY_ENV) {
        let trimmed = env_secret.trim();
        if !trimmed.is_empty() {
            let mut hasher = Sha256::new();
            hasher.update(b"rustping-email-key-env-v1:");
            hasher.update(trimmed.as_bytes());
            return Ok(hasher.finalize().into());
        }
    }

    let key_path = key_path_for(config_path);
    if !key_path.exists() {
        if !create_if_missing {
            return Err(anyhow::anyhow!(
                "Email config encryption key file not found at {}",
                key_path.display()
            ));
        }
        if let Some(parent) = key_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&key_path) {
            Ok(mut file) => {
                use std::io::Write;
                let encoded = format!("{}\n", B64_STD.encode(key));
                file.write_all(encoded.as_bytes())?;
                file.sync_all()?;
                ensure_restrictive_permissions(&key_path);
                return Ok(key);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Another startup task created the key concurrently; read it below.
            }
            Err(e) => return Err(e.into()),
        }
    }

    ensure_restrictive_permissions(&key_path);
    let raw = fs::read_to_string(&key_path)?;
    let decoded = B64_STD
        .decode(raw.trim())
        .map_err(|_| anyhow::anyhow!("Invalid encoding in {}", key_path.display()))?;
    if decoded.len() != 32 {
        return Err(anyhow::anyhow!(
            "Invalid key length in {}",
            key_path.display()
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&decoded);
    Ok(key)
}

fn derive_envelope_keys(master_key: &[u8; 32], salt: &[u8; 16]) -> ([u8; 32], [u8; 32]) {
    let mut enc_mac =
        <Hmac<Sha256> as Mac>::new_from_slice(master_key).expect("HMAC accepts 32-byte key");
    enc_mac.update(b"rustping-email-enc-v1:");
    enc_mac.update(salt);
    let enc_key: [u8; 32] = enc_mac.finalize().into_bytes().into();

    let mut auth_mac =
        <Hmac<Sha256> as Mac>::new_from_slice(master_key).expect("HMAC accepts 32-byte key");
    auth_mac.update(b"rustping-email-mac-v1:");
    auth_mac.update(salt);
    let mac_key: [u8; 32] = auth_mac.finalize().into_bytes().into();

    (enc_key, mac_key)
}

fn aes256_ctr_xor(enc_key: &[u8; 32], iv: &[u8; 16], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let base = u128::from_be_bytes(*iv);
    for (block_idx, chunk) in input.chunks(16).enumerate() {
        let counter = base.wrapping_add(block_idx as u128).to_be_bytes();
        let keystream = crate::snmpv3::aes_encrypt_block(enc_key, counter);
        for (b, k) in chunk.iter().zip(keystream.iter()) {
            out.push(b ^ k);
        }
    }
    out
}

fn compute_envelope_mac(
    mac_key: &[u8; 32],
    version: u32,
    algorithm: &str,
    salt: &[u8; 16],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(mac_key).expect("HMAC accepts 32-byte key");
    mac.update(b"rustping-email-envelope-v1");
    mac.update(&version.to_be_bytes());
    mac.update(&(algorithm.len() as u32).to_be_bytes());
    mac.update(algorithm.as_bytes());
    mac.update(salt);
    mac.update(iv);
    mac.update(&(ciphertext.len() as u64).to_be_bytes());
    mac.update(ciphertext);
    mac.finalize().into_bytes().into()
}

fn encrypt_email_config(config: &EmailConfig, master_key: &[u8; 32]) -> Result<String> {
    let plaintext = serde_json::to_vec(config)?;
    let mut salt = [0u8; 16];
    let mut iv = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut iv);

    let (enc_key, mac_key) = derive_envelope_keys(master_key, &salt);
    let ciphertext = aes256_ctr_xor(&enc_key, &iv, &plaintext);
    let tag = compute_envelope_mac(
        &mac_key,
        CONFIG_ENVELOPE_VERSION,
        CONFIG_ENVELOPE_ALG,
        &salt,
        &iv,
        &ciphertext,
    );

    let envelope = EncryptedEmailConfigEnvelope {
        version: CONFIG_ENVELOPE_VERSION,
        algorithm: CONFIG_ENVELOPE_ALG.to_string(),
        salt: B64_STD.encode(salt),
        iv: B64_STD.encode(iv),
        ciphertext: B64_STD.encode(&ciphertext),
        hmac: B64_STD.encode(tag),
    };
    Ok(serde_json::to_string_pretty(&envelope)?)
}

fn decrypt_email_config_envelope(
    envelope: &EncryptedEmailConfigEnvelope,
    master_key: &[u8; 32],
) -> Result<EmailConfig> {
    if envelope.version != CONFIG_ENVELOPE_VERSION || envelope.algorithm != CONFIG_ENVELOPE_ALG {
        return Err(anyhow::anyhow!(
            "Unsupported encrypted email config envelope format"
        ));
    }
    let salt_bytes = B64_STD
        .decode(envelope.salt.trim())
        .map_err(|_| anyhow::anyhow!("Invalid salt encoding"))?;
    let iv_bytes = B64_STD
        .decode(envelope.iv.trim())
        .map_err(|_| anyhow::anyhow!("Invalid iv encoding"))?;
    let ciphertext = B64_STD
        .decode(envelope.ciphertext.trim())
        .map_err(|_| anyhow::anyhow!("Invalid ciphertext encoding"))?;
    let mac_bytes = B64_STD
        .decode(envelope.hmac.trim())
        .map_err(|_| anyhow::anyhow!("Invalid hmac encoding"))?;

    let salt: [u8; 16] = salt_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid salt length"))?;
    let iv: [u8; 16] = iv_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid iv length"))?;

    let (enc_key, mac_key) = derive_envelope_keys(master_key, &salt);
    let expected = compute_envelope_mac(
        &mac_key,
        envelope.version,
        &envelope.algorithm,
        &salt,
        &iv,
        &ciphertext,
    );
    if !crate::auth_crypto::ct_eq(&mac_bytes, &expected) {
        return Err(anyhow::anyhow!(
            "Email configuration HMAC verification failed"
        ));
    }

    let plaintext = aes256_ctr_xor(&enc_key, &iv, &ciphertext);
    let config: EmailConfig = serde_json::from_slice(&plaintext)?;
    Ok(config)
}

impl EmailService {
    pub fn new() -> Self {
        if cfg!(test) {
            return Self::new_in_memory();
        }
        Self::new_with_path(default_config_path())
    }

    pub fn new_in_memory() -> Self {
        Self {
            config_path: None,
            db: None,
            config: Arc::new(RwLock::new(EmailConfig::default())),
            mailer: Arc::new(RwLock::new(None)),
            pending_notifications: Arc::new(RwLock::new(Vec::new())),
            last_notification: Arc::new(RwLock::new(Utc::now())),
            device_status_history: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn ensure_default_file_initialized() -> Result<PathBuf> {
        let path = default_config_path();
        let _ = Self::ensure_and_load_config_at(&path)?;
        Ok(path)
    }

    pub fn new_with_db(db: crate::db::Database) -> Self {
        if cfg!(test) {
            let initial_config = db
                .get_smtp_config()
                .ok()
                .flatten()
                .unwrap_or_default();
            return Self {
                config_path: None,
                db: Some(db),
                config: Arc::new(RwLock::new(initial_config)),
                mailer: Arc::new(RwLock::new(None)),
                pending_notifications: Arc::new(RwLock::new(Vec::new())),
                last_notification: Arc::new(RwLock::new(Utc::now())),
                device_status_history: Arc::new(RwLock::new(HashMap::new())),
            };
        }
        Self::new_with_path_and_db(default_config_path(), db)
    }

    pub fn new_with_path(config_path: PathBuf) -> Self {
        let initial_config = match Self::ensure_and_load_config_at(&config_path) {
            Ok(cfg) => cfg,
            Err(err) => {
                warn!(
                    "Unable to load or initialize encrypted email config at {}: {}; using in-memory defaults",
                    config_path.display(),
                    err
                );
                EmailConfig::default()
            }
        };

        Self {
            config_path: Some(config_path),
            db: None,
            config: Arc::new(RwLock::new(initial_config)),
            mailer: Arc::new(RwLock::new(None)),
            pending_notifications: Arc::new(RwLock::new(Vec::new())),
            last_notification: Arc::new(RwLock::new(Utc::now())),
            device_status_history: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn new_with_path_and_db(config_path: PathBuf, db: crate::db::Database) -> Self {
        let initial_config = match db.get_smtp_config() {
            Ok(Some(db_cfg)) => {
                if let Err(err) = Self::write_encrypted_config_at(&config_path, &db_cfg) {
                    warn!(
                        "Unable to sync encrypted email config mirror at {}: {}",
                        config_path.display(),
                        err
                    );
                }
                db_cfg
            }
            _ => {
                let file_cfg = match Self::ensure_and_load_config_at(&config_path) {
                    Ok(cfg) => cfg,
                    Err(err) => {
                        warn!(
                            "Unable to load or initialize encrypted email config at {}: {}; using defaults",
                            config_path.display(),
                            err
                        );
                        EmailConfig::default()
                    }
                };
                if let Err(err) = db.save_smtp_config(&file_cfg) {
                    warn!("Unable to seed SQLite smtp_config row: {}", err);
                }
                file_cfg
            }
        };

        Self {
            config_path: Some(config_path),
            db: Some(db),
            config: Arc::new(RwLock::new(initial_config)),
            mailer: Arc::new(RwLock::new(None)),
            pending_notifications: Arc::new(RwLock::new(Vec::new())),
            last_notification: Arc::new(RwLock::new(Utc::now())),
            device_status_history: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn write_encrypted_config_at(config_path: &Path, config: &EmailConfig) -> Result<()> {
        let master_key = load_or_create_master_key(config_path, true)?;
        let encoded = encrypt_email_config(config, &master_key)?;
        write_atomic_secret_file(config_path, format!("{encoded}\n").as_bytes())
    }

    fn ensure_and_load_config_at(config_path: &Path) -> Result<EmailConfig> {
        if !config_path.exists() {
            let default_cfg = EmailConfig::default();
            Self::write_encrypted_config_at(config_path, &default_cfg)?;
            info!(
                "Created encrypted email configuration file at {}",
                config_path.display()
            );
            return Ok(default_cfg);
        }

        let raw = fs::read_to_string(config_path)?;
        if let Ok(envelope) = serde_json::from_str::<EncryptedEmailConfigEnvelope>(&raw) {
            let master_key = load_or_create_master_key(config_path, false)?;
            let cfg = decrypt_email_config_envelope(&envelope, &master_key)?;
            ensure_restrictive_permissions(config_path);
            return Ok(cfg);
        }

        // Automatically migrate legacy plaintext email_config.json files on disk.
        let legacy: EmailConfig = serde_json::from_str(&raw)?;
        Self::write_encrypted_config_at(config_path, &legacy)?;
        info!(
            "Migrated legacy plaintext email configuration to encrypted format at {}",
            config_path.display()
        );
        Ok(legacy)
    }

    fn save_config_to_file_at(config_path: &Path, config: &EmailConfig) -> Result<()> {
        if config.smtp_server.trim().is_empty() || config.smtp_port == 0 {
            return Err(anyhow::anyhow!("SMTP server and port are required"));
        }

        if config.sender_email.trim().is_empty() || config.sender_password.is_empty() {
            return Err(anyhow::anyhow!("Sender email and password are required"));
        }

        if config.recipients.is_empty()
            || config.recipients.iter().all(|r| r.trim().is_empty())
        {
            return Err(anyhow::anyhow!("At least one recipient is required"));
        }

        Self::write_encrypted_config_at(config_path, config)?;
        info!("Encrypted email configuration saved successfully");
        Ok(())
    }

    pub async fn update_config(&self, new_config: EmailConfig) -> Result<()> {
        if new_config.smtp_server.trim().is_empty() || new_config.smtp_port == 0 {
            return Err(anyhow::anyhow!("SMTP server and port are required"));
        }

        if new_config.sender_email.trim().is_empty() || new_config.sender_password.is_empty() {
            return Err(anyhow::anyhow!("Sender email and password are required"));
        }

        if new_config.recipients.is_empty()
            || new_config.recipients.iter().all(|r| r.trim().is_empty())
        {
            return Err(anyhow::anyhow!("At least one recipient is required"));
        }

        // Use the same lock order as transport creation.
        let mut mailer = self.mailer.write().await;
        let mut config = self.config.write().await;
        if let Some(ref db) = self.db {
            db.save_smtp_config(&new_config)?;
        }
        if let Some(ref path) = self.config_path {
            Self::save_config_to_file_at(path, &new_config)?;
        }
        *config = new_config;
        *mailer = None;
        Ok(())
    }

    pub async fn sync_from_db(&self, db_cfg: EmailConfig) {
        let mut mailer = self.mailer.write().await;
        let mut config = self.config.write().await;
        *config = db_cfg;
        *mailer = None;
    }

    pub async fn get_config(&self) -> EmailConfig {
        self.config.read().await.clone()
    }

    pub async fn is_enabled(&self) -> bool {
        self.config.read().await.enabled
    }

    pub async fn set_enabled(&self, enabled: bool) -> Result<bool> {
        let mut mailer = self.mailer.write().await;
        let mut config = self.config.write().await;
        let mut updated = config.clone();
        updated.enabled = enabled;
        if let Some(ref db) = self.db {
            db.save_smtp_config(&updated)?;
        }
        if let Some(ref path) = self.config_path {
            Self::write_encrypted_config_at(path, &updated)?;
        }
        *config = updated;
        *mailer = None;
        info!(
            "SMTP email delivery {}",
            if enabled { "enabled" } else { "disabled" }
        );
        Ok(enabled)
    }

    async fn create_mailer(&self) -> Result<AsyncSmtpTransport<Tokio1Executor>> {
        let config = self.config.read().await.clone();

        if !config.enabled {
            return Err(anyhow::anyhow!("SMTP email sending is disabled"));
        }

        if config.sender_email.is_empty()
            || config.sender_password.is_empty()
            || config.sender_email.contains("example.com")
        {
            debug!("SMTP credentials not configured. Email notifications suppressed.");
            return Err(anyhow::anyhow!("SMTP credentials are not configured"));
        }

        let auth_user = if config.smtp_username.trim().is_empty() {
            config.sender_email.trim().to_string()
        } else {
            config.smtp_username.trim().to_string()
        };

        debug!(
            "Creating SMTP connection to {}:{}",
            config.smtp_server, config.smtp_port
        );

        let creds = Credentials::new(auth_user, config.sender_password.clone());

        let builder = if config.smtp_port == 465 {
            AsyncSmtpTransport::<Tokio1Executor>::relay(config.smtp_server.trim())?
        } else if config.smtp_port == 25 || config.smtp_port == 1025 {
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(config.smtp_server.trim())
        } else {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(config.smtp_server.trim())?
        };

        let mailer = builder
            .port(config.smtp_port)
            .credentials(creds)
            .timeout(Some(SMTP_TIMEOUT))
            .build();

        debug!("Testing SMTP connection...");
        timeout(SMTP_TIMEOUT, mailer.test_connection())
            .await
            .map_err(|_| anyhow::anyhow!("SMTP connection timed out"))??;
        debug!("SMTP connection test successful");

        Ok(mailer)
    }

    async fn get_mailer(&self) -> Result<AsyncSmtpTransport<Tokio1Executor>> {
        let mut mailer_lock = self.mailer.write().await;
        if mailer_lock.is_none() {
            debug!("Creating new SMTP connection");
            *mailer_lock = Some(self.create_mailer().await?);
        }
        Ok(mailer_lock.as_ref().unwrap().clone())
    }

    #[allow(dead_code)]
    pub async fn add_notification(
        &self,
        device_name: &str,
        status: &str,
        log_data: &LogData,
    ) -> Result<()> {
        let device_status = DeviceStatus {
            name: device_name.to_string(),
            status: status.to_string(),
            timestamp: format!("{} {}", log_data.date, log_data.time),
            ping_status: log_data.ping_status.clone(),
            http_status: log_data.http_status.clone(),
            bandwidth: log_data.bandwidth.clone(),
            failure_count: 0,
            last_failure: None,
        };

        let mut history = self.device_status_history.write().await;
        let device_history = history
            .entry(device_name.to_string())
            .or_insert_with(Vec::new);
        device_history.push(device_status.clone());

        let cutoff_time =
            Utc::now() - chrono::Duration::seconds(LOG_COLLECTION_PERIOD.as_secs() as i64);
        device_history.retain(|status| {
            if let Ok(timestamp) =
                chrono::NaiveDateTime::parse_from_str(&status.timestamp, "%Y-%m-%d %H:%M:%S")
            {
                timestamp >= cutoff_time.naive_utc()
            } else {
                false
            }
        });

        drop(history);
        if status != "OK" && status != "Up" {
            let mut notifications = self.pending_notifications.write().await;
            notifications.push(device_status);
        }

        let mut last_notification = self.last_notification.write().await;
        let now = Utc::now();
        let time_diff = (now - *last_notification).num_seconds();
        if time_diff >= NOTIFICATION_INTERVAL.as_secs() as i64 {
            self.send_batch_notification().await?;
            *last_notification = now;
        }

        Ok(())
    }

    #[allow(dead_code)]
    async fn send_batch_notification(&self) -> Result<()> {
        let pending_count = self.pending_notifications.read().await.len();
        let history = self.device_status_history.read().await.clone();
        if pending_count == 0 && history.is_empty() {
            return Ok(());
        }

        let config = self.config.read().await.clone();
        if !config.enabled {
            return Ok(());
        }
        let now = Utc::now();
        let date = now.format("%Y-%m-%d %H:%M:%S").to_string();

        let total_devices = history.len();
        let ok_devices = history
            .values()
            .filter(|h| {
                h.last()
                    .map_or(false, |s| s.status == "OK" || s.status == "Up")
            })
            .count();
        let failed_devices = total_devices.saturating_sub(ok_devices);

        let html_body = build_rustping_alert_html(
            if failed_devices > 0 {
                "INCIDENT DIGEST"
            } else {
                "STATUS REPORT"
            },
            if failed_devices > 0 {
                "#fef2f2"
            } else {
                "#ecfdf5"
            },
            if failed_devices > 0 {
                "#dc2626"
            } else {
                "#15803d"
            },
            &format!(
                "RustPing Fleet Summary ({}/{} Healthy)",
                ok_devices, total_devices
            ),
            &format!("Scheduled monitoring digest generated at {}", date),
            &format!("{} Monitored Hosts", total_devices),
            "Fleet Summary",
            "Infrastructure",
            &now.format("%Y-%m-%d").to_string(),
            &now.format("%H:%M:%S").to_string(),
            &format!("{} Healthy / {} Down", ok_devices, failed_devices),
            "Active",
            "—",
        );

        let mut email_builder = Message::builder()
            .from(config.sender_email.parse()?)
            .subject(format!("RustPing | Infrastructure Status Summary — {}", date));

        for recipient in &config.recipients {
            if !recipient.trim().is_empty() {
                email_builder = email_builder.to(recipient.trim().parse()?);
            }
        }

        let email = build_html_email_message(email_builder, &html_body)?;
        let mailer = match self.get_mailer().await {
            Ok(m) => m,
            Err(e) => {
                debug!("SMTP notification skipped: {}", e);
                return Ok(());
            }
        };

        match timeout(SMTP_TIMEOUT, mailer.send(email)).await {
            Ok(Ok(_)) => {
                info!("Batch notification email sent successfully");
                let mut notifications = self.pending_notifications.write().await;
                notifications.drain(..pending_count);
                Ok(())
            }
            Ok(Err(e)) => {
                error!("Failed to send batch notification email: {}", e);
                Err(anyhow::anyhow!(
                    "Failed to send batch notification email: {}",
                    e
                ))
            }
            Err(_) => Err(anyhow::anyhow!("Batch notification timed out")),
        }
    }

    pub async fn send_email(&self, device_name: &str, log_data: &LogData) -> Result<()> {
        let config = self.config.read().await.clone();

        if !config.enabled {
            return Err(anyhow::anyhow!("SMTP email sending is disabled"));
        }

        if config.recipients.is_empty() {
            return Err(anyhow::anyhow!("No recipients configured"));
        }

        if config.sender_email.is_empty() || config.sender_password.is_empty() {
            return Err(anyhow::anyhow!("Sender email or password not configured"));
        }

        debug!(
            "Preparing RustPing HTML alert email for device {}",
            device_name
        );

        let subject = if log_data.recovered {
            format!("RustPing Alert | Host Recovered: {device_name}")
        } else if config.email_subject.trim().is_empty() {
            format!("RustPing Alert | Host Unreachable: {device_name}")
        } else {
            config
                .email_subject
                .replace("{device_name}", device_name)
                .replace("{date}", &log_data.date)
                .replace("{time}", &log_data.time)
        };

        let (badge_text, badge_bg, badge_fg, headline, subtext) = if log_data.recovered {
            (
                "HOST RECOVERED",
                "#ecfdf5",
                "#15803d",
                format!("{} is back online", device_name),
                format!(
                    "Target {} recovered and passed health checks.",
                    log_data.device_ip
                ),
            )
        } else {
            (
                "HOST DOWN",
                "#fef2f2",
                "#dc2626",
                format!("Host Down: {} ({})", device_name, log_data.device_ip),
                "RustPing detected a connectivity or service failure on this monitored host. Immediate attention may be required.".to_string(),
            )
        };

        let html_body = build_rustping_alert_html(
            badge_text,
            badge_bg,
            badge_fg,
            &headline,
            &subtext,
            device_name,
            &log_data.device_ip,
            &log_data.category,
            &log_data.date,
            &log_data.time,
            &log_data.ping_status,
            &log_data.http_status,
            &log_data.bandwidth,
        );

        let mut email_builder = Message::builder()
            .from(config.sender_email.trim().parse()?)
            .subject(subject);

        for recipient in &config.recipients {
            if !recipient.trim().is_empty() {
                email_builder = email_builder.to(recipient.trim().parse()?);
            }
        }

        let email = build_html_email_message(email_builder, &html_body)?;
        let mailer = self.get_mailer().await?;

        match timeout(SMTP_TIMEOUT, mailer.send(email)).await {
            Ok(Ok(_)) => {
                info!(
                    "Alert email sent to {} recipients for device {}",
                    config.recipients.len(),
                    device_name
                );
                Ok(())
            }
            Ok(Err(e)) => {
                *self.mailer.write().await = None;
                error!("Failed to send alert email: {}", e);
                if let Some(io_error) = e.source().and_then(|s| s.downcast_ref::<std::io::Error>())
                {
                    error!("IO error details: {}", io_error);
                }
                Err(anyhow::anyhow!("Failed to send alert email: {}", e))
            }
            Err(_) => Err(anyhow::anyhow!(
                "Alert email send timed out after {} seconds",
                SMTP_TIMEOUT.as_secs()
            )),
        }
    }

    pub async fn send_test_email(&self, test_email: &str) -> Result<()> {
        let config = self.config.read().await.clone();

        if !config.enabled {
            return Err(anyhow::anyhow!(
                "SMTP mail delivery is turned off. Enable SMTP sending in Settings to send a test email."
            ));
        }

        if config.sender_email.is_empty() || config.sender_password.is_empty() {
            return Err(anyhow::anyhow!("Sender email or password not configured"));
        }

        if test_email.trim().is_empty() {
            return Err(anyhow::anyhow!("Test email address is required"));
        }

        let now = chrono::Local::now();
        let html_body = build_rustping_alert_html(
            "",
            "",
            "#15803d",
            "SMTP Configuration Verified",
            "Your SMTP gateway credentials and TLS transport were verified successfully. Scheduled SLA reports and host incident notifications will be delivered from this console using this format.",
            "RustPing Gateway Check",
            "SMTP Relay",
            "Notifications / SMTP",
            &now.format("%Y-%m-%d").to_string(),
            &now.format("%H:%M:%S").to_string(),
            "Up",
            "N/A",
            "—",
        );

        let email = build_html_email_message(
            Message::builder()
                .from(config.sender_email.trim().parse()?)
                .to(test_email.trim().parse()?)
                .subject("RustPing | SMTP Delivery Verification"),
            &html_body,
        )?;

        let mailer = self.get_mailer().await?;

        match timeout(SMTP_TIMEOUT, mailer.send(email)).await {
            Ok(Ok(_)) => {
                info!("Test email sent successfully to {}", test_email);
                Ok(())
            }
            Ok(Err(e)) => {
                *self.mailer.write().await = None;
                error!("Failed to send test email: {}", e);
                if let Some(io_error) = e.source().and_then(|s| s.downcast_ref::<std::io::Error>())
                {
                    error!("IO error details: {}", io_error);
                }
                Err(anyhow::anyhow!("Failed to send test email: {}", e))
            }
            Err(_) => Err(anyhow::anyhow!(
                "Test email send timed out after {} seconds",
                SMTP_TIMEOUT.as_secs()
            )),
        }
    }

    pub async fn send_custom_html(
        &self,
        recipients: &[String],
        subject: &str,
        html_body: &str,
    ) -> Result<()> {
        let config = self.config.read().await.clone();
        if !config.enabled {
            return Err(anyhow::anyhow!("SMTP email sending is disabled"));
        }
        let raw_targets = if recipients.is_empty() {
            &config.recipients
        } else {
            recipients
        };
        let targets: Vec<String> = raw_targets
            .iter()
            .flat_map(|r| r.split([',', ';']))
            .map(str::trim)
            .filter(|r| !r.is_empty() && r.contains('@'))
            .map(ToOwned::to_owned)
            .collect();
        if targets.is_empty() {
            return Err(anyhow::anyhow!("No email recipients configured"));
        }
        let mailer = self.get_mailer().await?;
        for recipient in targets {
            let email = build_html_email_message(
                Message::builder()
                    .from(config.sender_email.trim().parse()?)
                    .to(recipient.trim().parse()?)
                    .subject(subject),
                html_body,
            )?;
            match timeout(SMTP_TIMEOUT, mailer.send(email)).await {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    *self.mailer.write().await = None;
                    return Err(anyhow::anyhow!("Failed to send email: {err}"));
                }
                Err(_) => {
                    *self.mailer.write().await = None;
                    return Err(anyhow::anyhow!("Email send timed out"));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct LogData {
    pub recovered: bool,
    pub device_ip: String,
    pub category: String,
    pub date: String,
    pub time: String,
    pub ping_status: String,
    pub http_status: String,
    pub bandwidth: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn auto_creates_encrypted_email_config_and_key_on_fresh_machine() {
        let dir = temp_test_dir("rp_email_fresh");
        let cfg_path = dir.join("email_config.json");
        let key_path = key_path_for(&cfg_path);

        assert!(!cfg_path.exists());
        assert!(!key_path.exists());

        let _svc = EmailService::new_with_path(cfg_path.clone());
        assert!(cfg_path.exists(), "email_config.json should be auto-created");
        assert!(key_path.exists(), ".email_config.key should be auto-created");

        let raw = fs::read_to_string(&cfg_path).unwrap();
        let env: EncryptedEmailConfigEnvelope = serde_json::from_str(&raw).unwrap();
        assert_eq!(env.version, CONFIG_ENVELOPE_VERSION);
        assert_eq!(env.algorithm, CONFIG_ENVELOPE_ALG);
        assert!(!raw.contains("smtp.gmail.com"));
        assert!(!raw.contains("sender_password"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let cfg_mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            let key_mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(cfg_mode, 0o600);
            assert_eq!(key_mode, 0o600);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn update_config_persists_encrypted_and_reloads_on_restart() {
        let dir = temp_test_dir("rp_email_roundtrip");
        let cfg_path = dir.join("email_config.json");
        let svc = EmailService::new_with_path(cfg_path.clone());

        let updated = EmailConfig {
            enabled: true,
            smtp_server: "smtp.example.net".into(),
            smtp_port: 587,
            smtp_username: "alerts@example.net".into(),
            sender_email: "alerts@example.net".into(),
            sender_password: "super-secret-smtp-token".into(),
            recipients: vec!["noc@example.net".into(), "sec@example.net".into()],
            email_subject: "[Alert] {device_name}".into(),
            email_body: "{device_name} is {ping_status}".into(),
        };
        svc.update_config(updated.clone()).await.unwrap();

        let disk_raw = fs::read_to_string(&cfg_path).unwrap();
        assert!(!disk_raw.contains("super-secret-smtp-token"));
        assert!(!disk_raw.contains("smtp.example.net"));
        assert!(!disk_raw.contains("alerts@example.net"));
        assert!(!disk_raw.contains("noc@example.net"));

        let reloaded = EmailService::new_with_path(cfg_path.clone());
        let got = reloaded.get_config().await;
        assert_eq!(got.smtp_server, updated.smtp_server);
        assert_eq!(got.smtp_port, updated.smtp_port);
        assert_eq!(got.smtp_username, updated.smtp_username);
        assert_eq!(got.sender_email, updated.sender_email);
        assert_eq!(got.sender_password, updated.sender_password);
        assert_eq!(got.recipients, updated.recipients);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn migrates_legacy_plaintext_email_config_to_encrypted_in_place() {
        let dir = temp_test_dir("rp_email_migrate");
        let cfg_path = dir.join("email_config.json");
        let key_path = key_path_for(&cfg_path);

        let legacy_json = serde_json::json!({
            "smtp_server": "mail.internal.test",
            "smtp_port": 465,
            "smtp_username": "monitor@internal.test",
            "sender_email": "monitor@internal.test",
            "sender_password": "legacy-plaintext-password",
            "recipients": ["oncall@internal.test"],
            "email_subject": "Legacy Subject",
            "email_body": "Legacy Body"
        });
        fs::write(&cfg_path, serde_json::to_string_pretty(&legacy_json).unwrap()).unwrap();

        let svc = EmailService::new_with_path(cfg_path.clone());
        assert!(key_path.exists());
        let got = svc.get_config().await;
        assert_eq!(got.smtp_server, "mail.internal.test");
        assert_eq!(got.sender_password, "legacy-plaintext-password");

        let migrated_raw = fs::read_to_string(&cfg_path).unwrap();
        assert!(!migrated_raw.contains("legacy-plaintext-password"));
        assert!(!migrated_raw.contains("mail.internal.test"));
        let env: EncryptedEmailConfigEnvelope = serde_json::from_str(&migrated_raw).unwrap();
        assert_eq!(env.algorithm, CONFIG_ENVELOPE_ALG);

        let svc_reopen = EmailService::new_with_path(cfg_path.clone());
        assert_eq!(
            svc_reopen.get_config().await.sender_password,
            "legacy-plaintext-password"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rejects_tampered_ciphertext_hmac_or_missing_key() {
        let dir = temp_test_dir("rp_email_tamper");
        let cfg_path = dir.join("email_config.json");
        let key_path = key_path_for(&cfg_path);
        let svc = EmailService::new_with_path(cfg_path.clone());

        svc.update_config(EmailConfig {
            smtp_server: "smtp.tamper.test".into(),
            smtp_port: 587,
            smtp_username: "u@tamper.test".into(),
            sender_email: "u@tamper.test".into(),
            sender_password: "secret".into(),
            recipients: vec!["r@tamper.test".into()],
            ..EmailConfig::default()
        })
        .await
        .unwrap();

        let original_raw = fs::read_to_string(&cfg_path).unwrap();
        let mut env: EncryptedEmailConfigEnvelope = serde_json::from_str(&original_raw).unwrap();
        let mut ct_bytes = B64_STD.decode(&env.ciphertext).unwrap();
        ct_bytes[0] ^= 0x01;
        env.ciphertext = B64_STD.encode(ct_bytes);
        fs::write(&cfg_path, serde_json::to_string_pretty(&env).unwrap()).unwrap();

        assert!(EmailService::ensure_and_load_config_at(&cfg_path).is_err());

        // Restore valid encrypted file, then remove key file: must fail without overwriting encrypted data
        fs::write(&cfg_path, &original_raw).unwrap();
        let key_backup = fs::read_to_string(&key_path).unwrap();
        fs::remove_file(&key_path).unwrap();
        assert!(EmailService::ensure_and_load_config_at(&cfg_path).is_err());
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), original_raw);
        assert!(!key_path.exists());

        // Restoring key recovers original encrypted config
        fs::write(&key_path, key_backup).unwrap();
        let recovered = EmailService::ensure_and_load_config_at(&cfg_path).unwrap();
        assert_eq!(recovered.sender_password, "secret");

        // Wrong key rejects envelope cleanly
        let wrong_key = [0xAAu8; 32];
        let parsed_env: EncryptedEmailConfigEnvelope = serde_json::from_str(&original_raw).unwrap();
        assert!(decrypt_email_config_envelope(&parsed_env, &wrong_key).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mime_embeds_inline_rustping_logo_cid_for_smtp_clients() {
        let test_html = build_rustping_alert_html(
            "",
            "",
            "#15803d",
            "SMTP Configuration Verified",
            "Verified relay.",
            "RustPing Gateway Check",
            "SMTP Relay",
            "Notifications / SMTP",
            "2026-12-10",
            "12:00:00",
            "Up",
            "N/A",
            "—",
        );
        assert!(!test_html.contains("SMTP VERIFIED"));
        assert!(test_html.contains("SMTP Configuration Verified"));
        assert!(test_html.contains(&rustping_logo_data_uri()));
        assert!(test_html.contains("© 2026 RustPing. All rights reserved.") || test_html.contains("&copy; 2026 RustPing. All rights reserved."));

        let alert_html = build_rustping_alert_html(
            "HOST DOWN",
            "#fef2f2",
            "#dc2626",
            "Host Down: Core Gateway (10.0.0.1)",
            "Target failed ICMP probe.",
            "Core Gateway",
            "10.0.0.1",
            "Network",
            "2026-12-10",
            "12:00:00",
            "Down",
            "N/A",
            "10.00 Mbps",
        );
        assert!(alert_html.contains("HOST DOWN"));
        assert!(alert_html.contains("#f5f7fa"));
        assert!(alert_html.contains("Core Gateway"));

        let msg = build_html_email_message(
            Message::builder()
                .from("sender@example.com".parse().unwrap())
                .to("ops@example.com".parse().unwrap())
                .subject("RustPing | SMTP Delivery Verification"),
            &test_html,
        )
        .unwrap();
        let raw = String::from_utf8_lossy(&msg.formatted()).to_string();
        assert!(raw.contains("multipart/related"));
        assert!(raw.contains("Content-ID: <rustping-logo@rustping.local>"));
        assert!(raw.contains("cid:rustping-logo@rustping.local"));
        assert!(!raw.contains(&rustping_logo_data_uri()));
    }

    #[tokio::test]
    async fn toggle_smtp_enabled_preserves_saved_credentials_and_blocks_sends() {
        let dir = temp_test_dir("rp_email_toggle");
        let cfg_path = dir.join("email_config.json");
        let svc = EmailService::new_with_path(cfg_path.clone());

        let initial = EmailConfig {
            enabled: true,
            smtp_server: "smtp.toggle.test".into(),
            smtp_port: 587,
            smtp_username: "relay@toggle.test".into(),
            sender_email: "relay@toggle.test".into(),
            sender_password: "secret-app-password".into(),
            recipients: vec!["noc@toggle.test".into()],
            ..EmailConfig::default()
        };
        svc.update_config(initial.clone()).await.unwrap();
        assert!(svc.is_enabled().await);

        // Turn SMTP off without erasing credentials
        assert!(!svc.set_enabled(false).await.unwrap());
        assert!(!svc.is_enabled().await);

        let err = svc.send_custom_html(&[], "Alert", "<p>Down</p>").await.unwrap_err();
        assert!(err.to_string().contains("disabled"));
        let test_err = svc.send_test_email("noc@toggle.test").await.unwrap_err();
        assert!(test_err.to_string().contains("turned off"));

        // Reload from disk and verify disabled state and all saved SMTP fields persisted
        let reloaded = EmailService::new_with_path(cfg_path.clone());
        let got = reloaded.get_config().await;
        assert!(!got.enabled);
        assert_eq!(got.smtp_server, initial.smtp_server);
        assert_eq!(got.smtp_port, initial.smtp_port);
        assert_eq!(got.smtp_username, initial.smtp_username);
        assert_eq!(got.sender_email, initial.sender_email);
        assert_eq!(got.sender_password, initial.sender_password);
        assert_eq!(got.recipients, initial.recipients);

        // Turn back on
        assert!(reloaded.set_enabled(true).await.unwrap());
        assert!(reloaded.get_config().await.enabled);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn db_and_file_stay_in_sync_and_upgrade_existing_file() {
        let dir = temp_test_dir("rp_email_db_sync");
        let cfg_path = dir.join("email_config.json");
        let db_path = dir.join("test.db");

        // Pre-seed encrypted email_config.json as if upgrading from a file-only deployment
        let legacy_svc = EmailService::new_with_path(cfg_path.clone());
        let seeded = EmailConfig {
            enabled: true,
            smtp_server: "smtp.imported.test".into(),
            smtp_port: 465,
            smtp_username: "mailer@imported.test".into(),
            sender_email: "mailer@imported.test".into(),
            sender_password: "imported-secret-pw".into(),
            recipients: vec!["ops@imported.test".into()],
            email_subject: "Custom Alert: {device_name}".into(),
            email_body: "Check {device_name} ({ping_status})".into(),
        };
        legacy_svc.update_config(seeded.clone()).await.unwrap();

        // Opening EmailService with a fresh DB imports file config into SQLite automatically
        let db = crate::db::Database::new(db_path.to_str().unwrap()).unwrap();
        let svc = EmailService::new_with_path_and_db(cfg_path.clone(), db.clone());
        let in_db = db.get_smtp_config().unwrap().expect("imported into SQLite");
        assert_eq!(in_db.smtp_server, seeded.smtp_server);
        assert_eq!(in_db.sender_password, seeded.sender_password);
        assert_eq!(in_db.email_subject, seeded.email_subject);

        // Updating config updates both DB and file; booting with DB restores into missing file mirror
        let mut updated = seeded.clone();
        updated.smtp_port = 587;
        updated.enabled = false;
        updated.sender_password = "rotated-secret-pw".into();
        svc.update_config(updated.clone()).await.unwrap();
        assert_eq!(db.get_smtp_config().unwrap().unwrap().smtp_port, 587);
        assert_eq!(db.get_smtp_config().unwrap().unwrap().enabled, false);

        let mirror_path = dir.join("fresh_dir").join("email_config.json");
        let svc2 = EmailService::new_with_path_and_db(mirror_path.clone(), db);
        let restored = svc2.get_config().await;
        assert_eq!(restored.smtp_port, 587);
        assert_eq!(restored.sender_password, "rotated-secret-pw");
        assert!(mirror_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
