use anyhow::Result;
use chrono::Utc;
use lettre::{
    transport::smtp::authentication::Credentials, AsyncSmtpTransport, AsyncTransport, Message,
    Tokio1Executor,
};
use log::{debug, error, info};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tokio::time::timeout;

const CONFIG_FILE: &str = "email_config.json";
const SMTP_TIMEOUT: Duration = Duration::from_secs(20);
#[allow(dead_code)]
const NOTIFICATION_INTERVAL: Duration = Duration::from_secs(1800);
#[allow(dead_code)]
const LOG_COLLECTION_PERIOD: Duration = Duration::from_secs(1800);

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct EmailConfig {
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

fn default_subject() -> String {
    "[RustPing Alert] Host Down: {device_name}".to_string()
}

fn default_body() -> String {
    "Device {device_name} is unreachable at {date} {time}. Ping: {ping_status}, HTTP: {http_status}.".to_string()
}

impl Default for EmailConfig {
    fn default() -> Self {
        Self {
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

#[allow(dead_code)]
#[derive(Clone)]
pub struct EmailService {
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

fn build_rustping_alert_html(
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

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>{headline}</title>
</head>
<body style="margin:0;padding:0;background-color:#f5f7fa;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#0f172a;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background-color:#f5f7fa;padding:32px 16px;">
    <tr>
      <td align="center">
        <table role="presentation" width="600" cellspacing="0" cellpadding="0" style="max-width:600px;width:100%;background-color:#ffffff;border:1px solid #e2e8f0;box-shadow:0 4px 16px rgba(15,23,42,0.06);">
          <!-- Top Brand Bar -->
          <tr>
            <td style="background-color:#0b0e0d;padding:20px 28px;border-bottom:3px solid #cfff33;">
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0">
                <tr>
                  <td style="vertical-align:middle;">
                    <span style="display:inline-block;width:10px;height:10px;background-color:#cfff33;margin-right:10px;vertical-align:middle;"></span>
                    <span style="font-family:'Courier New',monospace;font-size:16px;font-weight:700;letter-spacing:2px;color:#ffffff;vertical-align:middle;">RUST</span><span style="font-family:'Courier New',monospace;font-size:16px;font-weight:600;letter-spacing:2px;color:#cfff33;vertical-align:middle;">PING</span>
                  </td>
                  <td align="right" style="vertical-align:middle;">
                    <span style="font-family:'Courier New',monospace;font-size:10px;letter-spacing:1.5px;color:#94a3b8;text-transform:uppercase;">INFRASTRUCTURE MONITOR</span>
                  </td>
                </tr>
              </table>
            </td>
          </tr>

          <!-- Status Banner -->
          <tr>
            <td style="padding:28px 28px 16px 28px;">
              <span style="display:inline-block;padding:5px 12px;font-family:'Courier New',monospace;font-size:11px;font-weight:700;letter-spacing:1.2px;text-transform:uppercase;background-color:{badge_bg};color:{badge_fg};border:1px solid {badge_fg};">{badge_text}</span>
              <h1 style="margin:14px 0 8px 0;font-size:22px;line-height:1.3;font-weight:700;color:#0f172a;">{headline}</h1>
              <p style="margin:0;font-size:14px;line-height:1.6;color:#475569;">{subtext}</p>
            </td>
          </tr>

          <!-- Host Detail Card -->
          <tr>
            <td style="padding:8px 28px 24px 28px;">
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="border:1px solid #e2e8f0;background-color:#f8fafc;">
                <tr>
                  <td style="padding:14px 16px;border-bottom:1px solid #e2e8f0;width:36%;font-family:'Courier New',monospace;font-size:11px;color:#64748b;text-transform:uppercase;letter-spacing:1px;">Host Name</td>
                  <td style="padding:14px 16px;border-bottom:1px solid #e2e8f0;font-size:14px;font-weight:700;color:#0f172a;">{device_name}</td>
                </tr>
                <tr>
                  <td style="padding:14px 16px;border-bottom:1px solid #e2e8f0;font-family:'Courier New',monospace;font-size:11px;color:#64748b;text-transform:uppercase;letter-spacing:1px;">Address / Target</td>
                  <td style="padding:14px 16px;border-bottom:1px solid #e2e8f0;font-family:'Courier New',monospace;font-size:13px;color:#0f172a;">{device_ip}</td>
                </tr>
                <tr>
                  <td style="padding:14px 16px;border-bottom:1px solid #e2e8f0;font-family:'Courier New',monospace;font-size:11px;color:#64748b;text-transform:uppercase;letter-spacing:1px;">Category</td>
                  <td style="padding:14px 16px;border-bottom:1px solid #e2e8f0;font-size:13px;color:#334155;">{category}</td>
                </tr>
                <tr>
                  <td style="padding:14px 16px;border-bottom:1px solid #e2e8f0;font-family:'Courier New',monospace;font-size:11px;color:#64748b;text-transform:uppercase;letter-spacing:1px;">ICMP Ping</td>
                  <td style="padding:14px 16px;border-bottom:1px solid #e2e8f0;font-family:'Courier New',monospace;font-size:13px;font-weight:700;color:{ping_color};">{ping_status}</td>
                </tr>
                <tr>
                  <td style="padding:14px 16px;border-bottom:1px solid #e2e8f0;font-family:'Courier New',monospace;font-size:11px;color:#64748b;text-transform:uppercase;letter-spacing:1px;">HTTP / Web Probe</td>
                  <td style="padding:14px 16px;border-bottom:1px solid #e2e8f0;font-family:'Courier New',monospace;font-size:13px;font-weight:700;color:{http_color};">{http_status}</td>
                </tr>
                <tr>
                  <td style="padding:14px 16px;border-bottom:1px solid #e2e8f0;font-family:'Courier New',monospace;font-size:11px;color:#64748b;text-transform:uppercase;letter-spacing:1px;">Throughput</td>
                  <td style="padding:14px 16px;border-bottom:1px solid #e2e8f0;font-family:'Courier New',monospace;font-size:13px;color:#334155;">{bandwidth}</td>
                </tr>
                <tr>
                  <td style="padding:14px 16px;font-family:'Courier New',monospace;font-size:11px;color:#64748b;text-transform:uppercase;letter-spacing:1px;">Detected At</td>
                  <td style="padding:14px 16px;font-family:'Courier New',monospace;font-size:13px;color:#334155;">{date} {time}</td>
                </tr>
              </table>
            </td>
          </tr>

          <!-- Action Button -->
          <tr>
            <td style="padding:0 28px 28px 28px;">
              <a href="http://127.0.0.1:8000/#/devices" style="display:inline-block;background-color:#15803d;color:#ffffff;text-decoration:none;font-size:13px;font-weight:700;padding:12px 22px;">Open RustPing Console &rarr;</a>
            </td>
          </tr>

          <!-- Footer -->
          <tr>
            <td style="background-color:#f8fafc;border-top:1px solid #e2e8f0;padding:18px 28px;font-size:12px;color:#64748b;">
              Automated incident notification generated by <strong>RustPing</strong> Self-Hosted Infrastructure Monitor.
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"#,
        badge_text = html_escape(badge_text),
        badge_bg = badge_bg,
        badge_fg = badge_fg,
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
    )
}

impl EmailService {
    pub fn new() -> Self {
        let initial_config = Self::load_config_from_file().unwrap_or_else(|_| {
            info!("No email configuration file found, using defaults");
            EmailConfig::default()
        });

        Self {
            config: Arc::new(RwLock::new(initial_config)),
            mailer: Arc::new(RwLock::new(None)),
            pending_notifications: Arc::new(RwLock::new(Vec::new())),
            last_notification: Arc::new(RwLock::new(Utc::now())),
            device_status_history: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn load_config_from_file() -> Result<EmailConfig> {
        let config_path = Path::new(CONFIG_FILE);
        if !config_path.exists() {
            return Err(anyhow::anyhow!("Configuration file does not exist"));
        }

        let config_str = fs::read_to_string(config_path)?;
        let config: EmailConfig = serde_json::from_str(&config_str)?;
        Ok(config)
    }

    fn save_config_to_file(config: &EmailConfig) -> Result<()> {
        if config.smtp_server.is_empty() || config.smtp_port == 0 {
            return Err(anyhow::anyhow!("SMTP server and port are required"));
        }

        if config.sender_email.is_empty() || config.sender_password.is_empty() {
            return Err(anyhow::anyhow!("Sender email and password are required"));
        }

        if config.recipients.is_empty() {
            return Err(anyhow::anyhow!("At least one recipient is required"));
        }

        let config_json = serde_json::to_string_pretty(&*config)?;
        let temp_path = format!("{}.{}.tmp", CONFIG_FILE, uuid::Uuid::new_v4());
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp_path)?;
        use std::io::Write;
        if let Err(error) = file
            .write_all(config_json.as_bytes())
            .and_then(|_| file.sync_all())
            .and_then(|_| fs::rename(&temp_path, CONFIG_FILE))
        {
            let _ = fs::remove_file(&temp_path);
            return Err(error.into());
        }
        info!("Email configuration saved successfully");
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
        Self::save_config_to_file(&new_config)?;
        *config = new_config;
        *mailer = None;
        Ok(())
    }

    pub async fn get_config(&self) -> EmailConfig {
        self.config.read().await.clone()
    }

    async fn create_mailer(&self) -> Result<AsyncSmtpTransport<Tokio1Executor>> {
        let config = self.config.read().await.clone();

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
            .subject(format!("RustPing Status Report - {}", date))
            .header(lettre::message::header::ContentType::TEXT_HTML);

        for recipient in &config.recipients {
            if !recipient.trim().is_empty() {
                email_builder = email_builder.to(recipient.trim().parse()?);
            }
        }

        let email = email_builder.body(html_body)?;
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
            format!("[RustPing Alert] Host Recovered: {device_name}")
        } else if config.email_subject.trim().is_empty() {
            format!("[RustPing Alert] Host Down: {device_name}")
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
            .subject(subject)
            .header(lettre::message::header::ContentType::TEXT_HTML);

        for recipient in &config.recipients {
            if !recipient.trim().is_empty() {
                email_builder = email_builder.to(recipient.trim().parse()?);
            }
        }

        let email = email_builder.body(html_body)?;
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

        if config.sender_email.is_empty() || config.sender_password.is_empty() {
            return Err(anyhow::anyhow!("Sender email or password not configured"));
        }

        if test_email.trim().is_empty() {
            return Err(anyhow::anyhow!("Test email address is required"));
        }

        let now = chrono::Local::now();
        let html_body = build_rustping_alert_html(
            "HOST DOWN (TEST ALERT)",
            "#fef2f2",
            "#dc2626",
            "RustPing SMTP Test Alert",
            "Your SMTP gateway is configured correctly. When a monitored host goes down, alerts will arrive in this exact RustPing console format.",
            "Sample Production Host",
            "192.168.1.10",
            "Network / Test",
            &now.format("%Y-%m-%d").to_string(),
            &now.format("%H:%M:%S").to_string(),
            "Down",
            "Down",
            "0.00 Mbps",
        );

        let email = Message::builder()
            .from(config.sender_email.trim().parse()?)
            .to(test_email.trim().parse()?)
            .subject("[RustPing] SMTP Test Alert — Host Down Preview")
            .header(lettre::message::header::ContentType::TEXT_HTML)
            .body(html_body)?;

        let mailer = self.get_mailer().await?;

        match timeout(SMTP_TIMEOUT, mailer.send(email)).await {
            Ok(Ok(_)) => {
                info!("Test email sent successfully to {}", test_email);
                Ok(())
            }
            Ok(Err(e)) => {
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
        let targets: Vec<String> = if recipients.is_empty() {
            config.recipients.clone()
        } else {
            recipients.to_vec()
        };
        if targets.is_empty() {
            return Err(anyhow::anyhow!("No email recipients configured"));
        }
        let mailer = self.get_mailer().await?;
        for recipient in targets {
            let email = Message::builder()
                .from(config.sender_email.trim().parse()?)
                .to(recipient.trim().parse()?)
                .subject(subject)
                .header(lettre::message::header::ContentType::TEXT_HTML)
                .body(html_body.to_string())?;
            timeout(SMTP_TIMEOUT, mailer.send(email))
                .await
                .map_err(|_| anyhow::anyhow!("Email send timed out"))??;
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
