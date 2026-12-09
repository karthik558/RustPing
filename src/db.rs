// src/db.rs
use crate::models::{
    AlertRule, AlertRuleState, AuditLog, ClusterEvent, ClusterNode, ClusterSettings,
    CustomDashboard, Device, DeviceGroup, DeviceTemplate, GeneratedReport, IncidentTicket,
    MaintenanceWindow, RemoteProbe, ReportSchedule, ReportTemplate, SensorType, SiteSettings,
    StatusPage, User, UserPermissions, UserRole,
};
use chrono::Utc;
use log::info;
use rusqlite::{params, Connection, OptionalExtension, Result};
use std::fs;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

#[cfg(test)]
pub const TEST_LOGIN: &str = "test-only-login";

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

impl Database {
    pub fn new(db_path: &str) -> Result<Self> {
        let conn = Connection::open(db_path)?;
        conn.pragma_update(None, "foreign_keys", true)?;
        let db = Database {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.init_schema()?;
        db.seed_defaults()?;
        Ok(db)
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();

        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS organizations (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS workspaces (
                id TEXT PRIMARY KEY,
                org_id TEXT NOT NULL,
                name TEXT NOT NULL,
                slug TEXT NOT NULL UNIQUE,
                FOREIGN KEY (org_id) REFERENCES organizations(id)
            );

            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                org_id TEXT NOT NULL,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                permissions TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (org_id) REFERENCES organizations(id)
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires INTEGER NOT NULL
            );
            CREATE TRIGGER IF NOT EXISTS invalidate_password_sessions AFTER UPDATE OF password_hash ON users
            BEGIN DELETE FROM sessions WHERE user_id=NEW.id; END;
            CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires);
            CREATE TABLE IF NOT EXISTS site_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                workspace_id TEXT NOT NULL,
                name TEXT NOT NULL,
                ip TEXT NOT NULL,
                category TEXT NOT NULL,
                sensors TEXT NOT NULL,
                http_path TEXT,
                port INTEGER,
                snmp_community TEXT,
                parent_device TEXT,
                ping_status TEXT,
                http_status TEXT,
                bandwidth_usage REAL,
                ssl_status TEXT,
                dns_status TEXT,
                db_status TEXT,
                ssh_status TEXT,
                smtp_status TEXT,
                ntp_status TEXT,
                ftp_status TEXT,
                jitter_status TEXT,
                http_latency TEXT,
                packet_loss TEXT,
                cpu_load TEXT,
                disk_space TEXT,
                ws_status TEXT,
                prtg_sensors TEXT DEFAULT '[]',
                paused INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (workspace_id) REFERENCES workspaces(id)
            );

            CREATE TABLE IF NOT EXISTS status_pages (
                id TEXT PRIMARY KEY,
                workspace_id TEXT NOT NULL,
                slug TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                is_public INTEGER NOT NULL DEFAULT 0,
                custom_domain TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (workspace_id) REFERENCES workspaces(id)
            );

            CREATE TABLE IF NOT EXISTS maintenance_windows (
                id TEXT PRIMARY KEY,
                workspace_id TEXT NOT NULL,
                title TEXT NOT NULL,
                start_time TEXT NOT NULL,
                end_time TEXT NOT NULL,
                suppress_alerts INTEGER NOT NULL DEFAULT 1,
                FOREIGN KEY (workspace_id) REFERENCES workspaces(id)
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id TEXT PRIMARY KEY,
                org_id TEXT NOT NULL,
                user_email TEXT NOT NULL,
                action TEXT NOT NULL,
                details TEXT NOT NULL,
                timestamp TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sensor_logs (
                id TEXT PRIMARY KEY,
                device_name TEXT NOT NULL,
                device_ip TEXT NOT NULL,
                ping_status TEXT NOT NULL,
                http_status TEXT NOT NULL,
                bandwidth TEXT NOT NULL,
                timestamp TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS notifications (
                id TEXT PRIMARY KEY,
                device_name TEXT NOT NULL,
                device_ip TEXT NOT NULL,
                title TEXT NOT NULL,
                message TEXT NOT NULL,
                severity TEXT NOT NULL,
                is_read INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS device_templates (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                category TEXT NOT NULL,
                sensors TEXT NOT NULL,
                prtg_sensors TEXT NOT NULL DEFAULT '[]',
                port INTEGER,
                http_path TEXT,
                match_ports TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tickets (
                id TEXT PRIMARY KEY,
                device_name TEXT NOT NULL,
                device_ip TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                assignee TEXT,
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS remote_probes (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                location TEXT NOT NULL,
                status TEXT NOT NULL,
                latency_ms INTEGER NOT NULL DEFAULT 1,
                queue_depth INTEGER NOT NULL DEFAULT 0,
                last_seen_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS channel_samples (
                id TEXT PRIMARY KEY,
                device_name TEXT NOT NULL,
                channel_name TEXT NOT NULL,
                value REAL NOT NULL,
                unit TEXT NOT NULL,
                status TEXT NOT NULL,
                timestamp TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS device_groups (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL DEFAULT '',
                parent_group TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alert_rules (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                device_id TEXT,
                device_category TEXT,
                sensor_key TEXT,
                metric TEXT NOT NULL,
                operator TEXT NOT NULL,
                threshold_value REAL NOT NULL DEFAULT 0.0,
                threshold_text TEXT,
                window_minutes INTEGER NOT NULL DEFAULT 60,
                sustained_seconds INTEGER NOT NULL DEFAULT 0,
                consecutive_breaches INTEGER NOT NULL DEFAULT 1,
                cooldown_minutes INTEGER NOT NULL DEFAULT 15,
                severity TEXT NOT NULL DEFAULT 'critical',
                notify_email INTEGER NOT NULL DEFAULT 1,
                notify_webhook INTEGER NOT NULL DEFAULT 1,
                create_ticket INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alert_rule_states (
                rule_id TEXT NOT NULL,
                target_key TEXT NOT NULL,
                device_id TEXT NOT NULL,
                device_name TEXT NOT NULL,
                first_breach_at TEXT,
                breach_count INTEGER NOT NULL DEFAULT 0,
                active_alert INTEGER NOT NULL DEFAULT 0,
                last_triggered_at TEXT,
                last_value REAL NOT NULL DEFAULT 0.0,
                last_message TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (rule_id, target_key)
            );

            CREATE TABLE IF NOT EXISTS traffic_ledger (
                id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                device_name TEXT NOT NULL,
                sensor_key TEXT NOT NULL,
                rate_mbps REAL NOT NULL DEFAULT 0.0,
                bytes_delta INTEGER NOT NULL DEFAULT 0,
                timestamp_utc TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS traffic_ledger_lookup ON traffic_ledger(device_id, timestamp_utc);

            CREATE TABLE IF NOT EXISTS custom_dashboards (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                slug TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL DEFAULT '',
                kind TEXT NOT NULL DEFAULT 'dashboard',
                is_public INTEGER NOT NULL DEFAULT 0,
                refresh_seconds INTEGER NOT NULL DEFAULT 15,
                background_url TEXT,
                widgets_json TEXT NOT NULL DEFAULT '[]',
                connections_json TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS report_templates (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                team TEXT NOT NULL DEFAULT 'Operations',
                description TEXT NOT NULL DEFAULT '',
                include_sections TEXT NOT NULL DEFAULT '[]',
                categories TEXT NOT NULL DEFAULT '[]',
                device_ids TEXT NOT NULL DEFAULT '[]',
                sla_target_pct REAL NOT NULL DEFAULT 99.9,
                format TEXT NOT NULL DEFAULT 'html',
                header_note TEXT NOT NULL DEFAULT '',
                footer_note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS report_schedules (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                template_id TEXT NOT NULL,
                team TEXT NOT NULL DEFAULT 'Operations',
                frequency TEXT NOT NULL DEFAULT 'daily',
                period_days INTEGER NOT NULL DEFAULT 7,
                recipients TEXT NOT NULL DEFAULT '',
                deliver_email INTEGER NOT NULL DEFAULT 1,
                deliver_webhook INTEGER NOT NULL DEFAULT 0,
                enabled INTEGER NOT NULL DEFAULT 1,
                last_run_at TEXT,
                next_run_at TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS generated_reports (
                id TEXT PRIMARY KEY,
                schedule_id TEXT,
                template_id TEXT NOT NULL,
                template_name TEXT NOT NULL,
                team TEXT NOT NULL,
                period_start TEXT NOT NULL,
                period_end TEXT NOT NULL,
                format TEXT NOT NULL DEFAULT 'html',
                summary_json TEXT NOT NULL DEFAULT '{}',
                rendered_html TEXT NOT NULL DEFAULT '',
                rendered_csv TEXT NOT NULL DEFAULT '',
                sla_met INTEGER NOT NULL DEFAULT 1,
                recipients_notified TEXT NOT NULL DEFAULT '',
                generated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cluster_nodes (
                node_id TEXT PRIMARY KEY,
                node_name TEXT NOT NULL,
                advertise_url TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'standby',
                priority INTEGER NOT NULL DEFAULT 10,
                status TEXT NOT NULL DEFAULT 'online',
                term INTEGER NOT NULL DEFAULT 1,
                devices_count INTEGER NOT NULL DEFAULT 0,
                config_version INTEGER NOT NULL DEFAULT 1,
                lease_expires_utc TEXT NOT NULL,
                last_heartbeat_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cluster_events (
                id TEXT PRIMARY KEY,
                term INTEGER NOT NULL DEFAULT 1,
                event_type TEXT NOT NULL,
                from_node TEXT,
                to_node TEXT,
                reason TEXT NOT NULL,
                timestamp_utc TEXT NOT NULL
            );
            "
        )?;

        let _ = conn.execute("ALTER TABLE users ADD COLUMN username TEXT", []);
        let _ = conn.execute("ALTER TABLE users ADD COLUMN password_hash TEXT", []);
        let _ = conn.execute("ALTER TABLE users ADD COLUMN permissions TEXT", []);
        let _ = conn.execute("ALTER TABLE devices ADD COLUMN ssh_status TEXT", []);
        let _ = conn.execute("ALTER TABLE devices ADD COLUMN smtp_status TEXT", []);
        let _ = conn.execute("ALTER TABLE devices ADD COLUMN ntp_status TEXT", []);
        let _ = conn.execute("ALTER TABLE devices ADD COLUMN ftp_status TEXT", []);
        let _ = conn.execute("ALTER TABLE devices ADD COLUMN jitter_status TEXT", []);
        let _ = conn.execute("ALTER TABLE devices ADD COLUMN http_latency TEXT", []);
        let _ = conn.execute("ALTER TABLE devices ADD COLUMN packet_loss TEXT", []);
        let _ = conn.execute("ALTER TABLE devices ADD COLUMN cpu_load TEXT", []);
        let _ = conn.execute("ALTER TABLE devices ADD COLUMN disk_space TEXT", []);
        let _ = conn.execute("ALTER TABLE devices ADD COLUMN ws_status TEXT", []);
        let _ = conn.execute("ALTER TABLE devices ADD COLUMN prtg_sensors TEXT DEFAULT '[]'", []);
        let _ = conn.execute("ALTER TABLE devices ADD COLUMN paused INTEGER NOT NULL DEFAULT 0", []);

        let migration = conn.unchecked_transaction()?;
        for (table, column, definition) in [
            ("devices", "health_status", "TEXT"),
            ("devices", "port_status", "TEXT"),
            ("devices", "sensor_settings", "TEXT NOT NULL DEFAULT '{}'"),
            ("devices", "sensor_readings", "TEXT NOT NULL DEFAULT '{}'"),
            ("devices", "snmp_version", "TEXT"),
            ("devices", "snmp_username", "TEXT"),
            ("devices", "snmp_security_level", "TEXT"),
            ("devices", "snmp_auth_protocol", "TEXT"),
            ("devices", "snmp_auth_password", "TEXT"),
            ("devices", "snmp_priv_protocol", "TEXT"),
            ("devices", "snmp_priv_password", "TEXT"),
            ("devices", "credential_username", "TEXT"),
            ("devices", "credential_password", "TEXT"),
            ("devices", "cloud_region", "TEXT"),
            ("devices", "insecure_tls", "INTEGER NOT NULL DEFAULT 0"),
            ("devices", "probe_id", "TEXT"),
            ("remote_probes", "version", "TEXT NOT NULL DEFAULT '1.0.0'"),
            ("remote_probes", "capabilities", "TEXT NOT NULL DEFAULT '[]'"),
            ("remote_probes", "assigned_groups", "TEXT NOT NULL DEFAULT '[]'"),
            ("remote_probes", "config_version", "INTEGER NOT NULL DEFAULT 1"),
            ("remote_probes", "token_hash", "TEXT"),
            ("sensor_logs", "device_id", "TEXT"),
            ("sensor_logs", "health_status", "TEXT"),
            ("status_pages", "device_ids", "TEXT NOT NULL DEFAULT '[]'"),
        ] {
            let exists: bool = migration.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM pragma_table_info('{table}') WHERE name=?1)"),
                [column],
                |row| row.get(0),
            )?;
            if !exists {
                migration.execute(
                    &format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"),
                    [],
                )?;
                if table == "status_pages" {
                    // Before this migration every status page required authentication.
                    migration.execute("UPDATE status_pages SET is_public=0", [])?;
                }
            }
        }
        migration.execute("CREATE INDEX IF NOT EXISTS sensor_logs_legacy_identity ON sensor_logs(device_name, device_ip) WHERE device_id IS NULL", [])?;
        migration.commit()?;

        info!("Database schema initialized successfully.");
        Ok(())
    }

    fn seed_defaults(&self) -> Result<()> {
        let mut guard = self.conn.lock().unwrap();
        let conn = guard.transaction()?;

        // Seed default Organization if empty
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM organizations", [], |r| r.get(0))?;
        let org_id = if count == 0 {
            let id = Uuid::new_v4().to_string();
            let now = Utc::now().to_rfc3339();
            conn.execute(
                "INSERT INTO organizations (id, name, created_at) VALUES (?1, ?2, ?3)",
                params![id, "Enterprise Main Org", now],
            )?;
            id
        } else {
            conn.query_row("SELECT id FROM organizations LIMIT 1", [], |r| r.get(0))?
        };

        // Seed default Workspace if empty
        let ws_count: i64 = conn.query_row("SELECT COUNT(*) FROM workspaces", [], |r| r.get(0))?;
        let ws_id = if ws_count == 0 {
            let id = Uuid::new_v4().to_string();
            conn.execute(
                "INSERT INTO workspaces (id, org_id, name, slug) VALUES (?1, ?2, ?3, ?4)",
                params![id, org_id, "Default Workspace", "default"],
            )?;
            id
        } else {
            conn.query_row("SELECT id FROM workspaces LIMIT 1", [], |r| r.get(0))?
        };

        // Bootstrap only an empty account table.
        let default_perms = serde_json::to_string(&UserPermissions::default()).unwrap_or_default();
        let user_count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        if user_count == 0 {
            #[cfg(test)]
            let default_hash = TEST_LOGIN.to_string();
            #[cfg(not(test))]
            let default_hash = std::env::var("RUSTPING_INITIAL_ADMIN_SHA256").ok()
                .filter(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
                .expect("Set RUSTPING_INITIAL_ADMIN_SHA256 to the SHA-256 digest of a unique initial admin password");
            let id = Uuid::new_v4().to_string();
            let now = Utc::now().to_rfc3339();

            conn.execute(
                "INSERT INTO users (id, org_id, username, email, password_hash, role, permissions, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![id, org_id, "admin", "admin@rustping.local", default_hash, "Admin", default_perms, now],
            )?;
        } else {
            // Upgrade existing admin user record ONLY if username, password_hash or permissions are missing
            let _ = conn.execute(
                "UPDATE users SET username='admin' WHERE username IS NULL OR username=''",
                [],
            );
            let _ = conn.execute(
                "UPDATE users SET permissions=?1 WHERE permissions IS NULL OR permissions=''",
                params![default_perms],
            );
        }

        // Seed Default Site Settings if empty
        let settings_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM site_settings", [], |r| r.get(0))?;
        if settings_count == 0 {
            let defaults = SiteSettings::default();
            let _ = conn.execute(
                "INSERT INTO site_settings (key, value) VALUES (?1, ?2)",
                params!["graph_style", defaults.graph_style],
            );
            let _ = conn.execute(
                "INSERT INTO site_settings (key, value) VALUES (?1, ?2)",
                params!["density", defaults.density],
            );
            let _ = conn.execute(
                "INSERT INTO site_settings (key, value) VALUES (?1, ?2)",
                params!["refresh_rate", defaults.refresh_rate.to_string()],
            );
            let _ = conn.execute(
                "INSERT INTO site_settings (key, value) VALUES (?1, ?2)",
                params!["time_format", defaults.time_format],
            );
            let _ = conn.execute(
                "INSERT INTO site_settings (key, value) VALUES (?1, ?2)",
                params!["site_name", defaults.site_name],
            );
            let _ = conn.execute(
                "INSERT INTO site_settings (key, value) VALUES (?1, ?2)",
                params!["alert_emails_enabled", "true"],
            );
        }

        // Migrate devices from devices.json if database devices table is empty
        let dev_count: i64 = conn.query_row("SELECT COUNT(*) FROM devices", [], |r| r.get(0))?;
        let imported: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM site_settings WHERE key='legacy_devices_imported')",
            [],
            |r| r.get(0),
        )?;
        if !imported && dev_count == 0 {
            if let Ok(data) = fs::read_to_string("devices.json") {
                if let Ok(file_devices) = serde_json::from_str::<Vec<serde_json::Value>>(&data) {
                    for dev in file_devices {
                        let id = Uuid::new_v4().to_string();
                        let name = dev
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("Unknown Device");
                        let ip = dev
                            .get("ip")
                            .and_then(|v| v.as_str())
                            .unwrap_or("127.0.0.1");
                        let category = dev
                            .get("category")
                            .and_then(|v| v.as_str())
                            .unwrap_or("Server");
                        let sensors_json = serde_json::to_string(
                            dev.get("sensors").unwrap_or(&serde_json::json!(["Ping"])),
                        )
                        .unwrap_or_default();
                        let http_path = dev.get("http_path").and_then(|v| v.as_str());
                        let port = dev.get("port").and_then(|v| v.as_u64()).map(|p| p as u16);
                        let snmp_community = dev.get("snmp_community").and_then(|v| v.as_str());
                        let parent_device = dev.get("parent_device").and_then(|v| v.as_str());

                        conn.execute(
                            "INSERT INTO devices (id, workspace_id, name, ip, category, sensors, http_path, port, snmp_community, parent_device) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                            params![id, ws_id, name, ip, category, sensors_json, http_path, port, snmp_community, parent_device],
                        )?;
                    }
                    info!("Successfully migrated devices from devices.json into SQLite database.");
                }
            }
        }

        conn.execute(
            "INSERT OR IGNORE INTO site_settings VALUES ('legacy_devices_imported', '1')",
            [],
        )?;
        conn.commit()
    }

    pub fn get_devices(&self) -> Result<Vec<Device>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT id, name, ip, category, sensors, http_path, port, snmp_community, parent_device, ping_status, http_status, bandwidth_usage, ssl_status, dns_status, db_status, ssh_status, smtp_status, ntp_status, ftp_status, jitter_status, http_latency, packet_loss, cpu_load, disk_space, ws_status, COALESCE(prtg_sensors, '[]'), COALESCE(paused, 0), port_status, health_status, sensor_settings, sensor_readings, snmp_version, snmp_username, snmp_security_level, snmp_auth_protocol, snmp_auth_password, snmp_priv_protocol, snmp_priv_password, credential_username, credential_password, cloud_region, COALESCE(insecure_tls, 0), probe_id FROM devices")?;

        let device_rows = stmt.query_map([], |row| {
            let id: String = row.get(0)?;
            let name: String = row.get(1)?;
            let ip: String = row.get(2)?;
            let category: String = row.get(3)?;
            let sensors_raw: String = row.get(4)?;
            let http_path: Option<String> = row.get(5)?;
            let port: Option<u16> = row.get(6)?;
            let snmp_community: Option<String> = row.get(7)?;
            let parent_device: Option<String> = row.get(8)?;
            let ping_status: Option<String> = row.get(9)?;
            let http_status: Option<String> = row.get(10)?;
            let bandwidth_usage: Option<f64> = row.get(11)?;
            let ssl_status: Option<String> = row.get(12)?;
            let dns_status: Option<String> = row.get(13)?;
            let db_status: Option<String> = row.get(14)?;
            let ssh_status: Option<String> = row.get(15)?;
            let smtp_status: Option<String> = row.get(16)?;
            let ntp_status: Option<String> = row.get(17)?;
            let ftp_status: Option<String> = row.get(18)?;
            let jitter_status: Option<String> = row.get(19)?;
            let http_latency: Option<String> = row.get(20)?;
            let packet_loss: Option<String> = row.get(21)?;
            let cpu_load: Option<String> = row.get(22)?;
            let disk_space: Option<String> = row.get(23)?;
            let ws_status: Option<String> = row.get(24)?;
            let prtg_raw: String = row.get(25)?;
            let paused_int: i64 = row.get(26)?;

            let sensors: Vec<SensorType> =
                serde_json::from_str(&sensors_raw).unwrap_or_else(|_| vec![SensorType::Ping]);
            let prtg_sensors: Vec<String> =
                serde_json::from_str(&prtg_raw).unwrap_or_default();

            Ok(Device {
                id: Some(id),
                name,
                ip,
                category,
                sensors,
                prtg_sensors,
                sensor_settings: serde_json::from_str(&row.get::<_, String>(29)?)
                    .unwrap_or_default(),
                sensor_readings: serde_json::from_str(&row.get::<_, String>(30)?)
                    .unwrap_or_default(),
                paused: paused_int != 0,
                http_path,
                port,
                snmp_community,
                snmp_version: row.get(31)?,
                snmp_username: row.get(32)?,
                snmp_security_level: row.get(33)?,
                snmp_auth_protocol: row.get(34)?,
                snmp_auth_password: row.get(35)?,
                snmp_priv_protocol: row.get(36)?,
                snmp_priv_password: row.get(37)?,
                credential_username: row.get(38)?,
                credential_password: row.get(39)?,
                cloud_region: row.get(40)?,
                insecure_tls: row.get::<_, i64>(41).unwrap_or(0) != 0,
                probe_id: row.get(42)?,
                parent_device,
                ping_status,
                port_status: row.get(27)?,
                health_status: row.get(28)?,
                http_status,
                bandwidth_usage,
                ssl_status,
                dns_status,
                db_status,
                ssh_status,
                smtp_status,
                ntp_status,
                ftp_status,
                jitter_status,
                http_latency,
                packet_loss,
                cpu_load,
                disk_space,
                ws_status,
            })
        })?;

        let mut devices = Vec::new();
        for dev in device_rows {
            devices.push(dev?);
        }
        Ok(devices)
    }

    pub fn save_device(&self, device: &Device) -> Result<String> {
        let mut conn = self.conn.lock().unwrap();
        let conn = conn.transaction()?;
        let id = device
            .id
            .clone()
            .unwrap_or_else(|| Uuid::new_v4().to_string());

        let ws_id: String =
            conn.query_row("SELECT id FROM workspaces LIMIT 1", [], |r| r.get(0))?;
        let sensors_json = serde_json::to_string(&device.sensors).unwrap_or_default();
        let prtg_json = serde_json::to_string(&device.prtg_sensors).unwrap_or_else(|_| "[]".to_string());

        let paused_int: i64 = if device.paused { 1 } else { 0 };
        let insecure_tls_int: i64 = if device.insecure_tls { 1 } else { 0 };
        conn.execute(
            "UPDATE sensor_logs SET device_id=?1 WHERE device_id IS NULL AND (device_name, device_ip) = (SELECT name, ip FROM devices WHERE id=?1)",
            [&id],
        )?;
        conn.execute(
            "INSERT INTO devices (id, workspace_id, name, ip, category, sensors, http_path, port, snmp_community, parent_device, prtg_sensors, paused, sensor_settings, snmp_version, snmp_username, snmp_security_level, snmp_auth_protocol, snmp_auth_password, snmp_priv_protocol, snmp_priv_password, credential_username, credential_password, cloud_region, insecure_tls, probe_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25)
             ON CONFLICT(id) DO UPDATE SET
                name=excluded.name,
                ip=excluded.ip,
                category=excluded.category,
                sensors=excluded.sensors,
                http_path=excluded.http_path,
                port=excluded.port,
                snmp_community=excluded.snmp_community,
                parent_device=excluded.parent_device,
                prtg_sensors=excluded.prtg_sensors,
                paused=excluded.paused,
                sensor_settings=excluded.sensor_settings,
                snmp_version=excluded.snmp_version,
                snmp_username=excluded.snmp_username,
                snmp_security_level=excluded.snmp_security_level,
                snmp_auth_protocol=excluded.snmp_auth_protocol,
                snmp_auth_password=excluded.snmp_auth_password,
                snmp_priv_protocol=excluded.snmp_priv_protocol,
                snmp_priv_password=excluded.snmp_priv_password,
                credential_username=excluded.credential_username,
                credential_password=excluded.credential_password,
                cloud_region=excluded.cloud_region,
                insecure_tls=excluded.insecure_tls,
                probe_id=excluded.probe_id,
                sensor_readings='{}', health_status=NULL, ping_status=NULL, port_status=NULL,
                http_status=NULL, bandwidth_usage=NULL, ssl_status=NULL, dns_status=NULL, db_status=NULL,
                ssh_status=NULL, smtp_status=NULL, ntp_status=NULL, ftp_status=NULL, jitter_status=NULL,
                http_latency=NULL, packet_loss=NULL, cpu_load=NULL, disk_space=NULL, ws_status=NULL",
            params![
                id,
                ws_id,
                device.name,
                device.ip,
                device.category,
                sensors_json,
                device.http_path,
                device.port,
                device.snmp_community,
                device.parent_device,
                prtg_json,
                paused_int,
                serde_json::to_string(&device.sensor_settings).expect("sensor settings are serializable"),
                device.snmp_version,
                device.snmp_username,
                device.snmp_security_level,
                device.snmp_auth_protocol,
                device.snmp_auth_password,
                device.snmp_priv_protocol,
                device.snmp_priv_password,
                device.credential_username,
                device.credential_password,
                device.cloud_region,
                insecure_tls_int,
                device.probe_id
            ],
        )?;
        let _ = conn.execute("UPDATE remote_probes SET config_version = config_version + 1", []);

        conn.commit()?;
        Ok(id)
    }

    pub fn update_device_statuses(
        &self,
        id: &str,
        ping: Option<&str>,
        http: Option<&str>,
        bw: Option<f64>,
        ssl: Option<&str>,
        dns: Option<&str>,
        db: Option<&str>,
        ssh: Option<&str>,
        smtp: Option<&str>,
        ntp: Option<&str>,
        ftp: Option<&str>,
        jitter: Option<&str>,
        http_lat: Option<&str>,
        packet: Option<&str>,
        cpu: Option<&str>,
        disk: Option<&str>,
        ws: Option<&str>,
        port: Option<&str>,
        health: &str,
        readings: &std::collections::HashMap<String, String>,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE devices SET ping_status=?1, http_status=?2, bandwidth_usage=?3, ssl_status=?4, dns_status=?5, db_status=?6, ssh_status=?7, smtp_status=?8, ntp_status=?9, ftp_status=?10, jitter_status=?11, http_latency=?12, packet_loss=?13, cpu_load=?14, disk_space=?15, ws_status=?16, port_status=?17, health_status=?18, sensor_readings=?19 WHERE id=?20",
            params![ping, http, bw, ssl, dns, db, ssh, smtp, ntp, ftp, jitter, http_lat, packet, cpu, disk, ws, port, health, serde_json::to_string(readings).expect("sensor readings are serializable"), id],
        )?;
        Ok(())
    }

    pub fn delete_device_by_id(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM devices WHERE id=?1", params![id])?;
        Ok(())
    }

    // User Administration & Password Change Methods
    pub fn get_users(&self) -> Result<Vec<User>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT id, org_id, username, email, password_hash, role, permissions, created_at FROM users")?;
        let rows = stmt.query_map([], |row| {
            let role_str: String = row.get(5)?;
            let perms_str: String = row.get(6)?;
            let permissions: UserPermissions =
                serde_json::from_str(&perms_str).map_err(|_| rusqlite::Error::InvalidQuery)?;

            Ok(User {
                id: row.get(0)?,
                org_id: row.get(1)?,
                username: row.get(2)?,
                email: row.get(3)?,
                password_hash: row.get(4)?,
                role: UserRole::from_str(&role_str),
                permissions,
                created_at: row.get(7)?,
            })
        })?;

        let mut users = Vec::new();
        for user in rows {
            users.push(user?);
        }
        Ok(users)
    }

    pub fn add_user(
        &self,
        username: &str,
        email: &str,
        password_hash: &str,
        role: UserRole,
        permissions: &UserPermissions,
    ) -> Result<User> {
        let conn = self.conn.lock().unwrap();
        let org_id: String =
            conn.query_row("SELECT id FROM organizations LIMIT 1", [], |r| r.get(0))?;
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let perms_json = serde_json::to_string(permissions).unwrap_or_default();

        conn.execute(
            "INSERT INTO users (id, org_id, username, email, password_hash, role, permissions, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![id, org_id, username, email, password_hash, role.as_str(), perms_json, now],
        )?;

        Ok(User {
            id,
            org_id,
            username: username.to_string(),
            email: email.to_string(),
            password_hash: password_hash.to_string(),
            role,
            permissions: permissions.clone(),
            created_at: now,
        })
    }

    pub fn delete_user(&self, username: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM users WHERE username=?1", params![username])?;
        Ok(())
    }

    pub fn update_user_password(&self, username: &str, new_password_hash: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE users SET password_hash=?1 WHERE username=?2",
            params![new_password_hash, username],
        )?;
        Ok(updated > 0)
    }

    pub fn authenticate_user(&self, username: &str, password_hash: &str) -> Result<Option<User>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT id, org_id, username, email, password_hash, role, permissions, created_at FROM users WHERE username=?1 AND password_hash=?2")?;
        let mut rows = stmt.query(params![username, password_hash])?;

        rows.next()?.map(Self::read_user).transpose()
    }

    /// Persistent session duration (365 days), refreshed smoothly on active use.
    const SESSION_TTL_SECS: i64 = 365 * 24 * 60 * 60;
    const SESSION_REFRESH_THRESHOLD_SECS: i64 = 350 * 24 * 60 * 60;

    pub fn start_session(&self, id: &str) -> Result<String> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM sessions WHERE expires <= unixepoch()", [])?;
        let token = Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO sessions VALUES (?1, ?2, unixepoch()+?3)",
            params![token, id, Self::SESSION_TTL_SECS],
        )?;
        Ok(token)
    }

    pub fn end_session(&self, token: &str) -> Result<()> {
        self.conn
            .lock()
            .unwrap()
            .execute("DELETE FROM sessions WHERE token=?1", [token])?;
        Ok(())
    }

    pub fn session_user(&self, token: &str) -> Result<Option<User>> {
        let conn = self.conn.lock().unwrap();
        let user = conn
            .query_row(
                "SELECT u.id, u.org_id, u.username, u.email, u.password_hash, u.role, u.permissions, u.created_at
                 FROM users u JOIN sessions s ON u.id=s.user_id WHERE s.token=?1 AND s.expires>unixepoch()",
                [token], Self::read_user,
            )
            .optional()?;
        if user.is_some() {
            let _ = conn.execute(
                "UPDATE sessions SET expires = unixepoch()+?2 WHERE token=?1 AND expires < unixepoch()+?3",
                params![token, Self::SESSION_TTL_SECS, Self::SESSION_REFRESH_THRESHOLD_SECS],
            );
        }
        Ok(user)
    }

    fn read_user(row: &rusqlite::Row<'_>) -> Result<User> {
        {
            let role_str: String = row.get(5)?;
            let perms_str: String = row.get(6)?;
            let permissions: UserPermissions =
                serde_json::from_str(&perms_str).map_err(|_| rusqlite::Error::InvalidQuery)?;

            Ok(User {
                id: row.get(0)?,
                org_id: row.get(1)?,
                username: row.get(2)?,
                email: row.get(3)?,
                password_hash: row.get(4)?,
                role: UserRole::from_str(&role_str),
                permissions,
                created_at: row.get(7)?,
            })
        }
    }

    // Site Settings Persistence
    pub fn get_site_settings(&self) -> Result<SiteSettings> {
        let conn = self.conn.lock().unwrap();
        let mut settings = SiteSettings::default();

        if let Ok(graph_style) = conn.query_row(
            "SELECT value FROM site_settings WHERE key='graph_style'",
            [],
            |r| r.get::<_, String>(0),
        ) {
            settings.graph_style = graph_style;
        }
        if let Ok(density) = conn.query_row(
            "SELECT value FROM site_settings WHERE key='density'",
            [],
            |r| r.get::<_, String>(0),
        ) {
            settings.density = density;
        }
        if let Ok(refresh_rate) = conn.query_row(
            "SELECT value FROM site_settings WHERE key='refresh_rate'",
            [],
            |r| r.get::<_, String>(0),
        ) {
            if let Ok(rate) = refresh_rate.parse::<u32>() {
                settings.refresh_rate = rate;
            }
        }
        if let Ok(time_format) = conn.query_row(
            "SELECT value FROM site_settings WHERE key='time_format'",
            [],
            |r| r.get::<_, String>(0),
        ) {
            settings.time_format = time_format;
        }
        if let Ok(site_name) = conn.query_row(
            "SELECT value FROM site_settings WHERE key='site_name'",
            [],
            |r| r.get::<_, String>(0),
        ) {
            settings.site_name = site_name;
        }

        settings.alert_emails_enabled = conn
            .query_row(
                "SELECT value FROM site_settings WHERE key='alert_emails_enabled'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .as_deref()
            .unwrap_or("true")
            == "true";
        settings.webhook_url = conn
            .query_row("SELECT value FROM site_settings WHERE key='webhook_url'", [], |r| r.get::<_, String>(0))
            .optional()?
            .filter(|v| !v.trim().is_empty());
        if let Ok(esc) = conn.query_row("SELECT value FROM site_settings WHERE key='escalation_minutes'", [], |r| r.get::<_, String>(0)) {
            if let Ok(m) = esc.parse::<u32>() {
                settings.escalation_minutes = m;
            }
        }
        Ok(settings)
    }

    pub fn save_site_settings<const N: usize>(
        &self,
        updates: [(&str, Option<String>); N],
    ) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        for (key, value) in updates {
            if let Some(value) = value {
                tx.execute("INSERT INTO site_settings (key,value) VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![key,value])?;
            }
        }
        tx.commit()
    }

    pub fn alerts_suppressed(&self, at: &str) -> Result<bool> {
        self.conn.lock().unwrap().query_row(
            "SELECT EXISTS(SELECT 1 FROM maintenance_windows WHERE suppress_alerts=1 AND julianday(start_time)<=julianday(?1) AND julianday(end_time)>julianday(?1))",
            [at], |row| row.get(0))
    }

    pub fn get_status_pages(&self) -> Result<Vec<StatusPage>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT id, workspace_id, slug, title, description, is_public, custom_domain, created_at, device_ids FROM status_pages")?;
        let rows = stmt.query_map([], |row| {
            let is_pub_num: i32 = row.get(5)?;
            Ok(StatusPage {
                id: row.get(0)?,
                workspace_id: row.get(1)?,
                slug: row.get(2)?,
                title: row.get(3)?,
                description: row.get(4)?,
                is_public: is_pub_num == 1,
                device_ids: serde_json::from_str(&row.get::<_, String>(8)?).unwrap_or_default(),
                custom_domain: row.get(6)?,
                created_at: row.get(7)?,
            })
        })?;

        let mut pages = Vec::new();
        for page in rows {
            pages.push(page?);
        }
        Ok(pages)
    }

    pub fn save_status_page(
        &self,
        id: Option<&str>,
        input: &crate::StatusPageInput,
    ) -> Result<StatusPage> {
        let conn = self.conn.lock().unwrap();
        let device_ids =
            serde_json::to_string(&input.device_ids).expect("string array is serializable");
        let id = match id {
            Some(id) => {
                if conn.execute(
                    "UPDATE status_pages SET slug=?2, title=?3, description=?4, is_public=?5, device_ids=?6 WHERE id=?1",
                    params![id, input.slug, input.title, input.description, input.is_public, device_ids],
                )? == 0 {
                    return Err(rusqlite::Error::QueryReturnedNoRows);
                }
                id.to_owned()
            }
            None => {
                let id = Uuid::new_v4().to_string();
                conn.execute(
                    "INSERT INTO status_pages (id, workspace_id, slug, title, description, is_public, created_at, device_ids)
                     VALUES (?1, (SELECT id FROM workspaces LIMIT 1), ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![id, input.slug, input.title, input.description, input.is_public, Utc::now().to_rfc3339(), device_ids],
                )?;
                id
            }
        };
        conn.query_row(
            "SELECT workspace_id, custom_domain, created_at FROM status_pages WHERE id=?1",
            [&id],
            |row| {
                Ok(StatusPage {
                    id: id.clone(),
                    workspace_id: row.get(0)?,
                    slug: input.slug.clone(),
                    title: input.title.clone(),
                    description: input.description.clone(),
                    is_public: input.is_public,
                    device_ids: input.device_ids.clone(),
                    custom_domain: row.get(1)?,
                    created_at: row.get(2)?,
                })
            },
        )
    }

    pub fn get_maintenance_windows(&self) -> Result<Vec<MaintenanceWindow>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT id, workspace_id, title, start_time, end_time, suppress_alerts FROM maintenance_windows")?;
        let rows = stmt.query_map([], |row| {
            let supp_num: i32 = row.get(5)?;
            Ok(MaintenanceWindow {
                id: row.get(0)?,
                workspace_id: row.get(1)?,
                title: row.get(2)?,
                start_time: row.get(3)?,
                end_time: row.get(4)?,
                suppress_alerts: supp_num == 1,
            })
        })?;

        let mut windows = Vec::new();
        for w in rows {
            windows.push(w?);
        }
        Ok(windows)
    }

    pub fn add_maintenance_window(
        &self,
        title: &str,
        start_time: &str,
        end_time: &str,
    ) -> Result<MaintenanceWindow> {
        let conn = self.conn.lock().unwrap();
        let ws_id: String =
            conn.query_row("SELECT id FROM workspaces LIMIT 1", [], |r| r.get(0))?;
        let id = Uuid::new_v4().to_string();

        conn.execute(
            "INSERT INTO maintenance_windows (id, workspace_id, title, start_time, end_time, suppress_alerts) VALUES (?1, ?2, ?3, ?4, ?5, 1)",
            params![id, ws_id, title, start_time, end_time],
        )?;

        Ok(MaintenanceWindow {
            id,
            workspace_id: ws_id,
            title: title.to_string(),
            start_time: start_time.to_string(),
            end_time: end_time.to_string(),
            suppress_alerts: true,
        })
    }

    pub fn log_audit(&self, user_email: &str, action: &str, details: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let org_id: String = conn
            .query_row("SELECT id FROM organizations LIMIT 1", [], |r| r.get(0))
            .unwrap_or_default();
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();

        conn.execute(
            "INSERT INTO audit_logs (id, org_id, user_email, action, details, timestamp) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, org_id, user_email, action, details, now],
        )?;
        Ok(())
    }

    pub fn get_audit_logs(&self) -> Result<Vec<AuditLog>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT id, org_id, user_email, action, details, timestamp FROM audit_logs ORDER BY timestamp DESC LIMIT 100")?;
        let rows = stmt.query_map([], |row| {
            Ok(AuditLog {
                id: row.get(0)?,
                org_id: row.get(1)?,
                user_email: row.get(2)?,
                action: row.get(3)?,
                details: row.get(4)?,
                timestamp: row.get(5)?,
            })
        })?;

        let mut logs = Vec::new();
        for l in rows {
            logs.push(l?);
        }
        Ok(logs)
    }

    pub fn add_sensor_log(
        &self,
        device_id: Option<&str>,
        device_name: &str,
        device_ip: &str,
        ping: &str,
        http: &str,
        bw: &str,
        timestamp: &str,
        health: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let id = Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO sensor_logs (id, device_name, device_ip, ping_status, http_status, bandwidth, timestamp, device_id, health_status) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![id, device_name, device_ip, ping, http, bw, timestamp, device_id, health],
        )?;
        Ok(())
    }

    pub fn get_sensor_logs(&self, limit: usize) -> Result<Vec<serde_json::Value>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT device_name, device_ip, ping_status, http_status, bandwidth, timestamp, health_status FROM sensor_logs ORDER BY rowid DESC LIMIT ?1")?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let name: String = row.get(0)?;
            let ip: String = row.get(1)?;
            let ping: String = row.get(2)?;
            let http: String = row.get(3)?;
            let bw: String = row.get(4)?;
            let ts: String = row.get(5)?;

            let device = format!("{} ({})", name, ip);
            let health: Option<String> = row.get(6)?;
            let down = health.as_deref().map_or_else(
                || {
                    ["fail", "down", "unreachable"]
                        .iter()
                        .any(|v| ping.eq_ignore_ascii_case(v) || http.eq_ignore_ascii_case(v))
                },
                |v| v == "Down",
            );
            let ts_parts: Vec<&str> = ts.split(' ').collect();
            let date = ts_parts.get(0).unwrap_or(&"").to_string();
            let time = ts_parts.get(1).unwrap_or(&"").to_string();

            Ok(serde_json::json!({
                "timestamp": ts,
                "date": date,
                "time": time,
                "device": device,
                "ping": ping,
                "http": http,
                "bandwidth": bw,
                "health": health,
                "down": down
            }))
        })?;

        let mut logs = Vec::new();
        for r in rows {
            logs.push(r?);
        }
        Ok(logs)
    }

    pub fn clear_sensor_logs(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM sensor_logs", [])?;
        Ok(())
    }

    pub fn visit_sensor_logs_by_date_range(
        &self,
        start_date: Option<&str>,
        end_date: Option<&str>,
        mut visit: impl FnMut(serde_json::Value),
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT device_name, device_ip, ping_status, http_status, bandwidth, timestamp, device_id, health_status
             FROM sensor_logs
             WHERE (?1 IS NULL OR substr(timestamp, 1, 10) >= ?1)
               AND (?2 IS NULL OR substr(timestamp, 1, 10) <= ?2)
             ORDER BY rowid DESC",
        )?;

        let rows = stmt.query_map(params![start_date, end_date], |row| {
            let name: String = row.get(0)?;
            let ip: String = row.get(1)?;
            let ping: String = row.get(2)?;
            let http: String = row.get(3)?;
            let bw: String = row.get(4)?;
            let ts: String = row.get(5)?;

            let health: Option<String> = row.get(7)?;
            let down = health.as_deref().map_or_else(
                || {
                    ping.eq_ignore_ascii_case("fail")
                        || ping.eq_ignore_ascii_case("down")
                        || ping.eq_ignore_ascii_case("unreachable")
                        || http.eq_ignore_ascii_case("fail")
                        || http.eq_ignore_ascii_case("down")
                },
                |v| v == "Down",
            );

            let ts_parts: Vec<&str> = ts.split(' ').collect();
            let date = ts_parts.first().copied().unwrap_or("").to_string();
            let time = ts_parts.get(1).copied().unwrap_or("").to_string();

            Ok(serde_json::json!({
                "device_id": row.get::<_, Option<String>>(6)?,
                "device_name": name,
                "device_ip": ip,
                "device": format!("{} ({})", name, ip),
                "ping": ping,
                "http": http,
                "bandwidth": bw,
                "timestamp": ts,
                "date": date,
                "time": time,
                "health": health,
                "down": down
            }))
        })?;

        for r in rows {
            visit(r?);
        }
        Ok(())
    }

    pub fn add_notification(
        &self,
        device_name: &str,
        device_ip: &str,
        title: &str,
        message: &str,
        severity: &str,
        created_at: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let id = Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO notifications (id, device_name, device_ip, title, message, severity, is_read, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)",
            params![id, device_name, device_ip, title, message, severity, created_at],
        )?;
        Ok(())
    }

    pub fn get_notifications(&self, limit: usize) -> Result<Vec<serde_json::Value>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, device_name, device_ip, title, message, severity, is_read, created_at
             FROM notifications
             ORDER BY rowid DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(serde_json::json!({
                "id": row.get::<_, String>(0)?,
                "device_name": row.get::<_, String>(1)?,
                "device_ip": row.get::<_, String>(2)?,
                "title": row.get::<_, String>(3)?,
                "message": row.get::<_, String>(4)?,
                "severity": row.get::<_, String>(5)?,
                "is_read": row.get::<_, i32>(6)? == 1,
                "created_at": row.get::<_, String>(7)?
            }))
        })?;

        let mut items = Vec::new();
        for r in rows {
            items.push(r?);
        }
        Ok(items)
    }

    pub fn delete_notification(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM notifications WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn clear_notifications(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM notifications", [])?;
        Ok(())
    }

    pub fn ensure_default_templates(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let cnt: i64 = conn.query_row("SELECT COUNT(*) FROM device_templates", [], |r| r.get(0))?;
        if cnt == 0 {
            let now = Utc::now().to_rfc3339();
            let defaults = [
                ("Web & TLS Server", "Services", r#"["Ping","Http","Https","HttpLatency","SslCert"]"#, r#"["http_content","ssl_tls_certificate","rest_json_data"]"#, Some(443i64), "[80,443]"),
                ("Database Node", "Database", r#"["Ping","Database","DiskSpace"]"#, r#"["postgresql","mysql_v2"]"#, Some(5432i64), "[5432,3306]"),
                ("Linux / macOS Host", "Infrastructure", r#"["Ping","Ssh","CpuLoad","DiskSpace"]"#, r#"["ssh_load_average_v2","ssh_disk_free_v2"]"#, Some(22i64), "[22]"),
                ("SNMP Core Switch", "Network", r#"["Ping","Snmp","Bandwidth","Jitter"]"#, r#"["ping_jitter_v2","snmp_traffic_v2"]"#, Some(161i64), "[161]"),
            ];
            for (name, cat, s, p, port, mp) in defaults {
                let id = Uuid::new_v4().to_string();
                let _ = conn.execute(
                    "INSERT OR IGNORE INTO device_templates (id, name, category, sensors, prtg_sensors, port, http_path, match_ports, created_at) VALUES (?1,?2,?3,?4,?5,?6,NULL,?7,?8)",
                    params![id, name, cat, s, p, port, mp, now],
                );
            }
        }
        Ok(())
    }

    pub fn get_device_templates(&self) -> Result<Vec<DeviceTemplate>> {
        let _ = self.ensure_default_templates();
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT id, name, category, sensors, prtg_sensors, port, http_path, match_ports, created_at FROM device_templates ORDER BY name ASC")?;
        let rows = stmt.query_map([], |row| {
            let s_raw: String = row.get(3)?;
            let p_raw: String = row.get(4)?;
            let m_raw: String = row.get(7)?;
            Ok(DeviceTemplate {
                id: row.get(0)?,
                name: row.get(1)?,
                category: row.get(2)?,
                sensors: serde_json::from_str(&s_raw).unwrap_or_default(),
                prtg_sensors: serde_json::from_str(&p_raw).unwrap_or_default(),
                port: row.get(5)?,
                http_path: row.get(6)?,
                match_ports: serde_json::from_str(&m_raw).unwrap_or_default(),
                created_at: row.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn save_device_template(&self, tpl: &DeviceTemplate) -> Result<DeviceTemplate> {
        let conn = self.conn.lock().unwrap();
        let id = if tpl.id.is_empty() { Uuid::new_v4().to_string() } else { tpl.id.clone() };
        let now = Utc::now().to_rfc3339();
        let s_json = serde_json::to_string(&tpl.sensors).unwrap_or_else(|_| "[]".into());
        let p_json = serde_json::to_string(&tpl.prtg_sensors).unwrap_or_else(|_| "[]".into());
        let m_json = serde_json::to_string(&tpl.match_ports).unwrap_or_else(|_| "[]".into());
        conn.execute(
            "INSERT INTO device_templates (id, name, category, sensors, prtg_sensors, port, http_path, match_ports, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
             ON CONFLICT(name) DO UPDATE SET category=excluded.category, sensors=excluded.sensors, prtg_sensors=excluded.prtg_sensors, port=excluded.port, http_path=excluded.http_path, match_ports=excluded.match_ports",
            params![id, tpl.name, tpl.category, s_json, p_json, tpl.port, tpl.http_path, m_json, now],
        )?;
        Ok(DeviceTemplate { id, created_at: now, ..tpl.clone() })
    }

    pub fn delete_device_template(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM device_templates WHERE id=?1", params![id])?;
        Ok(())
    }

    pub fn get_tickets(&self) -> Result<Vec<IncidentTicket>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT id, device_name, device_ip, title, description, severity, status, assignee, notes, created_at, updated_at FROM tickets ORDER BY updated_at DESC LIMIT 200")?;
        let rows = stmt.query_map([], |row| {
            Ok(IncidentTicket {
                id: row.get(0)?,
                device_name: row.get(1)?,
                device_ip: row.get(2)?,
                title: row.get(3)?,
                description: row.get(4)?,
                severity: row.get(5)?,
                status: row.get(6)?,
                assignee: row.get(7)?,
                notes: row.get(8)?,
                created_at: row.get(9)?,
                updated_at: row.get(10)?,
            })
        })?;
        let mut items = Vec::new();
        for r in rows {
            items.push(r?);
        }
        Ok(items)
    }

    pub fn open_incident_ticket(&self, device_name: &str, device_ip: &str, title: &str, description: &str, severity: &str) -> Result<IncidentTicket> {
        let conn = self.conn.lock().unwrap();
        // Avoid duplicating an already open ticket for the same device
        if let Some(existing) = conn.query_row(
            "SELECT id, device_name, device_ip, title, description, severity, status, assignee, notes, created_at, updated_at FROM tickets WHERE device_name=?1 AND status!='resolved' LIMIT 1",
            params![device_name],
            |row| Ok(IncidentTicket {
                id: row.get(0)?,
                device_name: row.get(1)?,
                device_ip: row.get(2)?,
                title: row.get(3)?,
                description: row.get(4)?,
                severity: row.get(5)?,
                status: row.get(6)?,
                assignee: row.get(7)?,
                notes: row.get(8)?,
                created_at: row.get(9)?,
                updated_at: row.get(10)?,
            }),
        ).optional()? {
            return Ok(existing);
        }
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO tickets (id, device_name, device_ip, title, description, severity, status, assignee, notes, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6,'open',NULL,'',?7,?7)",
            params![id, device_name, device_ip, title, description, severity, now],
        )?;
        Ok(IncidentTicket {
            id,
            device_name: device_name.to_string(),
            device_ip: device_ip.to_string(),
            title: title.to_string(),
            description: description.to_string(),
            severity: severity.to_string(),
            status: "open".to_string(),
            assignee: None,
            notes: String::new(),
            created_at: now.clone(),
            updated_at: now,
        })
    }

    pub fn update_ticket(&self, id: &str, status: Option<&str>, assignee: Option<&str>, notes: Option<&str>) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE tickets SET status=COALESCE(?1, status), assignee=COALESCE(?2, assignee), notes=COALESCE(?3, notes), updated_at=?4 WHERE id=?5",
            params![status, assignee, notes, now, id],
        )?;
        Ok(())
    }

    pub fn upsert_remote_probe(&self, id: &str, name: &str, location: &str, status: &str, latency_ms: u64, queue_depth: u64) -> Result<RemoteProbe> {
        let conn = self.conn.lock().unwrap();
        let probe_id = if id.is_empty() { Uuid::new_v4().to_string() } else { id.to_string() };
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO remote_probes (id, name, location, status, latency_ms, queue_depth, last_seen_utc)
             VALUES (?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, location=excluded.location, status=excluded.status, latency_ms=excluded.latency_ms, queue_depth=excluded.queue_depth, last_seen_utc=excluded.last_seen_utc",
            params![probe_id, name, location, status, latency_ms as i64, queue_depth as i64, now],
        )?;
        let existing = conn.query_row(
            "SELECT version, capabilities, assigned_groups, config_version, token_hash FROM remote_probes WHERE id=?1",
            [&probe_id],
            |row| {
                let ver: String = row.get(0)?;
                let caps: String = row.get(1)?;
                let groups: String = row.get(2)?;
                let cv: i64 = row.get(3)?;
                let th: Option<String> = row.get(4)?;
                Ok((ver, caps, groups, cv.max(1) as u64, th))
            },
        ).unwrap_or_else(|_| ("1.0.0".into(), "[]".into(), "[]".into(), 1, None));
        Ok(RemoteProbe {
            id: probe_id,
            name: name.to_string(),
            location: location.to_string(),
            status: status.to_string(),
            latency_ms,
            queue_depth,
            last_seen_utc: now,
            version: existing.0,
            capabilities: serde_json::from_str(&existing.1).unwrap_or_default(),
            assigned_groups: serde_json::from_str(&existing.2).unwrap_or_default(),
            config_version: existing.3,
            token_configured: existing.4.is_some(),
            token_hash: existing.4,
        })
    }

    pub fn upsert_remote_probe_full(
        &self,
        id: &str,
        name: &str,
        location: &str,
        status: &str,
        latency_ms: u64,
        queue_depth: u64,
        version: Option<&str>,
        capabilities: &[String],
        assigned_groups: &[String],
        token_hash: Option<&str>,
    ) -> Result<RemoteProbe> {
        let conn = self.conn.lock().unwrap();
        let probe_id = if id.is_empty() { Uuid::new_v4().to_string() } else { id.to_string() };
        let now = Utc::now().to_rfc3339();
        let ver = version.unwrap_or("2.0.0");
        let caps_json = serde_json::to_string(capabilities).unwrap_or_else(|_| "[]".into());
        let groups_json = serde_json::to_string(assigned_groups).unwrap_or_else(|_| "[]".into());
        conn.execute(
            "INSERT INTO remote_probes (id, name, location, status, latency_ms, queue_depth, last_seen_utc, version, capabilities, assigned_groups, config_version, token_hash)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,1,?11)
             ON CONFLICT(id) DO UPDATE SET
               name=excluded.name,
               location=excluded.location,
               status=excluded.status,
               latency_ms=excluded.latency_ms,
               queue_depth=excluded.queue_depth,
               last_seen_utc=excluded.last_seen_utc,
               version=excluded.version,
               capabilities=CASE WHEN excluded.capabilities != '[]' THEN excluded.capabilities ELSE remote_probes.capabilities END,
               assigned_groups=CASE WHEN excluded.assigned_groups != '[]' THEN excluded.assigned_groups ELSE remote_probes.assigned_groups END,
               config_version=remote_probes.config_version + 1,
               token_hash=COALESCE(excluded.token_hash, remote_probes.token_hash)",
            params![probe_id, name, location, status, latency_ms as i64, queue_depth as i64, now, ver, caps_json, groups_json, token_hash],
        )?;
        let cv: u64 = conn.query_row("SELECT config_version FROM remote_probes WHERE id=?1", [&probe_id], |r| r.get::<_, i64>(0)).unwrap_or(1).max(1) as u64;
        let has_tok: bool = conn.query_row("SELECT token_hash IS NOT NULL FROM remote_probes WHERE id=?1", [&probe_id], |r| r.get(0)).unwrap_or(false);
        Ok(RemoteProbe {
            id: probe_id,
            name: name.to_string(),
            location: location.to_string(),
            status: status.to_string(),
            latency_ms,
            queue_depth,
            last_seen_utc: now,
            version: ver.to_string(),
            capabilities: capabilities.to_vec(),
            assigned_groups: assigned_groups.to_vec(),
            config_version: cv,
            token_hash: None,
            token_configured: has_tok,
        })
    }

    pub fn get_remote_probes(&self) -> Result<Vec<RemoteProbe>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT id, name, location, status, latency_ms, queue_depth, last_seen_utc, COALESCE(version, '1.0.0'), COALESCE(capabilities, '[]'), COALESCE(assigned_groups, '[]'), COALESCE(config_version, 1), token_hash FROM remote_probes ORDER BY name ASC")?;
        let rows = stmt.query_map([], |row| {
            let caps_raw: String = row.get(8)?;
            let grp_raw: String = row.get(9)?;
            let th: Option<String> = row.get(11)?;
            Ok(RemoteProbe {
                id: row.get(0)?,
                name: row.get(1)?,
                location: row.get(2)?,
                status: row.get(3)?,
                latency_ms: row.get::<_, i64>(4)?.max(0) as u64,
                queue_depth: row.get::<_, i64>(5)?.max(0) as u64,
                last_seen_utc: row.get(6)?,
                version: row.get(7)?,
                capabilities: serde_json::from_str(&caps_raw).unwrap_or_default(),
                assigned_groups: serde_json::from_str(&grp_raw).unwrap_or_default(),
                config_version: row.get::<_, i64>(10)?.max(1) as u64,
                token_configured: th.as_deref().is_some_and(|s| !s.is_empty()),
                token_hash: th,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn verify_remote_probe_token(&self, probe_id: &str, presented_hash: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let stored: Option<Option<String>> = conn
            .query_row(
                "SELECT token_hash FROM remote_probes WHERE id=?1",
                [probe_id],
                |r| r.get(0),
            )
            .optional()?;
        match stored.flatten() {
            Some(expected) if expected.len() == presented_hash.len() => {
                let mut diff = 0u8;
                for (a, b) in expected.bytes().zip(presented_hash.bytes()) {
                    diff |= a ^ b;
                }
                Ok(diff == 0)
            }
            _ => Ok(false),
        }
    }

    pub fn touch_remote_probe(&self, id: &str, latency_ms: u64, queue_depth: u64, version: Option<&str>) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE remote_probes SET status='online', latency_ms=?1, queue_depth=?2, last_seen_utc=?3, version=COALESCE(?4, version) WHERE id=?5",
            params![latency_ms as i64, queue_depth as i64, now, version, id],
        )?;
        Ok(())
    }

    pub fn delete_remote_probe(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("UPDATE devices SET probe_id=NULL WHERE probe_id=?1", params![id])?;
        conn.execute("DELETE FROM remote_probes WHERE id=?1", params![id])?;
        Ok(())
    }

    pub fn mark_stale_probes_offline(&self, cutoff_iso: &str) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE remote_probes SET status='offline' WHERE status != 'offline' AND last_seen_utc < ?1",
            params![cutoff_iso],
        )?;
        Ok(updated)
    }

    pub fn add_channel_sample(&self, device_name: &str, channel_name: &str, value: f64, unit: &str, status: &str, timestamp: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let id = Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO channel_samples (id, device_name, channel_name, value, unit, status, timestamp) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![id, device_name, channel_name, value, unit, status, timestamp],
        )?;
        // Prune very old rows above 20000 to keep SQLite compact
        let _ = conn.execute(
            "DELETE FROM channel_samples WHERE rowid NOT IN (SELECT rowid FROM channel_samples ORDER BY rowid DESC LIMIT 20000)",
            [],
        );
        Ok(())
    }

    pub fn get_channel_baselines(&self) -> Result<Vec<serde_json::Value>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT device_name, channel_name, value, unit, status, timestamp FROM channel_samples ORDER BY rowid DESC LIMIT 3000"
        )?;
        let mut series: std::collections::BTreeMap<(String, String), Vec<(f64, String, String, String)>> = std::collections::BTreeMap::new();
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, f64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?;
        for r in rows {
            let (dev, ch, val, unit, st, ts) = r?;
            series.entry((dev, ch)).or_default().push((val, unit, st, ts));
        }

        let mut baselines = Vec::new();
        for ((dev, ch), vals) in series {
            if vals.is_empty() { continue; }
            let n = vals.len() as f64;
            let mean = vals.iter().map(|v| v.0).sum::<f64>() / n;
            let var = vals.iter().map(|v| (v.0 - mean).powi(2)).sum::<f64>() / n;
            let stddev = var.sqrt();
            let min = vals.iter().map(|v| v.0).fold(f64::INFINITY, f64::min);
            let max = vals.iter().map(|v| v.0).fold(f64::NEG_INFINITY, f64::max);
            let (latest, unit, latest_status, latest_ts) = &vals[0];
            let z = if stddev > 0.0001 { (latest - mean) / stddev } else { 0.0 };
            let anomaly = vals.len() >= 5 && z.abs() > 2.0;
            baselines.push(serde_json::json!({
                "device_name": dev,
                "channel_name": ch,
                "samples": vals.len(),
                "latest": (latest * 100.0).round() / 100.0,
                "mean": (mean * 100.0).round() / 100.0,
                "stddev": (stddev * 100.0).round() / 100.0,
                "min": (min * 100.0).round() / 100.0,
                "max": (max * 100.0).round() / 100.0,
                "unit": unit,
                "status": latest_status,
                "z_score": (z * 100.0).round() / 100.0,
                "anomaly": anomaly,
                "last_seen": latest_ts,
            }));
        }
        Ok(baselines)
    }

    pub fn get_device_groups(&self) -> Result<Vec<DeviceGroup>> {
        let conn = self.conn.lock().unwrap();
        let cnt: i64 = conn.query_row("SELECT COUNT(*) FROM device_groups", [], |r| r.get(0))?;
        if cnt == 0 {
            let now = Utc::now().to_rfc3339();
            let mut cat_stmt = conn.prepare("SELECT DISTINCT category FROM devices WHERE category IS NOT NULL AND category != ''")?;
            let cats: Vec<String> = cat_stmt.query_map([], |r| r.get(0))?.filter_map(|x| x.ok()).collect();
            let seed_cats: Vec<String> = if cats.is_empty() { vec!["Network".to_string()] } else { cats };
            for cat in seed_cats {
                let id = Uuid::new_v4().to_string();
                let _ = conn.execute(
                    "INSERT OR IGNORE INTO device_groups (id, name, description, parent_group, created_at) VALUES (?1,?2,'Device Group',NULL,?3)",
                    params![id, cat, now],
                );
            }
        }
        let mut stmt = conn.prepare("SELECT id, name, description, parent_group, created_at FROM device_groups ORDER BY name ASC")?;
        let rows = stmt.query_map([], |row| {
            Ok(DeviceGroup {
                id: row.get(0)?,
                name: row.get(1)?,
                description: row.get(2)?,
                parent_group: row.get(3)?,
                created_at: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn save_device_group(&self, name: &str, description: &str, parent_group: Option<&str>) -> Result<DeviceGroup> {
        let conn = self.conn.lock().unwrap();
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO device_groups (id, name, description, parent_group, created_at)
             VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(name) DO UPDATE SET description=excluded.description, parent_group=excluded.parent_group",
            params![id, name, description, parent_group, now],
        )?;
        Ok(DeviceGroup {
            id,
            name: name.to_string(),
            description: description.to_string(),
            parent_group: parent_group.map(|s| s.to_string()),
            created_at: now,
        })
    }

    pub fn delete_device_group(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM device_groups WHERE id=?1", params![id])?;
        Ok(())
    }

    pub fn get_channel_samples_for_device(
        &self,
        device_name: &str,
        channel_name: Option<&str>,
        limit: usize,
    ) -> Result<Vec<serde_json::Value>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT channel_name, value, unit, status, timestamp
             FROM channel_samples
             WHERE device_name=?1 AND (?2 IS NULL OR channel_name=?2)
             ORDER BY rowid DESC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![device_name, channel_name, limit as i64], |r| {
            Ok(serde_json::json!({
                "channel_name": r.get::<_, String>(0)?,
                "value": r.get::<_, f64>(1)?,
                "unit": r.get::<_, String>(2)?,
                "status": r.get::<_, String>(3)?,
                "timestamp": r.get::<_, String>(4)?,
            }))
        })?;
        let mut out: Vec<serde_json::Value> = rows.filter_map(|x| x.ok()).collect();
        out.reverse();
        Ok(out)
    }

    pub fn record_traffic_volume(
        &self,
        device_id: &str,
        device_name: &str,
        sensor_key: &str,
        rate_mbps: f64,
        bytes_delta: i64,
        timestamp_utc: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let id = Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO traffic_ledger (id, device_id, device_name, sensor_key, rate_mbps, bytes_delta, timestamp_utc)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![id, device_id, device_name, sensor_key, rate_mbps, bytes_delta, timestamp_utc],
        )?;
        let _ = conn.execute(
            "DELETE FROM traffic_ledger WHERE rowid NOT IN (SELECT rowid FROM traffic_ledger ORDER BY rowid DESC LIMIT 30000)",
            [],
        );
        Ok(())
    }

    pub fn sum_traffic_volume_mb(&self, device_id: &str, since_iso: &str) -> Result<(f64, f64, usize)> {
        let conn = self.conn.lock().unwrap();
        let (total_bytes, avg_mbps, samples): (f64, f64, i64) = conn.query_row(
            "SELECT COALESCE(SUM(bytes_delta), 0), COALESCE(AVG(rate_mbps), 0.0), COUNT(*)
             FROM traffic_ledger
             WHERE device_id=?1 AND timestamp_utc >= ?2",
            params![device_id, since_iso],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        Ok((total_bytes / 1_048_576.0, avg_mbps, samples.max(0) as usize))
    }

    pub fn get_traffic_volume_summary(&self, since_iso: &str) -> Result<Vec<serde_json::Value>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT device_id, device_name, COALESCE(SUM(bytes_delta), 0), COALESCE(AVG(rate_mbps), 0.0), COALESCE(MAX(rate_mbps), 0.0), COUNT(*)
             FROM traffic_ledger
             WHERE timestamp_utc >= ?1
             GROUP BY device_id, device_name
             ORDER BY SUM(bytes_delta) DESC",
        )?;
        let rows = stmt.query_map([since_iso], |r| {
            let bytes: i64 = r.get(2)?;
            Ok(serde_json::json!({
                "device_id": r.get::<_, String>(0)?,
                "device_name": r.get::<_, String>(1)?,
                "total_bytes": bytes,
                "total_mb": (bytes as f64 / 1_048_576.0 * 100.0).round() / 100.0,
                "avg_mbps": (r.get::<_, f64>(3)? * 100.0).round() / 100.0,
                "peak_mbps": (r.get::<_, f64>(4)? * 100.0).round() / 100.0,
                "samples": r.get::<_, i64>(5)?,
            }))
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn get_alert_rules(&self) -> Result<Vec<AlertRule>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, name, enabled, device_id, device_category, sensor_key, metric, operator, threshold_value, threshold_text, window_minutes, sustained_seconds, consecutive_breaches, cooldown_minutes, severity, notify_email, notify_webhook, create_ticket, created_at, updated_at
             FROM alert_rules ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AlertRule {
                id: row.get(0)?,
                name: row.get(1)?,
                enabled: row.get::<_, i64>(2)? != 0,
                device_id: row.get(3)?,
                device_category: row.get(4)?,
                sensor_key: row.get(5)?,
                metric: row.get(6)?,
                operator: row.get(7)?,
                threshold_value: row.get(8)?,
                threshold_text: row.get(9)?,
                window_minutes: row.get::<_, i64>(10)?.max(1) as u32,
                sustained_seconds: row.get::<_, i64>(11)?.max(0) as u32,
                consecutive_breaches: row.get::<_, i64>(12)?.max(1) as u32,
                cooldown_minutes: row.get::<_, i64>(13)?.max(0) as u32,
                severity: row.get(14)?,
                notify_email: row.get::<_, i64>(15)? != 0,
                notify_webhook: row.get::<_, i64>(16)? != 0,
                create_ticket: row.get::<_, i64>(17)? != 0,
                created_at: row.get(18)?,
                updated_at: row.get(19)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn save_alert_rule(&self, rule: &AlertRule) -> Result<AlertRule> {
        let conn = self.conn.lock().unwrap();
        let id = if rule.id.is_empty() {
            Uuid::new_v4().to_string()
        } else {
            rule.id.clone()
        };
        let now = Utc::now().to_rfc3339();
        let created_at = if rule.created_at.is_empty() {
            now.clone()
        } else {
            rule.created_at.clone()
        };
        conn.execute(
            "INSERT INTO alert_rules (id, name, enabled, device_id, device_category, sensor_key, metric, operator, threshold_value, threshold_text, window_minutes, sustained_seconds, consecutive_breaches, cooldown_minutes, severity, notify_email, notify_webhook, create_ticket, created_at, updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)
             ON CONFLICT(id) DO UPDATE SET
               name=excluded.name, enabled=excluded.enabled, device_id=excluded.device_id, device_category=excluded.device_category,
               sensor_key=excluded.sensor_key, metric=excluded.metric, operator=excluded.operator, threshold_value=excluded.threshold_value,
               threshold_text=excluded.threshold_text, window_minutes=excluded.window_minutes, sustained_seconds=excluded.sustained_seconds,
               consecutive_breaches=excluded.consecutive_breaches, cooldown_minutes=excluded.cooldown_minutes, severity=excluded.severity,
               notify_email=excluded.notify_email, notify_webhook=excluded.notify_webhook, create_ticket=excluded.create_ticket, updated_at=excluded.updated_at",
            params![
                id,
                rule.name,
                rule.enabled as i64,
                rule.device_id,
                rule.device_category,
                rule.sensor_key,
                rule.metric,
                rule.operator,
                rule.threshold_value,
                rule.threshold_text,
                rule.window_minutes.max(1) as i64,
                rule.sustained_seconds as i64,
                rule.consecutive_breaches.max(1) as i64,
                rule.cooldown_minutes as i64,
                rule.severity,
                rule.notify_email as i64,
                rule.notify_webhook as i64,
                rule.create_ticket as i64,
                created_at,
                now
            ],
        )?;
        Ok(AlertRule {
            id,
            created_at,
            updated_at: now,
            ..rule.clone()
        })
    }

    pub fn delete_alert_rule(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM alert_rule_states WHERE rule_id=?1", [id])?;
        conn.execute("DELETE FROM alert_rules WHERE id=?1", [id])?;
        Ok(())
    }

    pub fn get_alert_rule_states(&self) -> Result<Vec<AlertRuleState>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT rule_id, target_key, device_id, device_name, first_breach_at, breach_count, active_alert, last_triggered_at, last_value, last_message FROM alert_rule_states",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AlertRuleState {
                rule_id: row.get(0)?,
                target_key: row.get(1)?,
                device_id: row.get(2)?,
                device_name: row.get(3)?,
                first_breach_at: row.get(4)?,
                breach_count: row.get::<_, i64>(5)?.max(0) as u32,
                active_alert: row.get::<_, i64>(6)? != 0,
                last_triggered_at: row.get(7)?,
                last_value: row.get(8)?,
                last_message: row.get(9)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn upsert_alert_rule_state(&self, st: &AlertRuleState) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO alert_rule_states (rule_id, target_key, device_id, device_name, first_breach_at, breach_count, active_alert, last_triggered_at, last_value, last_message)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
             ON CONFLICT(rule_id, target_key) DO UPDATE SET
               device_id=excluded.device_id, device_name=excluded.device_name, first_breach_at=excluded.first_breach_at,
               breach_count=excluded.breach_count, active_alert=excluded.active_alert, last_triggered_at=excluded.last_triggered_at,
               last_value=excluded.last_value, last_message=excluded.last_message",
            params![
                st.rule_id,
                st.target_key,
                st.device_id,
                st.device_name,
                st.first_breach_at,
                st.breach_count as i64,
                st.active_alert as i64,
                st.last_triggered_at,
                st.last_value,
                st.last_message
            ],
        )?;
        Ok(())
    }

    pub fn get_custom_dashboards(&self) -> Result<Vec<CustomDashboard>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, title, slug, description, kind, is_public, refresh_seconds, background_url, widgets_json, connections_json, created_at, updated_at
             FROM custom_dashboards ORDER BY updated_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let w_raw: String = row.get(8)?;
            let c_raw: String = row.get(9)?;
            Ok(CustomDashboard {
                id: row.get(0)?,
                title: row.get(1)?,
                slug: row.get(2)?,
                description: row.get(3)?,
                kind: row.get(4)?,
                is_public: row.get::<_, i64>(5)? != 0,
                refresh_seconds: row.get::<_, i64>(6)?.max(5) as u32,
                background_url: row.get(7)?,
                widgets: serde_json::from_str(&w_raw).unwrap_or_default(),
                connections: serde_json::from_str(&c_raw).unwrap_or_default(),
                created_at: row.get(10)?,
                updated_at: row.get(11)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn get_custom_dashboard_by_slug(&self, slug: &str) -> Result<Option<CustomDashboard>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, title, slug, description, kind, is_public, refresh_seconds, background_url, widgets_json, connections_json, created_at, updated_at
             FROM custom_dashboards WHERE slug=?1",
            [slug],
            |row| {
                let w_raw: String = row.get(8)?;
                let c_raw: String = row.get(9)?;
                Ok(CustomDashboard {
                    id: row.get(0)?,
                    title: row.get(1)?,
                    slug: row.get(2)?,
                    description: row.get(3)?,
                    kind: row.get(4)?,
                    is_public: row.get::<_, i64>(5)? != 0,
                    refresh_seconds: row.get::<_, i64>(6)?.max(5) as u32,
                    background_url: row.get(7)?,
                    widgets: serde_json::from_str(&w_raw).unwrap_or_default(),
                    connections: serde_json::from_str(&c_raw).unwrap_or_default(),
                    created_at: row.get(10)?,
                    updated_at: row.get(11)?,
                })
            },
        )
        .optional()
    }

    pub fn save_custom_dashboard(&self, dash: &CustomDashboard) -> Result<CustomDashboard> {
        let conn = self.conn.lock().unwrap();
        let id = if dash.id.is_empty() {
            Uuid::new_v4().to_string()
        } else {
            dash.id.clone()
        };
        let now = Utc::now().to_rfc3339();
        let created_at = if dash.created_at.is_empty() {
            now.clone()
        } else {
            dash.created_at.clone()
        };
        let w_json = serde_json::to_string(&dash.widgets).unwrap_or_else(|_| "[]".into());
        let c_json = serde_json::to_string(&dash.connections).unwrap_or_else(|_| "[]".into());
        conn.execute(
            "INSERT INTO custom_dashboards (id, title, slug, description, kind, is_public, refresh_seconds, background_url, widgets_json, connections_json, created_at, updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
             ON CONFLICT(id) DO UPDATE SET
               title=excluded.title, slug=excluded.slug, description=excluded.description, kind=excluded.kind,
               is_public=excluded.is_public, refresh_seconds=excluded.refresh_seconds, background_url=excluded.background_url,
               widgets_json=excluded.widgets_json, connections_json=excluded.connections_json, updated_at=excluded.updated_at",
            params![
                id,
                dash.title,
                dash.slug,
                dash.description,
                if dash.kind.is_empty() { "dashboard" } else { &dash.kind },
                dash.is_public as i64,
                dash.refresh_seconds.max(5) as i64,
                dash.background_url,
                w_json,
                c_json,
                created_at,
                now
            ],
        )?;
        Ok(CustomDashboard {
            id,
            created_at,
            updated_at: now,
            ..dash.clone()
        })
    }

    pub fn delete_custom_dashboard(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM custom_dashboards WHERE id=?1", [id])?;
        Ok(())
    }

    pub fn ensure_default_report_templates(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let cnt: i64 = conn.query_row("SELECT COUNT(*) FROM report_templates", [], |r| r.get(0))?;
        if cnt == 0 {
            let now = Utc::now().to_rfc3339();
            let defaults = [
                (
                    "Executive SLA Digest",
                    "Executive",
                    "High-level availability %, downtime summary, and active incident posture",
                    r#"["summary","sla_table","incidents"]"#,
                    99.9_f64,
                    "html",
                    "Prepared for Executive Infrastructure Review",
                ),
                (
                    "NOC Daily Incident & Latency",
                    "NOC",
                    "24-hour outage timeline, latency averages, and sensor failure log",
                    r#"["summary","sla_table","daily_trends","incidents"]"#,
                    99.5_f64,
                    "html",
                    "Network Operations Center Shift Handover",
                ),
                (
                    "NetOps Bandwidth & Transferred Volume",
                    "NetOps",
                    "Per-device interface throughput, peak utilization, and cumulative MB volume",
                    r#"["summary","bandwidth","traffic_volume","baselines"]"#,
                    99.9_f64,
                    "html",
                    "Core Routing & WAN Capacity Utilization",
                ),
                (
                    "SecOps TLS & Service Compliance",
                    "SecOps",
                    "SSL/TLS expiration status, firewall probes, and sensor audit",
                    r#"["summary","sla_table","sensors"]"#,
                    99.95_f64,
                    "csv",
                    "Certificate & Perimeter Compliance Snapshot",
                ),
            ];
            for (name, team, desc, sections, sla, fmt, note) in defaults {
                let id = Uuid::new_v4().to_string();
                let _ = conn.execute(
                    "INSERT OR IGNORE INTO report_templates (id, name, team, description, include_sections, categories, device_ids, sla_target_pct, format, header_note, footer_note, created_at)
                     VALUES (?1,?2,?3,?4,?5,'[]','[]',?6,?7,?8,'Generated by RustPing Scheduled Reporting Engine',?9)",
                    params![id, name, team, desc, sections, sla, fmt, note, now],
                );
            }
        }
        Ok(())
    }

    pub fn get_report_templates(&self) -> Result<Vec<ReportTemplate>> {
        let _ = self.ensure_default_report_templates();
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, name, team, description, include_sections, categories, device_ids, sla_target_pct, format, header_note, footer_note, created_at
             FROM report_templates ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ReportTemplate {
                id: row.get(0)?,
                name: row.get(1)?,
                team: row.get(2)?,
                description: row.get(3)?,
                include_sections: serde_json::from_str(&row.get::<_, String>(4)?).unwrap_or_default(),
                categories: serde_json::from_str(&row.get::<_, String>(5)?).unwrap_or_default(),
                device_ids: serde_json::from_str(&row.get::<_, String>(6)?).unwrap_or_default(),
                sla_target_pct: row.get(7)?,
                format: row.get(8)?,
                header_note: row.get(9)?,
                footer_note: row.get(10)?,
                created_at: row.get(11)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn save_report_template(&self, tpl: &ReportTemplate) -> Result<ReportTemplate> {
        let conn = self.conn.lock().unwrap();
        let id = if tpl.id.is_empty() {
            Uuid::new_v4().to_string()
        } else {
            tpl.id.clone()
        };
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO report_templates (id, name, team, description, include_sections, categories, device_ids, sla_target_pct, format, header_note, footer_note, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
             ON CONFLICT(id) DO UPDATE SET
               name=excluded.name, team=excluded.team, description=excluded.description,
               include_sections=excluded.include_sections, categories=excluded.categories,
               device_ids=excluded.device_ids, sla_target_pct=excluded.sla_target_pct,
               format=excluded.format, header_note=excluded.header_note, footer_note=excluded.footer_note",
            params![
                id,
                tpl.name,
                tpl.team,
                tpl.description,
                serde_json::to_string(&tpl.include_sections).unwrap_or_else(|_| "[]".into()),
                serde_json::to_string(&tpl.categories).unwrap_or_else(|_| "[]".into()),
                serde_json::to_string(&tpl.device_ids).unwrap_or_else(|_| "[]".into()),
                tpl.sla_target_pct,
                if tpl.format.is_empty() { "html" } else { &tpl.format },
                tpl.header_note,
                tpl.footer_note,
                now
            ],
        )?;
        Ok(ReportTemplate {
            id,
            created_at: now,
            ..tpl.clone()
        })
    }

    pub fn delete_report_template(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM report_templates WHERE id=?1", [id])?;
        Ok(())
    }

    pub fn get_report_schedules(&self) -> Result<Vec<ReportSchedule>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, name, template_id, team, frequency, period_days, recipients, deliver_email, deliver_webhook, enabled, last_run_at, next_run_at, created_at
             FROM report_schedules ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ReportSchedule {
                id: row.get(0)?,
                name: row.get(1)?,
                template_id: row.get(2)?,
                team: row.get(3)?,
                frequency: row.get(4)?,
                period_days: row.get::<_, i64>(5)?.max(1) as u32,
                recipients: row.get(6)?,
                deliver_email: row.get::<_, i64>(7)? != 0,
                deliver_webhook: row.get::<_, i64>(8)? != 0,
                enabled: row.get::<_, i64>(9)? != 0,
                last_run_at: row.get(10)?,
                next_run_at: row.get(11)?,
                created_at: row.get(12)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn save_report_schedule(&self, sched: &ReportSchedule) -> Result<ReportSchedule> {
        let conn = self.conn.lock().unwrap();
        let id = if sched.id.is_empty() {
            Uuid::new_v4().to_string()
        } else {
            sched.id.clone()
        };
        let now = Utc::now().to_rfc3339();
        let next_run = if sched.next_run_at.is_empty() {
            now.clone()
        } else {
            sched.next_run_at.clone()
        };
        let created_at = if sched.created_at.is_empty() {
            now
        } else {
            sched.created_at.clone()
        };
        conn.execute(
            "INSERT INTO report_schedules (id, name, template_id, team, frequency, period_days, recipients, deliver_email, deliver_webhook, enabled, last_run_at, next_run_at, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
             ON CONFLICT(id) DO UPDATE SET
               name=excluded.name, template_id=excluded.template_id, team=excluded.team, frequency=excluded.frequency,
               period_days=excluded.period_days, recipients=excluded.recipients, deliver_email=excluded.deliver_email,
               deliver_webhook=excluded.deliver_webhook, enabled=excluded.enabled, last_run_at=excluded.last_run_at, next_run_at=excluded.next_run_at",
            params![
                id,
                sched.name,
                sched.template_id,
                sched.team,
                sched.frequency,
                sched.period_days.max(1) as i64,
                sched.recipients,
                sched.deliver_email as i64,
                sched.deliver_webhook as i64,
                sched.enabled as i64,
                sched.last_run_at,
                next_run,
                created_at
            ],
        )?;
        Ok(ReportSchedule {
            id,
            next_run_at: next_run,
            created_at,
            ..sched.clone()
        })
    }

    pub fn delete_report_schedule(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM report_schedules WHERE id=?1", [id])?;
        Ok(())
    }

    pub fn save_generated_report(&self, rep: &GeneratedReport) -> Result<GeneratedReport> {
        let conn = self.conn.lock().unwrap();
        let id = if rep.id.is_empty() {
            Uuid::new_v4().to_string()
        } else {
            rep.id.clone()
        };
        let now = if rep.generated_at.is_empty() {
            Utc::now().to_rfc3339()
        } else {
            rep.generated_at.clone()
        };
        conn.execute(
            "INSERT INTO generated_reports (id, schedule_id, template_id, template_name, team, period_start, period_end, format, summary_json, rendered_html, rendered_csv, sla_met, recipients_notified, generated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            params![
                id,
                rep.schedule_id,
                rep.template_id,
                rep.template_name,
                rep.team,
                rep.period_start,
                rep.period_end,
                rep.format,
                serde_json::to_string(&rep.summary_json).unwrap_or_else(|_| "{}".into()),
                rep.rendered_html,
                rep.rendered_csv,
                rep.sla_met as i64,
                rep.recipients_notified,
                now
            ],
        )?;
        let _ = conn.execute(
            "DELETE FROM generated_reports WHERE rowid NOT IN (SELECT rowid FROM generated_reports ORDER BY rowid DESC LIMIT 200)",
            [],
        );
        Ok(GeneratedReport {
            id,
            generated_at: now,
            ..rep.clone()
        })
    }

    pub fn get_generated_reports(&self, limit: usize) -> Result<Vec<GeneratedReport>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, schedule_id, template_id, template_name, team, period_start, period_end, format, summary_json, '', '', sla_met, recipients_notified, generated_at
             FROM generated_reports ORDER BY generated_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit as i64], |row| {
            Ok(GeneratedReport {
                id: row.get(0)?,
                schedule_id: row.get(1)?,
                template_id: row.get(2)?,
                template_name: row.get(3)?,
                team: row.get(4)?,
                period_start: row.get(5)?,
                period_end: row.get(6)?,
                format: row.get(7)?,
                summary_json: serde_json::from_str(&row.get::<_, String>(8)?).unwrap_or_default(),
                rendered_html: String::new(),
                rendered_csv: String::new(),
                sla_met: row.get::<_, i64>(11)? != 0,
                recipients_notified: row.get(12)?,
                generated_at: row.get(13)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn get_generated_report_by_id(&self, id: &str) -> Result<Option<GeneratedReport>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, schedule_id, template_id, template_name, team, period_start, period_end, format, summary_json, rendered_html, rendered_csv, sla_met, recipients_notified, generated_at
             FROM generated_reports WHERE id=?1",
            [id],
            |row| {
                Ok(GeneratedReport {
                    id: row.get(0)?,
                    schedule_id: row.get(1)?,
                    template_id: row.get(2)?,
                    template_name: row.get(3)?,
                    team: row.get(4)?,
                    period_start: row.get(5)?,
                    period_end: row.get(6)?,
                    format: row.get(7)?,
                    summary_json: serde_json::from_str(&row.get::<_, String>(8)?).unwrap_or_default(),
                    rendered_html: row.get(9)?,
                    rendered_csv: row.get(10)?,
                    sla_met: row.get::<_, i64>(11)? != 0,
                    recipients_notified: row.get(12)?,
                    generated_at: row.get(13)?,
                })
            },
        )
        .optional()
    }

    pub fn delete_generated_report(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM generated_reports WHERE id=?1", [id])?;
        Ok(())
    }

    pub fn get_cluster_settings(&self) -> Result<ClusterSettings> {
        let conn = self.conn.lock().unwrap();
        let raw: Option<String> = conn
            .query_row("SELECT value FROM site_settings WHERE key='cluster_settings'", [], |r| r.get(0))
            .optional()?;
        let secret: Option<String> = conn
            .query_row("SELECT value FROM site_settings WHERE key='cluster_secret_hash'", [], |r| r.get(0))
            .optional()?;
        let mut cfg: ClusterSettings = raw
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        cfg.shared_secret = secret.filter(|s| !s.is_empty());
        cfg.secret_configured = cfg.shared_secret.is_some();
        Ok(cfg)
    }

    pub fn save_cluster_settings(&self, cfg: &ClusterSettings) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(cfg).unwrap_or_else(|_| "{}".into());
        conn.execute(
            "INSERT INTO site_settings (key, value) VALUES ('cluster_settings', ?1)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [json],
        )?;
        if let Some(ref secret) = cfg.shared_secret {
            conn.execute(
                "INSERT INTO site_settings (key, value) VALUES ('cluster_secret_hash', ?1)
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                [secret],
            )?;
        }
        Ok(())
    }

    pub fn get_cluster_kv(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row("SELECT value FROM site_settings WHERE key=?1", [key], |r| r.get(0))
            .optional()
    }

    pub fn set_cluster_kv(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO site_settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn upsert_cluster_node(&self, node: &ClusterNode) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO cluster_nodes (node_id, node_name, advertise_url, role, priority, status, term, devices_count, config_version, lease_expires_utc, last_heartbeat_utc)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
             ON CONFLICT(node_id) DO UPDATE SET
               node_name=excluded.node_name, advertise_url=excluded.advertise_url, role=excluded.role,
               priority=excluded.priority, status=excluded.status, term=excluded.term,
               devices_count=excluded.devices_count, config_version=excluded.config_version,
               lease_expires_utc=excluded.lease_expires_utc, last_heartbeat_utc=excluded.last_heartbeat_utc",
            params![
                node.node_id,
                node.node_name,
                node.advertise_url,
                node.role,
                node.priority as i64,
                node.status,
                node.term as i64,
                node.devices_count as i64,
                node.config_version as i64,
                node.lease_expires_utc,
                node.last_heartbeat_utc
            ],
        )?;
        Ok(())
    }

    pub fn get_cluster_nodes(&self) -> Result<Vec<ClusterNode>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT node_id, node_name, advertise_url, role, priority, status, term, devices_count, config_version, lease_expires_utc, last_heartbeat_utc
             FROM cluster_nodes ORDER BY priority ASC, node_id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ClusterNode {
                node_id: row.get(0)?,
                node_name: row.get(1)?,
                advertise_url: row.get(2)?,
                role: row.get(3)?,
                priority: row.get::<_, i64>(4)?.max(0) as u32,
                status: row.get(5)?,
                term: row.get::<_, i64>(6)?.max(1) as u64,
                devices_count: row.get::<_, i64>(7)?.max(0) as usize,
                config_version: row.get::<_, i64>(8)?.max(1) as u64,
                lease_expires_utc: row.get(9)?,
                last_heartbeat_utc: row.get(10)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn add_cluster_event(
        &self,
        term: u64,
        event_type: &str,
        from_node: Option<&str>,
        to_node: Option<&str>,
        reason: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO cluster_events (id, term, event_type, from_node, to_node, reason, timestamp_utc) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![id, term as i64, event_type, from_node, to_node, reason, now],
        )?;
        let _ = conn.execute(
            "DELETE FROM cluster_events WHERE rowid NOT IN (SELECT rowid FROM cluster_events ORDER BY rowid DESC LIMIT 100)",
            [],
        );
        Ok(())
    }

    pub fn get_cluster_events(&self) -> Result<Vec<ClusterEvent>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, term, event_type, from_node, to_node, reason, timestamp_utc FROM cluster_events ORDER BY timestamp_utc DESC LIMIT 50",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ClusterEvent {
                id: row.get(0)?,
                term: row.get::<_, i64>(1)?.max(1) as u64,
                event_type: row.get(2)?,
                from_node: row.get(3)?,
                to_node: row.get(4)?,
                reason: row.get(5)?,
                timestamp_utc: row.get(6)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }
}
