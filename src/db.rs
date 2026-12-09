// src/db.rs
use crate::models::{
    AuditLog, Device, DeviceGroup, DeviceTemplate, IncidentTicket, MaintenanceWindow, RemoteProbe,
    SensorType, SiteSettings, StatusPage, User, UserPermissions, UserRole,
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
        let mut stmt = conn.prepare("SELECT id, name, ip, category, sensors, http_path, port, snmp_community, parent_device, ping_status, http_status, bandwidth_usage, ssl_status, dns_status, db_status, ssh_status, smtp_status, ntp_status, ftp_status, jitter_status, http_latency, packet_loss, cpu_load, disk_space, ws_status, COALESCE(prtg_sensors, '[]'), COALESCE(paused, 0), port_status, health_status, sensor_settings, sensor_readings FROM devices")?;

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
        conn.execute(
            "UPDATE sensor_logs SET device_id=?1 WHERE device_id IS NULL AND (device_name, device_ip) = (SELECT name, ip FROM devices WHERE id=?1)",
            [&id],
        )?;
        conn.execute(
            "INSERT INTO devices (id, workspace_id, name, ip, category, sensors, http_path, port, snmp_community, parent_device, prtg_sensors, paused, sensor_settings)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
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
                paused=excluded.paused, sensor_settings=excluded.sensor_settings, sensor_readings='{}', health_status=NULL, ping_status=NULL, port_status=NULL,
                http_status=NULL, bandwidth_usage=NULL, ssl_status=NULL, dns_status=NULL, db_status=NULL,
                ssh_status=NULL, smtp_status=NULL, ntp_status=NULL, ftp_status=NULL, jitter_status=NULL,
                http_latency=NULL, packet_loss=NULL, cpu_load=NULL, disk_space=NULL, ws_status=NULL",
            params![id, ws_id, device.name, device.ip, device.category, sensors_json, device.http_path, device.port, device.snmp_community, device.parent_device, prtg_json, paused_int, serde_json::to_string(&device.sensor_settings).expect("sensor settings are serializable")],
        )?;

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

    pub fn start_session(&self, id: &str) -> Result<String> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM sessions WHERE expires <= unixepoch()", [])?;
        let token = Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO sessions VALUES (?1, ?2, unixepoch()+7200)",
            params![token, id],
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
        self.conn.lock().unwrap().query_row(
            "SELECT u.id, u.org_id, u.username, u.email, u.password_hash, u.role, u.permissions, u.created_at
             FROM users u JOIN sessions s ON u.id=s.user_id WHERE s.token=?1 AND s.expires>unixepoch()",
            [token], Self::read_user).optional()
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
        Ok(RemoteProbe {
            id: probe_id,
            name: name.to_string(),
            location: location.to_string(),
            status: status.to_string(),
            latency_ms,
            queue_depth,
            last_seen_utc: now,
        })
    }

    pub fn get_remote_probes(&self) -> Result<Vec<RemoteProbe>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT id, name, location, status, latency_ms, queue_depth, last_seen_utc FROM remote_probes ORDER BY name ASC")?;
        let rows = stmt.query_map([], |row| {
            Ok(RemoteProbe {
                id: row.get(0)?,
                name: row.get(1)?,
                location: row.get(2)?,
                status: row.get(3)?,
                latency_ms: row.get::<_, i64>(4)?.max(0) as u64,
                queue_depth: row.get::<_, i64>(5)?.max(0) as u64,
                last_seen_utc: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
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
}
