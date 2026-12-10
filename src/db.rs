// src/db.rs
use crate::models::{
    AlertRule, AlertRuleState, AuditLog, ChannelRollupPoint, ClusterEvent, ClusterNode,
    ClusterSettings, CustomDashboard, Device, DeviceAlertState, DeviceGroup, DeviceTemplate,
    GeneratedReport, IncidentTicket, IncidentTimelineEvent, InterfaceSample, LldpLink,
    MaintenanceWindow, NetworkInterface, NotificationOutboxItem, ProbeDeviceResult, RemoteProbe,
    ReportSchedule, ReportTemplate, RetentionPolicy, RetentionSummary, SensorAttachment,
    SensorType, SeriesCoverageReport, ServicePathHop, ServicePathTrace, SiteSettings,
    SlaSummaryResponse, StatusPage, StoredNetworkEvent, TrafficSampleReport, User, UserPermissions,
    UserRole, ArubaConnector, ArubaConnectorSecrets, ConfigDiffResponse, DeviceConfigRevision,
    EndpointConnectorConfig, EndpointLink, IpamLease, IpamSubnet, OidcProviderConfig,
    ServiceIdentity, SwitchPortMapping, WirelessAp, WirelessClient, WirelessClientEvent,
    WirelessClientSearchResponse, WirelessOverviewResponse, WirelessRadio, WirelessSite,
};
use chrono::{DateTime, Utc};
use log::info;
use rusqlite::{params, Connection, OptionalExtension, Result};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub enum ObsCommitOutcome {
    Committed {
        applied: bool,
        out_of_order: bool,
        alert_transition: Option<bool>,
        outbox_ids: Vec<String>,
    },
    Duplicate,
}

#[derive(Debug, Clone)]
pub struct PendingObsAlert {
    pub device_id: String,
    pub device_name: String,
    pub device_ip: String,
    pub is_down: bool,
    pub notify_emails: bool,
    pub notify_webhook: bool,
}

#[cfg(test)]
pub const TEST_LOGIN: &str = "test-only-login";

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
    pub startup_alerts: Arc<crate::alerts::StartupAlerts>,
    pub outbox_dispatch: Arc<tokio::sync::Mutex<()>>,
}

#[path = "operations_db.rs"]
mod operations_db;

impl Database {
    pub fn new(db_path: &str) -> Result<Self> {
        let conn = Connection::open(db_path)?;
        conn.pragma_update(None, "foreign_keys", true)?;
        let db = Database {
            conn: Arc::new(Mutex::new(conn)),
            startup_alerts: Arc::default(),
            outbox_dispatch: Arc::default(),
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

            CREATE TABLE IF NOT EXISTS smtp_config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                enabled INTEGER NOT NULL DEFAULT 1,
                smtp_server TEXT NOT NULL,
                smtp_port INTEGER NOT NULL,
                smtp_username TEXT NOT NULL,
                sender_email TEXT NOT NULL,
                sender_password_enc TEXT NOT NULL,
                recipients TEXT NOT NULL,
                email_subject TEXT NOT NULL,
                email_body TEXT NOT NULL,
                updated_at TEXT NOT NULL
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

            CREATE TABLE IF NOT EXISTS device_alert_states (
                device_id TEXT PRIMARY KEY,
                last_health TEXT NOT NULL DEFAULT 'Checking',
                alerted_down INTEGER NOT NULL DEFAULT 0,
                last_checked_utc TEXT NOT NULL DEFAULT '',
                last_source TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS ingested_probe_results (
                result_key TEXT PRIMARY KEY,
                probe_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                checked_at_utc TEXT NOT NULL,
                ingested_at_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS traffic_counter_baselines (
                device_id TEXT NOT NULL,
                sensor_key TEXT NOT NULL,
                last_octets INTEGER NOT NULL,
                last_observed_utc TEXT NOT NULL,
                PRIMARY KEY (device_id, sensor_key)
            );

            CREATE TABLE IF NOT EXISTS notification_outbox (
                id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                title TEXT NOT NULL,
                message TEXT NOT NULL,
                severity TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                created_at_utc TEXT NOT NULL,
                sent_at_utc TEXT
            );
            "
        )?;

        operations_db::init_schema(&conn)?;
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
            ("devices", "probe_policy", "TEXT NOT NULL DEFAULT 'allow_central_fallback'"),
            ("devices", "last_observing_probe", "TEXT"),
            ("devices", "observing_site", "TEXT"),
            ("devices", "ws_url", "TEXT"),
            ("devices", "disk_path", "TEXT"),
            ("devices", "sensor_instances", "TEXT NOT NULL DEFAULT '[]'"),
            ("devices", "groups", "TEXT NOT NULL DEFAULT '[]'"),
            ("tickets", "device_id", "TEXT"),
            ("channel_samples", "device_id", "TEXT"),
            ("channel_samples", "attachment_id", "TEXT"),
            ("channel_samples", "channel_id", "TEXT"),
            ("channel_samples", "raw_counter", "INTEGER"),
            ("channel_samples", "quality", "TEXT NOT NULL DEFAULT 'measured'"),
            ("channel_samples", "probe_id", "TEXT"),
            ("channel_samples", "timestamp_utc", "TEXT"),
            ("sensor_logs", "device_id", "TEXT"),
            ("sensor_logs", "health_status", "TEXT"),
            ("sensor_logs", "timestamp_utc", "TEXT"),
            ("sensor_logs", "probe_id", "TEXT"),
            ("traffic_ledger", "sample_key", "TEXT"),
            ("traffic_ledger", "window_start_utc", "TEXT"),
            ("traffic_ledger", "window_end_utc", "TEXT"),
            ("traffic_ledger", "interval_secs", "REAL NOT NULL DEFAULT 0.0"),
            ("traffic_ledger", "accounting_mode", "TEXT NOT NULL DEFAULT 'estimated_rate'"),
            ("traffic_ledger", "is_estimated", "INTEGER NOT NULL DEFAULT 1"),
            ("generated_reports", "email_status", "TEXT NOT NULL DEFAULT 'skipped'"),
            ("generated_reports", "email_error", "TEXT"),
            ("generated_reports", "email_attempted_at", "TEXT"),
            ("generated_reports", "webhook_status", "TEXT NOT NULL DEFAULT 'skipped'"),
            ("generated_reports", "webhook_error", "TEXT"),
            ("generated_reports", "webhook_attempted_at", "TEXT"),
            ("generated_reports", "delivery_attempts", "INTEGER NOT NULL DEFAULT 0"),
            ("generated_reports", "delivery_state", "TEXT NOT NULL DEFAULT 'not_configured'"),
            ("report_schedules", "timezone", "TEXT NOT NULL DEFAULT 'UTC'"),
            ("report_schedules", "last_delivery_status", "TEXT"),
            ("report_schedules", "last_delivery_error", "TEXT"),
            ("report_schedules", "retry_count", "INTEGER NOT NULL DEFAULT 0"),
            ("report_schedules", "max_retries", "INTEGER NOT NULL DEFAULT 3"),
            ("report_schedules", "last_claimed_slot", "TEXT"),
            ("remote_probes", "version", "TEXT NOT NULL DEFAULT '1.0.0'"),
            ("remote_probes", "capabilities", "TEXT NOT NULL DEFAULT '[]'"),
            ("remote_probes", "assigned_groups", "TEXT NOT NULL DEFAULT '[]'"),
            ("remote_probes", "config_version", "INTEGER NOT NULL DEFAULT 1"),
            ("remote_probes", "token_hash", "TEXT"),
            ("remote_probes", "discarded_count", "INTEGER NOT NULL DEFAULT 0"),
            ("remote_probes", "oldest_queued_age_secs", "INTEGER NOT NULL DEFAULT 0"),
            ("remote_probes", "host_inventory", "TEXT"),
            ("remote_probes", "host_inventory_at", "TEXT"),
            ("status_pages", "device_ids", "TEXT NOT NULL DEFAULT '[]'"),
            ("maintenance_windows", "scope_type", "TEXT NOT NULL DEFAULT 'global'"),
            ("maintenance_windows", "scope_value", "TEXT"),
            ("maintenance_windows", "recurrence_rule", "TEXT"),
            ("maintenance_windows", "timezone", "TEXT NOT NULL DEFAULT 'UTC'"),
            ("tickets", "acknowledged_by", "TEXT"),
            ("tickets", "acknowledged_at", "TEXT"),
            ("tickets", "escalation_level", "INTEGER NOT NULL DEFAULT 0"),
            ("tickets", "escalated_at", "TEXT"),
            ("tickets", "escalation_target", "TEXT"),
            ("tickets", "resolved_at", "TEXT"),
            ("tickets", "site_id", "TEXT"),
            ("users", "allowed_sites", "TEXT NOT NULL DEFAULT '[]'"),
            ("users", "sso_provider", "TEXT"),
            ("users", "sso_subject", "TEXT"),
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
        migration.execute("CREATE INDEX IF NOT EXISTS sensor_logs_utc ON sensor_logs(timestamp_utc)", [])?;
        migration.execute("CREATE INDEX IF NOT EXISTS channel_samples_dev_ts ON channel_samples(device_id, timestamp_utc)", [])?;
        migration.execute("CREATE INDEX IF NOT EXISTS channel_samples_att_ts ON channel_samples(attachment_id, channel_id, timestamp_utc)", [])?;
        migration.execute("CREATE INDEX IF NOT EXISTS ingested_probe_results_ts ON ingested_probe_results(ingested_at_utc)", [])?;
        migration.execute("CREATE INDEX IF NOT EXISTS traffic_ledger_ts ON traffic_ledger(timestamp_utc)", [])?;
        migration.execute("CREATE INDEX IF NOT EXISTS notification_outbox_status ON notification_outbox(status, created_at_utc)", [])?;
        migration.execute_batch(
            "CREATE TABLE IF NOT EXISTS channel_rollups (
                bucket_start_utc TEXT NOT NULL,
                bucket_secs INTEGER NOT NULL,
                device_id TEXT NOT NULL,
                attachment_id TEXT NOT NULL,
                channel_id TEXT NOT NULL,
                channel_name TEXT NOT NULL,
                unit TEXT NOT NULL,
                min_val REAL NOT NULL,
                max_val REAL NOT NULL,
                sum_val REAL NOT NULL,
                sample_count INTEGER NOT NULL,
                first_sample_utc TEXT NOT NULL,
                last_sample_utc TEXT NOT NULL,
                up_count INTEGER NOT NULL DEFAULT 0,
                warn_count INTEGER NOT NULL DEFAULT 0,
                down_count INTEGER NOT NULL DEFAULT 0,
                probe_id TEXT,
                PRIMARY KEY (bucket_start_utc, bucket_secs, device_id, attachment_id, channel_id)
            );
            CREATE INDEX IF NOT EXISTS channel_rollups_dev_bucket ON channel_rollups(device_id, bucket_secs, bucket_start_utc);
            CREATE TABLE IF NOT EXISTS traffic_rollups (
                bucket_start_utc TEXT NOT NULL,
                bucket_secs INTEGER NOT NULL,
                device_id TEXT NOT NULL,
                sensor_key TEXT NOT NULL,
                measured_bytes_sum INTEGER NOT NULL DEFAULT 0,
                estimated_bytes_sum INTEGER NOT NULL DEFAULT 0,
                rate_sum REAL NOT NULL DEFAULT 0.0,
                max_rate_mbps REAL NOT NULL DEFAULT 0.0,
                sample_count INTEGER NOT NULL DEFAULT 0,
                first_sample_utc TEXT NOT NULL,
                last_sample_utc TEXT NOT NULL,
                probe_id TEXT,
                PRIMARY KEY (bucket_start_utc, bucket_secs, device_id, sensor_key)
            );
            CREATE INDEX IF NOT EXISTS traffic_rollups_dev_bucket ON traffic_rollups(device_id, bucket_secs, bucket_start_utc);
            CREATE TABLE IF NOT EXISTS device_interfaces (
                interface_id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                stable_key TEXT NOT NULL,
                if_index INTEGER NOT NULL,
                if_name TEXT NOT NULL,
                if_descr TEXT NOT NULL,
                if_alias TEXT NOT NULL DEFAULT '',
                mac_address TEXT NOT NULL DEFAULT '',
                admin_status TEXT NOT NULL,
                oper_status TEXT NOT NULL,
                speed_mbps REAL,
                last_in_octets INTEGER,
                last_out_octets INTEGER,
                last_in_errors INTEGER NOT NULL DEFAULT 0,
                last_out_errors INTEGER NOT NULL DEFAULT 0,
                last_in_discards INTEGER NOT NULL DEFAULT 0,
                last_out_discards INTEGER NOT NULL DEFAULT 0,
                in_bps REAL,
                out_bps REAL,
                in_util_pct REAL,
                out_util_pct REAL,
                discontinuity_ts TEXT,
                discontinuity_detected INTEGER NOT NULL DEFAULT 0,
                flap_count INTEGER NOT NULL DEFAULT 0,
                sys_uptime_ticks INTEGER,
                last_polled_utc TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_device_interfaces_dev ON device_interfaces(device_id, if_index);
            CREATE TABLE IF NOT EXISTS interface_samples (
                id TEXT PRIMARY KEY,
                interface_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                timestamp_utc TEXT NOT NULL,
                if_index INTEGER NOT NULL,
                admin_status TEXT NOT NULL,
                oper_status TEXT NOT NULL,
                speed_mbps REAL,
                in_bps REAL,
                out_bps REAL,
                in_util_pct REAL,
                out_util_pct REAL,
                in_errors_delta INTEGER NOT NULL DEFAULT 0,
                out_errors_delta INTEGER NOT NULL DEFAULT 0,
                in_discards_delta INTEGER NOT NULL DEFAULT 0,
                out_discards_delta INTEGER NOT NULL DEFAULT 0,
                discontinuity INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_interface_samples_iface_ts ON interface_samples(interface_id, timestamp_utc);
            CREATE TABLE IF NOT EXISTS lldp_links (
                link_id TEXT PRIMARY KEY,
                local_device_id TEXT NOT NULL,
                local_device_name TEXT NOT NULL,
                local_interface_id TEXT,
                local_port_name TEXT NOT NULL,
                remote_device_id TEXT,
                remote_sys_name TEXT NOT NULL,
                remote_chassis_id TEXT NOT NULL DEFAULT '',
                remote_port_id TEXT NOT NULL DEFAULT '',
                remote_port_desc TEXT NOT NULL DEFAULT '',
                evidence_source TEXT NOT NULL DEFAULT 'lldp',
                link_state TEXT NOT NULL DEFAULT 'up',
                confidence TEXT NOT NULL DEFAULT 'lldp_neighbor_only',
                last_observed_utc TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_lldp_links_local ON lldp_links(local_device_id, last_observed_utc);
            CREATE TABLE IF NOT EXISTS flow_templates (
                template_key TEXT PRIMARY KEY,
                exporter_ip TEXT NOT NULL,
                version INTEGER NOT NULL,
                domain_id INTEGER NOT NULL,
                template_id INTEGER NOT NULL,
                fields_json TEXT NOT NULL,
                sampling_rate INTEGER NOT NULL DEFAULT 1,
                is_options_template INTEGER NOT NULL DEFAULT 0,
                updated_at_utc TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS flow_exporter_health (
                exporter_key TEXT PRIMARY KEY,
                exporter_ip TEXT NOT NULL,
                protocol_key TEXT NOT NULL,
                stats_json TEXT NOT NULL,
                last_seen_utc TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS flow_samples (
                id TEXT PRIMARY KEY,
                observed_at_utc TEXT NOT NULL,
                version_key TEXT NOT NULL,
                protocol TEXT NOT NULL,
                exporter_ip TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                src_port INTEGER NOT NULL DEFAULT 0,
                dst_port INTEGER NOT NULL DEFAULT 0,
                transport_proto TEXT NOT NULL,
                packets INTEGER NOT NULL DEFAULT 0,
                bytes INTEGER NOT NULL DEFAULT 0,
                sampling_rate INTEGER NOT NULL DEFAULT 1,
                adjusted_bytes INTEGER NOT NULL DEFAULT 0,
                summary TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_flow_samples_ts ON flow_samples(observed_at_utc);
            CREATE INDEX IF NOT EXISTS idx_flow_samples_ver_exp ON flow_samples(version_key, exporter_ip, observed_at_utc);
            CREATE TABLE IF NOT EXISTS flow_aggregates (
                bucket_start_utc TEXT NOT NULL,
                bucket_secs INTEGER NOT NULL,
                version_key TEXT NOT NULL,
                protocol TEXT NOT NULL,
                exporter_ip TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                transport_proto TEXT NOT NULL,
                dst_port INTEGER NOT NULL DEFAULT 0,
                packets INTEGER NOT NULL DEFAULT 0,
                bytes INTEGER NOT NULL DEFAULT 0,
                adjusted_bytes INTEGER NOT NULL DEFAULT 0,
                sample_count INTEGER NOT NULL DEFAULT 0,
                last_observed_utc TEXT NOT NULL,
                PRIMARY KEY (bucket_start_utc, bucket_secs, version_key, exporter_ip, src_ip, dst_ip, transport_proto, dst_port)
            );
            CREATE INDEX IF NOT EXISTS idx_flow_aggregates_ts ON flow_aggregates(bucket_start_utc);
            CREATE TABLE IF NOT EXISTS network_events (
                id TEXT PRIMARY KEY,
                source_kind TEXT NOT NULL,
                exporter_ip TEXT NOT NULL,
                device_id TEXT,
                device_name TEXT,
                facility INTEGER,
                severity_num INTEGER NOT NULL DEFAULT 6,
                severity_label TEXT NOT NULL DEFAULT 'informational',
                hostname TEXT NOT NULL DEFAULT '',
                app_name TEXT NOT NULL DEFAULT '',
                trap_oid TEXT,
                raw_length INTEGER NOT NULL DEFAULT 0,
                message TEXT NOT NULL,
                observed_at_utc TEXT NOT NULL,
                matched_rule_id TEXT,
                matched_rule_name TEXT,
                linked_ticket_id TEXT,
                linked_outbox_id TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_network_events_ts ON network_events(observed_at_utc);
            CREATE INDEX IF NOT EXISTS idx_network_events_kind ON network_events(source_kind, severity_num, observed_at_utc);
            CREATE TABLE IF NOT EXISTS incident_timeline_events (
                id TEXT PRIMARY KEY,
                ticket_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                detail TEXT NOT NULL,
                created_at_utc TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_incident_timeline_ticket ON incident_timeline_events(ticket_id, created_at_utc);
            CREATE TABLE IF NOT EXISTS service_paths (
                id TEXT PRIMARY KEY,
                device_id TEXT,
                target_host TEXT NOT NULL,
                source_probe_id TEXT NOT NULL,
                protocol TEXT NOT NULL,
                target_port INTEGER,
                observed_at_utc TEXT NOT NULL,
                total_hops INTEGER NOT NULL DEFAULT 0,
                reached_destination INTEGER NOT NULL DEFAULT 0,
                total_rtt_ms REAL,
                packet_loss_pct REAL NOT NULL DEFAULT 0.0,
                path_changed_from_prev INTEGER NOT NULL DEFAULT 0,
                hops_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_service_paths_target ON service_paths(target_host, source_probe_id, observed_at_utc);
            CREATE TABLE IF NOT EXISTS aruba_connectors (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                vendor TEXT NOT NULL DEFAULT 'aruba_central',
                base_url TEXT NOT NULL,
                api_version TEXT NOT NULL DEFAULT 'v2',
                controller_site_id TEXT NOT NULL DEFAULT '',
                auth_header_name TEXT NOT NULL DEFAULT 'Authorization',
                insecure_tls INTEGER NOT NULL DEFAULT 0,
                custom_aps_path TEXT NOT NULL DEFAULT '',
                custom_clients_path TEXT NOT NULL DEFAULT '',
                custom_sites_path TEXT NOT NULL DEFAULT '',
                client_id TEXT NOT NULL DEFAULT '',
                oauth_token_url TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                client_secret_enc TEXT NOT NULL DEFAULT '',
                refresh_token_enc TEXT NOT NULL DEFAULT '',
                access_token_enc TEXT NOT NULL DEFAULT '',
                token_expires_at TEXT,
                last_sync_utc TEXT,
                last_status TEXT NOT NULL DEFAULT 'idle',
                last_error TEXT,
                last_rate_limit_retry_after_secs INTEGER
            );
            CREATE TABLE IF NOT EXISTS wireless_sites (
                site_id TEXT PRIMARY KEY,
                connector_id TEXT NOT NULL,
                site_name TEXT NOT NULL,
                total_aps INTEGER NOT NULL DEFAULT 0,
                down_aps INTEGER NOT NULL DEFAULT 0,
                connected_clients INTEGER NOT NULL DEFAULT 0,
                failed_clients INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'healthy',
                updated_at_utc TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS wireless_aps (
                serial TEXT PRIMARY KEY,
                connector_id TEXT NOT NULL,
                site_name TEXT NOT NULL,
                ap_name TEXT NOT NULL,
                mac_address TEXT NOT NULL DEFAULT '',
                ip_address TEXT NOT NULL DEFAULT '',
                model TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'Up',
                cpu_pct REAL,
                mem_free_pct REAL,
                client_count INTEGER NOT NULL DEFAULT 0,
                updated_at_utc TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS wireless_radios (
                radio_id TEXT PRIMARY KEY,
                ap_serial TEXT NOT NULL,
                connector_id TEXT NOT NULL,
                site_name TEXT NOT NULL,
                band TEXT NOT NULL,
                channel INTEGER,
                tx_power_dbm INTEGER,
                utilization_pct REAL,
                noise_floor_dbm INTEGER,
                client_count INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'Up',
                updated_at_utc TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS wireless_clients (
                client_key TEXT PRIMARY KEY,
                connector_id TEXT NOT NULL,
                site_name TEXT NOT NULL,
                mac_address TEXT NOT NULL,
                username TEXT NOT NULL DEFAULT '',
                ip_address TEXT NOT NULL DEFAULT '',
                ap_serial TEXT NOT NULL DEFAULT '',
                ap_name TEXT NOT NULL DEFAULT '',
                ssid TEXT NOT NULL DEFAULT '',
                band TEXT NOT NULL DEFAULT '',
                rssi_dbm INTEGER,
                snr_db INTEGER,
                auth_state TEXT NOT NULL DEFAULT 'unknown',
                association_state TEXT NOT NULL DEFAULT 'unknown',
                dhcp_state TEXT NOT NULL DEFAULT 'unknown',
                dns_state TEXT NOT NULL DEFAULT 'unknown',
                failure_stage TEXT,
                telemetry_state TEXT NOT NULL DEFAULT 'ok',
                last_seen_utc TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_wireless_clients_mac ON wireless_clients(mac_address, ip_address);
            CREATE TABLE IF NOT EXISTS wireless_client_events (
                id TEXT PRIMARY KEY,
                connector_id TEXT NOT NULL,
                client_key TEXT NOT NULL,
                mac_address TEXT NOT NULL,
                site_name TEXT NOT NULL,
                ap_serial TEXT NOT NULL,
                ap_name TEXT NOT NULL,
                event_type TEXT NOT NULL,
                stage TEXT,
                detail TEXT NOT NULL,
                occurred_at_utc TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_wireless_client_events_key ON wireless_client_events(client_key, occurred_at_utc);
            CREATE TABLE IF NOT EXISTS ipam_subnets (
                id TEXT PRIMARY KEY,
                cidr TEXT NOT NULL,
                name TEXT NOT NULL,
                site_name TEXT NOT NULL DEFAULT '',
                vlan_id INTEGER,
                gateway_ip TEXT,
                description TEXT NOT NULL DEFAULT '',
                total_usable_hosts INTEGER NOT NULL DEFAULT 0,
                created_at_utc TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ipam_leases (
                id TEXT PRIMARY KEY,
                subnet_id TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                mac_address TEXT NOT NULL DEFAULT '',
                hostname TEXT NOT NULL DEFAULT '',
                device_id TEXT,
                state TEXT NOT NULL DEFAULT 'assigned',
                evidence_source TEXT NOT NULL DEFAULT 'manual',
                confidence TEXT NOT NULL DEFAULT 'medium',
                dhcp_churn_count INTEGER NOT NULL DEFAULT 0,
                mac_history_json TEXT NOT NULL DEFAULT '[]',
                lease_expires_at TEXT,
                first_seen_utc TEXT NOT NULL,
                last_seen_utc TEXT NOT NULL,
                UNIQUE(subnet_id, ip_address)
            );
            CREATE TABLE IF NOT EXISTS switch_port_mappings (
                id TEXT PRIMARY KEY,
                switch_device_id TEXT NOT NULL,
                switch_device_name TEXT NOT NULL,
                if_index INTEGER NOT NULL,
                port_name TEXT NOT NULL,
                vlan_id INTEGER,
                mac_address TEXT NOT NULL,
                resolved_ip TEXT,
                resolved_hostname TEXT,
                resolved_device_id TEXT,
                evidence_source TEXT NOT NULL,
                confidence TEXT NOT NULL,
                is_uplink INTEGER NOT NULL DEFAULT 0,
                observed_at_utc TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_switch_port_mac ON switch_port_mappings(switch_device_id, mac_address);
            CREATE TABLE IF NOT EXISTS device_config_revisions (
                id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                device_name TEXT NOT NULL,
                retrieved_via TEXT NOT NULL,
                status TEXT NOT NULL,
                content_redacted TEXT NOT NULL DEFAULT '',
                content_sha256 TEXT NOT NULL DEFAULT '',
                line_count INTEGER NOT NULL DEFAULT 0,
                secret_redactions_count INTEGER NOT NULL DEFAULT 0,
                retrieved_by TEXT NOT NULL,
                error_detail TEXT,
                retrieved_at_utc TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_cfg_rev_dev ON device_config_revisions(device_id, retrieved_at_utc);
            CREATE TABLE IF NOT EXISTS endpoint_connectors (
                id TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                name TEXT NOT NULL,
                base_url TEXT NOT NULL,
                consent_confirmed INTEGER NOT NULL DEFAULT 0,
                enabled INTEGER NOT NULL DEFAULT 0,
                client_id TEXT NOT NULL DEFAULT '',
                token_enc TEXT NOT NULL DEFAULT '',
                last_sync_utc TEXT,
                last_status TEXT NOT NULL DEFAULT 'idle',
                last_error TEXT
            );
            CREATE TABLE IF NOT EXISTS endpoint_links (
                id TEXT PRIMARY KEY,
                connector_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                external_device_id TEXT NOT NULL,
                device_name TEXT NOT NULL,
                serial_number TEXT NOT NULL DEFAULT '',
                mac_address TEXT NOT NULL DEFAULT '',
                os_version TEXT NOT NULL DEFAULT '',
                compliance_state TEXT NOT NULL DEFAULT 'unknown',
                user_principal TEXT NOT NULL DEFAULT '',
                linked_device_id TEXT,
                match_confidence TEXT NOT NULL DEFAULT 'unmatched',
                last_sync_utc TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS oidc_providers (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                issuer_url TEXT NOT NULL,
                authorization_endpoint TEXT NOT NULL,
                token_endpoint TEXT NOT NULL,
                userinfo_endpoint TEXT NOT NULL DEFAULT '',
                client_id TEXT NOT NULL,
                client_secret_enc TEXT NOT NULL DEFAULT '',
                scopes TEXT NOT NULL DEFAULT 'openid profile email groups',
                group_claim TEXT NOT NULL DEFAULT 'groups',
                group_role_map_json TEXT NOT NULL DEFAULT '{}',
                allowed_sites_map_json TEXT NOT NULL DEFAULT '{}',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at_utc TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS oidc_auth_states (
                state TEXT PRIMARY KEY,
                code_verifier TEXT NOT NULL,
                provider_id TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                created_at_utc TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS service_identities (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                role TEXT NOT NULL,
                permissions_json TEXT NOT NULL,
                allowed_sites_json TEXT NOT NULL DEFAULT '[]',
                token_hash TEXT NOT NULL UNIQUE,
                token_prefix TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                expires_at_utc TEXT,
                last_used_utc TEXT,
                created_by TEXT NOT NULL,
                created_at_utc TEXT NOT NULL
            );"
        )?;
        for (column, definition) in [
            ("vendor", "TEXT NOT NULL DEFAULT 'aruba_central'"),
            ("controller_site_id", "TEXT NOT NULL DEFAULT ''"),
            ("auth_header_name", "TEXT NOT NULL DEFAULT 'Authorization'"),
            ("insecure_tls", "INTEGER NOT NULL DEFAULT 0"),
            ("custom_aps_path", "TEXT NOT NULL DEFAULT ''"),
            ("custom_clients_path", "TEXT NOT NULL DEFAULT ''"),
            ("custom_sites_path", "TEXT NOT NULL DEFAULT ''"),
        ] {
            let exists: bool = migration.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('aruba_connectors') WHERE name=?1)",
                [column],
                |row| row.get(0),
            )?;
            if !exists {
                migration.execute(
                    &format!("ALTER TABLE aruba_connectors ADD COLUMN {column} {definition}"),
                    [],
                )?;
            }
        }
        migration.execute("CREATE UNIQUE INDEX IF NOT EXISTS traffic_ledger_sample_key ON traffic_ledger(sample_key) WHERE sample_key IS NOT NULL", [])?;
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
            let default_hash = crate::auth_crypto::hash_password(TEST_LOGIN);
            #[cfg(not(test))]
            let default_hash = if let Ok(pw) = std::env::var("RUSTPING_INITIAL_ADMIN_PASSWORD") {
                let trimmed = pw.trim();
                assert!(!trimmed.is_empty(), "RUSTPING_INITIAL_ADMIN_PASSWORD must not be empty");
                crate::auth_crypto::hash_password(trimmed)
            } else {
                let sha = std::env::var("RUSTPING_INITIAL_ADMIN_SHA256")
                    .ok()
                    .filter(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
                    .expect("Set RUSTPING_INITIAL_ADMIN_PASSWORD or RUSTPING_INITIAL_ADMIN_SHA256");
                crate::auth_crypto::wrap_legacy_digest(&sha.to_ascii_lowercase())
            };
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
            // P1-7: Wrap any pre-migration bare password verifiers so no raw reusable digest remains in SQLite.
            let legacy_users: Vec<(String, String)> = {
                let mut stmt = conn.prepare("SELECT id, password_hash FROM users")?;
                let collected: Vec<(String, String)> = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                    .filter_map(|r| r.ok())
                    .filter(|(_, h)| !crate::auth_crypto::is_argon2id_verifier(h))
                    .collect();
                collected
            };
            for (uid, raw_h) in legacy_users {
                let wrapped = crate::auth_crypto::wrap_legacy_digest(&raw_h);
                let _ = conn.execute(
                    "UPDATE users SET password_hash=?1 WHERE id=?2",
                    params![wrapped, uid],
                );
            }
        }

        // Seed Default Site Settings if empty
        let settings_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM site_settings", [], |r| r.get(0))?;
        if settings_count == 0 {
            let defaults = SiteSettings::default();
            let _ = conn.execute(
                "INSERT INTO site_settings (key, value) VALUES (?1, ?2)",
                params!["theme", defaults.theme],
            );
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
                params!["nav_layout", defaults.nav_layout],
            );
            let _ = conn.execute(
                "INSERT INTO site_settings (key, value) VALUES (?1, ?2)",
                params!["accent_color", defaults.accent_color],
            );
            let _ = conn.execute(
                "INSERT INTO site_settings (key, value) VALUES (?1, ?2)",
                params!["bg_style", defaults.bg_style],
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
        let mut stmt = conn.prepare("SELECT id, name, ip, category, sensors, http_path, port, snmp_community, parent_device, ping_status, http_status, bandwidth_usage, ssl_status, dns_status, db_status, ssh_status, smtp_status, ntp_status, ftp_status, jitter_status, http_latency, packet_loss, cpu_load, disk_space, ws_status, COALESCE(prtg_sensors, '[]'), COALESCE(paused, 0), port_status, health_status, sensor_settings, sensor_readings, snmp_version, snmp_username, snmp_security_level, snmp_auth_protocol, snmp_auth_password, snmp_priv_protocol, snmp_priv_password, credential_username, credential_password, cloud_region, COALESCE(insecure_tls, 0), probe_id, COALESCE(sensor_instances, '[]'), ws_url, disk_path, probe_policy, last_observing_probe, observing_site, COALESCE(groups, '[]') FROM devices")?;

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
            let sensor_instances: Vec<SensorAttachment> =
                serde_json::from_str(&row.get::<_, String>(43).unwrap_or_else(|_| "[]".into()))
                    .unwrap_or_default();

            let raw_groups: Vec<String> =
                serde_json::from_str(&row.get::<_, String>(49).unwrap_or_else(|_| "[]".into()))
                    .unwrap_or_default();
            let (norm_category, norm_groups) = Device::normalize_groups_list(&category, &raw_groups);

            Ok(Device {
                id: Some(id),
                name,
                ip,
                category: norm_category,
                groups: norm_groups,
                sensors,
                prtg_sensors,
                sensor_instances,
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
                ws_url: row.get(44)?,
                disk_path: row.get(45)?,
                probe_policy: row.get(46)?,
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
                last_observing_probe: row.get(47)?,
                observing_site: row.get(48)?,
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
        let instances_json = serde_json::to_string(&device.sensor_instances).unwrap_or_else(|_| "[]".to_string());
        let (norm_category, norm_groups) = Device::normalize_groups_list(&device.category, &device.groups);
        let groups_json = serde_json::to_string(&norm_groups).unwrap_or_else(|_| "[]".to_string());

        let paused_int: i64 = if device.paused { 1 } else { 0 };
        let insecure_tls_int: i64 = if device.insecure_tls { 1 } else { 0 };
        conn.execute(
            "UPDATE sensor_logs SET device_id=?1 WHERE device_id IS NULL AND (device_name, device_ip) = (SELECT name, ip FROM devices WHERE id=?1)",
            [&id],
        )?;
        conn.execute(
            "INSERT INTO devices (id, workspace_id, name, ip, category, sensors, http_path, port, snmp_community, parent_device, prtg_sensors, paused, sensor_settings, snmp_version, snmp_username, snmp_security_level, snmp_auth_protocol, snmp_auth_password, snmp_priv_protocol, snmp_priv_password, credential_username, credential_password, cloud_region, insecure_tls, probe_id, sensor_instances, ws_url, disk_path, probe_policy, last_observing_probe, observing_site, groups)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32)
             ON CONFLICT(id) DO UPDATE SET
                name=excluded.name,
                ip=excluded.ip,
                category=excluded.category,
                groups=excluded.groups,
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
                sensor_instances=excluded.sensor_instances,
                ws_url=excluded.ws_url,
                disk_path=excluded.disk_path,
                probe_policy=excluded.probe_policy,
                last_observing_probe=COALESCE(excluded.last_observing_probe, devices.last_observing_probe),
                observing_site=COALESCE(excluded.observing_site, devices.observing_site),
                sensor_readings='{}', health_status=NULL, ping_status=NULL, port_status=NULL,
                http_status=NULL, bandwidth_usage=NULL, ssl_status=NULL, dns_status=NULL, db_status=NULL,
                ssh_status=NULL, smtp_status=NULL, ntp_status=NULL, ftp_status=NULL, jitter_status=NULL,
                http_latency=NULL, packet_loss=NULL, cpu_load=NULL, disk_space=NULL, ws_status=NULL",
            params![
                id,
                ws_id,
                device.name,
                device.ip,
                norm_category,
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
                device.probe_id,
                instances_json,
                device.ws_url,
                device.disk_path,
                device.probe_policy.as_deref().unwrap_or("allow_central_fallback"),
                device.last_observing_probe,
                device.observing_site,
                groups_json
            ],
        )?;
        let _ = conn.execute("UPDATE remote_probes SET config_version = config_version + 1", []);
        Self::bump_config_version_conn(&conn);

        conn.commit()?;
        Ok(id)
    }

    pub fn update_device_groups_by_id(
        &self,
        id: &str,
        category: &str,
        groups: &[String],
    ) -> Result<Option<(String, Vec<String>)>> {
        let (norm_cat, norm_groups) = Device::normalize_groups_list(category, groups);
        let groups_json = serde_json::to_string(&norm_groups).unwrap_or_else(|_| "[]".into());
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE devices SET category=?1, groups=?2 WHERE id=?3",
            params![norm_cat, groups_json, id],
        )?;
        if updated == 0 {
            return Ok(None);
        }
        let _ = conn.execute("UPDATE remote_probes SET config_version = config_version + 1", []);
        Self::bump_config_version_conn(&conn);
        Ok(Some((norm_cat, norm_groups)))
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
        conn.execute("DELETE FROM device_alert_states WHERE device_id=?1", params![id])?;
        Self::bump_config_version_conn(&conn);
        Ok(())
    }

    // User Administration & Password Change Methods
    pub fn get_users(&self) -> Result<Vec<User>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, org_id, username, email, password_hash, role, permissions, created_at, COALESCE(allowed_sites, '[]'), sso_provider, sso_subject FROM users",
        )?;
        let rows = stmt.query_map([], Self::read_user)?;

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
        password: &str,
        role: UserRole,
        permissions: &UserPermissions,
    ) -> Result<User> {
        let stored_hash = crate::auth_crypto::hash_password(password);
        self.insert_user_with_verifier(username, email, &stored_hash, role, permissions)
    }

    pub fn add_user_with_sites(
        &self,
        username: &str,
        email: &str,
        password: &str,
        role: UserRole,
        permissions: &UserPermissions,
        allowed_sites: &[String],
    ) -> Result<User> {
        let stored_hash = crate::auth_crypto::hash_password(password);
        let u = self.insert_user_with_verifier(username, email, &stored_hash, role, permissions)?;
        let _ = self.update_user_sites(username, allowed_sites);
        Ok(User {
            allowed_sites: allowed_sites.to_vec(),
            ..u
        })
    }

    pub fn update_user_sites(&self, username: &str, allowed_sites: &[String]) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(allowed_sites).unwrap_or_else(|_| "[]".into());
        let n = conn.execute(
            "UPDATE users SET allowed_sites=?1 WHERE username=?2",
            params![json, username],
        )?;
        Ok(n > 0)
    }

    pub fn add_user_wrapped_legacy_sha256(
        &self,
        username: &str,
        email: &str,
        legacy_sha256_hex: &str,
        role: UserRole,
        permissions: &UserPermissions,
    ) -> Result<User> {
        let wrapped = crate::auth_crypto::wrap_legacy_digest(&legacy_sha256_hex.to_ascii_lowercase());
        self.insert_user_with_verifier(username, email, &wrapped, role, permissions)
    }

    fn insert_user_with_verifier(
        &self,
        username: &str,
        email: &str,
        stored_hash: &str,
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
            params![id, org_id, username, email, stored_hash, role.as_str(), perms_json, now],
        )?;

        Ok(User {
            id,
            org_id,
            username: username.to_string(),
            email: email.to_string(),
            password_hash: stored_hash.to_string(),
            role,
            permissions: permissions.clone(),
            created_at: now,
            ..Default::default()
        })
    }

    pub fn delete_user(&self, username: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM users WHERE username=?1", params![username])?;
        Ok(())
    }

    pub fn update_user_password(&self, username: &str, new_password: &str) -> Result<bool> {
        let hashed = crate::auth_crypto::hash_password(new_password);
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE users SET password_hash=?1 WHERE username=?2",
            params![hashed, username],
        )?;
        Ok(updated > 0)
    }

    pub fn update_user_details(
        &self,
        username: &str,
        email: &str,
        role: UserRole,
        permissions: &UserPermissions,
        allowed_sites: Option<&[String]>,
    ) -> Result<Option<User>> {
        let conn = self.conn.lock().unwrap();
        let perms_json = serde_json::to_string(permissions).unwrap_or_default();
        let updated = if let Some(sites) = allowed_sites {
            let sites_json = serde_json::to_string(sites).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "UPDATE users SET email=?1, role=?2, permissions=?3, allowed_sites=?4 WHERE username=?5",
                params![email, role.as_str(), perms_json, sites_json, username],
            )?
        } else {
            conn.execute(
                "UPDATE users SET email=?1, role=?2, permissions=?3 WHERE username=?4",
                params![email, role.as_str(), perms_json, username],
            )?
        };
        if updated == 0 {
            return Ok(None);
        }
        conn.query_row(
            "SELECT id, org_id, username, email, password_hash, role, permissions, created_at, COALESCE(allowed_sites, '[]'), sso_provider, sso_subject FROM users WHERE username=?1",
            params![username],
            Self::read_user,
        )
        .optional()
    }

    pub fn count_user_managers(&self) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT permissions FROM users")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut count = 0usize;
        for row in rows {
            if let Ok(perms_str) = row {
                if let Ok(perms) = serde_json::from_str::<UserPermissions>(&perms_str) {
                    if perms.manage_users && crate::page_access::allows(&perms, "users") {
                        count += 1;
                    }
                }
            }
        }
        Ok(count)
    }

    /// Server-side Argon2id verification with bounded transparent upgrade from wrapped legacy SHA-256 hashes.
    /// Rejects reusable stored verifier strings submitted directly as credentials.
    pub fn authenticate_user(&self, username: &str, candidate_password: &str) -> Result<Option<User>> {
        let user_opt = {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn.prepare(
                "SELECT id, org_id, username, email, password_hash, role, permissions, created_at, COALESCE(allowed_sites, '[]'), sso_provider, sso_subject FROM users WHERE username=?1",
            )?;
            let mut rows = stmt.query(params![username])?;
            rows.next()?.map(Self::read_user).transpose()?
        };
        let Some(mut user) = user_opt else {
            return Ok(None);
        };

        let outcome = crate::auth_crypto::verify_password(&user.password_hash, candidate_password);
        match outcome {
            crate::auth_crypto::VerifyOutcome::ValidNative => Ok(Some(user)),
            crate::auth_crypto::VerifyOutcome::ValidLegacyNeedsUpgrade => {
                let upgraded = crate::auth_crypto::hash_password(candidate_password);
                let conn = self.conn.lock().unwrap();
                let _ = conn.execute(
                    "UPDATE users SET password_hash=?1 WHERE id=?2",
                    params![upgraded, user.id],
                );
                user.password_hash = upgraded;
                Ok(Some(user))
            }
            crate::auth_crypto::VerifyOutcome::Invalid => {
                // Bounded upgrade for any bare 64-hex legacy SHA-256 inserted directly without init_schema migration,
                // ONLY if the plaintext's SHA-256 matches and caller did NOT pass the bare hash itself.
                if !crate::auth_crypto::is_argon2id_verifier(&user.password_hash)
                    && user.password_hash.len() == 64
                    && user.password_hash.bytes().all(|b| b.is_ascii_hexdigit())
                    && !candidate_password.eq_ignore_ascii_case(&user.password_hash)
                {
                    let sha = crate::auth_crypto::sha256_hex(candidate_password.as_bytes());
                    if crate::auth_crypto::ct_eq(
                        sha.as_bytes(),
                        user.password_hash.to_ascii_lowercase().as_bytes(),
                    ) {
                        let upgraded = crate::auth_crypto::hash_password(candidate_password);
                        let conn = self.conn.lock().unwrap();
                        let _ = conn.execute(
                            "UPDATE users SET password_hash=?1 WHERE id=?2",
                            params![upgraded, user.id],
                        );
                        user.password_hash = upgraded;
                        return Ok(Some(user));
                    }
                }
                Ok(None)
            }
        }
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
                "SELECT u.id, u.org_id, u.username, u.email, u.password_hash, u.role, u.permissions, u.created_at, COALESCE(u.allowed_sites, '[]'), u.sso_provider, u.sso_subject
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
        let role_str: String = row.get(5)?;
        let perms_str: String = row.get(6)?;
        let permissions: UserPermissions =
            serde_json::from_str(&perms_str).map_err(|_| rusqlite::Error::InvalidQuery)?;
        let sites_str: String = row.get(8).unwrap_or_else(|_| "[]".into());
        let allowed_sites: Vec<String> = serde_json::from_str(&sites_str).unwrap_or_default();
        let sso_provider: Option<String> = row.get(9).unwrap_or(None);
        let sso_subject: Option<String> = row.get(10).unwrap_or(None);

        Ok(User {
            id: row.get(0)?,
            org_id: row.get(1)?,
            username: row.get(2)?,
            email: row.get(3)?,
            password_hash: row.get(4)?,
            role: UserRole::from_str(&role_str),
            permissions,
            allowed_sites,
            sso_provider,
            sso_subject,
            created_at: row.get(7)?,
        })
    }

    // Site Settings Persistence
    pub fn get_site_settings(&self) -> Result<SiteSettings> {
        let conn = self.conn.lock().unwrap();
        let mut settings = SiteSettings::default();

        if let Ok(theme) = conn.query_row(
            "SELECT value FROM site_settings WHERE key='theme'",
            [],
            |r| r.get::<_, String>(0),
        ) {
            if matches!(theme.as_str(), "light" | "dark") {
                settings.theme = theme;
            }
        }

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
        if let Ok(nav_layout) = conn.query_row(
            "SELECT value FROM site_settings WHERE key='nav_layout'",
            [],
            |r| r.get::<_, String>(0),
        ) {
            if matches!(nav_layout.as_str(), "Sidebar" | "Topbar") {
                settings.nav_layout = nav_layout;
            }
        }
        if let Ok(accent_color) = conn.query_row(
            "SELECT value FROM site_settings WHERE key='accent_color'",
            [],
            |r| r.get::<_, String>(0),
        ) {
            if !accent_color.trim().is_empty() {
                settings.accent_color = accent_color;
            }
        }
        if let Ok(bg_style) = conn.query_row(
            "SELECT value FROM site_settings WHERE key='bg_style'",
            [],
            |r| r.get::<_, String>(0),
        ) {
            if matches!(
                bg_style.as_str(),
                "slate" | "obsidian" | "midnight" | "steel" | "warm"
            ) {
                settings.bg_style = bg_style;
            }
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

    pub fn get_smtp_config(&self) -> Result<Option<crate::email::EmailConfig>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT enabled, smtp_server, smtp_port, smtp_username, sender_email, sender_password_enc, recipients, email_subject, email_body FROM smtp_config WHERE id=1",
                [],
                |r| {
                    let enabled: i64 = r.get(0)?;
                    let smtp_server: String = r.get(1)?;
                    let smtp_port: u16 = r.get::<_, i64>(2)?.clamp(1, u16::MAX as i64) as u16;
                    let smtp_username: String = r.get(3)?;
                    let sender_email: String = r.get(4)?;
                    let password_enc: String = r.get(5)?;
                    let recipients_raw: String = r.get(6)?;
                    let email_subject: String = r.get(7)?;
                    let email_body: String = r.get(8)?;
                    let sender_password = crate::auth_crypto::unseal_connector_secret(
                        &password_enc,
                        "smtp-config-password",
                    )
                    .unwrap_or_default();
                    let recipients: Vec<String> =
                        serde_json::from_str(&recipients_raw).unwrap_or_default();
                    Ok(crate::email::EmailConfig {
                        enabled: enabled != 0,
                        smtp_server,
                        smtp_port,
                        smtp_username,
                        sender_email,
                        sender_password,
                        recipients,
                        email_subject,
                        email_body,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn save_smtp_config(&self, cfg: &crate::email::EmailConfig) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let password_enc =
            crate::auth_crypto::seal_connector_secret(&cfg.sender_password, "smtp-config-password");
        let recipients_json = serde_json::to_string(&cfg.recipients).unwrap_or_else(|_| "[]".into());
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO smtp_config (id, enabled, smtp_server, smtp_port, smtp_username, sender_email, sender_password_enc, recipients, email_subject, email_body, updated_at)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(id) DO UPDATE SET
               enabled=excluded.enabled,
               smtp_server=excluded.smtp_server,
               smtp_port=excluded.smtp_port,
               smtp_username=excluded.smtp_username,
               sender_email=excluded.sender_email,
               sender_password_enc=excluded.sender_password_enc,
               recipients=excluded.recipients,
               email_subject=excluded.email_subject,
               email_body=excluded.email_body,
               updated_at=excluded.updated_at",
            params![
                if cfg.enabled { 1i64 } else { 0i64 },
                cfg.smtp_server,
                cfg.smtp_port as i64,
                cfg.smtp_username,
                cfg.sender_email,
                password_enc,
                recipients_json,
                cfg.email_subject,
                cfg.email_body,
                now
            ],
        )?;
        Ok(())
    }

    pub fn alerts_suppressed(&self, at: &str) -> Result<bool> {
        self.alerts_suppressed_for_device(None, at)
    }

    pub fn alerts_suppressed_for_device(&self, dev: Option<&Device>, at: &str) -> Result<bool> {
        let Some(dt) = crate::tz::parse_observation_utc(at) else {
            return Ok(false);
        };
        let wins = self.get_maintenance_windows()?;
        Ok(wins
            .iter()
            .any(|w| crate::sla::maintenance_window_active_at(w, dev, dt)))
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
        let mut stmt = conn.prepare(
            "SELECT id, workspace_id, title, start_time, end_time, suppress_alerts,
                    COALESCE(scope_type, 'global'), scope_value, recurrence_rule, COALESCE(timezone, 'UTC')
             FROM maintenance_windows",
        )?;
        let rows = stmt.query_map([], |row| {
            let supp_num: i32 = row.get(5)?;
            Ok(MaintenanceWindow {
                id: row.get(0)?,
                workspace_id: row.get(1)?,
                title: row.get(2)?,
                start_time: row.get(3)?,
                end_time: row.get(4)?,
                suppress_alerts: supp_num == 1,
                scope_type: row.get(6)?,
                scope_value: row.get(7)?,
                recurrence_rule: row.get(8)?,
                timezone: row.get(9)?,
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
        self.add_scoped_maintenance_window(title, start_time, end_time, "global", None, None, "UTC")
    }

    pub fn add_scoped_maintenance_window(
        &self,
        title: &str,
        start_time: &str,
        end_time: &str,
        scope_type: &str,
        scope_value: Option<&str>,
        recurrence_rule: Option<&str>,
        timezone: &str,
    ) -> Result<MaintenanceWindow> {
        let conn = self.conn.lock().unwrap();
        let ws_id: String =
            conn.query_row("SELECT id FROM workspaces LIMIT 1", [], |r| r.get(0))?;
        let id = Uuid::new_v4().to_string();
        let norm_scope = if scope_type.trim().is_empty() {
            "global".to_string()
        } else {
            scope_type.trim().to_ascii_lowercase()
        };
        let norm_val = scope_value.map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned);
        let norm_rec = recurrence_rule.map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned);
        let norm_tz = if timezone.trim().is_empty() {
            "UTC".to_string()
        } else {
            timezone.trim().to_string()
        };

        conn.execute(
            "INSERT INTO maintenance_windows (id, workspace_id, title, start_time, end_time, suppress_alerts, scope_type, scope_value, recurrence_rule, timezone)
             VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, ?8, ?9)",
            params![id, ws_id, title, start_time, end_time, norm_scope, norm_val, norm_rec, norm_tz],
        )?;
        Self::bump_config_version_conn(&conn);

        Ok(MaintenanceWindow {
            id,
            workspace_id: ws_id,
            title: title.to_string(),
            start_time: start_time.to_string(),
            end_time: end_time.to_string(),
            suppress_alerts: true,
            scope_type: norm_scope,
            scope_value: norm_val,
            recurrence_rule: norm_rec,
            timezone: norm_tz,
        })
    }

    pub fn delete_maintenance_window(&self, id: &str) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute("DELETE FROM maintenance_windows WHERE id=?1", params![id])?;
        if n > 0 {
            Self::bump_config_version_conn(&conn);
        }
        Ok(n)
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
        self.add_sensor_log_utc(device_id, device_name, device_ip, ping, http, bw, timestamp, None, None, health)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_sensor_log_utc(
        &self,
        device_id: Option<&str>,
        device_name: &str,
        device_ip: &str,
        ping: &str,
        http: &str,
        bw: &str,
        timestamp: &str,
        timestamp_utc: Option<&str>,
        probe_id: Option<&str>,
        health: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let id = Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO sensor_logs (id, device_name, device_ip, ping_status, http_status, bandwidth, timestamp, device_id, health_status, timestamp_utc, probe_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![id, device_name, device_ip, ping, http, bw, timestamp, device_id, health, timestamp_utc, probe_id],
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
            "SELECT device_name, device_ip, ping_status, http_status, bandwidth, timestamp, device_id, health_status, timestamp_utc, probe_id
             FROM sensor_logs
             WHERE (?1 IS NULL OR substr(COALESCE(timestamp_utc, timestamp), 1, 10) >= ?1)
               AND (?2 IS NULL OR substr(COALESCE(timestamp_utc, timestamp), 1, 10) <= ?2)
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
            let ts_utc: Option<String> = row.get(8)?;
            let probe_id: Option<String> = row.get(9)?;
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
                "timestamp_utc": ts_utc,
                "probe_id": probe_id,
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
        let install_presets = conn.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM site_settings WHERE key='monitoring_presets_v1')",
            [], |row| row.get::<_, bool>(0),
        )?;
        if install_presets {
            let tx = conn.unchecked_transaction()?;
            let now = Utc::now().to_rfc3339();
            let presets = [
                ("preset-ip-camera", "IP Camera · RTSP Port", "Cameras", r#"["Ping","Port"]"#, "[]", 554, "[554]"),
                ("preset-video-recorder", "NVR · RTSP Port", "Cameras", r#"["Ping","Port"]"#, "[]", 554, "[554]"),
                ("preset-managed-switch", "Managed Switch · SNMP", "Network", r#"["Ping","Snmp","Bandwidth"]"#, r#"["snmp_system_uptime"]"#, 161, "[]"),
                ("preset-access-point", "Wireless Access Point · SNMP", "Wireless", r#"["Ping","Snmp"]"#, r#"["snmp_system_uptime"]"#, 161, "[]"),
            ];
            for (id, name, category, sensors, catalog, port, matches) in presets {
                tx.execute(
                    "INSERT OR IGNORE INTO device_templates (id,name,category,sensors,prtg_sensors,port,match_ports,created_at)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8)", params![id, name, category, sensors, catalog, port, matches, now],
                )?;
            }
            tx.execute("INSERT OR IGNORE INTO site_settings VALUES ('monitoring_presets_v1','1')", [])?;
            tx.commit()?;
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

    fn ticket_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<IncidentTicket> {
        Ok(IncidentTicket {
            id: row.get(0)?,
            device_id: row.get(1)?,
            device_name: row.get(2)?,
            device_ip: row.get(3)?,
            title: row.get(4)?,
            description: row.get(5)?,
            severity: row.get(6)?,
            status: row.get(7)?,
            assignee: row.get(8)?,
            notes: row.get(9)?,
            created_at: row.get(10)?,
            updated_at: row.get(11)?,
            acknowledged_by: row.get(12)?,
            acknowledged_at: row.get(13)?,
            escalation_level: row.get::<_, Option<i64>>(14)?.unwrap_or(0).max(0) as u32,
            escalated_at: row.get(15)?,
            escalation_target: row.get(16)?,
            resolved_at: row.get(17)?,
            site_id: row.get(18)?,
        })
    }

    pub fn get_tickets(&self) -> Result<Vec<IncidentTicket>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, device_id, device_name, device_ip, title, description, severity, status, assignee, notes, created_at, updated_at,
                    acknowledged_by, acknowledged_at, escalation_level, escalated_at, escalation_target, resolved_at, site_id
             FROM tickets ORDER BY updated_at DESC LIMIT 200",
        )?;
        let rows = stmt.query_map([], Self::ticket_from_row)?;
        let mut items = Vec::new();
        for r in rows {
            items.push(r?);
        }
        Ok(items)
    }

    pub fn open_incident_ticket(&self, device_name: &str, device_ip: &str, title: &str, description: &str, severity: &str) -> Result<IncidentTicket> {
        self.open_incident_ticket_for_device(None, device_name, device_ip, title, description, severity)
    }

    pub fn open_incident_ticket_for_device(
        &self,
        device_id: Option<&str>,
        device_name: &str,
        device_ip: &str,
        title: &str,
        description: &str,
        severity: &str,
    ) -> Result<IncidentTicket> {
        let conn = self.conn.lock().unwrap();
        let sel_sql_id = "SELECT id, device_id, device_name, device_ip, title, description, severity, status, assignee, notes, created_at, updated_at, acknowledged_by, acknowledged_at, escalation_level, escalated_at, escalation_target, resolved_at, site_id FROM tickets WHERE (device_id=?1 OR (device_id IS NULL AND device_name=?2)) AND status!='resolved' LIMIT 1";
        let sel_sql_name = "SELECT id, device_id, device_name, device_ip, title, description, severity, status, assignee, notes, created_at, updated_at, acknowledged_by, acknowledged_at, escalation_level, escalated_at, escalation_target, resolved_at, site_id FROM tickets WHERE device_name=?1 AND status!='resolved' LIMIT 1";
        let existing = if let Some(did) = device_id.filter(|s| !s.is_empty()) {
            conn.query_row(sel_sql_id, params![did, device_name], Self::ticket_from_row)
                .optional()?
        } else {
            conn.query_row(sel_sql_name, params![device_name], Self::ticket_from_row)
                .optional()?
        };
        if let Some(ex) = existing {
            return Ok(ex);
        }
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO tickets (id, device_id, device_name, device_ip, title, description, severity, status, assignee, notes, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,'open',NULL,'',?8,?8)",
            params![id, device_id, device_name, device_ip, title, description, severity, now],
        )?;
        let _ = conn.execute(
            "INSERT INTO incident_timeline_events (id, ticket_id, event_type, actor, detail, created_at_utc) VALUES (?1,?2,'opened','system',?3,?4)",
            params![Uuid::new_v4().to_string(), id, format!("[{severity}] {title}"), now],
        );
        Ok(IncidentTicket {
            id,
            device_id: device_id.map(ToOwned::to_owned),
            device_name: device_name.to_string(),
            device_ip: device_ip.to_string(),
            title: title.to_string(),
            description: description.to_string(),
            severity: severity.to_string(),
            status: "open".to_string(),
            notes: String::new(),
            created_at: now.clone(),
            updated_at: now,
            ..Default::default()
        })
    }

    pub fn get_tickets_bounded(
        &self,
        start_utc_iso: &str,
        end_exclusive_utc_iso: &str,
        allowed_ids: Option<&HashSet<String>>,
        legacy_name_ip: Option<&HashSet<(String, String)>>,
        empty_matches_nothing: bool,
    ) -> Result<Vec<IncidentTicket>> {
        if empty_matches_nothing && allowed_ids.is_some_and(|s| s.is_empty()) {
            return Ok(Vec::new());
        }
        let start_dt = DateTime::parse_from_rfc3339(start_utc_iso).ok().map(|d| d.with_timezone(&Utc));
        let end_dt = DateTime::parse_from_rfc3339(end_exclusive_utc_iso).ok().map(|d| d.with_timezone(&Utc));
        let all = self.get_tickets()?;
        Ok(all
            .into_iter()
            .filter(|t| {
                let in_scope = match allowed_ids {
                    None => true,
                    Some(ids) => {
                        if let Some(ref did) = t.device_id {
                            ids.contains(did)
                        } else {
                            legacy_name_ip.is_some_and(|lp| {
                                lp.contains(&(t.device_name.to_lowercase(), t.device_ip.clone()))
                            })
                        }
                    }
                };
                if !in_scope {
                    return false;
                }
                let created_dt = DateTime::parse_from_rfc3339(&t.created_at)
                    .ok()
                    .map(|d| d.with_timezone(&Utc));
                match (start_dt, end_dt, created_dt) {
                    (Some(s), Some(e), Some(c)) => c >= s && c < e,
                    _ => true,
                }
            })
            .collect())
    }

    pub fn update_ticket(&self, id: &str, status: Option<&str>, assignee: Option<&str>, notes: Option<&str>) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        let resolved_ts = status.filter(|s| *s == "resolved").map(|_| now.clone());
        conn.execute(
            "UPDATE tickets SET status=COALESCE(?1, status), assignee=COALESCE(?2, assignee), notes=COALESCE(?3, notes), resolved_at=COALESCE(?4, resolved_at), updated_at=?5 WHERE id=?6",
            params![status, assignee, notes, resolved_ts, now, id],
        )?;
        if let Some(st) = status {
            let _ = conn.execute(
                "INSERT INTO incident_timeline_events (id, ticket_id, event_type, actor, detail, created_at_utc) VALUES (?1,?2,?3,'operator',?4,?5)",
                params![Uuid::new_v4().to_string(), id, if st == "resolved" { "resolved" } else { "updated" }, format!("Status changed to {st}"), now],
            );
        }
        if let Some(who) = assignee {
            let _ = conn.execute(
                "INSERT INTO incident_timeline_events (id, ticket_id, event_type, actor, detail, created_at_utc) VALUES (?1,?2,'assigned','operator',?3,?4)",
                params![Uuid::new_v4().to_string(), id, format!("Assigned to {who}"), now],
            );
        }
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
            discarded_count: 0,
            oldest_queued_age_secs: 0,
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
        Self::bump_config_version_conn(&conn);
        let has_tok: bool = conn.query_row("SELECT token_hash IS NOT NULL FROM remote_probes WHERE id=?1", [&probe_id], |r| r.get(0)).unwrap_or(false);
        Ok(RemoteProbe {
            id: probe_id,
            name: name.to_string(),
            location: location.to_string(),
            status: status.to_string(),
            latency_ms,
            queue_depth,
            discarded_count: 0,
            oldest_queued_age_secs: 0,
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
        let mut stmt = conn.prepare("SELECT id, name, location, status, latency_ms, queue_depth, last_seen_utc, COALESCE(version, '1.0.0'), COALESCE(capabilities, '[]'), COALESCE(assigned_groups, '[]'), COALESCE(config_version, 1), token_hash, COALESCE(discarded_count, 0), COALESCE(oldest_queued_age_secs, 0) FROM remote_probes ORDER BY name ASC")?;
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
                discarded_count: row.get::<_, i64>(12).unwrap_or(0).max(0) as u64,
                oldest_queued_age_secs: row.get::<_, i64>(13).unwrap_or(0).max(0) as u64,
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

    pub fn save_probe_host_inventory(&self, id: &str, inventory: &crate::host_probe::HostInventory) -> Result<()> {
        let raw = serde_json::to_string(inventory)
            .map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE remote_probes SET host_inventory=?2, host_inventory_at=?3 WHERE id=?1",
            params![id, raw, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn get_probe_host_inventory(&self, id: &str) -> Result<Option<crate::host_probe::HostInventory>> {
        let cutoff = (Utc::now() - chrono::Duration::seconds(90)).to_rfc3339();
        let conn = self.conn.lock().unwrap();
        let raw: Option<String> = conn.query_row(
            "SELECT host_inventory FROM remote_probes
             WHERE id=?1 AND status='online' AND host_inventory_at>=?2 AND host_inventory IS NOT NULL",
            params![id, cutoff],
            |r| r.get(0),
        ).optional()?;
        raw.map(|raw| serde_json::from_str(&raw).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(err))
        })).transpose()
    }

    pub fn delete_remote_probe(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("UPDATE devices SET probe_id=NULL WHERE probe_id=?1", params![id])?;
        conn.execute("DELETE FROM remote_probes WHERE id=?1", params![id])?;
        Self::bump_config_version_conn(&conn);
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
        self.add_channel_sample_for_device(None, device_name, channel_name, value, unit, status, timestamp)
    }

    pub fn add_channel_sample_for_device(
        &self,
        device_id: Option<&str>,
        device_name: &str,
        channel_name: &str,
        value: f64,
        unit: &str,
        status: &str,
        timestamp: &str,
    ) -> Result<()> {
        self.add_channel_sample_detailed(
            device_id,
            None,
            None,
            device_name,
            channel_name,
            value,
            None,
            unit,
            status,
            "measured",
            None,
            timestamp,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_channel_sample_detailed(
        &self,
        device_id: Option<&str>,
        attachment_id: Option<&str>,
        channel_id: Option<&str>,
        device_name: &str,
        channel_name: &str,
        value: f64,
        raw_counter: Option<u64>,
        unit: &str,
        status: &str,
        quality: &str,
        probe_id: Option<&str>,
        timestamp: &str,
        timestamp_utc: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let id = Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO channel_samples (id, device_id, device_name, channel_name, value, unit, status, timestamp, attachment_id, channel_id, raw_counter, quality, probe_id, timestamp_utc) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            params![
                id,
                device_id,
                device_name,
                channel_name,
                value,
                unit,
                status,
                timestamp,
                attachment_id,
                channel_id,
                raw_counter.map(|v| v.min(i64::MAX as u64) as i64),
                quality,
                probe_id,
                timestamp_utc
            ],
        )?;
        Ok(())
    }

    pub fn get_channel_history_series(
        &self,
        device_id: &str,
        channel_or_attachment_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<serde_json::Value>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, device_id, device_name, attachment_id, channel_id, channel_name, value, raw_counter, unit, status, COALESCE(quality, 'measured'), probe_id, timestamp, timestamp_utc
             FROM channel_samples
             WHERE device_id=?1
               AND (?2 IS NULL OR channel_id=?2 OR attachment_id=?2 OR channel_name=?2)
             ORDER BY COALESCE(timestamp_utc, timestamp) DESC, rowid DESC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![device_id, channel_or_attachment_id, limit as i64], |r| {
            Ok(serde_json::json!({
                "id": r.get::<_, String>(0)?,
                "device_id": r.get::<_, Option<String>>(1)?,
                "device_name": r.get::<_, String>(2)?,
                "attachment_id": r.get::<_, Option<String>>(3)?,
                "channel_id": r.get::<_, Option<String>>(4)?,
                "channel_name": r.get::<_, String>(5)?,
                "value": r.get::<_, f64>(6)?,
                "raw_counter": r.get::<_, Option<i64>>(7)?,
                "unit": r.get::<_, String>(8)?,
                "status": r.get::<_, String>(9)?,
                "quality": r.get::<_, String>(10)?,
                "probe_id": r.get::<_, Option<String>>(11)?,
                "timestamp": r.get::<_, String>(12)?,
                "timestamp_utc": r.get::<_, Option<String>>(13)?,
            }))
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn get_channel_baselines(&self) -> Result<Vec<serde_json::Value>> {
        self.get_channel_baselines_bounded(None, None, None, None, false)
    }

    pub fn get_channel_baselines_bounded(
        &self,
        start_date: Option<&str>,
        end_date: Option<&str>,
        allowed_ids: Option<&HashSet<String>>,
        device_names_by_id: Option<&BTreeMap<String, String>>,
        empty_matches_nothing: bool,
    ) -> Result<Vec<serde_json::Value>> {
        if empty_matches_nothing && allowed_ids.is_some_and(|s| s.is_empty()) {
            return Ok(Vec::new());
        }
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT device_id, device_name, channel_name, value, unit, status, timestamp, attachment_id, channel_id, raw_counter, COALESCE(quality, 'measured'), timestamp_utc
             FROM channel_samples ORDER BY COALESCE(timestamp_utc, timestamp) DESC, rowid DESC",
        )?;
        // Group strictly by (stable_device_key, stable_channel_key) so label edits & duplicate names do not merge series (P0-3).
        #[derive(Clone)]
        struct ChanPt {
            val: f64,
            min_val: f64,
            max_val: f64,
            weight: u64,
            raw_counter: Option<i64>,
            unit: String,
            status: String,
            quality: String,
            ts: String,
            display_name: String,
            att_id: Option<String>,
            ch_id: Option<String>,
        }
        let mut series: BTreeMap<(String, String, String), Vec<ChanPt>> = BTreeMap::new();
        let mut raw_seen_buckets: HashSet<(String, String, i64)> = HashSet::new();
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, Option<String>>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, f64>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, Option<String>>(8)?,
                row.get::<_, Option<i64>>(9)?,
                row.get::<_, String>(10)?,
                row.get::<_, Option<String>>(11)?,
            ))
        })?;
        for r in rows {
            let (did, dev, ch, val, unit, st, ts, att_id, ch_id, raw_counter, quality, ts_utc) = r?;
            if !val.is_finite() {
                continue;
            }
            let effective_ts = ts_utc.as_deref().unwrap_or(&ts);
            if start_date.is_some() || end_date.is_some() {
                let Some(d_part) = effective_ts.get(..10) else {
                    continue;
                };
                if d_part.len() != 10 {
                    continue;
                }
                if let Some(sdate) = start_date {
                    if d_part < sdate {
                        continue;
                    }
                }
                if let Some(edate) = end_date {
                    if d_part > edate {
                        continue;
                    }
                }
            }
            let (dev_key, display_dev) = if let Some(ref id) = did {
                if let Some(ids) = allowed_ids {
                    if !ids.contains(id) {
                        continue;
                    }
                }
                let name = device_names_by_id
                    .and_then(|m| m.get(id).cloned())
                    .unwrap_or(dev);
                (id.clone(), name)
            } else {
                if let Some(ids) = allowed_ids {
                    let matching: Vec<_> = device_names_by_id
                        .map(|m| m.iter().filter(|(k, v)| ids.contains(*k) && *v == &dev).collect())
                        .unwrap_or_default();
                    if matching.len() != 1 {
                        continue;
                    }
                }
                (format!("legacy:{dev}"), dev)
            };
            let stable_ch_key = ch_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| ch.clone());
            if let Some(dt) = crate::tz::parse_observation_utc(effective_ts) {
                let b300 = dt.timestamp().div_euclid(300) * 300;
                raw_seen_buckets.insert((dev_key.clone(), stable_ch_key.clone(), b300));
            }
            series
                .entry((dev_key, display_dev, stable_ch_key))
                .or_default()
                .push(ChanPt {
                    val,
                    min_val: val,
                    max_val: val,
                    weight: 1,
                    raw_counter,
                    unit,
                    status: st,
                    quality,
                    ts: effective_ts.to_string(),
                    display_name: ch,
                    att_id,
                    ch_id,
                });
        }

        // Stitch 5m rolled-up history for buckets whose raw rows were expired/compacted without double-counting.
        let mut rstmt = conn.prepare(
            "SELECT device_id, attachment_id, channel_id, channel_name, unit, bucket_start_utc, min_val, max_val, sum_val, sample_count, up_count, warn_count, down_count
             FROM channel_rollups WHERE bucket_secs = 300 ORDER BY bucket_start_utc DESC",
        )?;
        let r_rows = rstmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, f64>(6)?,
                row.get::<_, f64>(7)?,
                row.get::<_, f64>(8)?,
                row.get::<_, i64>(9)?,
                row.get::<_, i64>(10)?,
                row.get::<_, i64>(11)?,
                row.get::<_, i64>(12)?,
            ))
        })?;
        for r in r_rows {
            let (did, att_id, ch_id, ch_name, unit, b_utc, min_v, max_v, sum_v, cnt, up_c, warn_c, down_c) = r?;
            if cnt <= 0 || !sum_v.is_finite() {
                continue;
            }
            if let Some(ids) = allowed_ids {
                if !ids.contains(&did) {
                    continue;
                }
            }
            if let Some(d_part) = b_utc.get(..10) {
                if let Some(sdate) = start_date {
                    if d_part < sdate {
                        continue;
                    }
                }
                if let Some(edate) = end_date {
                    if d_part > edate {
                        continue;
                    }
                }
            }
            if let Some(dt) = crate::tz::parse_observation_utc(&b_utc) {
                let b300 = dt.timestamp().div_euclid(300) * 300;
                if raw_seen_buckets.contains(&(did.clone(), ch_id.clone(), b300)) {
                    continue;
                }
            }
            let display_dev = device_names_by_id
                .and_then(|m| m.get(&did).cloned())
                .unwrap_or_else(|| did.clone());
            let avg = sum_v / cnt as f64;
            let st = if down_c > 0 {
                "Down"
            } else if warn_c > 0 {
                "Warning"
            } else if up_c > 0 {
                "Up"
            } else {
                "Unknown"
            }
            .to_string();
            series
                .entry((did, display_dev, ch_id.clone()))
                .or_default()
                .push(ChanPt {
                    val: avg,
                    min_val: min_v,
                    max_val: max_v,
                    weight: cnt as u64,
                    raw_counter: None,
                    unit,
                    status: st,
                    quality: "rollup_5m".into(),
                    ts: b_utc,
                    display_name: ch_name,
                    att_id: Some(att_id),
                    ch_id: Some(ch_id),
                });
        }

        let mut baselines = Vec::new();
        for ((dev_key, dev, stable_ch), mut vals) in series {
            if vals.is_empty() {
                continue;
            }
            vals.sort_by(|a, b| b.ts.cmp(&a.ts));
            let total_weight: u64 = vals.iter().map(|v| v.weight.max(1)).sum();
            let n = total_weight.max(1) as f64;
            let mean = vals.iter().map(|v| v.val * v.weight.max(1) as f64).sum::<f64>() / n;
            let var = vals
                .iter()
                .map(|v| (v.val - mean).powi(2) * v.weight.max(1) as f64)
                .sum::<f64>()
                / n;
            let stddev = var.sqrt();
            let min = vals.iter().map(|v| v.min_val).fold(f64::INFINITY, f64::min);
            let max = vals.iter().map(|v| v.max_val).fold(f64::NEG_INFINITY, f64::max);
            let newest = &vals[0];
            let z = if stddev > 0.0001 {
                (newest.val - mean) / stddev
            } else {
                0.0
            };
            let anomaly = total_weight >= 5 && z.abs() > 2.0;
            baselines.push(serde_json::json!({
                "device_id": dev_key,
                "device_name": dev,
                "attachment_id": newest.att_id,
                "channel_id": newest.ch_id.clone().unwrap_or(stable_ch),
                "channel_name": newest.display_name,
                "samples": total_weight,
                "latest": (newest.val * 100.0).round() / 100.0,
                "latest_raw_counter": newest.raw_counter,
                "mean": (mean * 100.0).round() / 100.0,
                "stddev": (stddev * 100.0).round() / 100.0,
                "min": (min * 100.0).round() / 100.0,
                "max": (max * 100.0).round() / 100.0,
                "unit": newest.unit,
                "status": newest.status,
                "quality": newest.quality,
                "z_score": (z * 100.0).round() / 100.0,
                "anomaly": anomaly,
                "last_seen": newest.ts,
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
        let stored = conn.query_row(
            "SELECT id, name, description, parent_group, created_at FROM device_groups WHERE name=?1",
            params![name],
            |row| {
                Ok(DeviceGroup {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    description: row.get(2)?,
                    parent_group: row.get(3)?,
                    created_at: row.get(4)?,
                })
            },
        )?;
        Self::bump_config_version_conn(&conn);
        Ok(stored)
    }

    pub fn ensure_device_group(&self, name: &str) -> Result<()> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let conn = self.conn.lock().unwrap();
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT OR IGNORE INTO device_groups (id, name, description, parent_group, created_at) VALUES (?1,?2,'',NULL,?3)",
            params![id, trimmed, now],
        )?;
        Ok(())
    }

    pub fn delete_device_group(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM device_groups WHERE id=?1", params![id])?;
        Self::bump_config_version_conn(&conn);
        Ok(())
    }

    pub fn get_channel_samples_for_device(
        &self,
        device_name: &str,
        channel_name: Option<&str>,
        limit: usize,
    ) -> Result<Vec<serde_json::Value>> {
        self.get_channel_samples_for_device_id(None, device_name, channel_name, limit)
    }

    pub fn get_channel_samples_for_device_id(
        &self,
        device_id: Option<&str>,
        device_name: &str,
        channel_name: Option<&str>,
        limit: usize,
    ) -> Result<Vec<serde_json::Value>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT channel_name, value, unit, status, timestamp, attachment_id, channel_id, raw_counter, COALESCE(quality, 'measured'), probe_id, timestamp_utc
             FROM channel_samples
             WHERE ((?1 IS NOT NULL AND device_id=?1) OR (device_id IS NULL AND device_name=?2))
               AND (?3 IS NULL OR channel_id=?3 OR attachment_id=?3 OR channel_name=?3)
             ORDER BY rowid DESC LIMIT ?4",
        )?;
        let rows = stmt.query_map(params![device_id, device_name, channel_name, limit as i64], |r| {
            Ok(serde_json::json!({
                "channel_name": r.get::<_, String>(0)?,
                "value": r.get::<_, f64>(1)?,
                "unit": r.get::<_, String>(2)?,
                "status": r.get::<_, String>(3)?,
                "timestamp": r.get::<_, String>(4)?,
                "attachment_id": r.get::<_, Option<String>>(5)?,
                "channel_id": r.get::<_, Option<String>>(6)?,
                "raw_counter": r.get::<_, Option<i64>>(7)?,
                "quality": r.get::<_, String>(8)?,
                "probe_id": r.get::<_, Option<String>>(9)?,
                "timestamp_utc": r.get::<_, Option<String>>(10)?,
            }))
        })?;
        let mut out: Vec<serde_json::Value> = rows.filter_map(|x| x.ok()).collect();
        out.reverse();
        Ok(out)
    }

    pub fn get_traffic_counter_baseline(&self, device_id: &str, sensor_key: &str) -> Result<Option<(u64, String)>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT last_octets, last_observed_utc FROM traffic_counter_baselines WHERE device_id=?1 AND sensor_key=?2",
            params![device_id, sensor_key],
            |r| Ok((r.get::<_, i64>(0)?.max(0) as u64, r.get::<_, String>(1)?)),
        )
        .optional()
    }

    pub fn set_traffic_counter_baseline(&self, device_id: &str, sensor_key: &str, octets: u64, observed_utc: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO traffic_counter_baselines (device_id, sensor_key, last_octets, last_observed_utc)
             VALUES (?1,?2,?3,?4)
             ON CONFLICT(device_id, sensor_key) DO UPDATE SET last_octets=excluded.last_octets, last_observed_utc=excluded.last_observed_utc",
            params![device_id, sensor_key, octets.min(i64::MAX as u64) as i64, observed_utc],
        )?;
        Ok(())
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
        self.record_traffic_volume_sample(
            device_id,
            device_name,
            sensor_key,
            rate_mbps,
            bytes_delta,
            timestamp_utc,
            None,
            None,
            Some(timestamp_utc),
            0.0,
            "measured_counter",
            false,
        )
        .map(|_| ())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_traffic_volume_sample(
        &self,
        device_id: &str,
        device_name: &str,
        sensor_key: &str,
        rate_mbps: f64,
        bytes_delta: i64,
        timestamp_utc: &str,
        sample_key: Option<&str>,
        window_start_utc: Option<&str>,
        window_end_utc: Option<&str>,
        interval_secs: f64,
        accounting_mode: &str,
        is_estimated: bool,
    ) -> Result<bool> {
        if !rate_mbps.is_finite() || rate_mbps < 0.0 || bytes_delta < 0 {
            return Ok(false);
        }
        let conn = self.conn.lock().unwrap();
        let id = Uuid::new_v4().to_string();
        let inserted = conn.execute(
            "INSERT OR IGNORE INTO traffic_ledger (id, device_id, device_name, sensor_key, rate_mbps, bytes_delta, timestamp_utc, sample_key, window_start_utc, window_end_utc, interval_secs, accounting_mode, is_estimated)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            params![
                id,
                device_id,
                device_name,
                sensor_key,
                rate_mbps,
                bytes_delta,
                timestamp_utc,
                sample_key,
                window_start_utc,
                window_end_utc,
                interval_secs,
                accounting_mode,
                is_estimated as i64
            ],
        )?;
        Ok(inserted > 0)
    }

    pub fn sum_traffic_volume_mb(&self, device_id: &str, since_iso: &str) -> Result<(f64, f64, usize)> {
        let now_iso = (Utc::now() + chrono::Duration::seconds(1)).to_rfc3339();
        self.sum_traffic_volume_mb_at(device_id, since_iso, &now_iso)
    }

    pub fn sum_traffic_volume_mb_at(
        &self,
        device_id: &str,
        since_iso: &str,
        until_exclusive_iso: &str,
    ) -> Result<(f64, f64, usize)> {
        let mut scope = HashSet::new();
        scope.insert(device_id.to_string());
        let rows = self.get_traffic_volume_summary_bounded(
            since_iso,
            until_exclusive_iso,
            Some(&scope),
            None,
            true,
        )?;
        if let Some(first) = rows.first() {
            let bytes = first["total_bytes"].as_i64().unwrap_or(0) as f64;
            let avg = first["avg_mbps"].as_f64().unwrap_or(0.0);
            let cnt = first["samples"].as_u64().unwrap_or(0) as usize;
            Ok((bytes / 1_048_576.0, avg, cnt))
        } else {
            Ok((0.0, 0.0, 0))
        }
    }

    pub fn get_traffic_volume_summary(&self, since_iso: &str) -> Result<Vec<serde_json::Value>> {
        let end_iso = (Utc::now() + chrono::Duration::seconds(1)).to_rfc3339();
        self.get_traffic_volume_summary_bounded(since_iso, &end_iso, None, None, false)
    }

    pub fn get_traffic_volume_summary_bounded(
        &self,
        start_utc_iso: &str,
        end_exclusive_utc_iso: &str,
        allowed_ids: Option<&HashSet<String>>,
        device_names_by_id: Option<&BTreeMap<String, String>>,
        empty_matches_nothing: bool,
    ) -> Result<Vec<serde_json::Value>> {
        if empty_matches_nothing && allowed_ids.is_some_and(|s| s.is_empty()) {
            return Ok(Vec::new());
        }
        let start_dt = DateTime::parse_from_rfc3339(start_utc_iso).ok().map(|d| d.with_timezone(&Utc));
        let end_dt = DateTime::parse_from_rfc3339(end_exclusive_utc_iso).ok().map(|d| d.with_timezone(&Utc));
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT device_id, device_name, sensor_key, rate_mbps, bytes_delta, timestamp_utc, window_end_utc, COALESCE(is_estimated, 1)
             FROM traffic_ledger",
        )?;

        #[derive(Default)]
        struct TAcc {
            name: String,
            sensor_keys: BTreeMap<String, usize>,
            measured_bytes: i64,
            estimated_bytes: i64,
            rate_sum: f64,
            peak_mbps: f64,
            samples: usize,
        }
        let mut by_dev: BTreeMap<String, TAcc> = BTreeMap::new();
        let mut seen_traffic_buckets: HashSet<(String, String, i64)> = HashSet::new();

        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, f64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, i64>(7)? != 0,
            ))
        })?;
        for r in rows {
            let (did, dname, skey, rate, bytes, ts_utc, w_end_utc, is_est) = r?;
            if let Some(ids) = allowed_ids {
                if !ids.contains(&did) {
                    continue;
                }
            }
            if !rate.is_finite() || rate < 0.0 || bytes < 0 {
                continue;
            }
            let obs_str = w_end_utc.as_deref().unwrap_or(&ts_utc);
            if let (Some(s), Some(e)) = (start_dt, end_dt) {
                let Some(obs_dt) = DateTime::parse_from_rfc3339(obs_str).ok().map(|d| d.with_timezone(&Utc)) else {
                    continue;
                };
                if obs_dt < s || obs_dt >= e {
                    continue;
                }
            }
            if let Some(obs_dt) = crate::tz::parse_observation_utc(obs_str) {
                let b300 = obs_dt.timestamp().div_euclid(300) * 300;
                seen_traffic_buckets.insert((did.clone(), skey.clone(), b300));
            }
            let entry = by_dev.entry(did.clone()).or_default();
            entry.name = device_names_by_id
                .and_then(|m| m.get(&did).cloned())
                .unwrap_or(dname);
            *entry.sensor_keys.entry(skey).or_insert(0) += 1;
            if is_est {
                entry.estimated_bytes = entry.estimated_bytes.saturating_add(bytes);
            } else {
                entry.measured_bytes = entry.measured_bytes.saturating_add(bytes);
            }
            entry.rate_sum += rate;
            if rate > entry.peak_mbps {
                entry.peak_mbps = rate;
            }
            entry.samples += 1;
        }

        // Stitch rolled-up traffic buckets strictly non-overlapping with raw rows
        let mut rstmt = conn.prepare(
            "SELECT device_id, sensor_key, bucket_start_utc, measured_bytes_sum, estimated_bytes_sum, rate_sum, max_rate_mbps, sample_count
             FROM traffic_rollups WHERE bucket_secs = 300",
        )?;
        let rrows = rstmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, f64>(5)?,
                r.get::<_, f64>(6)?,
                r.get::<_, i64>(7)?,
            ))
        })?;
        for r in rrows {
            let (did, skey, b_utc, m_bytes, e_bytes, rate_sum, max_rate, cnt) = r?;
            if cnt <= 0 {
                continue;
            }
            if let Some(ids) = allowed_ids {
                if !ids.contains(&did) {
                    continue;
                }
            }
            let Some(bdt) = crate::tz::parse_observation_utc(&b_utc) else {
                continue;
            };
            if let (Some(s), Some(e)) = (start_dt, end_dt) {
                if bdt < s || bdt >= e {
                    continue;
                }
            }
            let b300 = bdt.timestamp().div_euclid(300) * 300;
            if seen_traffic_buckets.contains(&(did.clone(), skey.clone(), b300)) {
                continue;
            }
            let entry = by_dev.entry(did.clone()).or_default();
            if entry.name.is_empty() {
                entry.name = device_names_by_id
                    .and_then(|m| m.get(&did).cloned())
                    .unwrap_or_else(|| did.clone());
            }
            *entry.sensor_keys.entry(skey).or_insert(0) += cnt as usize;
            entry.measured_bytes = entry.measured_bytes.saturating_add(m_bytes.max(0));
            entry.estimated_bytes = entry.estimated_bytes.saturating_add(e_bytes.max(0));
            entry.rate_sum += rate_sum;
            if max_rate > entry.peak_mbps {
                entry.peak_mbps = max_rate;
            }
            entry.samples += cnt as usize;
        }

        let mut out: Vec<serde_json::Value> = by_dev
            .into_iter()
            .map(|(did, acc)| {
                let total_bytes = acc.measured_bytes.saturating_add(acc.estimated_bytes);
                let total_mb = (total_bytes as f64 / 1_048_576.0 * 100.0).round() / 100.0;
                let measured_mb = (acc.measured_bytes as f64 / 1_048_576.0 * 100.0).round() / 100.0;
                let estimated_mb = (acc.estimated_bytes as f64 / 1_048_576.0 * 100.0).round() / 100.0;
                let avg_mbps = if acc.samples > 0 {
                    (acc.rate_sum / acc.samples as f64 * 100.0).round() / 100.0
                } else {
                    0.0
                };
                let accounting_mode = if acc.measured_bytes > 0 && acc.estimated_bytes == 0 {
                    "measured_counter"
                } else if acc.measured_bytes > 0 && acc.estimated_bytes > 0 {
                    "mixed"
                } else {
                    "estimated_rate"
                };
                let primary_sensor = acc.sensor_keys.keys().next().cloned().unwrap_or_else(|| "core:Bandwidth".into());
                serde_json::json!({
                    "device_id": did,
                    "device_name": acc.name,
                    "sensor_key": primary_sensor,
                    "total_bytes": total_bytes,
                    "measured_bytes": acc.measured_bytes,
                    "estimated_bytes": acc.estimated_bytes,
                    "total_mb": total_mb,
                    "transferred_mb": total_mb,
                    "measured_mb": measured_mb,
                    "estimated_mb": estimated_mb,
                    "accounting_mode": accounting_mode,
                    "avg_mbps": avg_mbps,
                    "peak_mbps": (acc.peak_mbps * 100.0).round() / 100.0,
                    "samples": acc.samples,
                })
            })
            .collect();
        out.sort_by(|a, b| {
            b["total_bytes"]
                .as_i64()
                .unwrap_or(0)
                .cmp(&a["total_bytes"].as_i64().unwrap_or(0))
        });
        Ok(out)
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
        Self::bump_config_version_conn(&conn);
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
        Self::bump_config_version_conn(&conn);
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
        Self::bump_config_version_conn(&conn);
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
        Self::bump_config_version_conn(&conn);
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
        Self::bump_config_version_conn(&conn);
        Ok(ReportTemplate {
            id,
            created_at: now,
            ..tpl.clone()
        })
    }

    pub fn delete_report_template(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM report_templates WHERE id=?1", [id])?;
        Self::bump_config_version_conn(&conn);
        Ok(())
    }

    pub fn get_report_schedules(&self) -> Result<Vec<ReportSchedule>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, name, template_id, team, frequency, period_days, recipients, deliver_email, deliver_webhook, enabled, COALESCE(timezone, 'UTC'), last_run_at, next_run_at, last_delivery_status, last_delivery_error, COALESCE(retry_count, 0), COALESCE(max_retries, 3), last_claimed_slot, created_at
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
                timezone: row.get::<_, String>(10).unwrap_or_else(|_| "UTC".into()),
                last_run_at: row.get(11)?,
                next_run_at: row.get(12)?,
                last_delivery_status: row.get(13)?,
                last_delivery_error: row.get(14)?,
                retry_count: row.get::<_, i64>(15)?.max(0) as u32,
                max_retries: row.get::<_, i64>(16)?.max(0) as u32,
                last_claimed_slot: row.get(17)?,
                created_at: row.get(18)?,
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
        let tz = if sched.timezone.trim().is_empty() {
            "UTC".to_string()
        } else {
            sched.timezone.trim().to_string()
        };
        conn.execute(
            "INSERT INTO report_schedules (id, name, template_id, team, frequency, period_days, recipients, deliver_email, deliver_webhook, enabled, timezone, last_run_at, next_run_at, last_delivery_status, last_delivery_error, retry_count, max_retries, last_claimed_slot, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)
             ON CONFLICT(id) DO UPDATE SET
               name=excluded.name, template_id=excluded.template_id, team=excluded.team, frequency=excluded.frequency,
               period_days=excluded.period_days, recipients=excluded.recipients, deliver_email=excluded.deliver_email,
               deliver_webhook=excluded.deliver_webhook, enabled=excluded.enabled, timezone=excluded.timezone,
               last_run_at=excluded.last_run_at, next_run_at=excluded.next_run_at,
               last_delivery_status=excluded.last_delivery_status, last_delivery_error=excluded.last_delivery_error,
               retry_count=excluded.retry_count, max_retries=excluded.max_retries, last_claimed_slot=excluded.last_claimed_slot",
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
                tz,
                sched.last_run_at,
                next_run,
                sched.last_delivery_status,
                sched.last_delivery_error,
                sched.retry_count as i64,
                sched.max_retries as i64,
                sched.last_claimed_slot,
                created_at
            ],
        )?;
        Self::bump_config_version_conn(&conn);
        Ok(ReportSchedule {
            id,
            timezone: tz,
            next_run_at: next_run,
            created_at,
            max_retries: sched.max_retries,
            ..sched.clone()
        })
    }

    pub fn claim_report_schedule_slot(
        &self,
        sched_id: &str,
        slot_key: &str,
        next_run_iso: &str,
        now_iso: &str,
        force_manual: bool,
    ) -> Result<bool> {
        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction()?;
        let row: Option<(i64, String, Option<String>, Option<String>)> = tx
            .query_row(
                "SELECT enabled, next_run_at, last_claimed_slot, last_run_at FROM report_schedules WHERE id=?1",
                [sched_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .ok();
        let Some((enabled, cur_next, cur_claimed, cur_last_run)) = row else {
            return Ok(false);
        };
        if cur_claimed.as_deref() == Some(slot_key) {
            return Ok(false);
        }
        // Reject concurrent/duplicate execution if this schedule just ran in the last 5 seconds.
        if let (Some(last_s), Ok(now_dt)) = (
            cur_last_run.as_deref().and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok()),
            DateTime::parse_from_rfc3339(now_iso.trim()),
        ) {
            let age_ms = (now_dt.with_timezone(&Utc) - last_s.with_timezone(&Utc)).num_milliseconds();
            if (0..5_000).contains(&age_ms) {
                return Ok(false);
            }
        }
        if !force_manual {
            if enabled == 0 {
                return Ok(false);
            }
            if !cur_next.trim().is_empty() {
                let due = match (
                    DateTime::parse_from_rfc3339(cur_next.trim()),
                    DateTime::parse_from_rfc3339(now_iso.trim()),
                ) {
                    (Ok(n), Ok(now)) => n.with_timezone(&Utc) <= now.with_timezone(&Utc),
                    _ => cur_next.as_str() <= now_iso,
                };
                if !due {
                    return Ok(false);
                }
            }
        }
        let changed = tx.execute(
            "UPDATE report_schedules SET last_run_at=?2, next_run_at=?3, last_claimed_slot=?4
             WHERE id=?1 AND COALESCE(last_claimed_slot,'') != ?4",
            params![sched_id, now_iso, next_run_iso, slot_key],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    pub fn delete_report_schedule(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM report_schedules WHERE id=?1", [id])?;
        Self::bump_config_version_conn(&conn);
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
        let email_st = if rep.email_status.is_empty() { "skipped" } else { &rep.email_status };
        let wh_st = if rep.webhook_status.is_empty() { "skipped" } else { &rep.webhook_status };
        let del_st = if rep.delivery_state.is_empty() { "manual" } else { &rep.delivery_state };
        conn.execute(
            "INSERT INTO generated_reports (id, schedule_id, template_id, template_name, team, period_start, period_end, format, summary_json, rendered_html, rendered_csv, sla_met, recipients_notified, email_status, email_error, email_attempted_at, webhook_status, webhook_error, webhook_attempted_at, delivery_attempts, delivery_state, generated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)",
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
                email_st,
                rep.email_error,
                rep.email_attempted_at,
                wh_st,
                rep.webhook_error,
                rep.webhook_attempted_at,
                rep.delivery_attempts as i64,
                del_st,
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
            email_status: email_st.to_string(),
            webhook_status: wh_st.to_string(),
            delivery_state: del_st.to_string(),
            ..rep.clone()
        })
    }

    pub fn update_generated_report_delivery(&self, rep: &GeneratedReport) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE generated_reports SET
               recipients_notified=?2,
               email_status=?3, email_error=?4, email_attempted_at=?5,
               webhook_status=?6, webhook_error=?7, webhook_attempted_at=?8,
               delivery_attempts=?9, delivery_state=?10
             WHERE id=?1",
            params![
                rep.id,
                rep.recipients_notified,
                rep.email_status,
                rep.email_error,
                rep.email_attempted_at,
                rep.webhook_status,
                rep.webhook_error,
                rep.webhook_attempted_at,
                rep.delivery_attempts as i64,
                rep.delivery_state,
            ],
        )?;
        Ok(())
    }

    pub fn get_generated_reports(&self, limit: usize) -> Result<Vec<GeneratedReport>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, schedule_id, template_id, template_name, team, period_start, period_end, format, summary_json, '', '', sla_met, recipients_notified, COALESCE(email_status,'skipped'), email_error, email_attempted_at, COALESCE(webhook_status,'skipped'), webhook_error, webhook_attempted_at, COALESCE(delivery_attempts,0), COALESCE(delivery_state,'manual'), generated_at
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
                email_status: row.get(13)?,
                email_error: row.get(14)?,
                email_attempted_at: row.get(15)?,
                webhook_status: row.get(16)?,
                webhook_error: row.get(17)?,
                webhook_attempted_at: row.get(18)?,
                delivery_attempts: row.get::<_, i64>(19)?.max(0) as u32,
                delivery_state: row.get(20)?,
                generated_at: row.get(21)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn get_generated_report_by_id(&self, id: &str) -> Result<Option<GeneratedReport>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, schedule_id, template_id, template_name, team, period_start, period_end, format, summary_json, rendered_html, rendered_csv, sla_met, recipients_notified, COALESCE(email_status,'skipped'), email_error, email_attempted_at, COALESCE(webhook_status,'skipped'), webhook_error, webhook_attempted_at, COALESCE(delivery_attempts,0), COALESCE(delivery_state,'manual'), generated_at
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
                    email_status: row.get(13)?,
                    email_error: row.get(14)?,
                    email_attempted_at: row.get(15)?,
                    webhook_status: row.get(16)?,
                    webhook_error: row.get(17)?,
                    webhook_attempted_at: row.get(18)?,
                    delivery_attempts: row.get::<_, i64>(19)?.max(0) as u32,
                    delivery_state: row.get(20)?,
                    generated_at: row.get(21)?,
                })
            },
        )
        .optional()
    }

    pub fn get_retryable_generated_reports(&self, max_attempts: u32) -> Result<Vec<GeneratedReport>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, schedule_id, template_id, template_name, team, period_start, period_end, format, summary_json, rendered_html, rendered_csv, sla_met, recipients_notified, COALESCE(email_status,'skipped'), email_error, email_attempted_at, COALESCE(webhook_status,'skipped'), webhook_error, webhook_attempted_at, COALESCE(delivery_attempts,0), COALESCE(delivery_state,'manual'), generated_at
             FROM generated_reports
             WHERE schedule_id IS NOT NULL
               AND delivery_state IN ('failed', 'partial_failure')
               AND COALESCE(delivery_attempts, 0) < ?1
             ORDER BY generated_at DESC LIMIT 20",
        )?;
        let rows = stmt.query_map([max_attempts.max(1) as i64], |row| {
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
                email_status: row.get(13)?,
                email_error: row.get(14)?,
                email_attempted_at: row.get(15)?,
                webhook_status: row.get(16)?,
                webhook_error: row.get(17)?,
                webhook_attempted_at: row.get(18)?,
                delivery_attempts: row.get::<_, i64>(19)?.max(0) as u32,
                delivery_state: row.get(20)?,
                generated_at: row.get(21)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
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

    pub fn bump_config_version_conn(conn: &Connection) {
        let current: u64 = conn
            .query_row("SELECT value FROM site_settings WHERE key='cluster_config_version'", [], |r| r.get::<_, String>(0))
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        let next = current.saturating_add(1).to_string();
        let _ = conn.execute(
            "INSERT INTO site_settings (key, value) VALUES ('cluster_config_version', ?1)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [next],
        );
    }

    pub fn get_device_alert_state(&self, device_id: &str) -> Result<Option<DeviceAlertState>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT device_id, last_health, alerted_down, last_checked_utc, last_source FROM device_alert_states WHERE device_id=?1",
            [device_id],
            |r| {
                Ok(DeviceAlertState {
                    device_id: r.get(0)?,
                    last_health: r.get(1)?,
                    alerted_down: r.get::<_, i64>(2)? != 0,
                    last_checked_utc: r.get(3)?,
                    last_source: r.get(4)?,
                })
            },
        )
        .optional()
    }

    pub fn get_all_device_alert_states(&self) -> Result<Vec<DeviceAlertState>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT device_id, last_health, alerted_down, last_checked_utc, last_source FROM device_alert_states",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(DeviceAlertState {
                device_id: r.get(0)?,
                last_health: r.get(1)?,
                alerted_down: r.get::<_, i64>(2)? != 0,
                last_checked_utc: r.get(3)?,
                last_source: r.get(4)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn upsert_device_alert_state(&self, st: &DeviceAlertState) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO device_alert_states (device_id, last_health, alerted_down, last_checked_utc, last_source)
             VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(device_id) DO UPDATE SET
               last_health=excluded.last_health,
               alerted_down=excluded.alerted_down,
               last_checked_utc=excluded.last_checked_utc,
               last_source=excluded.last_source",
            params![
                st.device_id,
                st.last_health,
                st.alerted_down as i64,
                st.last_checked_utc,
                st.last_source
            ],
        )?;
        Ok(())
    }

    pub fn claim_probe_result_id(
        &self,
        result_key: &str,
        probe_id: &str,
        device_id: &str,
        checked_at_utc: &str,
    ) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        let inserted = conn.execute(
            "INSERT OR IGNORE INTO ingested_probe_results (result_key, probe_id, device_id, checked_at_utc, ingested_at_utc)
             VALUES (?1,?2,?3,?4,?5)",
            params![result_key, probe_id, device_id, checked_at_utc, now],
        )?;
        Ok(inserted > 0)
    }

    pub fn apply_replicated_state(
        &self,
        leader_id: &str,
        leader_term: u64,
        config_version: u64,
        devices: &[Device],
        groups: &[DeviceGroup],
        alert_rules: &[AlertRule],
        alert_rule_states: &[AlertRuleState],
        device_alert_states: &[DeviceAlertState],
        dashboards: &[CustomDashboard],
        report_templates: &[ReportTemplate],
        report_schedules: &[ReportSchedule],
        maintenance_windows: &[MaintenanceWindow],
        remote_probes: &[RemoteProbe],
    ) -> Result<bool> {
        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction()?;

        let local_term: u64 = tx
            .query_row("SELECT value FROM site_settings WHERE key='cluster_term'", [], |r| r.get::<_, String>(0))
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        let applied_term: u64 = tx
            .query_row("SELECT value FROM site_settings WHERE key='cluster_replicated_term'", [], |r| r.get::<_, String>(0))
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let applied_ver: u64 = tx
            .query_row("SELECT value FROM site_settings WHERE key='cluster_config_version'", [], |r| r.get::<_, String>(0))
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let current_leader: Option<String> = tx
            .query_row("SELECT value FROM site_settings WHERE key='cluster_leader_id'", [], |r| r.get(0))
            .optional()?;

        // Reject snapshots from stale terms, mismatched leader in same term, or non-newer versions.
        if leader_term < local_term || leader_term < applied_term {
            return Ok(false);
        }
        if leader_term == local_term {
            if let Some(ref cur) = current_leader {
                if !cur.is_empty() && cur != leader_id {
                    return Ok(false);
                }
            }
        }
        if leader_term == applied_term && config_version <= applied_ver {
            return Ok(false);
        }

        let ws_id: String = tx.query_row("SELECT id FROM workspaces LIMIT 1", [], |r| r.get(0))?;

        // Replicate devices while keeping existing status telemetry intact when unchanged, replacing deleted ones.
        let keep_dev_ids: HashSet<String> = devices.iter().filter_map(|d| d.id.clone()).collect();
        let existing_dev_ids: Vec<String> = {
            let mut st = tx.prepare("SELECT id FROM devices")?;
            let out = st.query_map([], |r| r.get(0))?.filter_map(|x| x.ok()).collect();
            out
        };
        for old_id in existing_dev_ids {
            if !keep_dev_ids.contains(&old_id) {
                tx.execute("DELETE FROM devices WHERE id=?1", [&old_id])?;
            }
        }
        for dev in devices {
            let Some(ref did) = dev.id else { continue };
            let sensors_json = serde_json::to_string(&dev.sensors).unwrap_or_else(|_| "[]".into());
            let prtg_json = serde_json::to_string(&dev.prtg_sensors).unwrap_or_else(|_| "[]".into());
            let inst_json = serde_json::to_string(&dev.sensor_instances).unwrap_or_else(|_| "[]".into());
            let sset_json = serde_json::to_string(&dev.sensor_settings).unwrap_or_else(|_| "{}".into());
            let sread_json = serde_json::to_string(&dev.sensor_readings).unwrap_or_else(|_| "{}".into());
            let (norm_cat, norm_groups) = Device::normalize_groups_list(&dev.category, &dev.groups);
            let groups_json = serde_json::to_string(&norm_groups).unwrap_or_else(|_| "[]".into());
            tx.execute(
                "INSERT INTO devices (id, workspace_id, name, ip, category, sensors, http_path, ws_url, disk_path, port, snmp_community, parent_device, prtg_sensors, paused, sensor_settings, sensor_readings, snmp_version, snmp_username, snmp_security_level, snmp_auth_protocol, snmp_auth_password, snmp_priv_protocol, snmp_priv_password, credential_username, credential_password, cloud_region, insecure_tls, probe_id, probe_policy, sensor_instances, health_status, ping_status, port_status, http_status, bandwidth_usage, ssl_status, dns_status, db_status, ssh_status, smtp_status, ntp_status, ftp_status, jitter_status, http_latency, packet_loss, cpu_load, disk_space, ws_status, groups)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30,?31,?32,?33,?34,?35,?36,?37,?38,?39,?40,?41,?42,?43,?44,?45,?46,?47,?48,?49)
                 ON CONFLICT(id) DO UPDATE SET
                   name=excluded.name, ip=excluded.ip, category=excluded.category, groups=excluded.groups, sensors=excluded.sensors,
                   http_path=excluded.http_path, ws_url=excluded.ws_url, disk_path=excluded.disk_path,
                   port=excluded.port, snmp_community=excluded.snmp_community,
                   parent_device=excluded.parent_device, prtg_sensors=excluded.prtg_sensors, paused=excluded.paused,
                   sensor_settings=excluded.sensor_settings, sensor_readings=excluded.sensor_readings,
                   snmp_version=excluded.snmp_version, snmp_username=excluded.snmp_username,
                   snmp_security_level=excluded.snmp_security_level, snmp_auth_protocol=excluded.snmp_auth_protocol,
                   snmp_auth_password=excluded.snmp_auth_password, snmp_priv_protocol=excluded.snmp_priv_protocol,
                   snmp_priv_password=excluded.snmp_priv_password, credential_username=excluded.credential_username,
                   credential_password=excluded.credential_password, cloud_region=excluded.cloud_region,
                   insecure_tls=excluded.insecure_tls, probe_id=excluded.probe_id, probe_policy=excluded.probe_policy,
                   sensor_instances=excluded.sensor_instances,
                   health_status=excluded.health_status, ping_status=excluded.ping_status, port_status=excluded.port_status,
                   http_status=excluded.http_status, bandwidth_usage=excluded.bandwidth_usage, ssl_status=excluded.ssl_status,
                   dns_status=excluded.dns_status, db_status=excluded.db_status, ssh_status=excluded.ssh_status,
                   smtp_status=excluded.smtp_status, ntp_status=excluded.ntp_status, ftp_status=excluded.ftp_status,
                   jitter_status=excluded.jitter_status, http_latency=excluded.http_latency, packet_loss=excluded.packet_loss,
                   cpu_load=excluded.cpu_load, disk_space=excluded.disk_space, ws_status=excluded.ws_status",
                params![
                    did, ws_id, dev.name, dev.ip, norm_cat, sensors_json, dev.http_path, dev.ws_url, dev.disk_path,
                    dev.port, dev.snmp_community, dev.parent_device, prtg_json, dev.paused as i64, sset_json, sread_json,
                    dev.snmp_version, dev.snmp_username, dev.snmp_security_level, dev.snmp_auth_protocol,
                    dev.snmp_auth_password, dev.snmp_priv_protocol, dev.snmp_priv_password,
                    dev.credential_username, dev.credential_password, dev.cloud_region,
                    dev.insecure_tls as i64, dev.probe_id, dev.probe_policy.as_deref().unwrap_or("allow_central_fallback"),
                    inst_json, dev.health_status, dev.ping_status,
                    dev.port_status, dev.http_status, dev.bandwidth_usage, dev.ssl_status, dev.dns_status,
                    dev.db_status, dev.ssh_status, dev.smtp_status, dev.ntp_status, dev.ftp_status,
                    dev.jitter_status, dev.http_latency, dev.packet_loss, dev.cpu_load, dev.disk_space, dev.ws_status, groups_json
                ],
            )?;
        }

        tx.execute("DELETE FROM device_groups", [])?;
        for g in groups {
            tx.execute(
                "INSERT INTO device_groups (id, name, description, parent_group, created_at) VALUES (?1,?2,?3,?4,?5)",
                params![g.id, g.name, g.description, g.parent_group, g.created_at],
            )?;
        }

        tx.execute("DELETE FROM alert_rules", [])?;
        for r in alert_rules {
            tx.execute(
                "INSERT INTO alert_rules (id, name, enabled, device_id, device_category, sensor_key, metric, operator, threshold_value, threshold_text, window_minutes, sustained_seconds, consecutive_breaches, cooldown_minutes, severity, notify_email, notify_webhook, create_ticket, created_at, updated_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)",
                params![
                    r.id, r.name, r.enabled as i64, r.device_id, r.device_category, r.sensor_key,
                    r.metric, r.operator, r.threshold_value, r.threshold_text, r.window_minutes as i64,
                    r.sustained_seconds as i64, r.consecutive_breaches as i64, r.cooldown_minutes as i64,
                    r.severity, r.notify_email as i64, r.notify_webhook as i64, r.create_ticket as i64,
                    r.created_at, r.updated_at
                ],
            )?;
        }

        tx.execute("DELETE FROM alert_rule_states", [])?;
        for st in alert_rule_states {
            tx.execute(
                "INSERT INTO alert_rule_states (rule_id, target_key, device_id, device_name, first_breach_at, breach_count, active_alert, last_triggered_at, last_value, last_message)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![
                    st.rule_id, st.target_key, st.device_id, st.device_name, st.first_breach_at,
                    st.breach_count as i64, st.active_alert as i64, st.last_triggered_at, st.last_value, st.last_message
                ],
            )?;
        }

        tx.execute("DELETE FROM device_alert_states", [])?;
        for st in device_alert_states {
            tx.execute(
                "INSERT INTO device_alert_states (device_id, last_health, alerted_down, last_checked_utc, last_source)
                 VALUES (?1,?2,?3,?4,?5)",
                params![st.device_id, st.last_health, st.alerted_down as i64, st.last_checked_utc, st.last_source],
            )?;
        }

        tx.execute("DELETE FROM custom_dashboards", [])?;
        for d in dashboards {
            tx.execute(
                "INSERT INTO custom_dashboards (id, title, slug, description, kind, is_public, refresh_seconds, background_url, widgets_json, connections_json, created_at, updated_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                params![
                    d.id, d.title, d.slug, d.description, d.kind, d.is_public as i64, d.refresh_seconds as i64,
                    d.background_url,
                    serde_json::to_string(&d.widgets).unwrap_or_else(|_| "[]".into()),
                    serde_json::to_string(&d.connections).unwrap_or_else(|_| "[]".into()),
                    d.created_at, d.updated_at
                ],
            )?;
        }

        tx.execute("DELETE FROM report_templates", [])?;
        for t in report_templates {
            tx.execute(
                "INSERT INTO report_templates (id, name, team, description, include_sections, categories, device_ids, sla_target_pct, format, header_note, footer_note, created_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                params![
                    t.id, t.name, t.team, t.description,
                    serde_json::to_string(&t.include_sections).unwrap_or_else(|_| "[]".into()),
                    serde_json::to_string(&t.categories).unwrap_or_else(|_| "[]".into()),
                    serde_json::to_string(&t.device_ids).unwrap_or_else(|_| "[]".into()),
                    t.sla_target_pct, t.format, t.header_note, t.footer_note, t.created_at
                ],
            )?;
        }

        tx.execute("DELETE FROM report_schedules", [])?;
        for s in report_schedules {
            tx.execute(
                "INSERT INTO report_schedules (id, name, template_id, team, frequency, period_days, recipients, deliver_email, deliver_webhook, enabled, timezone, last_run_at, next_run_at, last_delivery_status, last_delivery_error, retry_count, max_retries, last_claimed_slot, created_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)",
                params![
                    s.id, s.name, s.template_id, s.team, s.frequency, s.period_days as i64, s.recipients,
                    s.deliver_email as i64, s.deliver_webhook as i64, s.enabled as i64, s.timezone,
                    s.last_run_at, s.next_run_at, s.last_delivery_status, s.last_delivery_error,
                    s.retry_count as i64, s.max_retries.max(1) as i64, s.last_claimed_slot, s.created_at
                ],
            )?;
        }

        tx.execute("DELETE FROM maintenance_windows", [])?;
        for m in maintenance_windows {
            let scope_t = if m.scope_type.is_empty() { "global" } else { m.scope_type.as_str() };
            let tz_s = if m.timezone.is_empty() { "UTC" } else { m.timezone.as_str() };
            tx.execute(
                "INSERT INTO maintenance_windows (id, workspace_id, title, start_time, end_time, suppress_alerts, scope_type, scope_value, recurrence_rule, timezone) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![m.id, ws_id, m.title, m.start_time, m.end_time, m.suppress_alerts as i64, scope_t, m.scope_value, m.recurrence_rule, tz_s],
            )?;
        }

        tx.execute("DELETE FROM remote_probes", [])?;
        for p in remote_probes {
            tx.execute(
                "INSERT INTO remote_probes (id, name, location, status, latency_ms, queue_depth, last_seen_utc, version, capabilities, assigned_groups, config_version, token_hash)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                params![
                    p.id, p.name, p.location, p.status, p.latency_ms as i64, p.queue_depth as i64,
                    p.last_seen_utc, p.version,
                    serde_json::to_string(&p.capabilities).unwrap_or_else(|_| "[]".into()),
                    serde_json::to_string(&p.assigned_groups).unwrap_or_else(|_| "[]".into()),
                    p.config_version as i64, p.token_hash
                ],
            )?;
        }

        let now = Utc::now().to_rfc3339();
        for (k, v) in [
            ("cluster_term", leader_term.to_string()),
            ("cluster_leader_id", leader_id.to_string()),
            ("cluster_replicated_term", leader_term.to_string()),
            ("cluster_config_version", config_version.to_string()),
            ("cluster_last_sync_utc", now),
            ("cluster_last_sync_status", "synced".to_string()),
        ] {
            tx.execute(
                "INSERT INTO site_settings (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![k, v],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// Atomic SQLite observation commit (P0-4): claims `result_key`, records sensor logs,
    /// typed channel samples, measured/estimated traffic deltas, current health & alert transitions,
    /// device status snapshot, and durable notification outbox intent inside ONE transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_probe_observation_tx(
        &self,
        res: &ProbeDeviceResult,
        device_name: &str,
        res_key: &str,
        source_probe_id: &str,
        obs_utc: DateTime<Utc>,
        obs_utc_iso: &str,
        sample_ts: &str,
        fallback_elapsed_secs: Option<f64>,
        fail_before_commit: bool,
    ) -> Result<ObsCommitOutcome> {
        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction()?;

        // 1. Atomic claim of result_key inside this transaction
        let now_ingested = Utc::now().to_rfc3339();
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO ingested_probe_results (result_key, probe_id, device_id, checked_at_utc, ingested_at_utc)
             VALUES (?1,?2,?3,?4,?5)",
            params![res_key, source_probe_id, res.device_id, obs_utc_iso, now_ingested],
        )?;
        if inserted == 0 {
            tx.commit()?;
            return Ok(ObsCommitOutcome::Duplicate);
        }

        // 2. Read prior alert/health state & determine out-of-order flag
        let prev_state: Option<DeviceAlertState> = tx
            .query_row(
                "SELECT device_id, last_health, alerted_down, last_checked_utc, last_source FROM device_alert_states WHERE device_id=?1",
                params![res.device_id],
                |r| {
                    Ok(DeviceAlertState {
                        device_id: r.get(0)?,
                        last_health: r.get(1)?,
                        alerted_down: r.get::<_, i64>(2)? != 0,
                        last_checked_utc: r.get(3)?,
                        last_source: r.get(4)?,
                    })
                },
            )
            .optional()?;
        let prev_obs_utc = prev_state
            .as_ref()
            .and_then(|st| DateTime::parse_from_rfc3339(st.last_checked_utc.trim()).ok())
            .map(|d| d.with_timezone(&Utc));
        let is_out_of_order = prev_obs_utc.is_some_and(|prev_dt| obs_utc < prev_dt);

        // 3. Insert historical sensor_logs entry
        let log_id = Uuid::new_v4().to_string();
        let bw_display = res
            .bandwidth_usage
            .map(|b| format!("{b:.2} Mbps"))
            .unwrap_or_else(|| "N/A".into());
        tx.execute(
            "INSERT INTO sensor_logs (id, device_name, device_ip, ping_status, http_status, bandwidth, timestamp, device_id, health_status, timestamp_utc, probe_id)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![
                log_id,
                device_name,
                res.device_ip,
                res.ping_status.as_deref().unwrap_or("Disabled"),
                res.http_status.as_deref().unwrap_or("Disabled"),
                bw_display,
                sample_ts,
                res.device_id,
                res.health_status,
                obs_utc_iso,
                source_probe_id
            ],
        )?;

        // 4. Insert typed channel samples (retaining each channel's own attachment/channel ID & status)
        let mut recorded_ch_keys: HashSet<String> = HashSet::new();
        for ch in &res.channel_readings {
            if let Some(val) = ch.numeric_value.filter(|v| v.is_finite()) {
                let cid = Uuid::new_v4().to_string();
                let ch_obs = if ch.observed_at_utc.is_empty() {
                    obs_utc_iso
                } else {
                    ch.observed_at_utc.as_str()
                };
                tx.execute(
                    "INSERT INTO channel_samples (id, device_id, device_name, channel_name, value, unit, status, timestamp, attachment_id, channel_id, raw_counter, quality, probe_id, timestamp_utc)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                    params![
                        cid,
                        res.device_id,
                        device_name,
                        ch.channel_name,
                        val,
                        ch.unit,
                        ch.status,
                        sample_ts,
                        ch.attachment_id,
                        ch.channel_id,
                        ch.raw_counter.map(|v| v.min(i64::MAX as u64) as i64),
                        ch.quality,
                        source_probe_id,
                        ch_obs
                    ],
                )?;
                recorded_ch_keys.insert(ch.channel_name.clone());
            }
        }
        for (ch_name, ch_val, ch_unit) in &res.channel_values {
            if recorded_ch_keys.contains(ch_name) || !ch_val.is_finite() {
                continue;
            }
            let cid = Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO channel_samples (id, device_id, device_name, channel_name, value, unit, status, timestamp, attachment_id, channel_id, raw_counter, quality, probe_id, timestamp_utc)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,NULL,?9,NULL,'measured',?10,?11)",
                params![
                    cid,
                    res.device_id,
                    device_name,
                    ch_name,
                    ch_val,
                    ch_unit,
                    res.health_status,
                    sample_ts,
                    ch_name,
                    source_probe_id,
                    obs_utc_iso
                ],
            )?;
        }

        // 5. Commit traffic accounting deltas atomically inside this same transaction
        let mut samples = res.traffic_samples.clone();
        if samples.is_empty() {
            if let Some(bw_mbps) = res.bandwidth_usage.filter(|v| v.is_finite() && *v >= 0.0) {
                let measured_interval = res
                    .sample_interval_secs
                    .or_else(|| {
                        prev_obs_utc.and_then(|p| {
                            let d = (obs_utc - p).num_milliseconds() as f64 / 1000.0;
                            (d > 0.05 && d <= 3600.0).then_some(d)
                        })
                    })
                    .or(fallback_elapsed_secs)
                    .unwrap_or(0.0);
                if measured_interval > 0.0 {
                    samples.push(TrafficSampleReport {
                        sensor_key: "core:Bandwidth".into(),
                        rate_mbps: Some(bw_mbps),
                        bytes_delta: None,
                        raw_counter_bytes: None,
                        window_start_utc: prev_obs_utc.map(|d| d.to_rfc3339()),
                        window_end_utc: Some(obs_utc_iso.to_string()),
                        interval_secs: measured_interval,
                        accounting_mode: "estimated_rate".into(),
                        is_estimated: true,
                    });
                }
            }
        }
        for (idx, sample) in samples.into_iter().enumerate() {
            let skey = if sample.sensor_key.trim().is_empty() {
                "core:Bandwidth"
            } else {
                sample.sensor_key.trim()
            };
            let w_end = sample
                .window_end_utc
                .as_deref()
                .and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or(obs_utc);
            let window_end_iso = w_end.to_rfc3339();
            let w_start = sample
                .window_start_utc
                .as_deref()
                .and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
                .map(|d| d.with_timezone(&Utc));
            let sample_key = format!("traffic:{}:{skey}:{res_key}:{idx}", res.device_id);

            let mut mode = if sample.accounting_mode.trim().is_empty() {
                if sample.is_estimated {
                    "estimated_rate".to_string()
                } else {
                    "measured_counter".to_string()
                }
            } else {
                sample.accounting_mode.clone()
            };
            let mut is_est = sample.is_estimated || mode == "estimated_rate";
            let mut computed_delta: Option<(i64, f64, f64, Option<String>)> = None;

            if let Some(curr_octets) = sample.raw_counter_bytes {
                let prev_row: Option<(i64, String)> = tx
                    .query_row(
                        "SELECT last_octets, last_observed_utc FROM traffic_counter_baselines WHERE device_id=?1 AND sensor_key=?2",
                        params![res.device_id, skey],
                        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
                    )
                    .optional()?;
                let prev_base_dt = prev_row
                    .as_ref()
                    .and_then(|(_, p)| DateTime::parse_from_rfc3339(p.trim()).ok())
                    .map(|d| d.with_timezone(&Utc));

                if prev_base_dt.is_some_and(|p| w_end <= p) {
                    // Delayed sample older than baseline: record ONLY if it brought an explicit delta & window; do NOT regress baseline.
                    if let (Some(delta), Some(ws)) = (sample.bytes_delta.filter(|b| *b >= 0), w_start) {
                        let iv = ((w_end - ws).num_milliseconds() as f64 / 1000.0).max(0.0);
                        if iv > 0.0 {
                            let rate = sample
                                .rate_mbps
                                .filter(|r| r.is_finite() && *r >= 0.0)
                                .unwrap_or_else(|| delta as f64 * 8.0 / iv / 1_000_000.0);
                            mode = "measured_delta".into();
                            computed_delta = Some((delta, rate, iv, Some(ws.to_rfc3339())));
                        }
                    }
                } else {
                    let _ = tx.execute(
                        "INSERT INTO traffic_counter_baselines (device_id, sensor_key, last_octets, last_observed_utc)
                         VALUES (?1,?2,?3,?4)
                         ON CONFLICT(device_id, sensor_key) DO UPDATE SET last_octets=excluded.last_octets, last_observed_utc=excluded.last_observed_utc",
                        params![res.device_id, skey, curr_octets.min(i64::MAX as u64) as i64, window_end_iso],
                    );
                    if let (Some((prev_oct_i, prev_ts)), Some(pdt)) = (prev_row, prev_base_dt) {
                        let prev_oct = prev_oct_i.max(0) as u64;
                        let elapsed = ((w_end - pdt).num_milliseconds() as f64 / 1000.0).max(0.0);
                        if curr_octets >= prev_oct {
                            let delta = (curr_octets - prev_oct).min(i64::MAX as u64) as i64;
                            let rate = sample
                                .rate_mbps
                                .filter(|r| r.is_finite() && *r >= 0.0)
                                .unwrap_or_else(|| {
                                    if elapsed > 0.0 {
                                        delta as f64 * 8.0 / elapsed / 1_000_000.0
                                    } else {
                                        0.0
                                    }
                                });
                            mode = "measured_counter".into();
                            is_est = false;
                            computed_delta = Some((delta, rate, elapsed, Some(prev_ts)));
                        } else {
                            // Counter reset detected: never wrap subtract.
                            let safe_delta = sample.bytes_delta.filter(|b| *b >= 0).unwrap_or(0);
                            let rate = sample.rate_mbps.filter(|r| r.is_finite() && *r >= 0.0).unwrap_or(0.0);
                            mode = "counter_reset".into();
                            is_est = false;
                            computed_delta = Some((safe_delta, rate, elapsed, Some(prev_ts)));
                        }
                    } else if let Some(delta) = sample.bytes_delta.filter(|b| *b >= 0) {
                        let iv = w_start
                            .map(|ws| (w_end - ws).num_milliseconds() as f64 / 1000.0)
                            .unwrap_or(sample.interval_secs)
                            .max(0.0);
                        let rate = sample
                            .rate_mbps
                            .filter(|r| r.is_finite() && *r >= 0.0)
                            .unwrap_or_else(|| if iv > 0.0 { delta as f64 * 8.0 / iv / 1_000_000.0 } else { 0.0 });
                        mode = "measured_delta".into();
                        computed_delta = Some((delta, rate, iv, w_start.map(|d| d.to_rfc3339())));
                    }
                }
            } else if let Some(bytes_delta) = sample.bytes_delta.filter(|&d| d >= 0) {
                let secs = w_start
                    .map(|ws| (w_end - ws).num_milliseconds() as f64 / 1000.0)
                    .unwrap_or(sample.interval_secs)
                    .max(0.0);
                let rate = sample
                    .rate_mbps
                    .filter(|r| r.is_finite() && *r >= 0.0)
                    .unwrap_or_else(|| if secs > 0.0 { bytes_delta as f64 * 8.0 / secs / 1_000_000.0 } else { 0.0 });
                computed_delta = Some((bytes_delta, rate, secs, w_start.map(|d| d.to_rfc3339()).or(sample.window_start_utc)));
            } else if let Some(rate) = sample.rate_mbps.filter(|r| r.is_finite() && *r >= 0.0) {
                let valid_iv = (sample.interval_secs.is_finite() && sample.interval_secs > 0.0 && sample.interval_secs <= 3600.0)
                    .then_some(sample.interval_secs)
                    .or_else(|| {
                        w_start
                            .map(|ws| (w_end - ws).num_milliseconds() as f64 / 1000.0)
                            .filter(|i| i.is_finite() && *i > 0.0 && *i <= 3600.0)
                    });
                if let Some(secs) = valid_iv {
                    let delta = ((rate * 125_000.0) * secs).round() as i64;
                    mode = "estimated_rate".into();
                    is_est = true;
                    let ws_iso = w_start
                        .map(|d| d.to_rfc3339())
                        .unwrap_or_else(|| (w_end - chrono::Duration::milliseconds((secs * 1000.0) as i64)).to_rfc3339());
                    computed_delta = Some((delta, rate, secs, Some(ws_iso)));
                }
            }

            if let Some((delta_bytes, rate_mbps, interval_secs, win_start)) = computed_delta {
                if rate_mbps.is_finite() && rate_mbps >= 0.0 && delta_bytes >= 0 {
                    let tid = Uuid::new_v4().to_string();
                    tx.execute(
                        "INSERT OR IGNORE INTO traffic_ledger (id, device_id, device_name, sensor_key, rate_mbps, bytes_delta, timestamp_utc, sample_key, window_start_utc, window_end_utc, interval_secs, accounting_mode, is_estimated)
                         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
                        params![
                            tid,
                            res.device_id,
                            device_name,
                            skey,
                            rate_mbps,
                            delta_bytes,
                            window_end_iso,
                            sample_key,
                            win_start,
                            window_end_iso,
                            interval_secs,
                            mode,
                            is_est as i64
                        ],
                    )?;
                }
            }
        }

        // Optional fault injection hook for crash/retry integration tests BEFORE commit
        if fail_before_commit {
            return Err(rusqlite::Error::ExecuteReturnedResults);
        }

        // 6. If in-order observation, update current device health, alert state, and enqueue durable outbox notification intent
        if is_out_of_order {
            tx.commit()?;
            return Ok(ObsCommitOutcome::Committed {
                applied: false,
                out_of_order: true,
                alert_transition: None,
                outbox_ids: Vec::new(),
            });
        }

        let (alerts_suppressed, dev_category): (bool, String) = {
            let obs_dt = crate::tz::parse_observation_utc(&obs_utc_iso).unwrap_or_else(Utc::now);
            let dev_meta: Option<Device> = tx
                .query_row(
                    "SELECT id, name, ip, category, observing_site, probe_id, last_observing_probe FROM devices WHERE id=?1",
                    params![res.device_id],
                    |r| {
                        Ok(Device {
                            id: Some(r.get(0)?),
                            name: r.get(1)?,
                            ip: r.get(2)?,
                            category: r.get(3)?,
                            observing_site: r.get(4)?,
                            probe_id: r.get(5)?,
                            last_observing_probe: r.get(6)?,
                            ..Device::default()
                        })
                    },
                )
                .optional()
                .unwrap_or(None);
            let dev_cat = dev_meta
                .as_ref()
                .map(|d| d.category.trim().to_string())
                .filter(|c| !c.is_empty())
                .unwrap_or_else(|| "Infrastructure".to_string());
            let mut st = tx.prepare(
                "SELECT id, workspace_id, title, start_time, end_time, suppress_alerts, COALESCE(scope_type, 'global'), scope_value, recurrence_rule, COALESCE(timezone, 'UTC')
                 FROM maintenance_windows WHERE suppress_alerts = 1",
            )?;
            let wins = st
                .query_map([], |r| {
                    Ok(MaintenanceWindow {
                        id: r.get(0)?,
                        workspace_id: r.get(1)?,
                        title: r.get(2)?,
                        start_time: r.get(3)?,
                        end_time: r.get(4)?,
                        suppress_alerts: r.get::<_, i32>(5)? == 1,
                        scope_type: r.get(6)?,
                        scope_value: r.get(7)?,
                        recurrence_rule: r.get(8)?,
                        timezone: r.get(9)?,
                    })
                })?
                .filter_map(|r| r.ok())
                .collect::<Vec<_>>();
            let suppressed = wins
                .iter()
                .any(|w| crate::sla::maintenance_window_active_at(w, dev_meta.as_ref(), obs_dt));
            (suppressed, dev_cat)
        };

        let health = res.health_status.as_str();
        let incident = operations_db::observe_incident(&tx, res, obs_utc_iso)?;
        let prev_alerted = prev_state.as_ref().is_some_and(|s| s.alerted_down);
        let mut new_alerted = prev_alerted;
        let mut alert_transition: Option<bool> = None;

        use crate::alerts::StartupDisposition;
        let startup_key = format!("device:{}", res.device_id);
        let startup = self.startup_alerts.observe(
            &startup_key, matches!(health, "Down" | "Warning") || incident.active,
            !incident.active && incident.healthy_confirmed,
        );
        if startup != StartupDisposition::Normal && self.startup_alerts.is_held(&startup_key) {
            tx.execute(
                "UPDATE notification_outbox SET status='superseded'
                 WHERE device_id=?1 AND status IN ('pending', 'failed')
                   AND (id LIKE 'obs:%:down' OR id LIKE 'incident:%:opened')",
                params![res.device_id],
            )?;
        }
        let confirmed_resolution = !incident.active && (incident.closed_id.is_some() || incident.healthy_confirmed);
        if !alerts_suppressed && startup != StartupDisposition::Hold {
            if incident.active && !prev_alerted {
                alert_transition = Some(true);
                new_alerted = true;
            } else if confirmed_resolution && (prev_alerted || startup == StartupDisposition::Recovered) {
                alert_transition = Some(false);
                new_alerted = false;
            }
        } else if alerts_suppressed && confirmed_resolution && startup == StartupDisposition::Normal {
            new_alerted = false;
        }

        tx.execute(
            "INSERT INTO device_alert_states (device_id, last_health, alerted_down, last_checked_utc, last_source)
             VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(device_id) DO UPDATE SET
               last_health=excluded.last_health,
               alerted_down=excluded.alerted_down,
               last_checked_utc=excluded.last_checked_utc,
               last_source=excluded.last_source",
            params![res.device_id, health, new_alerted as i64, obs_utc_iso, source_probe_id],
        )?;

        let obs_site: String = if source_probe_id == "local" || source_probe_id.trim().is_empty() {
            "central".to_string()
        } else {
            tx.query_row(
                "SELECT location FROM remote_probes WHERE id=?1",
                params![source_probe_id],
                |r| r.get::<_, String>(0),
            )
            .unwrap_or_else(|_| source_probe_id.to_string())
        };

        tx.execute(
            "UPDATE devices SET ping_status=?1, http_status=?2, bandwidth_usage=?3, ssl_status=?4, dns_status=?5, db_status=?6, ssh_status=?7, smtp_status=?8, ntp_status=?9, ftp_status=?10, jitter_status=?11, http_latency=?12, packet_loss=?13, cpu_load=?14, disk_space=?15, ws_status=?16, port_status=?17, health_status=?18, sensor_readings=?19, last_observing_probe=?20, observing_site=?21 WHERE id=?22",
            params![
                res.ping_status.as_deref(),
                res.http_status.as_deref(),
                res.bandwidth_usage,
                res.ssl_status.as_deref(),
                res.dns_status.as_deref(),
                res.db_status.as_deref(),
                res.ssh_status.as_deref(),
                res.smtp_status.as_deref(),
                res.ntp_status.as_deref(),
                res.ftp_status.as_deref(),
                res.jitter_status.as_deref(),
                res.http_latency.as_deref(),
                res.packet_loss.as_deref(),
                res.cpu_load.as_deref(),
                res.disk_space.as_deref(),
                res.ws_status.as_deref(),
                res.port_status.as_deref(),
                health,
                serde_json::to_string(&res.sensor_readings).unwrap_or_else(|_| "{}".into()),
                source_probe_id,
                obs_site,
                res.device_id
            ],
        )?;

        let mut outbox_ids = Vec::new();
        if let Some(is_down) = alert_transition {
            let nid = Uuid::new_v4().to_string();
            let incident_id = if is_down { incident.id.as_deref() } else { incident.closed_id.as_deref() };
            let oid = incident_id.map_or_else(
                || format!("obs:{res_key}:{}", if is_down { "down" } else { "up" }),
                |id| format!("incident:{id}:{}", if is_down { "opened" } else { "recovered" }),
            );
            let (title, msg, sev) = if is_down {
                (
                    format!("Monitoring incident · {device_name}"),
                    format!("{} ({}) has a confirmed monitoring failure. Open Live incidents for affected checks.", device_name, res.device_ip),
                    incident.severity.as_str(),
                )
            } else {
                (
                    format!("Recovered · {device_name}"),
                    format!("The monitoring failures on {} ({}) have cleared.", device_name, res.device_ip),
                    "info",
                )
            };
            let _ = tx.execute(
                "INSERT INTO notifications (id, device_name, device_ip, title, message, severity, is_read, created_at)
                 VALUES (?1,?2,?3,?4,?5,?6,0,?7)",
                params![nid, device_name, res.device_ip, title, msg, sev, sample_ts],
            );
            let ping_txt = res
                .ping_status
                .as_deref()
                .unwrap_or(if is_down { "Down" } else { "Up" });
            let http_txt = res.http_status.as_deref().unwrap_or("N/A");
            let bw_txt = res
                .bandwidth_usage
                .map_or_else(|| "—".to_string(), |b| format!("{b:.2} Mbps"));
            let payload = serde_json::json!({
                "kind": "device_state",
                "incident_id": incident_id,
                "device_id": res.device_id,
                "device_name": device_name,
                "device_ip": res.device_ip,
                "category": dev_category,
                "ping_status": ping_txt,
                "http_status": http_txt,
                "bandwidth": bw_txt,
                "is_down": is_down,
                "title": title,
                "message": msg,
                "severity": sev,
                "observed_at_utc": obs_utc_iso,
                "source_probe_id": source_probe_id,
            })
            .to_string();
            let inserted_ob = tx.execute(
                "INSERT OR IGNORE INTO notification_outbox (id, device_id, title, message, severity, payload_json, status, attempts, created_at_utc, sent_at_utc)
                 VALUES (?1,?2,?3,?4,?5,?6,'pending',0,?7,NULL)",
                params![oid, res.device_id, title, msg, sev, payload, obs_utc_iso],
            )?;
            if inserted_ob > 0 {
                outbox_ids.push(oid);
            }
        }

        tx.commit()?;
        if startup == StartupDisposition::Recovered && alert_transition == Some(false) {
            self.startup_alerts.complete(&startup_key);
        }
        Ok(ObsCommitOutcome::Committed {
            applied: true,
            out_of_order: false,
            alert_transition,
            outbox_ids,
        })
    }

    pub fn enqueue_notification_outbox(
        &self,
        id: &str,
        device_id: &str,
        title: &str,
        message: &str,
        severity: &str,
        payload_json: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT OR IGNORE INTO notification_outbox (id, device_id, title, message, severity, payload_json, status, attempts, created_at_utc, sent_at_utc)
             VALUES (?1,?2,?3,?4,?5,?6,'pending',0,?7,NULL)",
            params![id, device_id, title, message, severity, payload_json, now],
        )?;
        Ok(())
    }

    pub fn supersede_rule_startup_failures(&self, prefix: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE notification_outbox SET status='superseded'
             WHERE substr(id, 1, length(?1))=?1 AND id LIKE '%:TRIGGERED' AND status IN ('pending', 'failed')",
            params![prefix],
        )?;
        Ok(())
    }

    pub fn get_pending_outbox_items(&self, limit: usize) -> Result<Vec<NotificationOutboxItem>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, device_id, title, message, severity, payload_json, status, attempts, created_at_utc, sent_at_utc
             FROM notification_outbox
             WHERE status IN ('pending', 'failed') AND attempts < 5
             ORDER BY created_at_utc ASC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok(NotificationOutboxItem {
                id: r.get(0)?,
                device_id: r.get(1)?,
                title: r.get(2)?,
                message: r.get(3)?,
                severity: r.get(4)?,
                payload_json: r.get(5)?,
                status: r.get(6)?,
                attempts: r.get::<_, i64>(7)?.max(0) as u32,
                created_at_utc: r.get(8)?,
                sent_at_utc: r.get(9)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn supersede_pending_outbox(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE notification_outbox SET status='superseded' WHERE id=?1 AND status IN ('pending', 'failed')",
            params![id],
        )?;
        Ok(())
    }

    pub fn mark_outbox_skipped(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("UPDATE notification_outbox SET status='skipped', attempts=attempts+1 WHERE id=?1", [id])?;
        Ok(())
    }

    pub fn mark_outbox_result(&self, id: &str, sent: bool) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        if sent {
            conn.execute(
                "UPDATE notification_outbox SET status='sent', attempts=attempts+1, sent_at_utc=?1 WHERE id=?2",
                params![now, id],
            )?;
        } else {
            conn.execute(
                "UPDATE notification_outbox SET status='failed', attempts=attempts+1 WHERE id=?1",
                params![id],
            )?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn latest_outbox_for_device(&self, device_id: &str) -> Option<(String, String)> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT payload_json, status FROM notification_outbox WHERE device_id=?1 ORDER BY created_at_utc DESC LIMIT 1",
            params![device_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .ok()
    }

    pub fn touch_remote_probe_metrics(
        &self,
        id: &str,
        latency_ms: u64,
        queue_depth: u64,
        discarded_count: u64,
        oldest_queued_age_secs: u64,
        version: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE remote_probes SET status='online', latency_ms=?1, queue_depth=?2, discarded_count=?3, oldest_queued_age_secs=?4, last_seen_utc=?5, version=COALESCE(?6, version) WHERE id=?7",
            params![
                latency_ms as i64,
                queue_depth as i64,
                discarded_count as i64,
                oldest_queued_age_secs as i64,
                now,
                version,
                id
            ],
        )?;
        Ok(())
    }

    /// Marks a pinned/non-fallback device whose owner probe is offline as Unknown visibility
    /// without firing target downtime alerts or polling a potentially unrelated central address.
    pub fn mark_pinned_device_probe_offline(
        &self,
        device_id: &str,
        owner_probe_id: &str,
        observing_site: Option<&str>,
        obs_utc_iso: &str,
    ) -> Result<bool> {
        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction()?;
        let cur: Option<(String, String, String, Option<String>)> = tx
            .query_row(
                "SELECT name, ip, COALESCE(health_status, 'Checking'), last_observing_probe FROM devices WHERE id=?1",
                params![device_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((name, ip, prev_health, _)) = cur else {
            tx.commit()?;
            return Ok(false);
        };
        if prev_health == "Unknown" {
            tx.commit()?;
            return Ok(false);
        }
        let site = observing_site.unwrap_or(owner_probe_id);
        let msg = format!("Unknown (Probe '{owner_probe_id}' offline; visibility paused)");
        let readings = serde_json::json!({ "Visibility": msg }).to_string();
        tx.execute(
            "UPDATE devices SET health_status='Unknown', last_observing_probe=?1, observing_site=?2, sensor_readings=?3 WHERE id=?4",
            params![owner_probe_id, site, readings, device_id],
        )?;
        let log_id = Uuid::new_v4().to_string();
        let sample_ts = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
        tx.execute(
            "INSERT INTO sensor_logs (id, device_name, device_ip, ping_status, http_status, bandwidth, timestamp, device_id, health_status, timestamp_utc, probe_id)
             VALUES (?1,?2,?3,'Unknown','Disabled','N/A',?4,?5,'Unknown',?6,?7)",
            params![log_id, name, ip, sample_ts, device_id, obs_utc_iso, owner_probe_id],
        )?;
        tx.commit()?;
        Ok(true)
    }

    pub fn get_retention_policy(&self) -> RetentionPolicy {
        self.get_cluster_kv("retention_policy_json")
            .ok()
            .flatten()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save_retention_policy(&self, policy: &RetentionPolicy) -> Result<()> {
        let json = serde_json::to_string(policy).unwrap_or_else(|_| "{}".into());
        self.set_cluster_kv("retention_policy_json", &json)
    }

    /// Idempotent time-based rollup & batched expiry replacing global row-count eviction (P1-9).
    pub fn compact_and_prune_history(
        &self,
        policy: &RetentionPolicy,
        now: DateTime<Utc>,
    ) -> Result<RetentionSummary> {
        let mut summary = RetentionSummary::default();
        let batch_lim = policy.batch_delete_size.max(100) as i64;
        let align_floor = |dt: DateTime<Utc>, secs: i64| -> DateTime<Utc> {
            let aligned = dt.timestamp().div_euclid(secs) * secs;
            DateTime::<Utc>::from_timestamp(aligned, 0).unwrap_or(dt)
        };
        let chan_cutoff_dt = align_floor(now - chrono::Duration::days(policy.raw_channel_days as i64), 3600);
        let chan_cutoff_iso = chan_cutoff_dt.to_rfc3339();
        let logs_cutoff_iso = (now - chrono::Duration::days(policy.raw_logs_days as i64)).to_rfc3339();
        let traffic_cutoff_dt = align_floor(now - chrono::Duration::days(policy.raw_traffic_days as i64), 3600);
        let traffic_cutoff_iso = traffic_cutoff_dt.to_rfc3339();
        let dedupe_cutoff_iso = (now - chrono::Duration::days(policy.probe_dedupe_days as i64)).to_rfc3339();
        let rollup_cutoff_iso = (now - chrono::Duration::days(policy.rollup_days as i64)).to_rfc3339();

        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction()?;

        let rollup_horizon_iso = align_floor(now - chrono::Duration::hours(1), 3600)
            .max(chan_cutoff_dt)
            .to_rfc3339();

        #[derive(Default)]
        struct ChanBucketAcc {
            channel_name: String,
            unit: String,
            min_val: f64,
            max_val: f64,
            sum_val: f64,
            count: u64,
            first_ts: String,
            last_ts: String,
            up: u64,
            warn: u64,
            down: u64,
            probe_id: Option<String>,
        }
        let mut buckets_5m: BTreeMap<(String, String, String, String), ChanBucketAcc> = BTreeMap::new();
        let mut buckets_1h: BTreeMap<(String, String, String, String), ChanBucketAcc> = BTreeMap::new();

        {
            let mut stmt = tx.prepare(
                "SELECT device_id, device_name, attachment_id, channel_id, channel_name, value, unit, status, COALESCE(timestamp_utc, timestamp), probe_id
                 FROM channel_samples",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, f64>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, Option<String>>(9)?,
                ))
            })?;
            for row in rows {
                let (did, dname, att, cid, cname, val, unit, st, ts_raw, pid) = row?;
                if !val.is_finite() {
                    continue;
                }
                let Some(dt) = crate::tz::parse_observation_utc(&ts_raw) else {
                    continue;
                };
                let iso = dt.to_rfc3339();
                if iso >= rollup_horizon_iso {
                    continue;
                }
                let dev_key = did.filter(|s| !s.is_empty()).unwrap_or(dname);
                let att_key = att.unwrap_or_default();
                let ch_key = cid.filter(|s| !s.is_empty()).unwrap_or_else(|| cname.clone());
                let b5 = DateTime::<Utc>::from_timestamp(dt.timestamp().div_euclid(300) * 300, 0)
                    .unwrap_or(dt)
                    .to_rfc3339();
                let b1 = DateTime::<Utc>::from_timestamp(dt.timestamp().div_euclid(3600) * 3600, 0)
                    .unwrap_or(dt)
                    .to_rfc3339();

                for (map, b_iso) in [(&mut buckets_5m, b5), (&mut buckets_1h, b1)] {
                    let entry = map
                        .entry((b_iso, dev_key.clone(), att_key.clone(), ch_key.clone()))
                        .or_insert_with(|| ChanBucketAcc {
                            channel_name: cname.clone(),
                            unit: unit.clone(),
                            min_val: f64::INFINITY,
                            max_val: f64::NEG_INFINITY,
                            sum_val: 0.0,
                            count: 0,
                            first_ts: iso.clone(),
                            last_ts: iso.clone(),
                            up: 0,
                            warn: 0,
                            down: 0,
                            probe_id: pid.clone(),
                        });
                    if val < entry.min_val {
                        entry.min_val = val;
                    }
                    if val > entry.max_val {
                        entry.max_val = val;
                    }
                    entry.sum_val += val;
                    entry.count += 1;
                    if iso < entry.first_ts {
                        entry.first_ts = iso.clone();
                    }
                    if iso > entry.last_ts {
                        entry.last_ts = iso.clone();
                    }
                    match st.as_str() {
                        "Down" => entry.down += 1,
                        "Warning" => entry.warn += 1,
                        "Up" => entry.up += 1,
                        _ => {}
                    }
                }
            }
        }

        for (bucket_secs, map, counter) in [
            (300i64, buckets_5m, &mut summary.channel_rollups_5m_written),
            (3600i64, buckets_1h, &mut summary.channel_rollups_1h_written),
        ] {
            for ((b_iso, did, att, ch_id), acc) in map {
                if acc.count == 0 {
                    continue;
                }
                tx.execute(
                    "INSERT INTO channel_rollups
                     (bucket_start_utc, bucket_secs, device_id, attachment_id, channel_id, channel_name, unit, min_val, max_val, sum_val, sample_count, first_sample_utc, last_sample_utc, up_count, warn_count, down_count, probe_id)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)
                     ON CONFLICT(bucket_start_utc, bucket_secs, device_id, attachment_id, channel_id) DO UPDATE SET
                       channel_name=excluded.channel_name,
                       unit=excluded.unit,
                       min_val=excluded.min_val,
                       max_val=excluded.max_val,
                       sum_val=excluded.sum_val,
                       sample_count=excluded.sample_count,
                       first_sample_utc=excluded.first_sample_utc,
                       last_sample_utc=excluded.last_sample_utc,
                       up_count=excluded.up_count,
                       warn_count=excluded.warn_count,
                       down_count=excluded.down_count,
                       probe_id=COALESCE(excluded.probe_id, channel_rollups.probe_id)",
                    params![
                        b_iso,
                        bucket_secs,
                        did,
                        att,
                        ch_id,
                        acc.channel_name,
                        acc.unit,
                        acc.min_val,
                        acc.max_val,
                        acc.sum_val,
                        acc.count as i64,
                        acc.first_ts,
                        acc.last_ts,
                        acc.up as i64,
                        acc.warn as i64,
                        acc.down as i64,
                        acc.probe_id
                    ],
                )?;
                *counter += 1;
            }
        }

        let traffic_horizon_iso = align_floor(now - chrono::Duration::hours(1), 3600)
            .max(traffic_cutoff_dt)
            .to_rfc3339();
        #[derive(Default)]
        struct TrafficBucketAcc {
            measured_bytes: i64,
            estimated_bytes: i64,
            rate_sum: f64,
            max_rate: f64,
            count: u64,
            first_ts: String,
            last_ts: String,
        }
        let mut t_buckets: BTreeMap<(i64, String, String, String), TrafficBucketAcc> = BTreeMap::new();
        {
            let mut tstmt = tx.prepare(
                "SELECT device_id, sensor_key, rate_mbps, bytes_delta, COALESCE(window_end_utc, timestamp_utc), COALESCE(is_estimated, 1)
                 FROM traffic_ledger",
            )?;
            let trows = tstmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, f64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)? != 0,
                ))
            })?;
            for row in trows {
                let (did, skey, rate, bytes, ts_raw, is_est) = row?;
                if !rate.is_finite() || rate < 0.0 || bytes < 0 {
                    continue;
                }
                let Some(dt) = crate::tz::parse_observation_utc(&ts_raw) else {
                    continue;
                };
                let iso = dt.to_rfc3339();
                if iso >= traffic_horizon_iso {
                    continue;
                }
                for bsecs in [300i64, 3600i64] {
                    let b_iso = DateTime::<Utc>::from_timestamp(dt.timestamp().div_euclid(bsecs) * bsecs, 0)
                        .unwrap_or(dt)
                        .to_rfc3339();
                    let acc = t_buckets
                        .entry((bsecs, b_iso, did.clone(), skey.clone()))
                        .or_insert_with(|| TrafficBucketAcc {
                            first_ts: iso.clone(),
                            last_ts: iso.clone(),
                            ..Default::default()
                        });
                    if is_est {
                        acc.estimated_bytes = acc.estimated_bytes.saturating_add(bytes);
                    } else {
                        acc.measured_bytes = acc.measured_bytes.saturating_add(bytes);
                    }
                    acc.rate_sum += rate;
                    if rate > acc.max_rate {
                        acc.max_rate = rate;
                    }
                    acc.count += 1;
                    if iso < acc.first_ts {
                        acc.first_ts = iso.clone();
                    }
                    if iso > acc.last_ts {
                        acc.last_ts = iso.clone();
                    }
                }
            }
        }
        for ((bsecs, b_iso, did, skey), acc) in t_buckets {
            if acc.count == 0 {
                continue;
            }
            tx.execute(
                "INSERT INTO traffic_rollups
                 (bucket_start_utc, bucket_secs, device_id, sensor_key, measured_bytes_sum, estimated_bytes_sum, rate_sum, max_rate_mbps, sample_count, first_sample_utc, last_sample_utc)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
                 ON CONFLICT(bucket_start_utc, bucket_secs, device_id, sensor_key) DO UPDATE SET
                   measured_bytes_sum=excluded.measured_bytes_sum,
                   estimated_bytes_sum=excluded.estimated_bytes_sum,
                   rate_sum=excluded.rate_sum,
                   max_rate_mbps=excluded.max_rate_mbps,
                   sample_count=excluded.sample_count,
                   first_sample_utc=excluded.first_sample_utc,
                   last_sample_utc=excluded.last_sample_utc",
                params![
                    b_iso,
                    bsecs,
                    did,
                    skey,
                    acc.measured_bytes,
                    acc.estimated_bytes,
                    acc.rate_sum,
                    acc.max_rate,
                    acc.count as i64,
                    acc.first_ts,
                    acc.last_ts
                ],
            )?;
            summary.traffic_rollups_written += 1;
        }

        // Roll old flow_samples into 1h flow_aggregates before pruning
        #[derive(Default)]
        struct FlowAggAcc {
            protocol: String,
            packets: u64,
            bytes: u64,
            adjusted_bytes: u64,
            count: u64,
            last_obs: String,
        }
        let mut flow_buckets: BTreeMap<(String, String, String, String, String, String, i64), FlowAggAcc> =
            BTreeMap::new();
        {
            let mut stmt = tx.prepare(
                "SELECT observed_at_utc, version_key, protocol, exporter_ip, src_ip, dst_ip, transport_proto, dst_port, packets, bytes, adjusted_bytes
                 FROM flow_samples WHERE observed_at_utc < ?1",
            )?;
            let rows = stmt.query_map(params![traffic_cutoff_iso], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, i64>(9)?,
                    r.get::<_, i64>(10)?,
                ))
            })?;
            for row in rows {
                let (ts_raw, vkey, proto_name, exp_ip, src_ip, dst_ip, tproto, dport, pkts, bytes, adj) = row?;
                let Some(dt) = crate::tz::parse_observation_utc(&ts_raw) else {
                    continue;
                };
                let b1 = DateTime::<Utc>::from_timestamp(dt.timestamp().div_euclid(3600) * 3600, 0)
                    .unwrap_or(dt)
                    .to_rfc3339();
                let entry = flow_buckets
                    .entry((b1, vkey, exp_ip, src_ip, dst_ip, tproto, dport))
                    .or_default();
                if entry.protocol.is_empty() {
                    entry.protocol = proto_name;
                }
                entry.packets += pkts.max(0) as u64;
                entry.bytes += bytes.max(0) as u64;
                entry.adjusted_bytes += adj.max(0) as u64;
                entry.count += 1;
                if entry.last_obs.is_empty() || ts_raw > entry.last_obs {
                    entry.last_obs = ts_raw;
                }
            }
        }
        for ((b_iso, vkey, exp_ip, src_ip, dst_ip, tproto, dport), acc) in flow_buckets {
            tx.execute(
                "INSERT INTO flow_aggregates
                 (bucket_start_utc, bucket_secs, version_key, protocol, exporter_ip, src_ip, dst_ip, transport_proto, dst_port, packets, bytes, adjusted_bytes, sample_count, last_observed_utc)
                 VALUES (?1, 3600, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                 ON CONFLICT(bucket_start_utc, bucket_secs, version_key, exporter_ip, src_ip, dst_ip, transport_proto, dst_port) DO UPDATE SET
                   packets=MAX(flow_aggregates.packets, excluded.packets),
                   bytes=MAX(flow_aggregates.bytes, excluded.bytes),
                   adjusted_bytes=MAX(flow_aggregates.adjusted_bytes, excluded.adjusted_bytes),
                   sample_count=MAX(flow_aggregates.sample_count, excluded.sample_count),
                   last_observed_utc=excluded.last_observed_utc",
                params![
                    b_iso,
                    vkey,
                    acc.protocol,
                    exp_ip,
                    src_ip,
                    dst_ip,
                    tproto,
                    dport,
                    acc.packets as i64,
                    acc.bytes as i64,
                    acc.adjusted_bytes as i64,
                    acc.count as i64,
                    acc.last_obs,
                ],
            )?;
        }

        summary.raw_channels_pruned = tx.execute(
            "DELETE FROM channel_samples WHERE rowid IN (SELECT rowid FROM channel_samples WHERE timestamp_utc IS NOT NULL AND timestamp_utc < ?1 ORDER BY rowid ASC LIMIT ?2)",
            params![chan_cutoff_iso, batch_lim],
        )?;
        summary.raw_logs_pruned = tx.execute(
            "DELETE FROM sensor_logs WHERE rowid IN (SELECT rowid FROM sensor_logs WHERE timestamp_utc IS NOT NULL AND timestamp_utc < ?1 ORDER BY rowid ASC LIMIT ?2)",
            params![logs_cutoff_iso, batch_lim],
        )? + tx.execute(
            "DELETE FROM network_events WHERE rowid IN (SELECT rowid FROM network_events WHERE observed_at_utc < ?1 ORDER BY rowid ASC LIMIT ?2)",
            params![logs_cutoff_iso, batch_lim],
        )?;
        summary.raw_traffic_pruned = tx.execute(
            "DELETE FROM traffic_ledger WHERE rowid IN (SELECT rowid FROM traffic_ledger WHERE timestamp_utc < ?1 ORDER BY rowid ASC LIMIT ?2)",
            params![traffic_cutoff_iso, batch_lim],
        )? + tx.execute(
            "DELETE FROM flow_samples WHERE rowid IN (SELECT rowid FROM flow_samples WHERE observed_at_utc < ?1 ORDER BY rowid ASC LIMIT ?2)",
            params![traffic_cutoff_iso, batch_lim],
        )?;
        summary.dedupe_receipts_pruned = tx.execute(
            "DELETE FROM ingested_probe_results WHERE rowid IN (SELECT rowid FROM ingested_probe_results WHERE ingested_at_utc < ?1 ORDER BY rowid ASC LIMIT ?2)",
            params![dedupe_cutoff_iso, batch_lim],
        )?;
        summary.rollups_pruned = tx.execute(
            "DELETE FROM channel_rollups WHERE bucket_start_utc < ?1",
            params![rollup_cutoff_iso],
        )? + tx.execute(
            "DELETE FROM traffic_rollups WHERE bucket_start_utc < ?1",
            params![rollup_cutoff_iso],
        )? + tx.execute(
            "DELETE FROM flow_aggregates WHERE bucket_start_utc < ?1",
            params![rollup_cutoff_iso],
        )?;

        tx.commit()?;
        Ok(summary)
    }

    pub fn query_channel_series_with_coverage(
        &self,
        device_id: &str,
        channel_or_att_key: &str,
        start_utc: DateTime<Utc>,
        end_utc: DateTime<Utc>,
        expected_interval_secs: u64,
        preferred_bucket_secs: u64,
    ) -> Result<SeriesCoverageReport> {
        let bucket_secs = if preferred_bucket_secs >= 3600 { 3600 } else { 300 };
        let conn = self.conn.lock().unwrap();
        let mut points: Vec<ChannelRollupPoint> = Vec::new();
        let mut raw_buckets_seen: HashSet<i64> = HashSet::new();
        let mut raw_samples = 0u64;
        let mut rollup_buckets = 0u64;
        let mut unit = String::new();
        let mut chan_display = channel_or_att_key.to_string();

        let mut stmt = conn.prepare(
            "SELECT channel_name, value, unit, status, COALESCE(timestamp_utc, timestamp), attachment_id, channel_id, probe_id
             FROM channel_samples
             WHERE device_id = ?1
             ORDER BY COALESCE(timestamp_utc, timestamp) ASC",
        )?;
        let rows = stmt.query_map(params![device_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, f64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
            ))
        })?;
        for r in rows {
            let (cname, val, u, st, ts_raw, att, cid, pid) = r?;
            if !val.is_finite() {
                continue;
            }
            let matches_key = channel_or_att_key.is_empty()
                || cname == channel_or_att_key
                || att.as_deref() == Some(channel_or_att_key)
                || cid.as_deref() == Some(channel_or_att_key);
            if !matches_key {
                continue;
            }
            let Some(dt) = crate::tz::parse_observation_utc(&ts_raw) else {
                continue;
            };
            if dt < start_utc || dt >= end_utc {
                continue;
            }
            if unit.is_empty() {
                unit = u.clone();
                chan_display = cname.clone();
            }
            raw_samples += 1;
            let b_floor = dt.timestamp().div_euclid(bucket_secs as i64) * (bucket_secs as i64);
            raw_buckets_seen.insert(b_floor);
            points.push(ChannelRollupPoint {
                timestamp_utc: dt.to_rfc3339(),
                source: "raw".into(),
                bucket_secs: expected_interval_secs.max(1),
                avg_val: val,
                min_val: val,
                max_val: val,
                sum_val: val,
                sample_count: 1,
                status: st,
                unit: u,
                probe_id: pid,
            });
        }

        let mut rstmt = conn.prepare(
            "SELECT bucket_start_utc, channel_name, unit, min_val, max_val, sum_val, sample_count, up_count, warn_count, down_count, attachment_id, channel_id, probe_id
             FROM channel_rollups
             WHERE device_id = ?1 AND bucket_secs = ?2
             ORDER BY bucket_start_utc ASC",
        )?;
        let rrows = rstmt.query_map(params![device_id, bucket_secs as i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, f64>(3)?,
                r.get::<_, f64>(4)?,
                r.get::<_, f64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, i64>(9)?,
                r.get::<_, String>(10)?,
                r.get::<_, String>(11)?,
                r.get::<_, Option<String>>(12)?,
            ))
        })?;
        let mut rollup_buckets_seen: HashSet<i64> = HashSet::new();
        for r in rrows {
            let (b_utc, cname, u, min_v, max_v, sum_v, cnt, up_c, warn_c, down_c, att, cid, pid) = r?;
            if cnt <= 0 || !sum_v.is_finite() {
                continue;
            }
            let matches_key = channel_or_att_key.is_empty()
                || cname == channel_or_att_key
                || att == channel_or_att_key
                || cid == channel_or_att_key;
            if !matches_key {
                continue;
            }
            let Some(bdt) = crate::tz::parse_observation_utc(&b_utc) else {
                continue;
            };
            if bdt < start_utc || bdt >= end_utc {
                continue;
            }
            let b_floor = bdt.timestamp().div_euclid(bucket_secs as i64) * (bucket_secs as i64);
            if raw_buckets_seen.contains(&b_floor) {
                continue;
            }
            if unit.is_empty() {
                unit = u.clone();
                chan_display = cname.clone();
            }
            rollup_buckets += 1;
            rollup_buckets_seen.insert(b_floor);
            let st = if down_c > 0 {
                "Down"
            } else if warn_c > 0 {
                "Warning"
            } else if up_c > 0 {
                "Up"
            } else {
                "Unknown"
            }
            .to_string();
            points.push(ChannelRollupPoint {
                timestamp_utc: b_utc,
                source: if bucket_secs == 3600 { "rollup_1h".into() } else { "rollup_5m".into() },
                bucket_secs,
                avg_val: sum_v / cnt as f64,
                min_val: min_v,
                max_val: max_v,
                sum_val: sum_v,
                sample_count: cnt as u64,
                status: st,
                unit: u,
                probe_id: pid,
            });
        }

        points.sort_by(|a, b| a.timestamp_utc.cmp(&b.timestamp_utc));
        let all_buckets: HashSet<i64> = raw_buckets_seen.union(&rollup_buckets_seen).copied().collect();
        let span_secs = (end_utc - start_utc).num_seconds().max(1) as u64;
        let expected_buckets = span_secs.div_ceil(bucket_secs.max(expected_interval_secs.max(1)));
        let observed_buckets = all_buckets.len() as u64;
        let coverage_pct = ((observed_buckets as f64 / expected_buckets.max(1) as f64) * 100.0).clamp(0.0, 100.0);
        let min_val = points.iter().map(|p| p.min_val).reduce(f64::min);
        let max_val = points.iter().map(|p| p.max_val).reduce(f64::max);
        let sum_val = if points.is_empty() {
            None
        } else {
            Some(points.iter().map(|p| p.sum_val).sum())
        };

        Ok(SeriesCoverageReport {
            device_id: device_id.to_string(),
            channel_name: chan_display,
            unit,
            start_utc: start_utc.to_rfc3339(),
            end_utc: end_utc.to_rfc3339(),
            expected_buckets,
            observed_buckets,
            coverage_pct: (coverage_pct * 100.0).round() / 100.0,
            raw_samples,
            rollup_buckets,
            min_val,
            max_val,
            sum_val,
            points,
        })
    }

    pub fn last_recoverable_observation_utc(&self) -> Option<String> {
        let conn = self.conn.lock().unwrap();
        let mut best: Option<String> = None;
        for sql in [
            "SELECT MAX(timestamp_utc) FROM channel_samples",
            "SELECT MAX(timestamp_utc) FROM sensor_logs",
            "SELECT MAX(timestamp_utc) FROM traffic_ledger",
        ] {
            if let Ok(Some(ts)) = conn.query_row(sql, [], |r| r.get::<_, Option<String>>(0)) {
                if !ts.is_empty() && best.as_ref().is_none_or(|b| ts > *b) {
                    best = Some(ts);
                }
            }
        }
        best
    }

    pub fn export_recent_history_tail(&self, limit: usize) -> serde_json::Value {
        let conn = self.conn.lock().unwrap();
        let lim = limit.clamp(10, 2000) as i64;
        let logs: Vec<serde_json::Value> = conn
            .prepare("SELECT id, device_name, device_ip, ping_status, http_status, bandwidth, timestamp, device_id, health_status, timestamp_utc, probe_id FROM sensor_logs ORDER BY rowid DESC LIMIT ?1")
            .ok()
            .and_then(|mut s| {
                s.query_map(params![lim], |r| {
                    Ok(serde_json::json!([
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, Option<String>>(9)?,
                        r.get::<_, Option<String>>(10)?,
                    ]))
                })
                .ok()
                .map(|rows| rows.filter_map(|x| x.ok()).collect())
            })
            .unwrap_or_default();

        let samples: Vec<serde_json::Value> = conn
            .prepare("SELECT id, device_id, device_name, channel_name, value, unit, status, timestamp, attachment_id, channel_id, raw_counter, quality, probe_id, timestamp_utc FROM channel_samples ORDER BY rowid DESC LIMIT ?1")
            .ok()
            .and_then(|mut s| {
                s.query_map(params![lim * 2], |r| {
                    Ok(serde_json::json!([
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, f64>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, Option<String>>(9)?,
                        r.get::<_, Option<i64>>(10)?,
                        r.get::<_, Option<String>>(11)?,
                        r.get::<_, Option<String>>(12)?,
                        r.get::<_, Option<String>>(13)?,
                    ]))
                })
                .ok()
                .map(|rows| rows.filter_map(|x| x.ok()).collect())
            })
            .unwrap_or_default();

        let traffic: Vec<serde_json::Value> = conn
            .prepare("SELECT id, device_id, device_name, sensor_key, rate_mbps, bytes_delta, timestamp_utc, sample_key, window_start_utc, window_end_utc, interval_secs, accounting_mode, is_estimated FROM traffic_ledger ORDER BY rowid DESC LIMIT ?1")
            .ok()
            .and_then(|mut s| {
                s.query_map(params![lim], |r| {
                    Ok(serde_json::json!([
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, f64>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, Option<String>>(9)?,
                        r.get::<_, f64>(10)?,
                        r.get::<_, String>(11)?,
                        r.get::<_, i64>(12)?,
                    ]))
                })
                .ok()
                .map(|rows| rows.filter_map(|x| x.ok()).collect())
            })
            .unwrap_or_default();

        let receipts: Vec<serde_json::Value> = conn
            .prepare("SELECT result_key, probe_id, device_id, checked_at_utc, ingested_at_utc FROM ingested_probe_results ORDER BY rowid DESC LIMIT ?1")
            .ok()
            .and_then(|mut s| {
                s.query_map(params![lim * 2], |r| {
                    Ok(serde_json::json!([
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ]))
                })
                .ok()
                .map(|rows| rows.filter_map(|x| x.ok()).collect())
            })
            .unwrap_or_default();

        let tickets: Vec<serde_json::Value> = conn
            .prepare("SELECT id, device_id, device_name, device_ip, title, description, severity, status, assignee, notes, created_at, updated_at FROM tickets ORDER BY rowid DESC LIMIT ?1")
            .ok()
            .and_then(|mut s| {
                s.query_map(params![lim], |r| {
                    Ok(serde_json::json!([
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, String>(10)?,
                        r.get::<_, String>(11)?,
                    ]))
                })
                .ok()
                .map(|rows| rows.filter_map(|x| x.ok()).collect())
            })
            .unwrap_or_default();

        serde_json::json!({
            "logs": logs,
            "samples": samples,
            "traffic": traffic,
            "receipts": receipts,
            "tickets": tickets,
        })
    }

    pub fn apply_replicated_history_tail(&self, tail: &serde_json::Value) -> Result<()> {
        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction()?;
        if let Some(arr) = tail.get("logs").and_then(|v| v.as_array()) {
            for row in arr {
                if let Some(a) = row.as_array() {
                    if a.len() >= 11 {
                        let _ = tx.execute(
                            "INSERT OR IGNORE INTO sensor_logs (id, device_name, device_ip, ping_status, http_status, bandwidth, timestamp, device_id, health_status, timestamp_utc, probe_id)
                             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                            params![
                                a[0].as_str(),
                                a[1].as_str(),
                                a[2].as_str(),
                                a[3].as_str(),
                                a[4].as_str(),
                                a[5].as_str(),
                                a[6].as_str(),
                                a[7].as_str(),
                                a[8].as_str(),
                                a[9].as_str(),
                                a[10].as_str(),
                            ],
                        );
                    }
                }
            }
        }
        if let Some(arr) = tail.get("samples").and_then(|v| v.as_array()) {
            for row in arr {
                if let Some(a) = row.as_array() {
                    if a.len() >= 14 {
                        let _ = tx.execute(
                            "INSERT OR IGNORE INTO channel_samples (id, device_id, device_name, channel_name, value, unit, status, timestamp, attachment_id, channel_id, raw_counter, quality, probe_id, timestamp_utc)
                             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                            params![
                                a[0].as_str(),
                                a[1].as_str(),
                                a[2].as_str(),
                                a[3].as_str(),
                                a[4].as_f64().unwrap_or(0.0),
                                a[5].as_str(),
                                a[6].as_str(),
                                a[7].as_str(),
                                a[8].as_str(),
                                a[9].as_str(),
                                a[10].as_i64(),
                                a[11].as_str(),
                                a[12].as_str(),
                                a[13].as_str(),
                            ],
                        );
                    }
                }
            }
        }
        if let Some(arr) = tail.get("traffic").and_then(|v| v.as_array()) {
            for row in arr {
                if let Some(a) = row.as_array() {
                    if a.len() >= 13 {
                        let _ = tx.execute(
                            "INSERT OR IGNORE INTO traffic_ledger (id, device_id, device_name, sensor_key, rate_mbps, bytes_delta, timestamp_utc, sample_key, window_start_utc, window_end_utc, interval_secs, accounting_mode, is_estimated)
                             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
                            params![
                                a[0].as_str(),
                                a[1].as_str(),
                                a[2].as_str(),
                                a[3].as_str(),
                                a[4].as_f64().unwrap_or(0.0),
                                a[5].as_i64().unwrap_or(0),
                                a[6].as_str(),
                                a[7].as_str(),
                                a[8].as_str(),
                                a[9].as_str(),
                                a[10].as_f64().unwrap_or(0.0),
                                a[11].as_str(),
                                a[12].as_i64().unwrap_or(1),
                            ],
                        );
                    }
                }
            }
        }
        if let Some(arr) = tail.get("receipts").and_then(|v| v.as_array()) {
            for row in arr {
                if let Some(a) = row.as_array() {
                    if a.len() >= 5 {
                        let _ = tx.execute(
                            "INSERT OR IGNORE INTO ingested_probe_results (result_key, probe_id, device_id, checked_at_utc, ingested_at_utc)
                             VALUES (?1,?2,?3,?4,?5)",
                            params![a[0].as_str(), a[1].as_str(), a[2].as_str(), a[3].as_str(), a[4].as_str()],
                        );
                    }
                }
            }
        }
        if let Some(arr) = tail.get("tickets").and_then(|v| v.as_array()) {
            for row in arr {
                if let Some(a) = row.as_array() {
                    if a.len() >= 12 {
                        let _ = tx.execute(
                            "INSERT OR IGNORE INTO tickets (id, device_id, device_name, device_ip, title, description, severity, status, assignee, notes, created_at, updated_at)
                             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                            params![
                                a[0].as_str(),
                                a[1].as_str(),
                                a[2].as_str(),
                                a[3].as_str(),
                                a[4].as_str(),
                                a[5].as_str(),
                                a[6].as_str(),
                                a[7].as_str(),
                                a[8].as_str(),
                                a[9].as_str().unwrap_or(""),
                                a[10].as_str(),
                                a[11].as_str(),
                            ],
                        );
                    }
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn upsert_device_interfaces_and_samples(
        &self,
        ifaces: &[NetworkInterface],
        samples: &[InterfaceSample],
    ) -> Result<()> {
        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction()?;
        for iface in ifaces {
            tx.execute(
                "INSERT INTO device_interfaces
                 (interface_id, device_id, stable_key, if_index, if_name, if_descr, if_alias, mac_address, admin_status, oper_status, speed_mbps, last_in_octets, last_out_octets, last_in_errors, last_out_errors, last_in_discards, last_out_discards, in_bps, out_bps, in_util_pct, out_util_pct, discontinuity_ts, discontinuity_detected, flap_count, sys_uptime_ticks, last_polled_utc)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26)
                 ON CONFLICT(interface_id) DO UPDATE SET
                   stable_key=excluded.stable_key,
                   if_index=excluded.if_index,
                   if_name=excluded.if_name,
                   if_descr=excluded.if_descr,
                   if_alias=excluded.if_alias,
                   mac_address=excluded.mac_address,
                   admin_status=excluded.admin_status,
                   oper_status=excluded.oper_status,
                   speed_mbps=excluded.speed_mbps,
                   last_in_octets=excluded.last_in_octets,
                   last_out_octets=excluded.last_out_octets,
                   last_in_errors=excluded.last_in_errors,
                   last_out_errors=excluded.last_out_errors,
                   last_in_discards=excluded.last_in_discards,
                   last_out_discards=excluded.last_out_discards,
                   in_bps=excluded.in_bps,
                   out_bps=excluded.out_bps,
                   in_util_pct=excluded.in_util_pct,
                   out_util_pct=excluded.out_util_pct,
                   discontinuity_ts=excluded.discontinuity_ts,
                   discontinuity_detected=excluded.discontinuity_detected,
                   flap_count=excluded.flap_count,
                   sys_uptime_ticks=excluded.sys_uptime_ticks,
                   last_polled_utc=excluded.last_polled_utc",
                params![
                    iface.interface_id,
                    iface.device_id,
                    iface.stable_key,
                    iface.if_index as i64,
                    iface.if_name,
                    iface.if_descr,
                    iface.if_alias,
                    iface.mac_address,
                    iface.admin_status,
                    iface.oper_status,
                    iface.speed_mbps,
                    iface.last_in_octets.map(|v| v.min(i64::MAX as u64) as i64),
                    iface.last_out_octets.map(|v| v.min(i64::MAX as u64) as i64),
                    iface.last_in_errors.min(i64::MAX as u64) as i64,
                    iface.last_out_errors.min(i64::MAX as u64) as i64,
                    iface.last_in_discards.min(i64::MAX as u64) as i64,
                    iface.last_out_discards.min(i64::MAX as u64) as i64,
                    iface.in_bps,
                    iface.out_bps,
                    iface.in_util_pct,
                    iface.out_util_pct,
                    iface.discontinuity_ts,
                    iface.discontinuity_detected as i64,
                    iface.flap_count as i64,
                    iface.sys_uptime_ticks.map(|v| v.min(i64::MAX as u64) as i64),
                    iface.last_polled_utc,
                ],
            )?;
        }
        for s in samples {
            tx.execute(
                "INSERT INTO interface_samples
                 (id, interface_id, device_id, timestamp_utc, if_index, admin_status, oper_status, speed_mbps, in_bps, out_bps, in_util_pct, out_util_pct, in_errors_delta, out_errors_delta, in_discards_delta, out_discards_delta, discontinuity)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
                params![
                    s.id,
                    s.interface_id,
                    s.device_id,
                    s.timestamp_utc,
                    s.if_index as i64,
                    s.admin_status,
                    s.oper_status,
                    s.speed_mbps,
                    s.in_bps,
                    s.out_bps,
                    s.in_util_pct,
                    s.out_util_pct,
                    s.in_errors_delta as i64,
                    s.out_errors_delta as i64,
                    s.in_discards_delta as i64,
                    s.out_discards_delta as i64,
                    s.discontinuity as i64,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn get_device_interfaces(&self, device_id: Option<&str>) -> Result<Vec<NetworkInterface>> {
        let conn = self.conn.lock().unwrap();
        let sql = if device_id.is_some() {
            "SELECT interface_id, device_id, stable_key, if_index, if_name, if_descr, if_alias, mac_address, admin_status, oper_status, speed_mbps, last_in_octets, last_out_octets, last_in_errors, last_out_errors, last_in_discards, last_out_discards, in_bps, out_bps, in_util_pct, out_util_pct, discontinuity_ts, discontinuity_detected, flap_count, sys_uptime_ticks, last_polled_utc
             FROM device_interfaces WHERE device_id = ?1 ORDER BY if_index ASC, if_name ASC"
        } else {
            "SELECT interface_id, device_id, stable_key, if_index, if_name, if_descr, if_alias, mac_address, admin_status, oper_status, speed_mbps, last_in_octets, last_out_octets, last_in_errors, last_out_errors, last_in_discards, last_out_discards, in_bps, out_bps, in_util_pct, out_util_pct, discontinuity_ts, discontinuity_detected, flap_count, sys_uptime_ticks, last_polled_utc
             FROM device_interfaces ORDER BY device_id ASC, if_index ASC"
        };
        let mut stmt = conn.prepare(sql)?;
        let map_row = |r: &rusqlite::Row| -> rusqlite::Result<NetworkInterface> {
            Ok(NetworkInterface {
                interface_id: r.get(0)?,
                device_id: r.get(1)?,
                stable_key: r.get(2)?,
                if_index: r.get::<_, i64>(3)?.max(0) as u32,
                if_name: r.get(4)?,
                if_descr: r.get(5)?,
                if_alias: r.get(6)?,
                mac_address: r.get(7)?,
                admin_status: r.get(8)?,
                oper_status: r.get(9)?,
                speed_mbps: r.get(10)?,
                last_in_octets: r.get::<_, Option<i64>>(11)?.map(|v| v.max(0) as u64),
                last_out_octets: r.get::<_, Option<i64>>(12)?.map(|v| v.max(0) as u64),
                last_in_errors: r.get::<_, i64>(13)?.max(0) as u64,
                last_out_errors: r.get::<_, i64>(14)?.max(0) as u64,
                last_in_discards: r.get::<_, i64>(15)?.max(0) as u64,
                last_out_discards: r.get::<_, i64>(16)?.max(0) as u64,
                in_bps: r.get(17)?,
                out_bps: r.get(18)?,
                in_util_pct: r.get(19)?,
                out_util_pct: r.get(20)?,
                discontinuity_ts: r.get(21)?,
                discontinuity_detected: r.get::<_, i64>(22)? != 0,
                flap_count: r.get::<_, i64>(23)?.max(0) as u64,
                sys_uptime_ticks: r.get::<_, Option<i64>>(24)?.map(|v| v.max(0) as u64),
                last_polled_utc: r.get(25)?,
            })
        };
        let mut out = Vec::new();
        if let Some(did) = device_id {
            for r in stmt.query_map(params![did], map_row)? {
                out.push(r?);
            }
        } else {
            for r in stmt.query_map([], map_row)? {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn get_interface_samples(&self, interface_id: &str, limit: usize) -> Result<Vec<InterfaceSample>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, interface_id, device_id, timestamp_utc, if_index, admin_status, oper_status, speed_mbps, in_bps, out_bps, in_util_pct, out_util_pct, in_errors_delta, out_errors_delta, in_discards_delta, out_discards_delta, discontinuity
             FROM interface_samples WHERE interface_id = ?1 ORDER BY timestamp_utc DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![interface_id, limit as i64], |r| {
            Ok(InterfaceSample {
                id: r.get(0)?,
                interface_id: r.get(1)?,
                device_id: r.get(2)?,
                timestamp_utc: r.get(3)?,
                if_index: r.get::<_, i64>(4)?.max(0) as u32,
                admin_status: r.get(5)?,
                oper_status: r.get(6)?,
                speed_mbps: r.get(7)?,
                in_bps: r.get(8)?,
                out_bps: r.get(9)?,
                in_util_pct: r.get(10)?,
                out_util_pct: r.get(11)?,
                in_errors_delta: r.get::<_, i64>(12)?.max(0) as u64,
                out_errors_delta: r.get::<_, i64>(13)?.max(0) as u64,
                in_discards_delta: r.get::<_, i64>(14)?.max(0) as u64,
                out_discards_delta: r.get::<_, i64>(15)?.max(0) as u64,
                discontinuity: r.get::<_, i64>(16)? != 0,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn upsert_lldp_links(
        &self,
        local_device_id: &str,
        active_links: &[LldpLink],
        stale_cutoff_iso: &str,
    ) -> Result<()> {
        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction()?;
        for l in active_links {
            tx.execute(
                "INSERT INTO lldp_links
                 (link_id, local_device_id, local_device_name, local_interface_id, local_port_name, remote_device_id, remote_sys_name, remote_chassis_id, remote_port_id, remote_port_desc, evidence_source, link_state, confidence, last_observed_utc)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
                 ON CONFLICT(link_id) DO UPDATE SET
                   local_device_name=excluded.local_device_name,
                   local_interface_id=excluded.local_interface_id,
                   local_port_name=excluded.local_port_name,
                   remote_device_id=COALESCE(excluded.remote_device_id, lldp_links.remote_device_id),
                   remote_sys_name=excluded.remote_sys_name,
                   remote_chassis_id=excluded.remote_chassis_id,
                   remote_port_id=excluded.remote_port_id,
                   remote_port_desc=excluded.remote_port_desc,
                   evidence_source=excluded.evidence_source,
                   link_state=excluded.link_state,
                   confidence=excluded.confidence,
                   last_observed_utc=excluded.last_observed_utc",
                params![
                    l.link_id,
                    l.local_device_id,
                    l.local_device_name,
                    l.local_interface_id,
                    l.local_port_name,
                    l.remote_device_id,
                    l.remote_sys_name,
                    l.remote_chassis_id,
                    l.remote_port_id,
                    l.remote_port_desc,
                    l.evidence_source,
                    l.link_state,
                    l.confidence,
                    l.last_observed_utc,
                ],
            )?;
        }
        // Mark missing / aged-out neighbors as "stale" rather than silently wiping history
        tx.execute(
            "UPDATE lldp_links SET link_state='stale'
             WHERE local_device_id=?1 AND last_observed_utc < ?2 AND link_state != 'stale'",
            params![local_device_id, stale_cutoff_iso],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_lldp_links(&self) -> Result<Vec<LldpLink>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT link_id, local_device_id, local_device_name, local_interface_id, local_port_name, remote_device_id, remote_sys_name, remote_chassis_id, remote_port_id, remote_port_desc, evidence_source, link_state, confidence, last_observed_utc
             FROM lldp_links ORDER BY last_observed_utc DESC, local_device_name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(LldpLink {
                link_id: r.get(0)?,
                local_device_id: r.get(1)?,
                local_device_name: r.get(2)?,
                local_interface_id: r.get(3)?,
                local_port_name: r.get(4)?,
                remote_device_id: r.get(5)?,
                remote_sys_name: r.get(6)?,
                remote_chassis_id: r.get(7)?,
                remote_port_id: r.get(8)?,
                remote_port_desc: r.get(9)?,
                evidence_source: r.get(10)?,
                link_state: r.get(11)?,
                confidence: r.get(12)?,
                last_observed_utc: r.get(13)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn save_flow_templates(&self, templates: &[crate::netflow::CachedFlowTemplate]) -> Result<()> {
        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction()?;
        for t in templates {
            let key = format!("{}|{}|{}|{}", t.exporter_ip, t.version, t.domain_id, t.template_id);
            let fields_json = serde_json::to_string(&t.fields).unwrap_or_else(|_| "[]".into());
            tx.execute(
                "INSERT INTO flow_templates
                 (template_key, exporter_ip, version, domain_id, template_id, fields_json, sampling_rate, is_options_template, updated_at_utc)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
                 ON CONFLICT(template_key) DO UPDATE SET
                   fields_json=excluded.fields_json,
                   sampling_rate=excluded.sampling_rate,
                   is_options_template=excluded.is_options_template,
                   updated_at_utc=excluded.updated_at_utc",
                params![
                    key,
                    t.exporter_ip,
                    t.version as i64,
                    t.domain_id as i64,
                    t.template_id as i64,
                    fields_json,
                    t.sampling_rate.max(1) as i64,
                    if t.is_options_template { 1 } else { 0 },
                    t.updated_at_utc.to_rfc3339(),
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn load_flow_templates(&self) -> Result<Vec<crate::netflow::CachedFlowTemplate>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT exporter_ip, version, domain_id, template_id, fields_json, sampling_rate, is_options_template, updated_at_utc
             FROM flow_templates",
        )?;
        let rows = stmt.query_map([], |r| {
            let exp: String = r.get(0)?;
            let ver: i64 = r.get(1)?;
            let dom: i64 = r.get(2)?;
            let tid: i64 = r.get(3)?;
            let fjson: String = r.get(4)?;
            let sr: i64 = r.get(5)?;
            let is_opt: i64 = r.get(6)?;
            let upd: String = r.get(7)?;
            let fields: Vec<crate::netflow::TemplateFieldSpec> =
                serde_json::from_str(&fjson).unwrap_or_default();
            let updated_at_utc = crate::tz::parse_observation_utc(&upd).unwrap_or_else(Utc::now);
            Ok(crate::netflow::CachedFlowTemplate {
                exporter_ip: exp,
                version: ver.max(0) as u16,
                domain_id: dom.max(0) as u32,
                template_id: tid.max(0) as u16,
                fields,
                sampling_rate: sr.max(1) as u32,
                is_options_template: is_opt != 0,
                updated_at_utc,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn upsert_exporter_health_batch(
        &self,
        exporters: &[crate::netflow::ExporterHealthStats],
    ) -> Result<()> {
        if exporters.is_empty() {
            return Ok(());
        }
        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction()?;
        for e in exporters {
            let key = format!("{}|{}", e.exporter_ip, e.protocol_key);
            let sjson = serde_json::to_string(e).unwrap_or_else(|_| "{}".into());
            tx.execute(
                "INSERT INTO flow_exporter_health (exporter_key, exporter_ip, protocol_key, stats_json, last_seen_utc)
                 VALUES (?1,?2,?3,?4,?5)
                 ON CONFLICT(exporter_key) DO UPDATE SET
                   stats_json=excluded.stats_json,
                   last_seen_utc=excluded.last_seen_utc",
                params![key, e.exporter_ip, e.protocol_key, sjson, e.last_seen_utc],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn load_exporter_health(&self) -> Result<Vec<crate::netflow::ExporterHealthStats>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT stats_json FROM flow_exporter_health ORDER BY exporter_ip ASC")?;
        let rows = stmt.query_map([], |r| {
            let sjson: String = r.get(0)?;
            Ok(serde_json::from_str::<crate::netflow::ExporterHealthStats>(&sjson).ok())
        })?;
        Ok(rows.filter_map(|x| x.ok().flatten()).collect())
    }

    pub fn record_flow_samples(&self, records: &[crate::netflow::DecodedFlowRecord]) -> Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction()?;
        for r in records {
            let id = Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO flow_samples
                 (id, observed_at_utc, version_key, protocol, exporter_ip, src_ip, dst_ip, src_port, dst_port, transport_proto, packets, bytes, sampling_rate, adjusted_bytes, summary)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
                params![
                    id,
                    r.timestamp_utc,
                    r.version_key,
                    r.protocol,
                    r.exporter_ip,
                    r.src_ip,
                    r.dst_ip,
                    r.src_port as i64,
                    r.dst_port as i64,
                    r.transport_proto,
                    r.packets as i64,
                    r.bytes as i64,
                    r.sampling_rate.max(1) as i64,
                    r.adjusted_bytes as i64,
                    r.summary,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn query_flow_toplists_bounded(
        &self,
        start_utc: Option<&str>,
        end_utc: Option<&str>,
        version_key: Option<&str>,
        exporter_ip: Option<&str>,
        proto: Option<&str>,
    ) -> Result<(
        u64,
        u64,
        u64,
        Vec<crate::sensor_lab::ToplistEntry>,
        Vec<crate::sensor_lab::ToplistEntry>,
        Vec<crate::sensor_lab::ToplistEntry>,
        Vec<crate::sensor_lab::FlowRecord>,
    )> {
        let conn = self.conn.lock().unwrap();
        let start_norm = start_utc
            .and_then(|s| if s.trim().is_empty() { None } else { crate::tz::parse_observation_utc(s).map(|dt| dt.to_rfc3339()) });
        let end_norm = end_utc
            .and_then(|s| if s.trim().is_empty() { None } else { crate::tz::parse_observation_utc(s).map(|dt| dt.to_rfc3339()) });
        let v_filter = version_key.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let exp_filter = exporter_ip.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let p_filter = proto.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());

        let mut total_packets = 0u64;
        let mut total_bytes = 0u64;
        let mut total_adjusted_bytes = 0u64;
        let mut src_map: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
        let mut dst_map: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
        let mut proto_map: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
        let mut recent: Vec<crate::sensor_lab::FlowRecord> = Vec::new();

        let matches_filters = |ts_iso: &str, vkey: &str, eip: &str, tp: &str, dp: u16| -> bool {
            if let Some(ref st) = start_norm {
                if ts_iso < st.as_str() {
                    return false;
                }
            }
            if let Some(ref en) = end_norm {
                if ts_iso > en.as_str() {
                    return false;
                }
            }
            if let Some(ref vf) = v_filter {
                if vkey != vf.as_str() {
                    return false;
                }
            }
            if let Some(ref ef) = exp_filter {
                if eip != ef.as_str() {
                    return false;
                }
            }
            if let Some(ref pf) = p_filter {
                let label = format!("{}:{}", tp, dp).to_ascii_lowercase();
                if !tp.to_ascii_lowercase().contains(pf) && !label.contains(pf) {
                    return false;
                }
            }
            true
        };

        let mut stmt = conn.prepare(
            "SELECT observed_at_utc, version_key, protocol, exporter_ip, src_ip, dst_ip, src_port, dst_port, transport_proto, packets, bytes, sampling_rate, adjusted_bytes, summary
             FROM flow_samples ORDER BY observed_at_utc DESC, rowid DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, i64>(9)?,
                r.get::<_, i64>(10)?,
                r.get::<_, i64>(11)?,
                r.get::<_, i64>(12)?,
                r.get::<_, String>(13)?,
            ))
        })?;
        for row in rows {
            let (ts_raw, vkey, proto_label, eip, src_ip, dst_ip, sp, dp, tproto, pkts, bytes, sr, adj, summary) = row?;
            let ts_iso = crate::tz::parse_observation_utc(&ts_raw)
                .map(|dt| dt.to_rfc3339())
                .unwrap_or(ts_raw);
            let dport = dp.max(0) as u16;
            if !matches_filters(&ts_iso, &vkey, &eip, &tproto, dport) {
                continue;
            }
            let pkts_u = pkts.max(0) as u64;
            let bytes_u = bytes.max(0) as u64;
            let adj_u = adj.max(0) as u64;
            total_packets += pkts_u;
            total_bytes += bytes_u;
            total_adjusted_bytes += adj_u;

            let s = src_map.entry(src_ip.clone()).or_default();
            s.0 += bytes_u;
            s.1 += pkts_u;
            s.2 += adj_u;

            let d = dst_map.entry(dst_ip.clone()).or_default();
            d.0 += bytes_u;
            d.1 += pkts_u;
            d.2 += adj_u;

            let pkey = if dport > 0 {
                format!("{}:{}", tproto, dport)
            } else {
                tproto.clone()
            };
            let p = proto_map.entry(pkey).or_default();
            p.0 += bytes_u;
            p.1 += pkts_u;
            p.2 += adj_u;

            if recent.len() < 50 {
                recent.push(crate::sensor_lab::FlowRecord {
                    protocol: proto_label,
                    version_key: vkey,
                    exporter_ip: eip,
                    src_ip,
                    dst_ip,
                    src_port: sp.max(0) as u16,
                    dst_port: dport,
                    transport_proto: tproto,
                    bytes: bytes_u,
                    packets: pkts_u,
                    sampling_rate: sr.max(1) as u32,
                    adjusted_bytes: adj_u,
                    summary,
                    timestamp_utc: ts_iso,
                });
            }
        }

        // Also include rolled-up flow_aggregates (older than raw retention window)
        let mut agg_stmt = conn.prepare(
            "SELECT bucket_start_utc, last_observed_utc, version_key, exporter_ip, src_ip, dst_ip, transport_proto, dst_port, packets, bytes, adjusted_bytes
             FROM flow_aggregates ORDER BY bucket_start_utc DESC",
        )?;
        let agg_rows = agg_stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, i64>(9)?,
                r.get::<_, i64>(10)?,
            ))
        })?;
        for row in agg_rows {
            let (b_iso, _last_obs, vkey, eip, src_ip, dst_ip, tproto, dp, pkts, bytes, adj) = row?;
            let dport = dp.max(0) as u16;
            if !matches_filters(&b_iso, &vkey, &eip, &tproto, dport) {
                continue;
            }
            let pkts_u = pkts.max(0) as u64;
            let bytes_u = bytes.max(0) as u64;
            let adj_u = adj.max(0) as u64;
            total_packets += pkts_u;
            total_bytes += bytes_u;
            total_adjusted_bytes += adj_u;

            let s = src_map.entry(src_ip).or_default();
            s.0 += bytes_u;
            s.1 += pkts_u;
            s.2 += adj_u;

            let d = dst_map.entry(dst_ip).or_default();
            d.0 += bytes_u;
            d.1 += pkts_u;
            d.2 += adj_u;

            let pkey = if dport > 0 {
                format!("{}:{}", tproto, dport)
            } else {
                tproto
            };
            let p = proto_map.entry(pkey).or_default();
            p.0 += bytes_u;
            p.1 += pkts_u;
            p.2 += adj_u;
        }

        let top_sort = |m: BTreeMap<String, (u64, u64, u64)>| -> Vec<crate::sensor_lab::ToplistEntry> {
            let mut v: Vec<crate::sensor_lab::ToplistEntry> = m
                .into_iter()
                .map(|(key, (bytes, packets, adjusted_bytes))| crate::sensor_lab::ToplistEntry {
                    key,
                    bytes,
                    packets,
                    adjusted_bytes,
                })
                .collect();
            v.sort_by(|a, b| {
                b.adjusted_bytes
                    .cmp(&a.adjusted_bytes)
                    .then_with(|| b.bytes.cmp(&a.bytes))
                    .then_with(|| b.packets.cmp(&a.packets))
                    .then_with(|| a.key.cmp(&b.key))
            });
            v.truncate(15);
            v
        };

        Ok((
            total_packets,
            total_bytes,
            total_adjusted_bytes,
            top_sort(src_map),
            top_sort(dst_map),
            top_sort(proto_map),
            recent,
        ))
    }

    pub fn ingest_network_event_with_rules(
        &self,
        ev: &crate::netflow::DecodedNetworkEvent,
    ) -> Result<StoredNetworkEvent> {
        let obs_iso = crate::tz::parse_observation_utc(&ev.observed_at_utc)
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_else(|| ev.observed_at_utc.clone());
        let devices = self.get_devices().unwrap_or_default();
        let matched_dev = devices.iter().find(|d| {
            d.ip == ev.exporter_ip
                || (!ev.hostname.is_empty() && d.name.eq_ignore_ascii_case(&ev.hostname))
        });
        let suppressed = self.startup_alerts.remaining_seconds() > 0
            || self.alerts_suppressed_for_device(matched_dev, &obs_iso).unwrap_or(false);
        let dev_id = matched_dev.and_then(|d| d.id.clone());
        let dev_name = matched_dev.map(|d| d.name.clone());
        let dev_cat = matched_dev.map(|d| d.category.as_str()).unwrap_or("");
        let rules = self.get_alert_rules().unwrap_or_default();

        let mut matched_rule: Option<AlertRule> = None;
        if !suppressed {
            for r in rules {
                if !r.enabled {
                    continue;
                }
                if let Some(ref req_did) = r.device_id {
                    if !req_did.is_empty() && dev_id.as_deref() != Some(req_did.as_str()) {
                        continue;
                    }
                }
                if let Some(ref req_cat) = r.device_category {
                    if !req_cat.is_empty() && !dev_cat.eq_ignore_ascii_case(req_cat) {
                        continue;
                    }
                }
                let matched = match r.metric.as_str() {
                    "syslog_severity" if ev.source_kind == "syslog" => {
                        let sev = ev.severity_num as f64;
                        let op_ok = match r.operator.as_str() {
                            "eq" | "==" => (sev - r.threshold_value).abs() < 0.001,
                            "lt" | "<" => sev < r.threshold_value,
                            "gt" | ">" => sev > r.threshold_value,
                            "gte" | ">=" => sev >= r.threshold_value,
                            _ => sev <= r.threshold_value, // default lte (<=) since 0=emerg..7=debug
                        };
                        let text_ok = r
                            .threshold_text
                            .as_deref()
                            .map(|t| t.trim())
                            .filter(|t| !t.is_empty())
                            .map(|needle| {
                                let nl = needle.to_ascii_lowercase();
                                ev.message.to_ascii_lowercase().contains(&nl)
                                    || ev.app_name.to_ascii_lowercase().contains(&nl)
                            })
                            .unwrap_or(true);
                        op_ok && text_ok
                    }
                    "snmp_trap_oid" if ev.source_kind == "snmp_trap" => {
                        let needle = r.threshold_text.as_deref().unwrap_or("").trim();
                        if needle.is_empty() || needle == "*" {
                            true
                        } else {
                            let oid_str = ev.trap_oid.as_deref().unwrap_or("");
                            if r.operator == "eq" || r.operator == "==" {
                                oid_str == needle
                            } else {
                                oid_str.contains(needle)
                                    || ev.message.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())
                            }
                        }
                    }
                    _ => false,
                };
                if matched {
                    matched_rule = Some(r);
                    break;
                }
            }
        }

        let mut linked_ticket_id = None;
        let mut linked_outbox_id = None;
        let mut matched_rule_id = None;
        let mut matched_rule_name = None;

        if let Some(rule) = matched_rule {
            matched_rule_id = Some(rule.id.clone());
            matched_rule_name = Some(rule.name.clone());
            let target_name = dev_name
                .clone()
                .unwrap_or_else(|| if ev.hostname.is_empty() { ev.exporter_ip.clone() } else { ev.hostname.clone() });
            let title = format!("[{}] {}: {}", ev.source_kind, rule.name, ev.severity_label);
            let desc = format!(
                "Exporter: {} | App: {} | Trap OID: {}\n{}",
                ev.exporter_ip,
                ev.app_name,
                ev.trap_oid.as_deref().unwrap_or("-"),
                ev.message
            );
            if rule.create_ticket {
                if let Ok(t) = self.open_incident_ticket_for_device(
                    dev_id.as_deref(),
                    &target_name,
                    &ev.exporter_ip,
                    &title,
                    &desc,
                    &rule.severity,
                ) {
                    linked_ticket_id = Some(t.id);
                }
            }
            if rule.notify_email || rule.notify_webhook {
                let oid = format!("evt-ob-{}", Uuid::new_v4());
                let payload = serde_json::json!({
                    "kind": "network_event_rule",
                    "rule_id": rule.id,
                    "rule_name": rule.name,
                    "source_kind": ev.source_kind,
                    "exporter_ip": ev.exporter_ip,
                    "device_id": dev_id,
                    "device_name": dev_name.clone().unwrap_or_else(|| ev.exporter_ip.clone()),
                    "device_ip": ev.exporter_ip,
                    "category": format!("{} / {}", ev.source_kind, ev.app_name),
                    "severity": ev.severity_label,
                    "trap_oid": ev.trap_oid,
                    "message": ev.message,
                    "observed_at_utc": obs_iso,
                    "notify_email": rule.notify_email,
                    "notify_webhook": rule.notify_webhook,
                })
                .to_string();
                let _ = self.enqueue_notification_outbox(
                    &oid,
                    dev_id.as_deref().unwrap_or(&ev.exporter_ip),
                    &title,
                    &ev.message,
                    &rule.severity,
                    &payload,
                );
                linked_outbox_id = Some(oid);
            }
        }

        let stored = StoredNetworkEvent {
            id: Uuid::new_v4().to_string(),
            source_kind: ev.source_kind.clone(),
            exporter_ip: ev.exporter_ip.clone(),
            device_id: dev_id,
            device_name: dev_name,
            facility: ev.facility,
            severity_num: ev.severity_num,
            severity_label: ev.severity_label.clone(),
            hostname: ev.hostname.clone(),
            app_name: ev.app_name.clone(),
            trap_oid: ev.trap_oid.clone(),
            raw_length: ev.raw_length,
            message: ev.message.clone(),
            observed_at_utc: obs_iso,
            matched_rule_id,
            matched_rule_name,
            linked_ticket_id,
            linked_outbox_id,
        };

        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO network_events
             (id, source_kind, exporter_ip, device_id, device_name, facility, severity_num, severity_label, hostname, app_name, trap_oid, raw_length, message, observed_at_utc, matched_rule_id, matched_rule_name, linked_ticket_id, linked_outbox_id)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
            params![
                stored.id,
                stored.source_kind,
                stored.exporter_ip,
                stored.device_id,
                stored.device_name,
                stored.facility.map(|v| v as i64),
                stored.severity_num as i64,
                stored.severity_label,
                stored.hostname,
                stored.app_name,
                stored.trap_oid,
                stored.raw_length as i64,
                stored.message,
                stored.observed_at_utc,
                stored.matched_rule_id,
                stored.matched_rule_name,
                stored.linked_ticket_id,
                stored.linked_outbox_id,
            ],
        )?;
        Ok(stored)
    }

    pub fn query_network_events(
        &self,
        source_kind: Option<&str>,
        severity_max: Option<u8>,
        exporter_ip: Option<&str>,
        trap_oid: Option<&str>,
        query: Option<&str>,
        start_utc: Option<&str>,
        end_utc: Option<&str>,
        limit: usize,
    ) -> Result<Vec<StoredNetworkEvent>> {
        let conn = self.conn.lock().unwrap();
        let sk_filter = source_kind.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let exp_filter = exporter_ip.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let oid_filter = trap_oid.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let q_filter = query.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
        let start_norm = start_utc
            .and_then(|s| if s.trim().is_empty() { None } else { crate::tz::parse_observation_utc(s).map(|dt| dt.to_rfc3339()) });
        let end_norm = end_utc
            .and_then(|s| if s.trim().is_empty() { None } else { crate::tz::parse_observation_utc(s).map(|dt| dt.to_rfc3339()) });

        let mut stmt = conn.prepare(
            "SELECT id, source_kind, exporter_ip, device_id, device_name, facility, severity_num, severity_label, hostname, app_name, trap_oid, raw_length, message, observed_at_utc, matched_rule_id, matched_rule_name, linked_ticket_id, linked_outbox_id
             FROM network_events ORDER BY observed_at_utc DESC, rowid DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(StoredNetworkEvent {
                id: r.get(0)?,
                source_kind: r.get(1)?,
                exporter_ip: r.get(2)?,
                device_id: r.get(3)?,
                device_name: r.get(4)?,
                facility: r.get::<_, Option<i64>>(5)?.map(|v| v as u8),
                severity_num: r.get::<_, i64>(6)?.max(0) as u8,
                severity_label: r.get(7)?,
                hostname: r.get(8)?,
                app_name: r.get(9)?,
                trap_oid: r.get(10)?,
                raw_length: r.get::<_, i64>(11)?.max(0) as usize,
                message: r.get(12)?,
                observed_at_utc: r.get(13)?,
                matched_rule_id: r.get(14)?,
                matched_rule_name: r.get(15)?,
                linked_ticket_id: r.get(16)?,
                linked_outbox_id: r.get(17)?,
            })
        })?;
        let mut out = Vec::new();
        let cap = limit.clamp(1, 500);
        for row in rows {
            let ev = row?;
            if let Some(ref sk) = sk_filter {
                if &ev.source_kind != sk {
                    continue;
                }
            }
            if let Some(smax) = severity_max {
                if ev.severity_num > smax {
                    continue;
                }
            }
            if let Some(ref exp) = exp_filter {
                if &ev.exporter_ip != exp {
                    continue;
                }
            }
            if let Some(ref oid) = oid_filter {
                if !ev.trap_oid.as_deref().unwrap_or("").contains(oid.as_str()) {
                    continue;
                }
            }
            if let Some(ref q) = q_filter {
                let hay = format!(
                    "{} {} {} {} {}",
                    ev.message,
                    ev.app_name,
                    ev.hostname,
                    ev.exporter_ip,
                    ev.trap_oid.as_deref().unwrap_or("")
                )
                .to_ascii_lowercase();
                if !hay.contains(q.as_str()) {
                    continue;
                }
            }
            if let Some(ref st) = start_norm {
                if ev.observed_at_utc < *st {
                    continue;
                }
            }
            if let Some(ref en) = end_norm {
                if ev.observed_at_utc > *en {
                    continue;
                }
            }
            out.push(ev);
            if out.len() >= cap {
                break;
            }
        }
        Ok(out)
    }

    pub fn acknowledge_ticket(
        &self,
        id: &str,
        actor: &str,
        note: Option<&str>,
    ) -> Result<IncidentTicket> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE tickets SET status=CASE WHEN status='resolved' THEN 'resolved' ELSE 'acknowledged' END, acknowledged_by=?1, acknowledged_at=?2, updated_at=?2 WHERE id=?3",
            params![actor, now, id],
        )?;
        let detail = note
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|n| format!("Acknowledged by {actor}: {n}"))
            .unwrap_or_else(|| format!("Acknowledged by {actor}"));
        conn.execute(
            "INSERT INTO incident_timeline_events (id, ticket_id, event_type, actor, detail, created_at_utc) VALUES (?1,?2,'acknowledged',?3,?4,?5)",
            params![Uuid::new_v4().to_string(), id, actor, detail, now],
        )?;
        conn.query_row(
            "SELECT id, device_id, device_name, device_ip, title, description, severity, status, assignee, notes, created_at, updated_at, acknowledged_by, acknowledged_at, escalation_level, escalated_at, escalation_target, resolved_at, site_id FROM tickets WHERE id=?1",
            params![id],
            Self::ticket_from_row,
        )
    }

    pub fn escalate_ticket(
        &self,
        id: &str,
        actor: &str,
        target: Option<&str>,
        reason: Option<&str>,
    ) -> Result<IncidentTicket> {
        let now = Utc::now().to_rfc3339();
        let ticket = {
            let conn = self.conn.lock().unwrap();
            let tgt = target.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("oncall-tier2");
            conn.execute(
                "UPDATE tickets SET escalation_level=COALESCE(escalation_level,0)+1, escalated_at=?1, escalation_target=?2, updated_at=?1 WHERE id=?3",
                params![now, tgt, id],
            )?;
            let detail = reason
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|r| format!("Escalated to {tgt}: {r}"))
                .unwrap_or_else(|| format!("Escalated to {tgt}"));
            conn.execute(
                "INSERT INTO incident_timeline_events (id, ticket_id, event_type, actor, detail, created_at_utc) VALUES (?1,?2,'escalated',?3,?4,?5)",
                params![Uuid::new_v4().to_string(), id, actor, detail, now],
            )?;
            conn.query_row(
                "SELECT id, device_id, device_name, device_ip, title, description, severity, status, assignee, notes, created_at, updated_at, acknowledged_by, acknowledged_at, escalation_level, escalated_at, escalation_target, resolved_at, site_id FROM tickets WHERE id=?1",
                params![id],
                Self::ticket_from_row,
            )?
        };
        let oid = format!("esc-{}", Uuid::new_v4());
        let payload = serde_json::json!({
            "kind": "incident_escalation",
            "ticket_id": ticket.id,
            "device_id": ticket.device_id,
            "device_name": ticket.device_name,
            "device_ip": ticket.device_ip,
            "category": "Incident Escalation",
            "escalation_level": ticket.escalation_level,
            "escalation_target": ticket.escalation_target,
            "severity": ticket.severity,
            "notify_email": true,
            "notify_webhook": true,
        })
        .to_string();
        let _ = self.enqueue_notification_outbox(
            &oid,
            ticket.device_id.as_deref().unwrap_or(&ticket.device_ip),
            &format!("[ESCALATION L{}] {}", ticket.escalation_level, ticket.title),
            &format!("Ticket escalated to {} by {}", ticket.escalation_target.as_deref().unwrap_or("oncall-tier2"), actor),
            &ticket.severity,
            &payload,
        );
        Ok(ticket)
    }

    pub fn add_ticket_timeline_comment(
        &self,
        ticket_id: &str,
        actor: &str,
        comment: &str,
    ) -> Result<IncidentTimelineEvent> {
        let conn = self.conn.lock().unwrap();
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO incident_timeline_events (id, ticket_id, event_type, actor, detail, created_at_utc) VALUES (?1,?2,'comment',?3,?4,?5)",
            params![id, ticket_id, actor, comment, now],
        )?;
        Ok(IncidentTimelineEvent {
            id,
            ticket_id: ticket_id.to_string(),
            event_type: "comment".into(),
            actor: actor.to_string(),
            detail: comment.to_string(),
            created_at_utc: now,
        })
    }

    pub fn get_ticket_timeline(&self, ticket_id: &str) -> Result<Vec<IncidentTimelineEvent>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, ticket_id, event_type, actor, detail, created_at_utc
             FROM incident_timeline_events WHERE ticket_id=?1 ORDER BY created_at_utc ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![ticket_id], |r| {
            Ok(IncidentTimelineEvent {
                id: r.get(0)?,
                ticket_id: r.get(1)?,
                event_type: r.get(2)?,
                actor: r.get(3)?,
                detail: r.get(4)?,
                created_at_utc: r.get(5)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn run_auto_escalations(
        &self,
        now: DateTime<Utc>,
        max_unacked_secs: i64,
        default_target: &str,
    ) -> Result<Vec<IncidentTicket>> {
        if self.startup_alerts.remaining_seconds() > 0 {
            return Ok(Vec::new());
        }
        let tickets = self.get_tickets()?;
        let mut escalated = Vec::new();
        for t in tickets {
            if t.device_id.as_ref().is_some_and(|id| self.startup_alerts.is_held(&format!("device:{id}"))) {
                continue;
            }
            if t.status != "open" || t.acknowledged_at.is_some() || t.escalation_level > 0 {
                continue;
            }
            if let Some(created_dt) = crate::tz::parse_observation_utc(&t.created_at) {
                if (now - created_dt).num_seconds() >= max_unacked_secs.max(1) {
                    if let Ok(updated) = self.escalate_ticket(
                        &t.id,
                        "escalation-policy",
                        Some(default_target),
                        Some(&format!("Auto-escalated after {}s without acknowledgement", max_unacked_secs)),
                    ) {
                        escalated.push(updated);
                    }
                }
            }
        }
        Ok(escalated)
    }

    pub fn record_service_path_trace(&self, trace: &mut ServicePathTrace) -> Result<()> {
        if trace.id.is_empty() {
            trace.id = Uuid::new_v4().to_string();
        }
        if trace.observed_at_utc.is_empty() {
            trace.observed_at_utc = Utc::now().to_rfc3339();
        }
        trace.total_hops = trace.hops.len() as u8;

        let conn = self.conn.lock().unwrap();
        let prev_hops_json: Option<String> = conn
            .query_row(
                "SELECT hops_json FROM service_paths WHERE target_host=?1 AND source_probe_id=?2 ORDER BY observed_at_utc DESC, rowid DESC LIMIT 1",
                params![trace.target_host, trace.source_probe_id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(pj) = prev_hops_json {
            let prev_hops: Vec<ServicePathHop> = serde_json::from_str(&pj).unwrap_or_default();
            let prev_sig: Vec<Option<&str>> = prev_hops.iter().map(|h| h.hop_ip.as_deref()).collect();
            let cur_sig: Vec<Option<&str>> = trace.hops.iter().map(|h| h.hop_ip.as_deref()).collect();
            trace.path_changed_from_prev = prev_sig != cur_sig;
        } else {
            trace.path_changed_from_prev = false;
        }

        let hops_json = serde_json::to_string(&trace.hops).unwrap_or_else(|_| "[]".into());
        conn.execute(
            "INSERT INTO service_paths
             (id, device_id, target_host, source_probe_id, protocol, target_port, observed_at_utc, total_hops, reached_destination, total_rtt_ms, packet_loss_pct, path_changed_from_prev, hops_json)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            params![
                trace.id,
                trace.device_id,
                trace.target_host,
                trace.source_probe_id,
                trace.protocol,
                trace.target_port.map(|p| p as i64),
                trace.observed_at_utc,
                trace.total_hops as i64,
                if trace.reached_destination { 1 } else { 0 },
                trace.total_rtt_ms,
                trace.packet_loss_pct,
                if trace.path_changed_from_prev { 1 } else { 0 },
                hops_json,
            ],
        )?;
        Ok(())
    }

    fn row_to_service_path(r: &rusqlite::Row<'_>) -> rusqlite::Result<ServicePathTrace> {
        let hops_json: String = r.get(12)?;
        let hops: Vec<ServicePathHop> = serde_json::from_str(&hops_json).unwrap_or_default();
        Ok(ServicePathTrace {
            id: r.get(0)?,
            device_id: r.get(1)?,
            target_host: r.get(2)?,
            source_probe_id: r.get(3)?,
            protocol: r.get(4)?,
            target_port: r.get::<_, Option<i64>>(5)?.map(|p| p.max(0) as u16),
            observed_at_utc: r.get(6)?,
            total_hops: r.get::<_, i64>(7)?.max(0) as u8,
            reached_destination: r.get::<_, i64>(8)? != 0,
            total_rtt_ms: r.get(9)?,
            packet_loss_pct: r.get(10)?,
            path_changed_from_prev: r.get::<_, i64>(11)? != 0,
            hops,
        })
    }

    pub fn get_service_path_by_id(&self, id: &str) -> Result<Option<ServicePathTrace>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, device_id, target_host, source_probe_id, protocol, target_port, observed_at_utc, total_hops, reached_destination, total_rtt_ms, packet_loss_pct, path_changed_from_prev, hops_json
             FROM service_paths WHERE id=?1",
            params![id],
            Self::row_to_service_path,
        )
        .optional()
    }

    pub fn query_service_paths(
        &self,
        device_id: Option<&str>,
        source_probe_id: Option<&str>,
        target_host: Option<&str>,
        start_utc: Option<&str>,
        end_utc: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ServicePathTrace>> {
        let conn = self.conn.lock().unwrap();
        let did_f = device_id.map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned);
        let pid_f = source_probe_id.map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned);
        let tgt_f = target_host.map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned);
        let st_f = start_utc.and_then(|s| crate::tz::parse_observation_utc(s).map(|dt| dt.to_rfc3339()));
        let en_f = end_utc.and_then(|s| crate::tz::parse_observation_utc(s).map(|dt| dt.to_rfc3339()));

        let mut stmt = conn.prepare(
            "SELECT id, device_id, target_host, source_probe_id, protocol, target_port, observed_at_utc, total_hops, reached_destination, total_rtt_ms, packet_loss_pct, path_changed_from_prev, hops_json
             FROM service_paths ORDER BY observed_at_utc DESC, rowid DESC",
        )?;
        let rows = stmt.query_map([], Self::row_to_service_path)?;
        let mut out = Vec::new();
        let cap = limit.clamp(1, 200);
        for row in rows {
            let tr = row?;
            if let Some(ref did) = did_f {
                if tr.device_id.as_deref() != Some(did.as_str()) {
                    continue;
                }
            }
            if let Some(ref pid) = pid_f {
                if &tr.source_probe_id != pid {
                    continue;
                }
            }
            if let Some(ref tgt) = tgt_f {
                if !tr.target_host.contains(tgt.as_str()) {
                    continue;
                }
            }
            if let Some(ref st) = st_f {
                if &tr.observed_at_utc < st {
                    continue;
                }
            }
            if let Some(ref en) = en_f {
                if &tr.observed_at_utc > en {
                    continue;
                }
            }
            out.push(tr);
            if out.len() >= cap {
                break;
            }
        }
        Ok(out)
    }

    pub fn compute_sla_summary(
        &self,
        window_start: DateTime<Utc>,
        window_end: DateTime<Utc>,
        device_id: Option<&str>,
        category: Option<&str>,
        max_stale_secs: i64,
    ) -> Result<SlaSummaryResponse> {
        let mut devices = self.get_devices()?;
        if let Some(did) = device_id.map(str::trim).filter(|s| !s.is_empty()) {
            devices.retain(|d| d.id.as_deref() == Some(did));
        }
        if let Some(cat) = category.map(str::trim).filter(|s| !s.is_empty() && *s != "All") {
            devices.retain(|d| d.category.eq_ignore_ascii_case(cat));
        }
        let windows = self.get_maintenance_windows().unwrap_or_default();

        let mut by_device: std::collections::HashMap<String, Vec<(DateTime<Utc>, bool)>> =
            std::collections::HashMap::new();
        let mut legacy_lookup: std::collections::HashMap<(String, String), String> =
            std::collections::HashMap::new();
        for d in &devices {
            if let Some(ref did) = d.id {
                legacy_lookup.insert((d.name.to_lowercase(), d.ip.clone()), did.clone());
            }
        }
        {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn.prepare(
                "SELECT device_id, device_name, device_ip, COALESCE(health_status, ping_status), COALESCE(timestamp_utc, timestamp)
                 FROM sensor_logs ORDER BY COALESCE(timestamp_utc, timestamp) ASC, rowid ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })?;
            for row in rows {
                let (did_opt, dname, dip, status, ts_raw) = row?;
                let target_did = did_opt
                    .filter(|s| !s.is_empty())
                    .or_else(|| legacy_lookup.get(&(dname.to_lowercase(), dip)).cloned());
                let Some(did) = target_did else {
                    continue;
                };
                if let Some(dt) = crate::tz::parse_observation_utc(&ts_raw) {
                    let is_up = crate::sla::status_is_up(&status);
                    by_device.entry(did).or_default().push((dt, is_up));
                }
            }
        }

        let mut dev_reports = Vec::with_capacity(devices.len());
        let mut total_up = 0u64;
        let mut total_down = 0u64;
        let mut total_maint = 0u64;
        let mut total_unknown = 0u64;
        let mut total_window = 0u64;

        for d in &devices {
            let did = d.id.clone().unwrap_or_default();
            let samples = by_device.get(&did).map(Vec::as_slice).unwrap_or(&[]);
            let rep = crate::sla::compute_device_sla_window(
                &did,
                &d.name,
                &d.ip,
                Some(d),
                samples,
                &windows,
                window_start,
                window_end,
                max_stale_secs,
            );
            total_up += rep.up_secs;
            total_down += rep.down_secs;
            total_maint += rep.maintenance_secs;
            total_unknown += rep.unknown_secs;
            total_window += rep.total_window_secs;
            dev_reports.push(rep);
        }

        let obs = total_up + total_down;
        let round2 = |v: f64| (v * 100.0).round() / 100.0;
        let overall_avail = if obs > 0 {
            Some(round2((total_up as f64 / obs as f64) * 100.0))
        } else {
            None
        };
        let overall_cov = if total_window > 0 {
            round2(((obs + total_maint) as f64 / total_window as f64) * 100.0)
        } else {
            0.0
        };

        Ok(SlaSummaryResponse {
            window_start_utc: window_start.to_rfc3339(),
            window_end_utc: window_end.to_rfc3339(),
            policy: "observed_time".into(),
            max_stale_secs,
            total_up_secs: total_up,
            total_down_secs: total_down,
            total_maintenance_secs: total_maint,
            total_unknown_secs: total_unknown,
            overall_availability_pct: overall_avail,
            overall_coverage_pct: overall_cov,
            insufficient_data: obs == 0,
            devices: dev_reports,
        })
    }

    pub fn save_aruba_connector_secrets(&self, sec: &ArubaConnectorSecrets) -> Result<ArubaConnector> {
        let conn = self.conn.lock().unwrap();
        let id = if sec.connector.id.trim().is_empty() {
            Uuid::new_v4().to_string()
        } else {
            sec.connector.id.trim().to_string()
        };
        let vendor = if sec.connector.vendor.trim().is_empty() {
            "aruba_central"
        } else {
            sec.connector.vendor.trim()
        };
        let auth_header = if sec.connector.auth_header_name.trim().is_empty() {
            "Authorization"
        } else {
            sec.connector.auth_header_name.trim()
        };
        let cs_enc = crate::auth_crypto::seal_connector_secret(&sec.client_secret, &id);
        let rt_enc = crate::auth_crypto::seal_connector_secret(&sec.refresh_token, &id);
        let at_enc = crate::auth_crypto::seal_connector_secret(&sec.access_token, &id);
        conn.execute(
            "INSERT INTO aruba_connectors
             (id, name, vendor, base_url, api_version, controller_site_id, auth_header_name, insecure_tls, custom_aps_path, custom_clients_path, custom_sites_path, client_id, oauth_token_url, enabled, client_secret_enc, refresh_token_enc, access_token_enc, token_expires_at, last_sync_utc, last_status, last_error, last_rate_limit_retry_after_secs)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)
             ON CONFLICT(id) DO UPDATE SET
               name=excluded.name,
               vendor=excluded.vendor,
               base_url=excluded.base_url,
               api_version=excluded.api_version,
               controller_site_id=excluded.controller_site_id,
               auth_header_name=excluded.auth_header_name,
               insecure_tls=excluded.insecure_tls,
               custom_aps_path=excluded.custom_aps_path,
               custom_clients_path=excluded.custom_clients_path,
               custom_sites_path=excluded.custom_sites_path,
               client_id=excluded.client_id,
               oauth_token_url=excluded.oauth_token_url,
               enabled=excluded.enabled,
               client_secret_enc=CASE WHEN excluded.client_secret_enc='' THEN aruba_connectors.client_secret_enc ELSE excluded.client_secret_enc END,
               refresh_token_enc=CASE WHEN excluded.refresh_token_enc='' THEN aruba_connectors.refresh_token_enc ELSE excluded.refresh_token_enc END,
               access_token_enc=CASE WHEN excluded.access_token_enc='' THEN aruba_connectors.access_token_enc ELSE excluded.access_token_enc END,
               token_expires_at=COALESCE(excluded.token_expires_at, aruba_connectors.token_expires_at)",
            params![
                id,
                sec.connector.name,
                vendor,
                sec.connector.base_url,
                if sec.connector.api_version.is_empty() { "v2" } else { sec.connector.api_version.as_str() },
                sec.connector.controller_site_id,
                auth_header,
                if sec.connector.insecure_tls { 1 } else { 0 },
                sec.connector.custom_aps_path,
                sec.connector.custom_clients_path,
                sec.connector.custom_sites_path,
                sec.connector.client_id,
                sec.connector.oauth_token_url,
                if sec.connector.enabled { 1 } else { 0 },
                cs_enc,
                rt_enc,
                at_enc,
                sec.connector.token_expires_at,
                sec.connector.last_sync_utc,
                if sec.connector.last_status.is_empty() { "idle" } else { sec.connector.last_status.as_str() },
                sec.connector.last_error,
                sec.connector.last_rate_limit_retry_after_secs.map(|v| v as i64),
            ],
        )?;
        drop(conn);
        Ok(self
            .get_aruba_connector_with_secrets(&id)?
            .map(|s| s.connector)
            .unwrap_or_default())
    }

    pub fn get_aruba_connector_with_secrets(&self, id: &str) -> Result<Option<ArubaConnectorSecrets>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, name, base_url, api_version, client_id, oauth_token_url, enabled, client_secret_enc, refresh_token_enc, access_token_enc, token_expires_at, last_sync_utc, last_status, last_error, last_rate_limit_retry_after_secs, COALESCE(vendor, 'aruba_central'), COALESCE(controller_site_id, ''), COALESCE(auth_header_name, 'Authorization'), COALESCE(insecure_tls, 0), COALESCE(custom_aps_path, ''), COALESCE(custom_clients_path, ''), COALESCE(custom_sites_path, '')
             FROM aruba_connectors WHERE id=?1",
            params![id],
            |r| {
                let cid: String = r.get(0)?;
                let cs_enc: String = r.get(7)?;
                let rt_enc: String = r.get(8)?;
                let at_enc: String = r.get(9)?;
                let cs = crate::auth_crypto::unseal_connector_secret(&cs_enc, &cid).unwrap_or_default();
                let rt = crate::auth_crypto::unseal_connector_secret(&rt_enc, &cid).unwrap_or_default();
                let at = crate::auth_crypto::unseal_connector_secret(&at_enc, &cid).unwrap_or_default();
                Ok(ArubaConnectorSecrets {
                    connector: ArubaConnector {
                        id: cid,
                        name: r.get(1)?,
                        vendor: r.get(15)?,
                        base_url: r.get(2)?,
                        api_version: r.get(3)?,
                        controller_site_id: r.get(16)?,
                        auth_header_name: r.get(17)?,
                        insecure_tls: r.get::<_, i64>(18)? != 0,
                        custom_aps_path: r.get(19)?,
                        custom_clients_path: r.get(20)?,
                        custom_sites_path: r.get(21)?,
                        client_id: r.get(4)?,
                        oauth_token_url: r.get(5)?,
                        enabled: r.get::<_, i64>(6)? != 0,
                        client_secret_configured: !cs.is_empty(),
                        refresh_token_configured: !rt.is_empty(),
                        access_token_configured: !at.is_empty(),
                        token_expires_at: r.get(10)?,
                        last_sync_utc: r.get(11)?,
                        last_status: r.get(12)?,
                        last_error: r.get(13)?,
                        last_rate_limit_retry_after_secs: r.get::<_, Option<i64>>(14)?.map(|v| v.max(0) as u64),
                    },
                    client_secret: cs,
                    refresh_token: rt,
                    access_token: at,
                })
            },
        )
        .optional()
    }

    pub fn list_aruba_connectors(&self) -> Result<Vec<ArubaConnector>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT id FROM aruba_connectors ORDER BY name ASC")?;
        let ids: Vec<String> = stmt
            .query_map([], |r| r.get(0))?
            .filter_map(|x| x.ok())
            .collect();
        drop(stmt);
        drop(conn);
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Ok(Some(sec)) = self.get_aruba_connector_with_secrets(&id) {
                out.push(sec.connector);
            }
        }
        Ok(out)
    }

    pub fn delete_aruba_connector(&self, id: &str) -> Result<usize> {
        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction()?;
        let n = tx.execute("DELETE FROM aruba_connectors WHERE id=?1", params![id])?;
        tx.execute("DELETE FROM wireless_sites WHERE connector_id=?1", params![id])?;
        tx.execute("DELETE FROM wireless_aps WHERE connector_id=?1", params![id])?;
        tx.execute("DELETE FROM wireless_radios WHERE connector_id=?1", params![id])?;
        tx.execute("DELETE FROM wireless_clients WHERE connector_id=?1", params![id])?;
        tx.commit()?;
        Ok(n)
    }

    pub fn update_aruba_connector_sync_status(
        &self,
        id: &str,
        status: &str,
        error: Option<&str>,
        retry_after_secs: Option<u64>,
        now_iso: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE aruba_connectors SET last_sync_utc=?1, last_status=?2, last_error=?3, last_rate_limit_retry_after_secs=?4 WHERE id=?5",
            params![
                now_iso,
                status,
                error,
                retry_after_secs.map(|v| v as i64),
                id,
            ],
        )?;
        Ok(())
    }

    pub fn apply_aruba_sync_snapshot(
        &self,
        connector_id: &str,
        sites: &[WirelessSite],
        aps: &[WirelessAp],
        radios: &[WirelessRadio],
        clients: &[WirelessClient],
        now_iso: &str,
    ) -> Result<usize> {
        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction()?;

        let mut prev_clients: std::collections::HashMap<String, (String, String, Option<String>)> =
            std::collections::HashMap::new();
        {
            let mut st = tx.prepare(
                "SELECT client_key, site_name, ap_serial, failure_stage FROM wireless_clients WHERE connector_id=?1",
            )?;
            let rows = st.query_map(params![connector_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                ))
            })?;
            for row in rows {
                let (ck, sname, ap_s, fs) = row?;
                prev_clients.insert(ck, (sname, ap_s, fs));
            }
        }

        tx.execute("DELETE FROM wireless_sites WHERE connector_id=?1", params![connector_id])?;
        for st in sites {
            tx.execute(
                "INSERT INTO wireless_sites (site_id, connector_id, site_name, total_aps, down_aps, connected_clients, failed_clients, status, updated_at_utc)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    st.site_id,
                    st.connector_id,
                    st.site_name,
                    st.total_aps as i64,
                    st.down_aps as i64,
                    st.connected_clients as i64,
                    st.failed_clients as i64,
                    st.status,
                    st.updated_at_utc,
                ],
            )?;
        }

        tx.execute("DELETE FROM wireless_aps WHERE connector_id=?1", params![connector_id])?;
        for ap in aps {
            tx.execute(
                "INSERT INTO wireless_aps (serial, connector_id, site_name, ap_name, mac_address, ip_address, model, status, cpu_pct, mem_free_pct, client_count, updated_at_utc)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                params![
                    ap.serial,
                    ap.connector_id,
                    ap.site_name,
                    ap.ap_name,
                    ap.mac_address,
                    ap.ip_address,
                    ap.model,
                    ap.status,
                    ap.cpu_pct,
                    ap.mem_free_pct,
                    ap.client_count as i64,
                    ap.updated_at_utc,
                ],
            )?;
        }

        tx.execute("DELETE FROM wireless_radios WHERE connector_id=?1", params![connector_id])?;
        for r in radios {
            tx.execute(
                "INSERT INTO wireless_radios (radio_id, ap_serial, connector_id, site_name, band, channel, tx_power_dbm, utilization_pct, noise_floor_dbm, client_count, status, updated_at_utc)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                params![
                    r.radio_id,
                    r.ap_serial,
                    r.connector_id,
                    r.site_name,
                    r.band,
                    r.channel.map(|v| v as i64),
                    r.tx_power_dbm.map(|v| v as i64),
                    r.utilization_pct,
                    r.noise_floor_dbm.map(|v| v as i64),
                    r.client_count as i64,
                    r.status,
                    r.updated_at_utc,
                ],
            )?;
        }

        let mut events_added = 0usize;
        tx.execute("DELETE FROM wireless_clients WHERE connector_id=?1", params![connector_id])?;
        for cl in clients {
            tx.execute(
                "INSERT INTO wireless_clients
                 (client_key, connector_id, site_name, mac_address, username, ip_address, ap_serial, ap_name, ssid, band, rssi_dbm, snr_db, auth_state, association_state, dhcp_state, dns_state, failure_stage, telemetry_state, last_seen_utc)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)",
                params![
                    cl.client_key,
                    cl.connector_id,
                    cl.site_name,
                    cl.mac_address,
                    cl.username,
                    cl.ip_address,
                    cl.ap_serial,
                    cl.ap_name,
                    cl.ssid,
                    cl.band,
                    cl.rssi_dbm.map(|v| v as i64),
                    cl.snr_db.map(|v| v as i64),
                    cl.auth_state,
                    cl.association_state,
                    cl.dhcp_state,
                    cl.dns_state,
                    cl.failure_stage,
                    cl.telemetry_state,
                    cl.last_seen_utc,
                ],
            )?;

            match prev_clients.get(&cl.client_key) {
                None => {
                    let ev = crate::aruba::new_client_event(
                        connector_id,
                        cl,
                        if cl.failure_stage.is_some() { "stage_failure" } else { "joined" },
                        cl.failure_stage.clone(),
                        if let Some(ref st) = cl.failure_stage {
                            format!("Observed {st} stage failure on AP {} ({})", cl.ap_name, cl.site_name)
                        } else {
                            format!("Joined AP {} ({}) on SSID {}", cl.ap_name, cl.site_name, cl.ssid)
                        },
                        now_iso,
                    );
                    tx.execute(
                        "INSERT INTO wireless_client_events (id, connector_id, client_key, mac_address, site_name, ap_serial, ap_name, event_type, stage, detail, occurred_at_utc)
                         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                        params![
                            ev.id, ev.connector_id, ev.client_key, ev.mac_address, ev.site_name,
                            ev.ap_serial, ev.ap_name, ev.event_type, ev.stage, ev.detail, ev.occurred_at_utc,
                        ],
                    )?;
                    events_added += 1;
                }
                Some((old_site, old_ap, old_stage)) => {
                    if old_site != &cl.site_name || old_ap != &cl.ap_serial {
                        let ev = crate::aruba::new_client_event(
                            connector_id,
                            cl,
                            "roamed",
                            None,
                            format!("Roamed from {old_site}/{old_ap} to {}/{}", cl.site_name, cl.ap_serial),
                            now_iso,
                        );
                        tx.execute(
                            "INSERT INTO wireless_client_events (id, connector_id, client_key, mac_address, site_name, ap_serial, ap_name, event_type, stage, detail, occurred_at_utc)
                             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                            params![
                                ev.id, ev.connector_id, ev.client_key, ev.mac_address, ev.site_name,
                                ev.ap_serial, ev.ap_name, ev.event_type, ev.stage, ev.detail, ev.occurred_at_utc,
                            ],
                        )?;
                        events_added += 1;
                    }
                    if old_stage != &cl.failure_stage {
                        let (etype, det) = if let Some(ref st) = cl.failure_stage {
                            ("stage_failure", format!("Entered {st} failure stage on AP {}", cl.ap_name))
                        } else {
                            ("recovered", format!("Cleared onboarding failure on AP {}", cl.ap_name))
                        };
                        let ev = crate::aruba::new_client_event(
                            connector_id,
                            cl,
                            etype,
                            cl.failure_stage.clone(),
                            det,
                            now_iso,
                        );
                        tx.execute(
                            "INSERT INTO wireless_client_events (id, connector_id, client_key, mac_address, site_name, ap_serial, ap_name, event_type, stage, detail, occurred_at_utc)
                             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                            params![
                                ev.id, ev.connector_id, ev.client_key, ev.mac_address, ev.site_name,
                                ev.ap_serial, ev.ap_name, ev.event_type, ev.stage, ev.detail, ev.occurred_at_utc,
                            ],
                        )?;
                        events_added += 1;
                    }
                }
            }
        }

        tx.commit()?;
        Ok(events_added)
    }

    pub fn get_wireless_overview(
        &self,
        connector_id: Option<&str>,
        site_name: Option<&str>,
    ) -> Result<WirelessOverviewResponse> {
        let connectors = self.list_aruba_connectors()?;
        let cid_f = connector_id.map(str::trim).filter(|s| !s.is_empty());
        let site_f = site_name.map(str::trim).filter(|s| !s.is_empty());
        let conn = self.conn.lock().unwrap();

        let mut sites = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT site_id, connector_id, site_name, total_aps, down_aps, connected_clients, failed_clients, status, updated_at_utc
                 FROM wireless_sites ORDER BY site_name ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(WirelessSite {
                    site_id: r.get(0)?,
                    connector_id: r.get(1)?,
                    site_name: r.get(2)?,
                    total_aps: r.get::<_, i64>(3)?.max(0) as u64,
                    down_aps: r.get::<_, i64>(4)?.max(0) as u64,
                    connected_clients: r.get::<_, i64>(5)?.max(0) as u64,
                    failed_clients: r.get::<_, i64>(6)?.max(0) as u64,
                    status: r.get(7)?,
                    updated_at_utc: r.get(8)?,
                })
            })?;
            for row in rows {
                let s = row?;
                if cid_f.is_none_or(|c| c == s.connector_id) && site_f.is_none_or(|sn| sn == s.site_name) {
                    sites.push(s);
                }
            }
        }

        let mut aps = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT serial, connector_id, site_name, ap_name, mac_address, ip_address, model, status, cpu_pct, mem_free_pct, client_count, updated_at_utc
                 FROM wireless_aps ORDER BY ap_name ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(WirelessAp {
                    serial: r.get(0)?,
                    connector_id: r.get(1)?,
                    site_name: r.get(2)?,
                    ap_name: r.get(3)?,
                    mac_address: r.get(4)?,
                    ip_address: r.get(5)?,
                    model: r.get(6)?,
                    status: r.get(7)?,
                    cpu_pct: r.get(8)?,
                    mem_free_pct: r.get(9)?,
                    client_count: r.get::<_, i64>(10)?.max(0) as u64,
                    updated_at_utc: r.get(11)?,
                })
            })?;
            for row in rows {
                let ap = row?;
                if cid_f.is_none_or(|c| c == ap.connector_id) && site_f.is_none_or(|sn| sn == ap.site_name) {
                    aps.push(ap);
                }
            }
        }

        let mut radios = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT radio_id, ap_serial, connector_id, site_name, band, channel, tx_power_dbm, utilization_pct, noise_floor_dbm, client_count, status, updated_at_utc
                 FROM wireless_radios ORDER BY ap_serial ASC, band ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(WirelessRadio {
                    radio_id: r.get(0)?,
                    ap_serial: r.get(1)?,
                    connector_id: r.get(2)?,
                    site_name: r.get(3)?,
                    band: r.get(4)?,
                    channel: r.get::<_, Option<i64>>(5)?.map(|v| v.max(0) as u32),
                    tx_power_dbm: r.get::<_, Option<i64>>(6)?.map(|v| v as i32),
                    utilization_pct: r.get(7)?,
                    noise_floor_dbm: r.get::<_, Option<i64>>(8)?.map(|v| v as i32),
                    client_count: r.get::<_, i64>(9)?.max(0) as u64,
                    status: r.get(10)?,
                    updated_at_utc: r.get(11)?,
                })
            })?;
            for row in rows {
                let rad = row?;
                if cid_f.is_none_or(|c| c == rad.connector_id) && site_f.is_none_or(|sn| sn == rad.site_name) {
                    radios.push(rad);
                }
            }
        }

        let (mut total_clients, mut stage_failure_clients, mut telemetry_unavailable_count) = (0usize, 0usize, 0usize);
        {
            let mut stmt = conn.prepare(
                "SELECT connector_id, site_name, failure_stage, telemetry_state FROM wireless_clients",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })?;
            for row in rows {
                let (c, s, fs, ts) = row?;
                if cid_f.is_none_or(|cf| cf == c) && site_f.is_none_or(|sf| sf == s) {
                    total_clients += 1;
                    if fs.is_some() {
                        stage_failure_clients += 1;
                    }
                    if ts == "telemetry_unavailable" {
                        telemetry_unavailable_count += 1;
                    }
                }
            }
        }

        Ok(WirelessOverviewResponse {
            connectors,
            sites,
            aps,
            radios,
            total_clients,
            stage_failure_clients,
            telemetry_unavailable_count,
        })
    }

    pub fn search_wireless_clients(
        &self,
        connector_id: Option<&str>,
        site_name: Option<&str>,
        ap_serial: Option<&str>,
        query: Option<&str>,
        failure_stage: Option<&str>,
    ) -> Result<WirelessClientSearchResponse> {
        let conn = self.conn.lock().unwrap();
        let cid_f = connector_id.map(str::trim).filter(|s| !s.is_empty());
        let site_f = site_name.map(str::trim).filter(|s| !s.is_empty());
        let ap_f = ap_serial.map(str::trim).filter(|s| !s.is_empty());
        let q_f = query.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
        let fs_f = failure_stage.map(str::trim).filter(|s| !s.is_empty());

        let mut stmt = conn.prepare(
            "SELECT client_key, connector_id, site_name, mac_address, username, ip_address, ap_serial, ap_name, ssid, band, rssi_dbm, snr_db, auth_state, association_state, dhcp_state, dns_state, failure_stage, telemetry_state, last_seen_utc
             FROM wireless_clients ORDER BY last_seen_utc DESC, mac_address ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(WirelessClient {
                client_key: r.get(0)?,
                connector_id: r.get(1)?,
                site_name: r.get(2)?,
                mac_address: r.get(3)?,
                username: r.get(4)?,
                ip_address: r.get(5)?,
                ap_serial: r.get(6)?,
                ap_name: r.get(7)?,
                ssid: r.get(8)?,
                band: r.get(9)?,
                rssi_dbm: r.get::<_, Option<i64>>(10)?.map(|v| v as i32),
                snr_db: r.get::<_, Option<i64>>(11)?.map(|v| v as i32),
                auth_state: r.get(12)?,
                association_state: r.get(13)?,
                dhcp_state: r.get(14)?,
                dns_state: r.get(15)?,
                failure_stage: r.get(16)?,
                telemetry_state: r.get(17)?,
                last_seen_utc: r.get(18)?,
            })
        })?;

        let mut clients = Vec::new();
        for row in rows {
            let c = row?;
            if !cid_f.is_none_or(|x| x == c.connector_id)
                || !site_f.is_none_or(|x| x == c.site_name)
                || !ap_f.is_none_or(|x| x == c.ap_serial)
                || !fs_f.is_none_or(|x| c.failure_stage.as_deref() == Some(x))
            {
                continue;
            }
            if let Some(ref q) = q_f {
                let hay = format!(
                    "{} {} {} {} {} {}",
                    c.mac_address, c.ip_address, c.username, c.ssid, c.ap_name, c.client_key
                )
                .to_ascii_lowercase();
                if !hay.contains(q.as_str()) {
                    continue;
                }
            }
            clients.push(c);
        }

        let ambiguous = q_f.is_some() && clients.len() > 1;
        let ambiguous_reason = ambiguous.then(|| {
            format!(
                "Query matches {} distinct wireless client sessions; inspect site/AP/MAC before concluding root cause",
                clients.len()
            )
        });
        Ok(WirelessClientSearchResponse {
            clients,
            ambiguous,
            ambiguous_reason,
        })
    }

    pub fn get_wireless_client_events(&self, client_key: &str) -> Result<Vec<WirelessClientEvent>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, connector_id, client_key, mac_address, site_name, ap_serial, ap_name, event_type, stage, detail, occurred_at_utc
             FROM wireless_client_events WHERE client_key=?1 ORDER BY occurred_at_utc ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![client_key], |r| {
            Ok(WirelessClientEvent {
                id: r.get(0)?,
                connector_id: r.get(1)?,
                client_key: r.get(2)?,
                mac_address: r.get(3)?,
                site_name: r.get(4)?,
                ap_serial: r.get(5)?,
                ap_name: r.get(6)?,
                event_type: r.get(7)?,
                stage: r.get(8)?,
                detail: r.get(9)?,
                occurred_at_utc: r.get(10)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn save_ipam_subnet(&self, req: &IpamSubnet) -> std::result::Result<IpamSubnet, String> {
        let (norm_cidr, usable) = crate::infra_extensions::normalize_cidr(&req.cidr)?;
        let id = if req.id.trim().is_empty() {
            Uuid::new_v4().to_string()
        } else {
            req.id.trim().to_string()
        };
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO ipam_subnets (id, cidr, name, site_name, vlan_id, gateway_ip, description, total_usable_hosts, created_at_utc)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
             ON CONFLICT(id) DO UPDATE SET cidr=excluded.cidr, name=excluded.name, site_name=excluded.site_name, vlan_id=excluded.vlan_id, gateway_ip=excluded.gateway_ip, description=excluded.description, total_usable_hosts=excluded.total_usable_hosts",
            params![
                id,
                norm_cidr,
                req.name.trim(),
                req.site_name.trim(),
                req.vlan_id.map(|v| v as i64),
                req.gateway_ip,
                req.description,
                usable as i64,
                now,
            ],
        )
        .map_err(|e| e.to_string())?;
        drop(conn);
        let all = self.get_ipam_subnets().map_err(|e| e.to_string())?;
        Ok(all.into_iter().find(|s| s.id == id).unwrap_or_default())
    }

    pub fn get_ipam_subnets(&self) -> Result<Vec<IpamSubnet>> {
        let leases = self.get_ipam_leases(None)?;
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, cidr, name, site_name, vlan_id, gateway_ip, description, total_usable_hosts, created_at_utc
             FROM ipam_subnets ORDER BY name ASC, cidr ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(IpamSubnet {
                id: r.get(0)?,
                cidr: r.get(1)?,
                name: r.get(2)?,
                site_name: r.get(3)?,
                vlan_id: r.get::<_, Option<i64>>(4)?.map(|v| v.max(0) as u32),
                gateway_ip: r.get(5)?,
                description: r.get(6)?,
                total_usable_hosts: r.get::<_, i64>(7)?.max(0) as u64,
                created_at_utc: r.get(8)?,
                ..Default::default()
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            let mut sub = row?;
            crate::infra_extensions::summarize_subnet_counts(&mut sub, &leases);
            out.push(sub);
        }
        Ok(out)
    }

    pub fn delete_ipam_subnet(&self, id: &str) -> Result<usize> {
        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction()?;
        tx.execute("DELETE FROM ipam_leases WHERE subnet_id=?1", params![id])?;
        let n = tx.execute("DELETE FROM ipam_subnets WHERE id=?1", params![id])?;
        tx.commit()?;
        Ok(n)
    }

    pub fn get_ipam_leases(&self, subnet_id: Option<&str>) -> Result<Vec<IpamLease>> {
        let conn = self.conn.lock().unwrap();
        let sub_f = subnet_id.map(str::trim).filter(|s| !s.is_empty());
        let mut stmt = conn.prepare(
            "SELECT id, subnet_id, ip_address, mac_address, hostname, device_id, state, evidence_source, confidence, dhcp_churn_count, mac_history_json, lease_expires_at, first_seen_utc, last_seen_utc
             FROM ipam_leases ORDER BY ip_address ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let mjson: String = r.get(10)?;
            let mac_history: Vec<String> = serde_json::from_str(&mjson).unwrap_or_default();
            Ok(IpamLease {
                id: r.get(0)?,
                subnet_id: r.get(1)?,
                ip_address: r.get(2)?,
                mac_address: r.get(3)?,
                hostname: r.get(4)?,
                device_id: r.get(5)?,
                state: r.get(6)?,
                evidence_source: r.get(7)?,
                confidence: r.get(8)?,
                dhcp_churn_count: r.get::<_, i64>(9)?.max(0) as u64,
                mac_history,
                lease_expires_at: r.get(11)?,
                first_seen_utc: r.get(12)?,
                last_seen_utc: r.get(13)?,
            })
        })?;
        Ok(rows
            .filter_map(|x| x.ok())
            .filter(|l| sub_f.is_none_or(|s| s == l.subnet_id))
            .collect())
    }

    pub fn record_ipam_observation(&self, lease: &IpamLease) -> std::result::Result<IpamLease, String> {
        let ip_trim = lease.ip_address.trim().to_string();
        if ip_trim.parse::<std::net::Ipv4Addr>().is_err() {
            return Err("Valid IPv4 address is required".into());
        }
        let mac_norm = crate::infra_extensions::normalize_mac(&lease.mac_address);
        let now = if lease.last_seen_utc.is_empty() {
            Utc::now().to_rfc3339()
        } else {
            lease.last_seen_utc.clone()
        };

        let cidr_check: Option<String> = {
            let conn = self.conn.lock().unwrap();
            conn.query_row(
                "SELECT cidr FROM ipam_subnets WHERE id=?1",
                params![lease.subnet_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
        };
        let Some(cidr) = cidr_check else {
            return Err("Subnet not found".into());
        };
        if !crate::infra_extensions::ip_in_cidr(&ip_trim, &cidr) {
            return Err(format!("IP {ip_trim} does not belong to subnet {cidr}"));
        }

        let conn = self.conn.lock().unwrap();
        let existing: Option<IpamLease> = conn
            .query_row(
                "SELECT id, subnet_id, ip_address, mac_address, hostname, device_id, state, evidence_source, confidence, dhcp_churn_count, mac_history_json, lease_expires_at, first_seen_utc, last_seen_utc
                 FROM ipam_leases WHERE subnet_id=?1 AND ip_address=?2",
                params![lease.subnet_id, ip_trim],
                |r| {
                    let mjson: String = r.get(10)?;
                    Ok(IpamLease {
                        id: r.get(0)?,
                        subnet_id: r.get(1)?,
                        ip_address: r.get(2)?,
                        mac_address: r.get(3)?,
                        hostname: r.get(4)?,
                        device_id: r.get(5)?,
                        state: r.get(6)?,
                        evidence_source: r.get(7)?,
                        confidence: r.get(8)?,
                        dhcp_churn_count: r.get::<_, i64>(9)?.max(0) as u64,
                        mac_history: serde_json::from_str(&mjson).unwrap_or_default(),
                        lease_expires_at: r.get(11)?,
                        first_seen_utc: r.get(12)?,
                        last_seen_utc: r.get(13)?,
                    })
                },
            )
            .optional()
            .map_err(|e| e.to_string())?;

        let (id, mut churn_cnt, mut mac_hist, mut state, mut conf, mut dev_id, first_seen) =
            if let Some(ex) = existing {
                (
                    ex.id,
                    ex.dhcp_churn_count,
                    ex.mac_history,
                    if lease.state.is_empty() { ex.state } else { lease.state.clone() },
                    if lease.confidence.is_empty() { ex.confidence } else { lease.confidence.clone() },
                    lease.device_id.clone().or(ex.device_id),
                    ex.first_seen_utc,
                )
            } else {
                (
                    if lease.id.is_empty() { Uuid::new_v4().to_string() } else { lease.id.clone() },
                    0,
                    Vec::new(),
                    if lease.state.is_empty() { "assigned".into() } else { lease.state.clone() },
                    if lease.confidence.is_empty() { "medium".into() } else { lease.confidence.clone() },
                    lease.device_id.clone(),
                    now.clone(),
                )
            };

        let prev_mac = mac_hist.last().cloned().unwrap_or_default();
        if !mac_norm.is_empty() && !mac_hist.contains(&mac_norm) {
            if !prev_mac.is_empty() && prev_mac != mac_norm {
                // Protect against dynamic DHCP IP reuse misidentifying an older static entity
                churn_cnt += 1;
                if matches!(lease.evidence_source.as_str(), "dhcp_lease" | "ping_arp" | "") {
                    state = "dhcp_churn".into();
                    conf = "low".into();
                    dev_id = None;
                }
            }
            mac_hist.push(mac_norm.clone());
        } else if !mac_norm.is_empty() && !prev_mac.is_empty() && prev_mac != mac_norm {
            churn_cnt += 1;
            if matches!(lease.evidence_source.as_str(), "dhcp_lease" | "ping_arp" | "") {
                state = "dhcp_churn".into();
                conf = "low".into();
                dev_id = None;
            }
            if !mac_hist.contains(&mac_norm) {
                mac_hist.push(mac_norm.clone());
            }
        }

        let mjson = serde_json::to_string(&mac_hist).unwrap_or_else(|_| "[]".into());
        conn.execute(
            "INSERT INTO ipam_leases
             (id, subnet_id, ip_address, mac_address, hostname, device_id, state, evidence_source, confidence, dhcp_churn_count, mac_history_json, lease_expires_at, first_seen_utc, last_seen_utc)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
             ON CONFLICT(subnet_id, ip_address) DO UPDATE SET
               mac_address=excluded.mac_address,
               hostname=CASE WHEN excluded.hostname='' THEN ipam_leases.hostname ELSE excluded.hostname END,
               device_id=excluded.device_id,
               state=excluded.state,
               evidence_source=excluded.evidence_source,
               confidence=excluded.confidence,
               dhcp_churn_count=excluded.dhcp_churn_count,
               mac_history_json=excluded.mac_history_json,
               lease_expires_at=COALESCE(excluded.lease_expires_at, ipam_leases.lease_expires_at),
               last_seen_utc=excluded.last_seen_utc",
            params![
                id,
                lease.subnet_id,
                ip_trim,
                mac_norm,
                lease.hostname.trim(),
                dev_id,
                state,
                if lease.evidence_source.is_empty() { "manual" } else { lease.evidence_source.as_str() },
                conf,
                churn_cnt as i64,
                mjson,
                lease.lease_expires_at,
                first_seen,
                now,
            ],
        )
        .map_err(|e| e.to_string())?;

        Ok(IpamLease {
            id,
            subnet_id: lease.subnet_id.clone(),
            ip_address: ip_trim,
            mac_address: mac_norm,
            hostname: lease.hostname.trim().to_string(),
            device_id: dev_id,
            state,
            evidence_source: lease.evidence_source.clone(),
            confidence: conf,
            dhcp_churn_count: churn_cnt,
            mac_history: mac_hist,
            lease_expires_at: lease.lease_expires_at.clone(),
            first_seen_utc: first_seen,
            last_seen_utc: now,
        })
    }

    pub fn save_switch_port_mappings(&self, switch_id: &str, rows: &[SwitchPortMapping]) -> Result<()> {
        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction()?;
        tx.execute("DELETE FROM switch_port_mappings WHERE switch_device_id=?1", params![switch_id])?;
        for r in rows {
            tx.execute(
                "INSERT INTO switch_port_mappings
                 (id, switch_device_id, switch_device_name, if_index, port_name, vlan_id, mac_address, resolved_ip, resolved_hostname, resolved_device_id, evidence_source, confidence, is_uplink, observed_at_utc)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                params![
                    r.id,
                    r.switch_device_id,
                    r.switch_device_name,
                    r.if_index as i64,
                    r.port_name,
                    r.vlan_id.map(|v| v as i64),
                    r.mac_address,
                    r.resolved_ip,
                    r.resolved_hostname,
                    r.resolved_device_id,
                    r.evidence_source,
                    r.confidence,
                    if r.is_uplink { 1 } else { 0 },
                    r.observed_at_utc,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn query_switch_port_mappings(
        &self,
        switch_device_id: Option<&str>,
        mac_or_ip: Option<&str>,
    ) -> Result<Vec<SwitchPortMapping>> {
        let conn = self.conn.lock().unwrap();
        let sw_f = switch_device_id.map(str::trim).filter(|s| !s.is_empty());
        let q_f = mac_or_ip.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
        let mut stmt = conn.prepare(
            "SELECT id, switch_device_id, switch_device_name, if_index, port_name, vlan_id, mac_address, resolved_ip, resolved_hostname, resolved_device_id, evidence_source, confidence, is_uplink, observed_at_utc
             FROM switch_port_mappings ORDER BY switch_device_name ASC, if_index ASC, mac_address ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(SwitchPortMapping {
                id: r.get(0)?,
                switch_device_id: r.get(1)?,
                switch_device_name: r.get(2)?,
                if_index: r.get::<_, i64>(3)?.max(0) as u32,
                port_name: r.get(4)?,
                vlan_id: r.get::<_, Option<i64>>(5)?.map(|v| v.max(0) as u32),
                mac_address: r.get(6)?,
                resolved_ip: r.get(7)?,
                resolved_hostname: r.get(8)?,
                resolved_device_id: r.get(9)?,
                evidence_source: r.get(10)?,
                confidence: r.get(11)?,
                is_uplink: r.get::<_, i64>(12)? != 0,
                observed_at_utc: r.get(13)?,
            })
        })?;
        Ok(rows
            .filter_map(|x| x.ok())
            .filter(|m| {
                sw_f.is_none_or(|s| s == m.switch_device_id)
                    && q_f.as_ref().is_none_or(|q| {
                        m.mac_address.contains(q)
                            || m.resolved_ip.as_deref().unwrap_or("").to_ascii_lowercase().contains(q)
                            || m.resolved_hostname.as_deref().unwrap_or("").to_ascii_lowercase().contains(q)
                            || m.port_name.to_ascii_lowercase().contains(q)
                    })
            })
            .collect())
    }

    pub fn save_device_config_revision(&self, rev: &DeviceConfigRevision) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO device_config_revisions
             (id, device_id, device_name, retrieved_via, status, content_redacted, content_sha256, line_count, secret_redactions_count, retrieved_by, error_detail, retrieved_at_utc)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![
                rev.id,
                rev.device_id,
                rev.device_name,
                rev.retrieved_via,
                rev.status,
                rev.content_redacted,
                rev.content_sha256,
                rev.line_count as i64,
                rev.secret_redactions_count as i64,
                rev.retrieved_by,
                rev.error_detail,
                rev.retrieved_at_utc,
            ],
        )?;
        Ok(())
    }

    pub fn get_device_config_revisions(&self, device_id: Option<&str>) -> Result<Vec<DeviceConfigRevision>> {
        let conn = self.conn.lock().unwrap();
        let did_f = device_id.map(str::trim).filter(|s| !s.is_empty());
        let mut stmt = conn.prepare(
            "SELECT id, device_id, device_name, retrieved_via, status, content_redacted, content_sha256, line_count, secret_redactions_count, retrieved_by, error_detail, retrieved_at_utc
             FROM device_config_revisions ORDER BY retrieved_at_utc DESC, rowid DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(DeviceConfigRevision {
                id: r.get(0)?,
                device_id: r.get(1)?,
                device_name: r.get(2)?,
                retrieved_via: r.get(3)?,
                status: r.get(4)?,
                content_redacted: r.get(5)?,
                content_sha256: r.get(6)?,
                line_count: r.get::<_, i64>(7)?.max(0) as usize,
                secret_redactions_count: r.get::<_, i64>(8)?.max(0) as usize,
                retrieved_by: r.get(9)?,
                error_detail: r.get(10)?,
                retrieved_at_utc: r.get(11)?,
            })
        })?;
        Ok(rows
            .filter_map(|x| x.ok())
            .filter(|r| did_f.is_none_or(|d| d == r.device_id))
            .collect())
    }

    pub fn get_device_config_revision_by_id(&self, id: &str) -> Result<Option<DeviceConfigRevision>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, device_id, device_name, retrieved_via, status, content_redacted, content_sha256, line_count, secret_redactions_count, retrieved_by, error_detail, retrieved_at_utc
             FROM device_config_revisions WHERE id=?1",
            params![id],
            |r| {
                Ok(DeviceConfigRevision {
                    id: r.get(0)?,
                    device_id: r.get(1)?,
                    device_name: r.get(2)?,
                    retrieved_via: r.get(3)?,
                    status: r.get(4)?,
                    content_redacted: r.get(5)?,
                    content_sha256: r.get(6)?,
                    line_count: r.get::<_, i64>(7)?.max(0) as usize,
                    secret_redactions_count: r.get::<_, i64>(8)?.max(0) as usize,
                    retrieved_by: r.get(9)?,
                    error_detail: r.get(10)?,
                    retrieved_at_utc: r.get(11)?,
                })
            },
        )
        .optional()
    }

    pub fn diff_device_configs(&self, left_id: &str, right_id: &str) -> Result<Option<ConfigDiffResponse>> {
        let Some(l) = self.get_device_config_revision_by_id(left_id)? else {
            return Ok(None);
        };
        let Some(r) = self.get_device_config_revision_by_id(right_id)? else {
            return Ok(None);
        };
        Ok(Some(crate::infra_extensions::compute_config_diff(&l, &r)))
    }

    pub fn save_endpoint_connector(&self, cfg: &EndpointConnectorConfig, bearer_token: &str) -> Result<EndpointConnectorConfig> {
        let id = if cfg.id.trim().is_empty() {
            Uuid::new_v4().to_string()
        } else {
            cfg.id.trim().to_string()
        };
        let enc = crate::auth_crypto::seal_connector_secret(bearer_token, &id);
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO endpoint_connectors (id, provider, name, base_url, consent_confirmed, enabled, client_id, token_enc, last_sync_utc, last_status, last_error)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
             ON CONFLICT(id) DO UPDATE SET
               provider=excluded.provider,
               name=excluded.name,
               base_url=excluded.base_url,
               consent_confirmed=excluded.consent_confirmed,
               enabled=excluded.enabled,
               client_id=excluded.client_id,
               token_enc=CASE WHEN excluded.token_enc='' THEN endpoint_connectors.token_enc ELSE excluded.token_enc END",
            params![
                id,
                cfg.provider,
                cfg.name,
                cfg.base_url,
                if cfg.consent_confirmed { 1 } else { 0 },
                if cfg.enabled { 1 } else { 0 },
                cfg.client_id,
                enc,
                cfg.last_sync_utc,
                if cfg.last_status.is_empty() { "idle" } else { cfg.last_status.as_str() },
                cfg.last_error,
            ],
        )?;
        drop(conn);
        Ok(self
            .list_endpoint_connectors()?
            .into_iter()
            .find(|c| c.id == id)
            .unwrap_or_default())
    }

    pub fn list_endpoint_connectors(&self) -> Result<Vec<EndpointConnectorConfig>> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now();
        let mut stmt = conn.prepare(
            "SELECT id, provider, name, base_url, consent_confirmed, enabled, client_id, token_enc, last_sync_utc, last_status, last_error
             FROM endpoint_connectors ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let tok_enc: String = r.get(7)?;
            let last_sync: Option<String> = r.get(8)?;
            let age = last_sync
                .as_deref()
                .and_then(crate::tz::parse_observation_utc)
                .map(|dt| (now - dt).num_seconds().max(0));
            Ok(EndpointConnectorConfig {
                id: r.get(0)?,
                provider: r.get(1)?,
                name: r.get(2)?,
                base_url: r.get(3)?,
                consent_confirmed: r.get::<_, i64>(4)? != 0,
                enabled: r.get::<_, i64>(5)? != 0,
                client_id: r.get(6)?,
                token_configured: !tok_enc.is_empty(),
                last_sync_utc: last_sync,
                sync_age_secs: age,
                last_status: r.get(9)?,
                last_error: r.get(10)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn get_endpoint_connector_with_token(&self, id: &str) -> Result<Option<(EndpointConnectorConfig, String)>> {
        let list = self.list_endpoint_connectors()?;
        let Some(cfg) = list.into_iter().find(|c| c.id == id) else {
            return Ok(None);
        };
        let conn = self.conn.lock().unwrap();
        let tok_enc: String = conn
            .query_row("SELECT token_enc FROM endpoint_connectors WHERE id=?1", params![id], |r| r.get(0))
            .optional()?
            .unwrap_or_default();
        let tok = crate::auth_crypto::unseal_connector_secret(&tok_enc, id).unwrap_or_default();
        Ok(Some((cfg, tok)))
    }

    pub fn apply_endpoint_links(&self, connector_id: &str, links: &[EndpointLink], status: &str, error: Option<&str>) -> Result<()> {
        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction()?;
        let now = Utc::now().to_rfc3339();
        tx.execute(
            "UPDATE endpoint_connectors SET last_sync_utc=?1, last_status=?2, last_error=?3 WHERE id=?4",
            params![now, status, error, connector_id],
        )?;
        if status == "ok" {
            tx.execute("DELETE FROM endpoint_links WHERE connector_id=?1", params![connector_id])?;
            for l in links {
                tx.execute(
                    "INSERT INTO endpoint_links
                     (id, connector_id, provider, external_device_id, device_name, serial_number, mac_address, os_version, compliance_state, user_principal, linked_device_id, match_confidence, last_sync_utc)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
                    params![
                        l.id, l.connector_id, l.provider, l.external_device_id, l.device_name,
                        l.serial_number, l.mac_address, l.os_version, l.compliance_state,
                        l.user_principal, l.linked_device_id, l.match_confidence, l.last_sync_utc,
                    ],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn get_endpoint_links(&self) -> Result<Vec<EndpointLink>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, connector_id, provider, external_device_id, device_name, serial_number, mac_address, os_version, compliance_state, user_principal, linked_device_id, match_confidence, last_sync_utc
             FROM endpoint_links ORDER BY device_name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(EndpointLink {
                id: r.get(0)?,
                connector_id: r.get(1)?,
                provider: r.get(2)?,
                external_device_id: r.get(3)?,
                device_name: r.get(4)?,
                serial_number: r.get(5)?,
                mac_address: r.get(6)?,
                os_version: r.get(7)?,
                compliance_state: r.get(8)?,
                user_principal: r.get(9)?,
                linked_device_id: r.get(10)?,
                match_confidence: r.get(11)?,
                last_sync_utc: r.get(12)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn save_oidc_provider(&self, cfg: &OidcProviderConfig, client_secret: &str) -> Result<OidcProviderConfig> {
        let id = if cfg.id.trim().is_empty() {
            Uuid::new_v4().to_string()
        } else {
            cfg.id.trim().to_string()
        };
        let now = Utc::now().to_rfc3339();
        let sec_enc = crate::auth_crypto::seal_connector_secret(client_secret, &id);
        let role_map_json = serde_json::to_string(&cfg.group_role_map).unwrap_or_else(|_| "{}".into());
        let sites_map_json = serde_json::to_string(&cfg.allowed_sites_map).unwrap_or_else(|_| "{}".into());
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO oidc_providers
             (id, name, issuer_url, authorization_endpoint, token_endpoint, userinfo_endpoint, client_id, client_secret_enc, scopes, group_claim, group_role_map_json, allowed_sites_map_json, enabled, created_at_utc)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
             ON CONFLICT(id) DO UPDATE SET
               name=excluded.name,
               issuer_url=excluded.issuer_url,
               authorization_endpoint=excluded.authorization_endpoint,
               token_endpoint=excluded.token_endpoint,
               userinfo_endpoint=excluded.userinfo_endpoint,
               client_id=excluded.client_id,
               client_secret_enc=CASE WHEN excluded.client_secret_enc='' THEN oidc_providers.client_secret_enc ELSE excluded.client_secret_enc END,
               scopes=excluded.scopes,
               group_claim=excluded.group_claim,
               group_role_map_json=excluded.group_role_map_json,
               allowed_sites_map_json=excluded.allowed_sites_map_json,
               enabled=excluded.enabled",
            params![
                id,
                cfg.name.trim(),
                cfg.issuer_url.trim(),
                cfg.authorization_endpoint.trim(),
                cfg.token_endpoint.trim(),
                cfg.userinfo_endpoint.trim(),
                cfg.client_id.trim(),
                sec_enc,
                if cfg.scopes.trim().is_empty() { "openid profile email groups" } else { cfg.scopes.trim() },
                if cfg.group_claim.trim().is_empty() { "groups" } else { cfg.group_claim.trim() },
                role_map_json,
                sites_map_json,
                if cfg.enabled { 1 } else { 0 },
                now,
            ],
        )?;
        drop(conn);
        Ok(self
            .list_oidc_providers()?
            .into_iter()
            .find(|p| p.id == id)
            .unwrap_or_default())
    }

    pub fn list_oidc_providers(&self) -> Result<Vec<OidcProviderConfig>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, name, issuer_url, authorization_endpoint, token_endpoint, userinfo_endpoint, client_id, client_secret_enc, scopes, group_claim, group_role_map_json, allowed_sites_map_json, enabled, created_at_utc
             FROM oidc_providers ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let sec_enc: String = r.get(7)?;
            let rm_s: String = r.get(10)?;
            let sm_s: String = r.get(11)?;
            Ok(OidcProviderConfig {
                id: r.get(0)?,
                name: r.get(1)?,
                issuer_url: r.get(2)?,
                authorization_endpoint: r.get(3)?,
                token_endpoint: r.get(4)?,
                userinfo_endpoint: r.get(5)?,
                client_id: r.get(6)?,
                client_secret_configured: !sec_enc.is_empty(),
                scopes: r.get(8)?,
                group_claim: r.get(9)?,
                group_role_map: serde_json::from_str(&rm_s).unwrap_or_default(),
                allowed_sites_map: serde_json::from_str(&sm_s).unwrap_or_default(),
                enabled: r.get::<_, i64>(12)? != 0,
                created_at_utc: r.get(13)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn get_oidc_provider_secret(&self, id: &str) -> Result<Option<(OidcProviderConfig, String)>> {
        let Some(cfg) = self.list_oidc_providers()?.into_iter().find(|p| p.id == id) else {
            return Ok(None);
        };
        let conn = self.conn.lock().unwrap();
        let sec_enc: String = conn
            .query_row("SELECT client_secret_enc FROM oidc_providers WHERE id=?1", params![id], |r| r.get(0))
            .optional()?
            .unwrap_or_default();
        let sec = crate::auth_crypto::unseal_connector_secret(&sec_enc, id).unwrap_or_default();
        Ok(Some((cfg, sec)))
    }

    pub fn delete_oidc_provider(&self, id: &str) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM oidc_providers WHERE id=?1", params![id])
    }

    pub fn create_oidc_auth_state(
        &self,
        state: &str,
        code_verifier: &str,
        provider_id: &str,
        redirect_uri: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let cutoff = (Utc::now() - chrono::Duration::minutes(15)).to_rfc3339();
        let _ = conn.execute("DELETE FROM oidc_auth_states WHERE created_at_utc < ?1", params![cutoff]);
        conn.execute(
            "INSERT INTO oidc_auth_states (state, code_verifier, provider_id, redirect_uri, created_at_utc)
             VALUES (?1,?2,?3,?4,?5)",
            params![state, code_verifier, provider_id, redirect_uri, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn consume_oidc_auth_state(&self, state: &str) -> Result<Option<(String, String, String)>> {
        let mut guard = self.conn.lock().unwrap();
        let tx = guard.transaction()?;
        let row: Option<(String, String, String, String)> = tx
            .query_row(
                "SELECT code_verifier, provider_id, redirect_uri, created_at_utc FROM oidc_auth_states WHERE state=?1",
                params![state],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        if let Some((ver, pid, redir, created_s)) = row {
            tx.execute("DELETE FROM oidc_auth_states WHERE state=?1", params![state])?;
            tx.commit()?;
            if let Some(created_dt) = crate::tz::parse_observation_utc(&created_s) {
                if Utc::now() - created_dt <= chrono::Duration::minutes(15) {
                    return Ok(Some((ver, pid, redir)));
                }
            }
            return Ok(None);
        }
        tx.commit()?;
        Ok(None)
    }

    pub fn upsert_sso_user(
        &self,
        username: &str,
        email: &str,
        provider_name: &str,
        subject: &str,
        role: UserRole,
        permissions: &UserPermissions,
        allowed_sites: &[String],
    ) -> Result<User> {
        let conn = self.conn.lock().unwrap();
        let org_id: String =
            conn.query_row("SELECT id FROM organizations LIMIT 1", [], |r| r.get(0))?;
        let now = Utc::now().to_rfc3339();
        let perms_json = serde_json::to_string(permissions).unwrap_or_default();
        let sites_json = serde_json::to_string(allowed_sites).unwrap_or_else(|_| "[]".into());
        let existing_id: Option<String> = conn
            .query_row(
                "SELECT id FROM users WHERE (sso_provider=?1 AND sso_subject=?2) OR username=?3 LIMIT 1",
                params![provider_name, subject, username],
                |r| r.get(0),
            )
            .optional()?;
        let uid = existing_id.unwrap_or_else(|| Uuid::new_v4().to_string());
        let impossible_pw = format!("!sso-locked-{}", Uuid::new_v4());
        conn.execute(
            "INSERT INTO users (id, org_id, username, email, password_hash, role, permissions, allowed_sites, sso_provider, sso_subject, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
             ON CONFLICT(id) DO UPDATE SET
               email=excluded.email,
               role=excluded.role,
               permissions=excluded.permissions,
               allowed_sites=excluded.allowed_sites,
               sso_provider=excluded.sso_provider,
               sso_subject=excluded.sso_subject",
            params![
                uid,
                org_id,
                username,
                email,
                impossible_pw,
                role.as_str(),
                perms_json,
                sites_json,
                provider_name,
                subject,
                now,
            ],
        )?;
        conn.query_row(
            "SELECT id, org_id, username, email, password_hash, role, permissions, created_at, COALESCE(allowed_sites, '[]'), sso_provider, sso_subject FROM users WHERE id=?1",
            params![uid],
            Self::read_user,
        )
    }

    pub fn create_service_identity(
        &self,
        name: &str,
        role: UserRole,
        permissions: &UserPermissions,
        allowed_sites: &[String],
        expires_at_utc: Option<&str>,
        created_by: &str,
    ) -> Result<(ServiceIdentity, String)> {
        let id = Uuid::new_v4().to_string();
        let raw_token = format!("rp_svc_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let token_prefix = raw_token.chars().take(15).collect::<String>();
        let token_hash = crate::auth_crypto::sha256_hex(raw_token.as_bytes());
        let now = Utc::now().to_rfc3339();
        let perms_json = serde_json::to_string(permissions).unwrap_or_default();
        let sites_json = serde_json::to_string(allowed_sites).unwrap_or_else(|_| "[]".into());
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO service_identities (id, name, role, permissions_json, allowed_sites_json, token_hash, token_prefix, enabled, expires_at_utc, last_used_utc, created_by, created_at_utc)
             VALUES (?1,?2,?3,?4,?5,?6,?7,1,?8,NULL,?9,?10)",
            params![
                id,
                name.trim(),
                role.as_str(),
                perms_json,
                sites_json,
                token_hash,
                token_prefix,
                expires_at_utc,
                created_by,
                now,
            ],
        )?;
        Ok((
            ServiceIdentity {
                id,
                name: name.trim().to_string(),
                role,
                permissions: permissions.clone(),
                allowed_sites: allowed_sites.to_vec(),
                token_prefix,
                enabled: true,
                expires_at_utc: expires_at_utc.map(ToOwned::to_owned),
                last_used_utc: None,
                created_by: created_by.to_string(),
                created_at_utc: now,
            },
            raw_token,
        ))
    }

    pub fn list_service_identities(&self) -> Result<Vec<ServiceIdentity>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, name, role, permissions_json, allowed_sites_json, token_prefix, enabled, expires_at_utc, last_used_utc, created_by, created_at_utc
             FROM service_identities ORDER BY created_at_utc DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            let role_s: String = r.get(2)?;
            let perms_s: String = r.get(3)?;
            let sites_s: String = r.get(4)?;
            Ok(ServiceIdentity {
                id: r.get(0)?,
                name: r.get(1)?,
                role: UserRole::from_str(&role_s),
                permissions: serde_json::from_str(&perms_s).unwrap_or_default(),
                allowed_sites: serde_json::from_str(&sites_s).unwrap_or_default(),
                token_prefix: r.get(5)?,
                enabled: r.get::<_, i64>(6)? != 0,
                expires_at_utc: r.get(7)?,
                last_used_utc: r.get(8)?,
                created_by: r.get(9)?,
                created_at_utc: r.get(10)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn toggle_service_identity(&self, id: &str, enabled: bool) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "UPDATE service_identities SET enabled=?1 WHERE id=?2",
            params![if enabled { 1 } else { 0 }, id],
        )?;
        Ok(n > 0)
    }

    pub fn delete_service_identity(&self, id: &str) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM service_identities WHERE id=?1", params![id])
    }

    pub fn authenticate_service_token(&self, raw_token: &str) -> Result<Option<User>> {
        let token_hash = crate::auth_crypto::sha256_hex(raw_token.trim().as_bytes());
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, String, String, String, String, i64, Option<String>, String)> = conn
            .query_row(
                "SELECT id, name, role, permissions_json, allowed_sites_json, enabled, expires_at_utc, created_at_utc
                 FROM service_identities WHERE token_hash=?1",
                params![token_hash],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                },
            )
            .optional()?;
        let Some((id, name, role_s, perms_s, sites_s, enabled_i, exp_opt, created_at)) = row else {
            return Ok(None);
        };
        if enabled_i == 0 {
            return Ok(None);
        }
        if let Some(ref exp_iso) = exp_opt {
            if let Some(exp_dt) = crate::tz::parse_observation_utc(exp_iso) {
                if Utc::now() > exp_dt {
                    return Ok(None);
                }
            }
        }
        let now_iso = Utc::now().to_rfc3339();
        let _ = conn.execute(
            "UPDATE service_identities SET last_used_utc=?1 WHERE id=?2",
            params![now_iso, id],
        );
        let org_id: String = conn
            .query_row("SELECT id FROM organizations LIMIT 1", [], |r| r.get(0))
            .unwrap_or_default();
        let role = UserRole::from_str(&role_s);
        let permissions = serde_json::from_str(&perms_s).unwrap_or_default();
        let allowed_sites = serde_json::from_str(&sites_s).unwrap_or_default();
        Ok(Some(User {
            id,
            org_id,
            username: format!("svc:{name}"),
            email: format!("svc:{name}@rustping.local"),
            password_hash: String::new(),
            role,
            permissions,
            allowed_sites,
            sso_provider: Some("service_identity".into()),
            sso_subject: Some(name),
            created_at,
        }))
    }

    pub fn get_audit_logs_filtered(
        &self,
        start_utc: Option<&str>,
        end_utc: Option<&str>,
        action: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditLog>> {
        let conn = self.conn.lock().unwrap();
        let st_f = start_utc.and_then(|s| crate::tz::parse_observation_utc(s).map(|dt| dt.to_rfc3339()));
        let en_f = end_utc.and_then(|s| crate::tz::parse_observation_utc(s).map(|dt| dt.to_rfc3339()));
        let act_f = action.map(str::trim).filter(|s| !s.is_empty());
        let mut stmt = conn.prepare(
            "SELECT id, org_id, user_email, action, details, timestamp FROM audit_logs ORDER BY timestamp DESC, rowid DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(AuditLog {
                id: r.get(0)?,
                org_id: r.get(1)?,
                user_email: r.get(2)?,
                action: r.get(3)?,
                details: r.get(4)?,
                timestamp: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        let cap = limit.clamp(1, 5000);
        for row in rows {
            let a = row?;
            if let Some(ref st) = st_f {
                if &a.timestamp < st {
                    continue;
                }
            }
            if let Some(ref en) = en_f {
                if &a.timestamp > en {
                    continue;
                }
            }
            if let Some(act) = act_f {
                if !a.action.eq_ignore_ascii_case(act) {
                    continue;
                }
            }
            out.push(a);
            if out.len() >= cap {
                break;
            }
        }
        Ok(out)
    }

    pub fn backup_sqlite_to_path(&self, dest_path: &str) -> Result<(u64, bool)> {
        if std::path::Path::new(dest_path).exists() {
            let _ = std::fs::remove_file(dest_path);
        }
        {
            let conn = self.conn.lock().unwrap();
            conn.execute("VACUUM INTO ?1", params![dest_path])?;
        }
        let check_conn = Connection::open(dest_path)?;
        let integrity: String = check_conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        let size = std::fs::metadata(dest_path).map(|m| m.len()).unwrap_or(0);
        Ok((size, integrity.eq_ignore_ascii_case("ok")))
    }
}
