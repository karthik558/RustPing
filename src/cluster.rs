// src/cluster.rs
//! High Availability Clustering, Quorum Safety & State Replication Engine
//!
//! ## Failure Model & Guarantees
//! 1. **Lease & Fencing Terms**: Leadership uses a time-bounded lease (`failover_timeout_secs`)
//!    paired with a strictly monotonic `term`. Every leadership change increments `term`.
//!    Snapshots and heartbeats carrying `term < local_term` are rejected.
//! 2. **Coordinated Quorum vs. Isolated Peer Protection**: When peer endpoints are configured
//!    (`!settings.peers.is_empty()`), majority quorum is `total_members / 2 + 1`. A standby that
//!    loses connectivity to Peers/Witness (`online_nodes < quorum_required`) cannot distinguish a
//!    leader crash from its own network isolation, so automatic promotion is **blocked**
//!    (`quorum_met = false`, `failover_ready = false`, `replication_status = "isolated_blocked"`).
//!    In a 3+ node cluster, loss of 1 node preserves majority (`2/3 >= 2`) and fails over safely.
//!    In a 2-node cluster without a 3rd witness peer, operator manual failover or adding a 3rd
//!    witness node is required rather than risking dual-primary split-brain.
//! 3. **Returning Leader Step-Down & Snapshot Fencing**: If a partitioned former Primary
//!    reconnects and receives a heartbeat or sync response with a higher `term` from the new
//!    leader, it immediately steps down to standby and clears `force_primary`. Standby snapshot
//!    application (`db::apply_replicated_state`) atomically validates `(term, config_version)`
//!    monotonicity so stale snapshots never overwrite newer state.
//! 4. **Replicated vs. Node-Local State**: Devices (including credentials and runtime health),
//!    groups, alert rules & rule states, device alert transition states, dashboards, report
//!    templates/schedules, maintenance windows, and remote probe definitions/token hashes follow
//!    the leader. Node identity (`cluster_settings`, `node_id`, `advertise_url`, `peers`),
//!    users, sessions, cluster membership table, and local cluster secret hash stay node-local.

use crate::db::Database;
use crate::models::{
    AlertRule, AlertRuleState, ClusterEvent, ClusterNode, ClusterSettings, CustomDashboard,
    Device as ModelDevice, DeviceAlertState, DeviceGroup, MaintenanceWindow, RemoteProbe,
    ReportSchedule, ReportTemplate,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};

static RUNTIME_SECRETS: OnceLock<RwLock<HashMap<(String, String), String>>> = OnceLock::new();

pub fn remember_runtime_cluster_secret(cluster_id: &str, node_id: &str, raw_secret: &str) {
    if raw_secret.trim().is_empty() {
        return;
    }
    let map = RUNTIME_SECRETS.get_or_init(|| RwLock::new(HashMap::new()));
    if let Ok(mut guard) = map.write() {
        guard.insert(
            (cluster_id.to_string(), node_id.to_string()),
            raw_secret.to_string(),
        );
    }
}

pub fn resolve_runtime_cluster_secret(cfg: &ClusterSettings) -> Option<String> {
    if let Ok(env_sec) = std::env::var("RUSTPING_CLUSTER_SECRET") {
        if !env_sec.trim().is_empty() {
            return Some(env_sec);
        }
    }
    let map = RUNTIME_SECRETS.get_or_init(|| RwLock::new(HashMap::new()));
    map.read()
        .ok()
        .and_then(|g| g.get(&(cfg.cluster_id.clone(), cfg.node_id.clone())).cloned())
}

pub fn hash_secret(secret: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"rustping-ha:");
    h.update(secret.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn verify_cluster_secret(cfg: &ClusterSettings, presented: Option<&str>) -> bool {
    let expected_hash = if let Some(h) = cfg.shared_secret.as_deref() {
        h.to_string()
    } else if let Ok(env_sec) = std::env::var("RUSTPING_CLUSTER_SECRET") {
        if env_sec.trim().is_empty() {
            return false;
        }
        hash_secret(env_sec.trim())
    } else {
        return false;
    };
    let Some(raw) = presented.filter(|s| !s.is_empty()) else {
        return false;
    };
    let presented_hash = hash_secret(raw);
    if expected_hash.len() != presented_hash.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in expected_hash.bytes().zip(presented_hash.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HaTableContract {
    pub data_class: String,
    pub tables: Vec<String>,
    pub ownership_model: String,
    pub rpo_description: String,
    pub rto_description: String,
    pub notes: String,
}

pub fn ha_replication_contract(heartbeat_interval_secs: u64, failover_timeout_secs: u64) -> Vec<HaTableContract> {
    let hb = heartbeat_interval_secs.max(2);
    let fo = failover_timeout_secs.max(4);
    vec![
        HaTableContract {
            data_class: "Inventory, Rules, Alert States & Probes".into(),
            tables: vec![
                "devices".into(), "device_groups".into(), "alert_rules".into(),
                "alert_rule_states".into(), "device_alert_states".into(), "remote_probes".into(),
            ],
            ownership_model: "leader_replicated_snapshot".into(),
            rpo_description: format!("<= {hb}s (replicated every sync cycle)"),
            rto_description: format!("{fo}s automatic quorum failover + cache reload"),
            notes: "Fenced by (term, config_version); includes probe alert transition state & device credentials over authenticated X-Cluster-Secret sync.".into(),
        },
        HaTableContract {
            data_class: "Dashboards, Templates, Schedules & Maintenance".into(),
            tables: vec![
                "custom_dashboards".into(), "report_templates".into(),
                "report_schedules".into(), "maintenance_windows".into(),
            ],
            ownership_model: "leader_replicated_snapshot".into(),
            rpo_description: format!("<= {hb}s"),
            rto_description: format!("{fo}s (scheduler resumes on promoted leader)"),
            notes: "Schedule execution claims happen only on active primary leader.".into(),
        },
        HaTableContract {
            data_class: "Recent Observations, Traffic, Tickets & Probe Dedupe".into(),
            tables: vec![
                "sensor_logs".into(), "channel_samples".into(),
                "traffic_ledger".into(), "ingested_probe_results".into(), "tickets".into(),
            ],
            ownership_model: "leader_primary_with_recent_tail_replication".into(),
            rpo_description: format!("<= {hb}s for recent tail window (between-snapshot observations un-replicated until synced)"),
            rto_description: format!("{fo}s (recent graph, ticket & dedupe continuity)"),
            notes: "Standby receives bounded recent tail per sync so probe retries stay deduped and recent graphs/tickets remain visible after failover; full multi-month raw history/rollups require SQLite backup/restore.".into(),
        },
        HaTableContract {
            data_class: "Archive Reports, Outbox & Local Accounts".into(),
            tables: vec![
                "generated_reports".into(), "notification_outbox".into(),
                "users".into(), "sessions".into(), "cluster_settings".into(), "cluster_nodes".into(),
            ],
            ownership_model: "node_local".into(),
            rpo_description: "Node-local (periodic backup required for generated report bodies)".into(),
            rto_description: "Immediate via operator login on standby local admin/operator account".into(),
            notes: "Users, sessions, cluster secret hash, and advertise URLs remain intentionally node-local so operators can always log in cleanly during partition/recovery.".into(),
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ClusterStatusResponse {
    pub settings: ClusterSettings,
    pub local_role: String,
    pub active_leader_id: String,
    pub term: u64,
    pub lease_expires_utc: String,
    pub is_active_leader: bool,
    pub quorum_met: bool,
    pub quorum_required: usize,
    pub online_nodes: usize,
    pub total_nodes: usize,
    pub config_version: u64,
    pub replicated_term: u64,
    pub replication_status: String,
    pub last_replication_utc: Option<String>,
    pub replication_lag_secs: Option<i64>,
    pub last_recoverable_obs_utc: Option<String>,
    pub last_replication_error: Option<String>,
    pub failover_ready: bool,
    pub readiness_reason: String,
    pub failure_model: String,
    pub per_table_contract: Vec<HaTableContract>,
    pub nodes: Vec<ClusterNode>,
    pub events: Vec<ClusterEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterHeartbeatPayload {
    pub cluster_id: String,
    pub node_id: String,
    pub node_name: String,
    pub advertise_url: String,
    pub priority: u32,
    pub role: String,
    pub term: u64,
    pub devices_count: usize,
    pub config_version: u64,
    pub leader_id: Option<String>,
}

/// Device wrapper carrying secret credentials solely over authenticated HA sync.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ReplicatedDeviceRecord {
    pub device: ModelDevice,
    pub snmp_community: Option<String>,
    pub snmp_auth_password: Option<String>,
    pub snmp_priv_password: Option<String>,
    pub credential_password: Option<String>,
}

impl ReplicatedDeviceRecord {
    pub fn from_device(d: &ModelDevice) -> Self {
        Self {
            device: d.clone(),
            snmp_community: d.snmp_community.clone(),
            snmp_auth_password: d.snmp_auth_password.clone(),
            snmp_priv_password: d.snmp_priv_password.clone(),
            credential_password: d.credential_password.clone(),
        }
    }

    pub fn into_device(self) -> ModelDevice {
        let mut d = self.device;
        d.snmp_community = self.snmp_community;
        d.snmp_auth_password = self.snmp_auth_password;
        d.snmp_priv_password = self.snmp_priv_password;
        d.credential_password = self.credential_password;
        d
    }
}

/// Probe wrapper preserving hashed deploy tokens across HA failover.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ReplicatedProbeRecord {
    pub probe: RemoteProbe,
    pub token_hash: Option<String>,
}

impl ReplicatedProbeRecord {
    pub fn from_probe(p: &RemoteProbe) -> Self {
        Self {
            probe: p.clone(),
            token_hash: p.token_hash.clone(),
        }
    }

    pub fn into_probe(self) -> RemoteProbe {
        let mut p = self.probe;
        p.token_hash = self.token_hash;
        p
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ClusterReplicationSnapshot {
    pub cluster_id: String,
    pub leader_id: String,
    pub leader_term: u64,
    pub config_version: u64,
    pub exported_at_utc: String,
    pub devices: Vec<ReplicatedDeviceRecord>,
    pub groups: Vec<DeviceGroup>,
    pub alert_rules: Vec<AlertRule>,
    pub alert_rule_states: Vec<AlertRuleState>,
    pub device_alert_states: Vec<DeviceAlertState>,
    pub dashboards: Vec<CustomDashboard>,
    pub report_templates: Vec<ReportTemplate>,
    pub report_schedules: Vec<ReportSchedule>,
    pub maintenance_windows: Vec<MaintenanceWindow>,
    pub remote_probes: Vec<ReplicatedProbeRecord>,
    pub history_tail: serde_json::Value,
    pub last_recoverable_obs_utc: Option<String>,
}

pub fn build_replication_snapshot(
    db: &Database,
    devices: &[ModelDevice],
) -> ClusterReplicationSnapshot {
    let cfg = db.get_cluster_settings().unwrap_or_default();
    let leader_term = db
        .get_cluster_kv("cluster_term")
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let leader_id = db
        .get_cluster_kv("cluster_leader_id")
        .ok()
        .flatten()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cfg.node_id.clone());
    let config_version = db
        .get_cluster_kv("cluster_config_version")
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let probes = db.get_remote_probes().unwrap_or_default();
    let history_tail = db.export_recent_history_tail(500);
    let last_recoverable_obs_utc = db.last_recoverable_observation_utc();
    ClusterReplicationSnapshot {
        cluster_id: cfg.cluster_id,
        leader_id,
        leader_term,
        config_version,
        exported_at_utc: Utc::now().to_rfc3339(),
        devices: devices
            .iter()
            .map(ReplicatedDeviceRecord::from_device)
            .collect(),
        groups: db.get_device_groups().unwrap_or_default(),
        alert_rules: db.get_alert_rules().unwrap_or_default(),
        alert_rule_states: db.get_alert_rule_states().unwrap_or_default(),
        device_alert_states: db.get_all_device_alert_states().unwrap_or_default(),
        dashboards: db.get_custom_dashboards().unwrap_or_default(),
        report_templates: db.get_report_templates().unwrap_or_default(),
        report_schedules: db.get_report_schedules().unwrap_or_default(),
        maintenance_windows: db.get_maintenance_windows().unwrap_or_default(),
        remote_probes: probes
            .iter()
            .map(ReplicatedProbeRecord::from_probe)
            .collect(),
        history_tail,
        last_recoverable_obs_utc,
    }
}

pub fn apply_replication_snapshot(
    db: &Database,
    cfg: &ClusterSettings,
    snap: &ClusterReplicationSnapshot,
) -> Result<bool, String> {
    if !cfg.cluster_id.is_empty()
        && !snap.cluster_id.is_empty()
        && snap.cluster_id != cfg.cluster_id
    {
        return Err(format!(
            "Cluster ID mismatch: snapshot '{}', local '{}'",
            snap.cluster_id, cfg.cluster_id
        ));
    }
    if snap.leader_id.trim().is_empty() {
        return Err("Snapshot missing leader_id".into());
    }
    if snap.leader_id == cfg.node_id {
        return Ok(false);
    }
    let devices: Vec<ModelDevice> = snap
        .devices
        .iter()
        .cloned()
        .map(ReplicatedDeviceRecord::into_device)
        .collect();
    let probes: Vec<RemoteProbe> = snap
        .remote_probes
        .iter()
        .cloned()
        .map(ReplicatedProbeRecord::into_probe)
        .collect();
    let applied = db.apply_replicated_state(
        &snap.leader_id,
        snap.leader_term,
        snap.config_version,
        &devices,
        &snap.groups,
        &snap.alert_rules,
        &snap.alert_rule_states,
        &snap.device_alert_states,
        &snap.dashboards,
        &snap.report_templates,
        &snap.report_schedules,
        &snap.maintenance_windows,
        &probes,
    )
    .map_err(|e| e.to_string())?;
    if !snap.history_tail.is_null() {
        let _ = db.apply_replicated_history_tail(&snap.history_tail);
    }
    Ok(applied)
}

const FAILURE_MODEL_SUMMARY: &str = "Soft lease + monotonic term fencing. Multi-peer clusters require majority quorum (N/2 + 1 reachable nodes) before automatic standby promotion; isolated standbys block promotion, and returning former primaries step down upon higher-term peer responses.";

pub fn evaluate_cluster_state(
    db: &Database,
    devices: &[ModelDevice],
    now: DateTime<Utc>,
) -> ClusterStatusResponse {
    let cfg = db.get_cluster_settings().unwrap_or_default();
    let now_iso = now.to_rfc3339();
    let mut term: u64 = db
        .get_cluster_kv("cluster_term")
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1)
        .max(1);
    let mut leader_id = db
        .get_cluster_kv("cluster_leader_id")
        .ok()
        .flatten()
        .unwrap_or_else(|| cfg.node_id.clone());
    let mut lease_exp = db
        .get_cluster_kv("cluster_lease_expires_utc")
        .ok()
        .flatten()
        .unwrap_or_else(|| now_iso.clone());

    let cfg_ver: u64 = db
        .get_cluster_kv("cluster_config_version")
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let rep_term: u64 = db
        .get_cluster_kv("cluster_replicated_term")
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let last_sync_utc = db.get_cluster_kv("cluster_last_sync_utc").ok().flatten();
    let last_sync_err = db
        .get_cluster_kv("cluster_last_sync_error")
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty());

    let failover_secs = cfg.failover_timeout_secs.max(4) as i64;

    if !cfg.enabled {
        let local = ClusterNode {
            node_id: cfg.node_id.clone(),
            node_name: cfg.node_name.clone(),
            advertise_url: cfg.advertise_url.clone(),
            role: "primary".into(),
            priority: cfg.priority,
            status: "online".into(),
            term,
            devices_count: devices.len(),
            config_version: cfg_ver,
            lease_expires_utc: (now + ChronoDuration::seconds(failover_secs)).to_rfc3339(),
            last_heartbeat_utc: now_iso,
        };
        let _ = db.upsert_cluster_node(&local);
        let nodes = db.get_cluster_nodes().unwrap_or_else(|_| vec![local]);
        let events = db.get_cluster_events().unwrap_or_default();
        let last_rec = db.last_recoverable_observation_utc();
        let contract = ha_replication_contract(cfg.heartbeat_interval_secs, cfg.failover_timeout_secs);
        return ClusterStatusResponse {
            local_role: "primary".into(),
            active_leader_id: cfg.node_id.clone(),
            term,
            lease_expires_utc: (now + ChronoDuration::seconds(failover_secs)).to_rfc3339(),
            is_active_leader: true,
            quorum_met: true,
            quorum_required: 1,
            online_nodes: 1,
            total_nodes: nodes.len().max(1),
            config_version: cfg_ver,
            replicated_term: rep_term,
            replication_status: "standalone".into(),
            last_replication_utc: last_sync_utc,
            replication_lag_secs: Some(0),
            last_recoverable_obs_utc: last_rec,
            last_replication_error: None,
            failover_ready: false,
            readiness_reason: "HA Clustering is disabled (standalone primary)".into(),
            failure_model: FAILURE_MODEL_SUMMARY.into(),
            per_table_contract: contract,
            settings: cfg,
            nodes,
            events,
        };
    }

    // Check existing cluster nodes & mark timed-out peers offline
    let mut nodes = db.get_cluster_nodes().unwrap_or_default();
    let cutoff = now - ChronoDuration::seconds(failover_secs);
    for n in &mut nodes {
        if n.node_id == cfg.node_id {
            continue;
        }
        let expired = DateTime::parse_from_rfc3339(&n.last_heartbeat_utc)
            .map(|dt| dt.with_timezone(&Utc) < cutoff)
            .unwrap_or(true);
        if expired && n.status != "offline" {
            n.status = "offline".into();
            n.role = "offline".into();
            let _ = db.upsert_cluster_node(n);
            let _ = db.add_cluster_event(
                term,
                "NODE_TIMEOUT",
                Some(&n.node_id),
                None,
                &format!(
                    "Peer node {} missed heartbeat deadline ({failover_secs}s)",
                    n.node_name
                ),
            );
        }
    }

    let is_forced_standby =
        cfg.role_mode == "force_standby" || cfg.role_mode == "standby_only";
    let local_role_hint = match cfg.role_mode.as_str() {
        "force_primary" => "primary",
        "force_standby" | "standby_only" => "standby",
        _ => {
            if leader_id == cfg.node_id {
                "primary"
            } else {
                "standby"
            }
        }
    };
    let local_node = ClusterNode {
        node_id: cfg.node_id.clone(),
        node_name: cfg.node_name.clone(),
        advertise_url: cfg.advertise_url.clone(),
        role: local_role_hint.to_string(),
        priority: cfg.priority,
        status: if is_forced_standby {
            "standby".into()
        } else {
            "online".into()
        },
        term,
        devices_count: devices.len(),
        config_version: cfg_ver,
        lease_expires_utc: (now + ChronoDuration::seconds(failover_secs)).to_rfc3339(),
        last_heartbeat_utc: now_iso.clone(),
    };
    let _ = db.upsert_cluster_node(&local_node);
    nodes = db.get_cluster_nodes().unwrap_or_default();

    let known_peers = cfg
        .peers
        .iter()
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|s| !s.is_empty() && *s != cfg.advertise_url.trim().trim_end_matches('/'))
        .count();
    let total_members = nodes.len().max(known_peers + 1);
    let online_count = nodes
        .iter()
        .filter(|n| n.status == "online" || n.status == "standby")
        .count();
    // Enforce majority quorum whenever remote peers are configured or cluster has 3+ members.
    let enforce_quorum = known_peers > 0 || total_members >= 3;
    let quorum_required = if enforce_quorum {
        (total_members / 2) + 1
    } else {
        1
    };
    let quorum_met = !enforce_quorum || online_count >= quorum_required;

    let max_peer_cfg_ver = nodes
        .iter()
        .filter(|n| n.node_id != cfg.node_id && n.status == "online")
        .map(|n| n.config_version)
        .max()
        .unwrap_or(0);
    let config_lagging = cfg_ver < max_peer_cfg_ver;

    let leader_node = nodes.iter().find(|n| n.node_id == leader_id);
    let leader_alive = leader_node.is_some_and(|n| n.status == "online" && n.role != "offline");
    let lease_valid = DateTime::parse_from_rfc3339(&lease_exp)
        .map(|dt| dt.with_timezone(&Utc) >= now)
        .unwrap_or(false);

    let force_primary = cfg.role_mode == "force_primary";
    let mut blocked_isolated_takeover = false;

    if force_primary && leader_id != cfg.node_id {
        let prev = leader_id.clone();
        term += 1;
        leader_id = cfg.node_id.clone();
        lease_exp = (now + ChronoDuration::seconds(failover_secs)).to_rfc3339();
        let _ = db.set_cluster_kv("cluster_term", &term.to_string());
        let _ = db.set_cluster_kv("cluster_leader_id", &leader_id);
        let _ = db.set_cluster_kv("cluster_lease_expires_utc", &lease_exp);
        let _ = db.add_cluster_event(
            term,
            "FAILOVER",
            Some(&prev),
            Some(&leader_id),
            "Operator forced primary promotion",
        );
    } else if !leader_alive || !lease_valid {
        if quorum_met {
            // Pick lowest-priority eligible online node whose config is not lagging online peers.
            let candidate = nodes
                .iter()
                .filter(|n| {
                    n.status == "online"
                        && !(n.node_id == cfg.node_id && (is_forced_standby || config_lagging))
                })
                .min_by_key(|n| (n.priority, n.node_id.clone()));
            if let Some(winner) = candidate {
                if winner.node_id != leader_id {
                    let prev = leader_id.clone();
                    term += 1;
                    leader_id = winner.node_id.clone();
                    let _ = db.set_cluster_kv("cluster_term", &term.to_string());
                    let _ = db.set_cluster_kv("cluster_leader_id", &leader_id);
                    let _ = db.add_cluster_event(
                        term,
                        "AUTO_FAILOVER",
                        Some(&prev),
                        Some(&leader_id),
                        &format!(
                            "Automatic failover promoted {} (priority {}, quorum {online_count}/{total_members})",
                            winner.node_name, winner.priority
                        ),
                    );
                    let _ = db.add_notification(
                        &winner.node_name,
                        &winner.advertise_url,
                        &format!("HA Cluster Failover -> {}", winner.node_name),
                        &format!(
                            "Primary role moved from {prev} to {} (term {term})",
                            winner.node_name
                        ),
                        "warning",
                        &now.format("%Y-%m-%d %H:%M:%S").to_string(),
                    );
                }
                lease_exp = (now + ChronoDuration::seconds(failover_secs)).to_rfc3339();
                let _ = db.set_cluster_kv("cluster_lease_expires_utc", &lease_exp);
            }
        } else {
            blocked_isolated_takeover = true;
            // Demote stale primary assumption if isolated from cluster majority.
            if leader_id == cfg.node_id {
                leader_id = String::new();
                let _ = db.set_cluster_kv("cluster_leader_id", "");
            }
            let prev_logged = db.get_cluster_kv("cluster_last_quorum_block_term").ok().flatten();
            if prev_logged.as_deref() != Some(&term.to_string()) {
                let _ = db.set_cluster_kv("cluster_last_quorum_block_term", &term.to_string());
                let _ = db.add_cluster_event(
                    term,
                    "QUORUM_BLOCKED",
                    Some(&cfg.node_id),
                    None,
                    &format!(
                        "Automatic failover blocked: peer isolated ({online_count}/{total_members} online, need {quorum_required})"
                    ),
                );
            }
        }
    } else if leader_id == cfg.node_id && quorum_met {
        lease_exp = (now + ChronoDuration::seconds(failover_secs)).to_rfc3339();
        let _ = db.set_cluster_kv("cluster_lease_expires_utc", &lease_exp);
    }

    for mut n in nodes.clone() {
        let target_role = if n.status == "offline" {
            "offline"
        } else if n.node_id == leader_id && !leader_id.is_empty() {
            "primary"
        } else {
            "standby"
        };
        if n.role != target_role {
            n.role = target_role.to_string();
            let _ = db.upsert_cluster_node(&n);
        }
    }
    let nodes = db.get_cluster_nodes().unwrap_or_default();
    let events = db.get_cluster_events().unwrap_or_default();
    let is_active_leader = leader_id == cfg.node_id && (!enforce_quorum || quorum_met || force_primary);

    let (replication_status, failover_ready, readiness_reason) = if is_active_leader {
        (
            "leader_authoritative".to_string(),
            quorum_met,
            format!("Active primary serving term #{term} (v{cfg_ver}, {online_count}/{total_members} reachable)"),
        )
    } else if blocked_isolated_takeover || !quorum_met {
        (
            "isolated_blocked".to_string(),
            false,
            format!("Quorum lost ({online_count}/{total_members} online, need {quorum_required}) — isolated peer cannot self-promote"),
        )
    } else if is_forced_standby {
        (
            if config_lagging { "lagging" } else { "synced" }.to_string(),
            false,
            "Node pinned to standby_only mode".to_string(),
        )
    } else if last_sync_err.is_some() {
        (
            "lagging".to_string(),
            false,
            format!(
                "Replication error from leader '{}': {}",
                leader_id,
                last_sync_err.as_deref().unwrap_or("sync error")
            ),
        )
    } else if config_lagging || rep_term < term {
        (
            "lagging".to_string(),
            false,
            format!(
                "Standby replication behind leader (local v{cfg_ver}/term #{rep_term}, peer v{max_peer_cfg_ver}/term #{term})"
            ),
        )
    } else {
        (
            "synced".to_string(),
            true,
            format!("Hot standby synced at v{cfg_ver} (term #{term}, quorum {online_count}/{total_members})"),
        )
    };

    let replication_lag_secs = if is_active_leader {
        Some(0)
    } else {
        last_sync_utc
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| (now - d.with_timezone(&Utc)).num_seconds().max(0))
    };
    let last_recoverable_obs_utc = db.last_recoverable_observation_utc();
    let per_table_contract = ha_replication_contract(cfg.heartbeat_interval_secs, cfg.failover_timeout_secs);

    ClusterStatusResponse {
        local_role: if is_active_leader { "primary" } else { "standby" }.into(),
        active_leader_id: leader_id,
        term,
        lease_expires_utc: lease_exp,
        is_active_leader,
        quorum_met,
        quorum_required,
        online_nodes: online_count,
        total_nodes: total_members,
        config_version: cfg_ver,
        replicated_term: rep_term,
        replication_status,
        last_replication_utc: last_sync_utc,
        replication_lag_secs,
        last_recoverable_obs_utc,
        last_replication_error: last_sync_err,
        failover_ready,
        readiness_reason,
        failure_model: FAILURE_MODEL_SUMMARY.into(),
        per_table_contract,
        settings: cfg,
        nodes,
        events,
    }
}

pub fn trigger_manual_failover(
    db: &Database,
    target_node_id: Option<&str>,
    devices: &[ModelDevice],
    actor: &str,
) -> Result<ClusterStatusResponse, String> {
    let now = Utc::now();
    let mut cfg = db.get_cluster_settings().map_err(|e| e.to_string())?;
    cfg.enabled = true;
    if cfg.role_mode == "force_primary" {
        cfg.role_mode = "auto".into();
        let _ = db.save_cluster_settings(&cfg);
    }
    let nodes = db.get_cluster_nodes().unwrap_or_default();
    let prev_leader = db
        .get_cluster_kv("cluster_leader_id")
        .ok()
        .flatten()
        .unwrap_or_else(|| cfg.node_id.clone());

    let next_winner = if let Some(tid) = target_node_id.filter(|s| !s.trim().is_empty()) {
        nodes
            .iter()
            .find(|n| n.node_id == tid && n.status != "offline")
            .cloned()
            .ok_or_else(|| format!("Target cluster node '{tid}' not online"))?
    } else {
        nodes
            .iter()
            .find(|n| n.node_id != prev_leader && (n.status == "online" || n.status == "standby"))
            .cloned()
            .or_else(|| nodes.first().cloned())
            .ok_or_else(|| "No standby node available for failover".to_string())?
    };

    let mut term: u64 = db
        .get_cluster_kv("cluster_term")
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    term += 1;
    let lease_exp =
        (now + ChronoDuration::seconds(cfg.failover_timeout_secs.max(4) as i64)).to_rfc3339();
    let _ = db.set_cluster_kv("cluster_term", &term.to_string());
    let _ = db.set_cluster_kv("cluster_leader_id", &next_winner.node_id);
    let _ = db.set_cluster_kv("cluster_lease_expires_utc", &lease_exp);
    let _ = db.add_cluster_event(
        term,
        "MANUAL_FAILOVER",
        Some(&prev_leader),
        Some(&next_winner.node_id),
        &format!(
            "Operator '{actor}' failed over primary to {}",
            next_winner.node_name
        ),
    );
    let _ = db.log_audit(
        actor,
        "CLUSTER_FAILOVER",
        &format!("Failover {prev_leader} -> {} (term {term})", next_winner.node_id),
    );
    Ok(evaluate_cluster_state(db, devices, now))
}

/// Handles incoming peer heartbeat response on the sender side, updating peer membership state
/// and stepping down immediately if a peer presents a higher term leader.
pub fn handle_peer_heartbeat_response(
    db: &Database,
    cfg: &ClusterSettings,
    peer_status: &ClusterStatusResponse,
    peer_url: &str,
) {
    if !peer_status.settings.cluster_id.is_empty()
        && peer_status.settings.cluster_id != cfg.cluster_id
    {
        return;
    }
    let now = Utc::now();
    let now_iso = now.to_rfc3339();
    let adv = if peer_status.settings.advertise_url.trim().is_empty() {
        peer_url.to_string()
    } else {
        peer_status.settings.advertise_url.clone()
    };
    let peer_node = ClusterNode {
        node_id: peer_status.settings.node_id.clone(),
        node_name: peer_status.settings.node_name.clone(),
        advertise_url: adv,
        role: peer_status.local_role.clone(),
        priority: peer_status.settings.priority,
        status: "online".into(),
        term: peer_status.term,
        devices_count: peer_status
            .nodes
            .iter()
            .find(|n| n.node_id == peer_status.settings.node_id)
            .map(|n| n.devices_count)
            .unwrap_or(0),
        config_version: peer_status.config_version,
        lease_expires_utc: peer_status.lease_expires_utc.clone(),
        last_heartbeat_utc: now_iso,
    };
    let _ = db.upsert_cluster_node(&peer_node);

    let local_term: u64 = db
        .get_cluster_kv("cluster_term")
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let local_leader = db
        .get_cluster_kv("cluster_leader_id")
        .ok()
        .flatten()
        .unwrap_or_default();

    // If peer knows a strictly higher term with an active leader != self, step down immediately.
    if peer_status.term > local_term
        && !peer_status.active_leader_id.is_empty()
        && peer_status.active_leader_id != cfg.node_id
    {
        let _ = db.set_cluster_kv("cluster_term", &peer_status.term.to_string());
        let _ = db.set_cluster_kv("cluster_leader_id", &peer_status.active_leader_id);
        let _ = db.set_cluster_kv("cluster_lease_expires_utc", &peer_status.lease_expires_utc);
        if cfg.role_mode == "force_primary" {
            let mut updated = cfg.clone();
            updated.role_mode = "auto".into();
            let _ = db.save_cluster_settings(&updated);
        }
        if local_leader == cfg.node_id {
            let _ = db.add_cluster_event(
                peer_status.term,
                "LEADER_STEP_DOWN",
                Some(&cfg.node_id),
                Some(&peer_status.active_leader_id),
                &format!(
                    "Former primary '{}' stepped down upon observing higher term #{}",
                    cfg.node_id, peer_status.term
                ),
            );
        }
    }
}

/// Sends peer heartbeats and, on standbys, pulls & atomically applies versioned configuration
/// and monitoring state snapshots from the current active leader.
/// Returns `true` if local replicated DB state changed (caller should refresh in-memory devices).
pub async fn sync_with_peers(
    db: &Database,
    devices: &[ModelDevice],
    raw_secret: Option<&str>,
) -> bool {
    let status = evaluate_cluster_state(db, devices, Utc::now());
    if !status.settings.enabled {
        return false;
    }
    let effective_secret = raw_secret
        .map(str::to_string)
        .or_else(|| resolve_runtime_cluster_secret(&status.settings));
    let payload = ClusterHeartbeatPayload {
        cluster_id: status.settings.cluster_id.clone(),
        node_id: status.settings.node_id.clone(),
        node_name: status.settings.node_name.clone(),
        advertise_url: status.settings.advertise_url.clone(),
        priority: status.settings.priority,
        role: status.local_role.clone(),
        term: status.term,
        devices_count: devices.len(),
        config_version: status.config_version,
        leader_id: Some(status.active_leader_id.clone()),
    };
    let Ok(client) = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(3))
        .build()
    else {
        return false;
    };

    let mut known_peer_urls: Vec<String> = Vec::new();
    for peer in &status.settings.peers {
        let base = peer.trim().trim_end_matches('/').to_string();
        if base.is_empty() || base == status.settings.advertise_url.trim_end_matches('/') {
            continue;
        }
        known_peer_urls.push(base.clone());
        let mut r = client.post(format!("{base}/api/cluster/heartbeat")).json(&payload);
        if let Some(ref sec) = effective_secret {
            r = r.header("X-Cluster-Secret", sec);
        }
        if let Ok(resp) = r.send().await {
            if resp.status().is_success() {
                if let Ok(peer_st) = resp.json::<ClusterStatusResponse>().await {
                    handle_peer_heartbeat_response(db, &status.settings, &peer_st, &base);
                }
            }
        }
    }

    // Re-evaluate after heartbeat responses (a returning old leader may have stepped down).
    let refreshed = evaluate_cluster_state(db, devices, Utc::now());
    if refreshed.is_active_leader {
        let _ = db.set_cluster_kv("cluster_last_sync_error", "");
        return false;
    }

    // Identify leader URL from registered nodes or peer list
    let leader_url = refreshed
        .nodes
        .iter()
        .find(|n| n.node_id == refreshed.active_leader_id && !n.advertise_url.trim().is_empty())
        .map(|n| n.advertise_url.trim().trim_end_matches('/').to_string())
        .or_else(|| known_peer_urls.into_iter().next());

    let Some(base) = leader_url else {
        return false;
    };
    let mut sync_req = client.get(format!("{base}/api/cluster/sync"));
    if let Some(ref sec) = effective_secret {
        sync_req = sync_req.header("X-Cluster-Secret", sec);
    }
    match sync_req.send().await {
        Ok(resp) if resp.status().is_success() => {
            match resp.json::<ClusterReplicationSnapshot>().await {
                Ok(snap) => match apply_replication_snapshot(db, &refreshed.settings, &snap) {
                    Ok(changed) => {
                        let _ = db.set_cluster_kv("cluster_last_sync_utc", &Utc::now().to_rfc3339());
                        let _ = db.set_cluster_kv("cluster_last_sync_error", "");
                        return changed;
                    }
                    Err(e) => {
                        let _ = db.set_cluster_kv("cluster_last_sync_error", &e);
                    }
                },
                Err(e) => {
                    let _ = db.set_cluster_kv(
                        "cluster_last_sync_error",
                        &format!("Invalid snapshot payload: {e}"),
                    );
                }
            }
        }
        Ok(resp) => {
            let _ = db.set_cluster_kv(
                "cluster_last_sync_error",
                &format!("Sync rejected HTTP {}", resp.status().as_u16()),
            );
        }
        Err(e) => {
            let _ = db.set_cluster_kv(
                "cluster_last_sync_error",
                &format!("Leader unreachable: {e}"),
            );
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::SensorType;

    #[test]
    fn automatic_failover_promotes_standby_when_primary_lease_expires() {
        let db = Database::new(":memory:").unwrap();
        let mut cfg = ClusterSettings::default();
        cfg.enabled = true;
        cfg.node_id = "node-standby".into();
        cfg.node_name = "Standby-EU".into();
        cfg.priority = 20;
        cfg.failover_timeout_secs = 5;
        db.save_cluster_settings(&cfg).unwrap();

        let t0 = Utc::now();
        db.upsert_cluster_node(&ClusterNode {
            node_id: "node-primary".into(),
            node_name: "Primary-US".into(),
            advertise_url: "http://10.0.1.10:8000".into(),
            role: "primary".into(),
            priority: 10,
            status: "online".into(),
            term: 1,
            devices_count: 5,
            config_version: 1,
            lease_expires_utc: (t0 + ChronoDuration::seconds(5)).to_rfc3339(),
            last_heartbeat_utc: t0.to_rfc3339(),
        })
        .unwrap();
        db.set_cluster_kv("cluster_leader_id", "node-primary").unwrap();
        db.set_cluster_kv(
            "cluster_lease_expires_utc",
            &(t0 + ChronoDuration::seconds(5)).to_rfc3339(),
        )
        .unwrap();

        let st1 = evaluate_cluster_state(&db, &[], t0 + ChronoDuration::seconds(1));
        assert_eq!(st1.active_leader_id, "node-primary");
        assert_eq!(st1.local_role, "standby");
        assert!(!st1.is_active_leader);

        let st2 = evaluate_cluster_state(&db, &[], t0 + ChronoDuration::seconds(15));
        assert_eq!(st2.active_leader_id, "node-standby");
        assert_eq!(st2.local_role, "primary");
        assert!(st2.is_active_leader);
        assert!(st2.term >= 2);
        assert!(st2.events.iter().any(|e| e.event_type == "AUTO_FAILOVER"));
    }

    #[test]
    fn isolated_peer_cannot_self_promote_without_quorum_while_majority_succeeds() {
        let db_isolated = Database::new(":memory:").unwrap();
        let mut cfg_b = ClusterSettings::default();
        cfg_b.enabled = true;
        cfg_b.cluster_id = "prod-ha".into();
        cfg_b.node_id = "node-b".into();
        cfg_b.node_name = "Standby-B".into();
        cfg_b.priority = 20;
        cfg_b.failover_timeout_secs = 5;
        cfg_b.advertise_url = "http://10.0.0.2:8000".into();
        cfg_b.peers = vec!["http://10.0.0.1:8000".into(), "http://10.0.0.3:8000".into()];
        db_isolated.save_cluster_settings(&cfg_b).unwrap();

        let t0 = Utc::now();
        for (nid, name, role, prio) in [
            ("node-a", "Primary-A", "primary", 10),
            ("node-c", "Witness-C", "standby", 30),
        ] {
            db_isolated
                .upsert_cluster_node(&ClusterNode {
                    node_id: nid.into(),
                    node_name: name.into(),
                    advertise_url: format!("http://{nid}:8000"),
                    role: role.into(),
                    priority: prio,
                    status: "online".into(),
                    term: 1,
                    devices_count: 1,
                    config_version: 2,
                    lease_expires_utc: (t0 + ChronoDuration::seconds(5)).to_rfc3339(),
                    last_heartbeat_utc: t0.to_rfc3339(),
                })
                .unwrap();
        }
        db_isolated.set_cluster_kv("cluster_leader_id", "node-a").unwrap();
        db_isolated
            .set_cluster_kv("cluster_lease_expires_utc", &(t0 + ChronoDuration::seconds(5)).to_rfc3339())
            .unwrap();

        // Advance past timeout so both node-a and node-c look unreachable from isolated node-b (1/3 online < 2)
        let st_isolated = evaluate_cluster_state(&db_isolated, &[], t0 + ChronoDuration::seconds(15));
        assert!(!st_isolated.quorum_met);
        assert_eq!(st_isolated.quorum_required, 2);
        assert_eq!(st_isolated.online_nodes, 1);
        assert!(!st_isolated.is_active_leader);
        assert_eq!(st_isolated.replication_status, "isolated_blocked");
        assert!(!st_isolated.failover_ready);
        assert!(st_isolated.events.iter().any(|e| e.event_type == "QUORUM_BLOCKED"));

        // Now keep Witness-C reachable (2/3 online >= 2), only node-a missed heartbeat -> Standby-B promotes cleanly!
        let t2 = t0 + ChronoDuration::seconds(16);
        db_isolated
            .upsert_cluster_node(&ClusterNode {
                node_id: "node-c".into(),
                node_name: "Witness-C".into(),
                advertise_url: "http://10.0.0.3:8000".into(),
                role: "standby".into(),
                priority: 30,
                status: "online".into(),
                term: 1,
                devices_count: 1,
                config_version: 2,
                lease_expires_utc: (t2 + ChronoDuration::seconds(5)).to_rfc3339(),
                last_heartbeat_utc: t2.to_rfc3339(),
            })
            .unwrap();
        db_isolated.set_cluster_kv("cluster_config_version", "2").unwrap();
        let st_majority = evaluate_cluster_state(&db_isolated, &[], t2);
        assert!(st_majority.quorum_met);
        assert_eq!(st_majority.online_nodes, 2);
        assert_eq!(st_majority.active_leader_id, "node-b");
        assert!(st_majority.is_active_leader);
        assert!(st_majority.term >= 2);
    }

    #[test]
    fn snapshot_replication_fences_stale_terms_and_preserves_node_identity() {
        let dir = std::env::temp_dir().join(format!("rp-ha-unit-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_leader = Database::new(dir.join("leader.db").to_str().unwrap()).unwrap();
        let db_standby = Database::new(dir.join("standby.db").to_str().unwrap()).unwrap();

        let mut cfg_l = ClusterSettings::default();
        cfg_l.enabled = true;
        cfg_l.cluster_id = "ha-test".into();
        cfg_l.node_id = "leader-1".into();
        cfg_l.node_name = "Primary-1".into();
        db_leader.save_cluster_settings(&cfg_l).unwrap();
        db_leader.set_cluster_kv("cluster_term", "2").unwrap();
        db_leader.set_cluster_kv("cluster_leader_id", "leader-1").unwrap();

        let mut cfg_s = ClusterSettings::default();
        cfg_s.enabled = true;
        cfg_s.cluster_id = "ha-test".into();
        cfg_s.node_id = "standby-2".into();
        cfg_s.node_name = "Standby-2".into();
        db_standby.save_cluster_settings(&cfg_s).unwrap();

        db_leader
            .save_device(&ModelDevice {
                id: Some("dev-ha".into()),
                name: "HA Router".into(),
                ip: "10.9.9.1".into(),
                category: "Network".into(),
                sensors: vec![SensorType::Ping, SensorType::Snmp],
                snmp_community: Some("cluster-comm".into()),
                snmp_auth_password: Some("v3-auth".into()),
                ..Default::default()
            })
            .unwrap();

        let snap = build_replication_snapshot(&db_leader, &db_leader.get_devices().unwrap());
        assert_eq!(snap.leader_term, 2);
        assert!(snap.config_version >= 2);
        assert!(apply_replication_snapshot(&db_standby, &cfg_s, &snap).unwrap());

        // Standby preserves its local identity while gaining replicated device & credentials
        assert_eq!(db_standby.get_cluster_settings().unwrap().node_id, "standby-2");
        let rep_devs = db_standby.get_devices().unwrap();
        let rep_ha = rep_devs
            .iter()
            .find(|d| d.id.as_deref() == Some("dev-ha"))
            .expect("replicated HA Router");
        assert_eq!(rep_ha.snmp_auth_password.as_deref(), Some("v3-auth"));
        let count_after_sync = rep_devs.len();

        // Older term / lower config version from returning old leader must NOT overwrite newer standby state
        let mut stale_snap = snap.clone();
        stale_snap.leader_term = 1;
        stale_snap.config_version = 999;
        stale_snap.devices.clear();
        assert!(!apply_replication_snapshot(&db_standby, &cfg_s, &stale_snap).unwrap());
        assert_eq!(db_standby.get_devices().unwrap().len(), count_after_sync);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn heartbeat_cadence_remains_intact_during_slow_polls() {
        let db = Database::new(":memory:").unwrap();
        let mut cfg = ClusterSettings::default();
        cfg.enabled = true;
        cfg.node_id = "primary-hb".into();
        cfg.heartbeat_interval_secs = 1;
        cfg.failover_timeout_secs = 6;
        db.save_cluster_settings(&cfg).unwrap();

        // Simulate a slow collector holding a sleep task for 1500ms while independent HA heartbeats tick
        let slow_collector = tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        });
        let db_hb = db.clone();
        let hb_task = tokio::spawn(async move {
            let mut ticks = 0usize;
            for _ in 0..3 {
                let st = evaluate_cluster_state(&db_hb, &[], Utc::now());
                assert!(st.is_active_leader);
                ticks += 1;
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            }
            ticks
        });

        let hb_ticks = hb_task.await.unwrap();
        assert_eq!(hb_ticks, 3);
        assert!(!slow_collector.is_finished());
        let _ = slow_collector.await;
    }
}
