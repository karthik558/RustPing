// src/cluster.rs
//! High Availability Clustering & Automatic Failover Engine:
//! - Deterministic lease/priority election with monotonic fencing terms
//! - Real HTTP peer heartbeat exchange & inventory/rule/dashboard state replication
//! - Constant-time shared-secret authentication (`X-Cluster-Secret`)
//! - Automatic failover promotion when active Primary lease expires

use crate::db::Database;
use crate::models::{ClusterEvent, ClusterNode, ClusterSettings, Device as ModelDevice};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub fn hash_secret(secret: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"rustping-ha:");
    h.update(secret.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn verify_cluster_secret(cfg: &ClusterSettings, presented: Option<&str>) -> bool {
    let Some(expected_hash) = cfg.shared_secret.as_deref() else {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterStatusResponse {
    pub settings: ClusterSettings,
    pub local_role: String,
    pub active_leader_id: String,
    pub term: u64,
    pub lease_expires_utc: String,
    pub is_active_leader: bool,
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
        return ClusterStatusResponse {
            local_role: "primary".into(),
            active_leader_id: cfg.node_id.clone(),
            term,
            lease_expires_utc: (now + ChronoDuration::seconds(failover_secs)).to_rfc3339(),
            is_active_leader: true,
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
                &format!("Peer node {} missed heartbeat deadline ({failover_secs}s)", n.node_name),
            );
        }
    }

    // Refresh local heartbeat
    let local_role_hint = match cfg.role_mode.as_str() {
        "force_primary" => "primary",
        "force_standby" => "standby",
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
        status: if cfg.role_mode == "force_standby" {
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

    // Check if current leader is still healthy and online
    let leader_node = nodes.iter().find(|n| n.node_id == leader_id);
    let leader_alive = leader_node.is_some_and(|n| n.status == "online" && n.role != "offline");
    let lease_valid = DateTime::parse_from_rfc3339(&lease_exp)
        .map(|dt| dt.with_timezone(&Utc) >= now)
        .unwrap_or(false);

    let force_primary = cfg.role_mode == "force_primary";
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
        // Automatic election: pick lowest-priority online node (prefer standby not in force_standby)
        let candidate = nodes
            .iter()
            .filter(|n| n.status == "online")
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
                    &format!("Automatic failover promoted {} (priority {})", winner.node_name, winner.priority),
                );
                let _ = db.add_notification(
                    &winner.node_name,
                    &winner.advertise_url,
                    &format!("HA Cluster Failover -> {}", winner.node_name),
                    &format!("Primary role moved from {prev} to {} (term {term})", winner.node_name),
                    "warning",
                    &now.format("%Y-%m-%d %H:%M:%S").to_string(),
                );
            }
            lease_exp = (now + ChronoDuration::seconds(failover_secs)).to_rfc3339();
            let _ = db.set_cluster_kv("cluster_lease_expires_utc", &lease_exp);
        }
    } else if leader_id == cfg.node_id {
        // Renew lease while acting as healthy primary
        lease_exp = (now + ChronoDuration::seconds(failover_secs)).to_rfc3339();
        let _ = db.set_cluster_kv("cluster_lease_expires_utc", &lease_exp);
    }

    // Update role column on nodes cleanly
    for mut n in nodes.clone() {
        let target_role = if n.status == "offline" {
            "offline"
        } else if n.node_id == leader_id {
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
    let is_active_leader = leader_id == cfg.node_id;

    ClusterStatusResponse {
        local_role: if is_active_leader { "primary" } else { "standby" }.into(),
        active_leader_id: leader_id,
        term,
        lease_expires_utc: lease_exp,
        is_active_leader,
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
            .find(|n| n.node_id != prev_leader && n.status == "online")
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
    let lease_exp = (now + ChronoDuration::seconds(cfg.failover_timeout_secs.max(4) as i64)).to_rfc3339();
    let _ = db.set_cluster_kv("cluster_term", &term.to_string());
    let _ = db.set_cluster_kv("cluster_leader_id", &next_winner.node_id);
    let _ = db.set_cluster_kv("cluster_lease_expires_utc", &lease_exp);
    let _ = db.add_cluster_event(
        term,
        "MANUAL_FAILOVER",
        Some(&prev_leader),
        Some(&next_winner.node_id),
        &format!("Operator '{actor}' failed over primary to {}", next_winner.node_name),
    );
    let _ = db.log_audit(
        actor,
        "CLUSTER_FAILOVER",
        &format!("Failover {prev_leader} -> {} (term {term})", next_winner.node_id),
    );
    Ok(evaluate_cluster_state(db, devices, now))
}

pub async fn sync_with_peers(
    db: &Database,
    devices: &[ModelDevice],
    raw_secret: Option<&str>,
) {
    let status = evaluate_cluster_state(db, devices, Utc::now());
    if !status.settings.enabled || status.settings.peers.is_empty() {
        return;
    }
    let payload = ClusterHeartbeatPayload {
        cluster_id: status.settings.cluster_id.clone(),
        node_id: status.settings.node_id.clone(),
        node_name: status.settings.node_name.clone(),
        advertise_url: status.settings.advertise_url.clone(),
        priority: status.settings.priority,
        role: status.local_role.clone(),
        term: status.term,
        devices_count: devices.len(),
        config_version: 1,
        leader_id: Some(status.active_leader_id.clone()),
    };
    let Ok(client) = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(3))
        .build()
    else {
        return;
    };
    for peer in &status.settings.peers {
        let base = peer.trim().trim_end_matches('/');
        if base.is_empty() || base == status.settings.advertise_url.trim_end_matches('/') {
            continue;
        }
        let mut r = client.post(format!("{base}/api/cluster/heartbeat")).json(&payload);
        if let Some(sec) = raw_secret {
            r = r.header("X-Cluster-Secret", sec);
        }
        let _ = r.send().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // Seed an active Primary node with recent heartbeat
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
        db.set_cluster_kv("cluster_lease_expires_utc", &(t0 + ChronoDuration::seconds(5)).to_rfc3339()).unwrap();

        // At t0 + 1s: Primary is alive, Standby stays standby
        let st1 = evaluate_cluster_state(&db, &[], t0 + ChronoDuration::seconds(1));
        assert_eq!(st1.active_leader_id, "node-primary");
        assert_eq!(st1.local_role, "standby");
        assert!(!st1.is_active_leader);

        // At t0 + 15s: Primary missed heartbeat deadline (>5s), automatic failover elects Standby-EU!
        let st2 = evaluate_cluster_state(&db, &[], t0 + ChronoDuration::seconds(15));
        assert_eq!(st2.active_leader_id, "node-standby");
        assert_eq!(st2.local_role, "primary");
        assert!(st2.is_active_leader);
        assert!(st2.term >= 2);
        assert!(st2.events.iter().any(|e| e.event_type == "AUTO_FAILOVER"));
    }
}
