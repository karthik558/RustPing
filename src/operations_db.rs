use std::collections::HashSet;

use chrono::Utc;
use rusqlite::{params, OptionalExtension, Result, Transaction};

use super::Database;
use crate::models::{Device, ProbeDeviceResult, SensorAttachment, SensorType};
use crate::operations::{
    ChannelDelivery, DeliveryHistory, IncidentCheck, IncidentTracking, MonitoringIncident,
};

pub(super) fn init_schema(conn: &rusqlite::Connection) -> Result<()> {
    conn.execute_batch("
        CREATE TABLE IF NOT EXISTS monitor_incident_tracking (
            device_id TEXT PRIMARY KEY,
            state_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS monitoring_incidents (
            id TEXT PRIMARY KEY,
            device_id TEXT NOT NULL,
            severity TEXT NOT NULL,
            opened_at_utc TEXT NOT NULL,
            resolved_at_utc TEXT,
            last_success_utc TEXT,
            checks_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS monitoring_incidents_device ON monitoring_incidents(device_id, resolved_at_utc);
        CREATE TABLE IF NOT EXISTS monitor_server_starts (
            instance_id TEXT PRIMARY KEY,
            started_at_utc TEXT NOT NULL,
            outcome TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS notification_delivery_attempts (
            outbox_id TEXT NOT NULL REFERENCES notification_outbox(id) ON DELETE CASCADE,
            channel TEXT NOT NULL,
            attempt INTEGER NOT NULL,
            status TEXT NOT NULL,
            detail TEXT NOT NULL,
            attempted_at_utc TEXT NOT NULL,
            PRIMARY KEY(outbox_id, channel, attempt)
        );
        CREATE INDEX IF NOT EXISTS notification_outbox_device ON notification_outbox(device_id, created_at_utc);
    ")
}

#[derive(Default)]
pub(super) struct IncidentObservation {
    pub active: bool,
    pub healthy_confirmed: bool,
    pub closed_id: Option<String>,
    pub id: Option<String>,
    pub severity: String,
}

fn json_error(error: serde_json::Error) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(error))
}

pub(super) fn observe_incident(
    tx: &Transaction<'_>,
    res: &ProbeDeviceResult,
    at: &str,
) -> Result<IncidentObservation> {
    let config: Option<(String, String, String)> = tx.query_row(
        "SELECT sensors, COALESCE(prtg_sensors,'[]'), COALESCE(sensor_instances,'[]') FROM devices WHERE id=?1",
        [&res.device_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    ).optional()?;
    let Some((core, catalog, instances)) = config else {
        return Ok(IncidentObservation::default());
    };
    let sensors: Vec<SensorType> = serde_json::from_str(&core).unwrap_or_default();
    let prtg: Vec<String> = serde_json::from_str(&catalog).unwrap_or_default();
    let instances: Vec<SensorAttachment> = serde_json::from_str(&instances).unwrap_or_default();
    let attached = Device::effective_attachments_from(&sensors, &prtg, &instances)
        .into_iter()
        .map(|attachment| attachment.id)
        .collect();

    let current: Option<String> = tx
        .query_row(
            "SELECT state_json FROM monitor_incident_tracking WHERE device_id=?1",
            [&res.device_id],
            |r| r.get(0),
        )
        .optional()?;
    let mut state: IncidentTracking = current
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    state.observe(res, &attached, at);
    let affected = state.affected();
    let active = !affected.is_empty();
    let severity = if affected.iter().any(|check| {
        check.confirmed_status == "Down"
            || (check.confirmed_status.is_empty() && check.status == "Down")
    }) {
        "critical"
    } else {
        "warning"
    }
    .to_string();
    let mut closed_id = None;
    if active {
        let opened_at = affected
            .iter()
            .filter_map(|check| check.failed_since_utc.as_deref())
            .min()
            .unwrap_or(at);
        let id = state
            .active_id
            .get_or_insert_with(|| uuid::Uuid::new_v4().to_string());
        tx.execute(
            "INSERT INTO monitoring_incidents (id, device_id, severity, opened_at_utc, last_success_utc, checks_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET severity=excluded.severity, last_success_utc=excluded.last_success_utc, checks_json=excluded.checks_json",
            params![id.as_str(), res.device_id, severity, opened_at, state.last_success_utc, serde_json::to_string(&affected).map_err(json_error)?],
        )?;
    } else if matches!(res.health_status.as_str(), "Up" | "Warning" | "Down") {
        if let Some(id) = state.active_id.take() {
            tx.execute(
                "UPDATE monitoring_incidents SET resolved_at_utc=?1 WHERE id=?2",
                params![at, id],
            )?;
            closed_id = Some(id);
        }
    }
    tx.execute(
        "INSERT INTO monitor_incident_tracking(device_id,state_json) VALUES (?1,?2)
         ON CONFLICT(device_id) DO UPDATE SET state_json=excluded.state_json",
        params![
            res.device_id,
            serde_json::to_string(&state).map_err(json_error)?
        ],
    )?;
    Ok(IncidentObservation {
        active,
        healthy_confirmed: state.healthy_confirmed(),
        closed_id,
        id: state.active_id,
        severity,
    })
}

impl Database {
    pub fn record_monitor_start(
        &self,
        instance: &str,
        started_at: &str,
        outcome: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO monitor_server_starts(instance_id,started_at_utc,outcome) VALUES (?1,?2,?3)",
            params![instance, started_at, outcome],
        )?;
        Ok(())
    }

    pub fn recent_monitor_starts(&self) -> Result<Vec<serde_json::Value>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT started_at_utc, outcome FROM monitor_server_starts
             ORDER BY julianday(started_at_utc) DESC,rowid DESC LIMIT 5",
        )?;
        let starts = stmt.query_map([], |r| {
            Ok(serde_json::json!({
                "started_at_utc":r.get::<_, String>(0)?, "outcome":r.get::<_, String>(1)?
            }))
        })?;
        starts.collect()
    }

    pub fn monitoring_incidents(
        &self,
        allowed: &HashSet<String>,
    ) -> Result<Vec<MonitoringIncident>> {
        let conn = self.conn.lock().unwrap();
        let ids = serde_json::to_string(allowed).map_err(json_error)?;
        let mut stmt = conn.prepare(
            "SELECT i.id,i.device_id,d.name,d.ip,i.severity,i.opened_at_utc,i.resolved_at_utc,i.last_success_utc,i.checks_json,
                 COALESCE((SELECT status FROM notification_outbox WHERE id = 'incident:' || i.id || ':opened'), 'not queued')
             FROM monitoring_incidents i JOIN devices d ON d.id=i.device_id
             WHERE i.device_id IN (SELECT value FROM json_each(?1))
               AND (i.resolved_at_utc IS NULL OR i.id IN (
                 SELECT id FROM monitoring_incidents WHERE resolved_at_utc IS NOT NULL
                   AND device_id IN (SELECT value FROM json_each(?1))
                 ORDER BY julianday(resolved_at_utc) DESC LIMIT 100
               ))
             ORDER BY i.resolved_at_utc IS NOT NULL, julianday(i.opened_at_utc) DESC"
        )?;
        let rows = stmt.query_map([ids], |r| {
            let raw: String = r.get(8)?;
            Ok(MonitoringIncident {
                id: r.get(0)?,
                device_id: r.get(1)?,
                device_name: r.get(2)?,
                device_ip: r.get(3)?,
                severity: r.get(4)?,
                opened_at_utc: r.get(5)?,
                resolved_at_utc: r.get(6)?,
                last_success_utc: r.get(7)?,
                affected_checks: serde_json::from_str::<Vec<IncidentCheck>>(&raw)
                    .unwrap_or_default(),
                notification_status: r.get(9)?,
            })
        })?;
        rows.collect()
    }

    pub fn delivery_history(
        &self,
        allowed: Option<&HashSet<String>>,
        limit: usize,
    ) -> Result<Vec<DeliveryHistory>> {
        let conn = self.conn.lock().unwrap();
        let ids = allowed
            .map(serde_json::to_string)
            .transpose()
            .map_err(json_error)?;
        let mut stmt = conn.prepare(
            "SELECT id,device_id,title,status,attempts,created_at_utc,sent_at_utc FROM notification_outbox
             WHERE (?1 IS NULL OR device_id IN (SELECT value FROM json_each(?1)))
             ORDER BY julianday(created_at_utc) DESC,rowid DESC LIMIT ?2"
        )?;
        let rows = stmt.query_map(params![ids, limit as i64], |r| {
            Ok(DeliveryHistory {
                id: r.get(0)?,
                device_id: r.get(1)?,
                title: r.get(2)?,
                status: r.get(3)?,
                attempts: r.get(4)?,
                created_at_utc: r.get(5)?,
                sent_at_utc: r.get(6)?,
                channels: Vec::new(),
            })
        })?;
        let mut history = rows.collect::<Result<Vec<_>>>()?;
        let mut channels = conn.prepare(
            "SELECT a.channel,a.status,a.detail,a.attempted_at_utc FROM notification_delivery_attempts a
             WHERE a.outbox_id=?1 ORDER BY a.attempted_at_utc DESC,a.channel LIMIT 50"
        )?;
        for item in &mut history {
            let rows = channels.query_map([&item.id], |r| {
                Ok(ChannelDelivery {
                    channel: r.get(0)?,
                    status: r.get(1)?,
                    detail: r.get(2)?,
                    attempted_at_utc: r.get(3)?,
                })
            })?;
            item.channels = rows.collect::<Result<Vec<_>>>()?;
        }
        Ok(history)
    }

    pub fn retry_delivery(&self, id: &str, allowed: Option<&HashSet<String>>) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let ids = allowed
            .map(serde_json::to_string)
            .transpose()
            .map_err(json_error)?;
        Ok(conn.execute(
            "UPDATE notification_outbox SET status='pending', attempts=0
             WHERE id=?1 AND status='failed' AND (?2 IS NULL OR device_id IN (SELECT value FROM json_each(?2)))",
            params![id, ids],
        )? > 0)
    }

    pub fn sent_delivery_channels(&self, outbox_id: &str) -> Result<HashSet<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT DISTINCT channel FROM notification_delivery_attempts WHERE outbox_id=?1 AND status='sent'")?;
        let rows = stmt.query_map([outbox_id], |r| r.get(0))?;
        rows.collect()
    }

    pub fn record_delivery_attempt(
        &self,
        id: &str,
        channel: &str,
        status: &str,
        detail: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO notification_delivery_attempts (outbox_id,channel,attempt,status,detail,attempted_at_utc)
             SELECT ?1,?2,COALESCE(MAX(attempt),0)+1,?3,?4,?5 FROM notification_delivery_attempts WHERE outbox_id=?1 AND channel=?2",
            params![id, channel, status, detail, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn delivery_backlog(&self) -> Result<(usize, usize)> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT count(*) FILTER (WHERE status='pending' OR (status='failed' AND attempts < 5)),
                    count(*) FILTER (WHERE status='failed' AND attempts >= 5) FROM notification_outbox",
            [], |r| Ok((r.get(0)?, r.get(1)?))
        )
    }
}
