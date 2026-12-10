use crate::models::{Device, SensorType, ServicePathHop};
use crate::*;
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use rocket::http::Status;
use rocket::local::asynchronous::Client;
use serde_json::json;
use std::sync::Arc;
use tokio::sync::Mutex;

#[test]
fn m5_time_weighted_availability_observed_vs_unknown_and_insufficient_data() {
    let start = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
    let end = Utc.with_ymd_and_hms(2026, 12, 9, 13, 0, 0).unwrap();

    // 45m Up (samples at 0,5,10,15,20,25,30,35,40) + 5m Down (sample at 45) + 10m Unknown (silence after 12:50)
    let mut samples = Vec::new();
    for m in (0..=40).step_by(5) {
        samples.push((start + ChronoDuration::minutes(m), true));
    }
    samples.push((start + ChronoDuration::minutes(45), false));

    let rep = sla::compute_device_sla_window(
        "dev-1",
        "WAN-Router",
        "10.0.0.1",
        None,
        &samples,
        &[],
        start,
        end,
        300,
    );
    assert_eq!(rep.up_secs, 2700);
    assert_eq!(rep.down_secs, 300);
    assert_eq!(rep.unknown_secs, 600);
    assert_eq!(rep.observed_secs, 3000);
    assert_eq!(rep.time_weighted_availability_pct, Some(90.0));
    assert_eq!(rep.strict_availability_pct, Some(75.0));
    assert_eq!(rep.coverage_pct, 83.33);
    assert!(!rep.insufficient_data);

    // Zero samples -> insufficient_data, no fabricated 100%
    let empty_rep = sla::compute_device_sla_window(
        "dev-2",
        "Silent-Switch",
        "10.0.0.2",
        None,
        &[],
        &[],
        start,
        end,
        300,
    );
    assert!(empty_rep.insufficient_data);
    assert_eq!(empty_rep.time_weighted_availability_pct, None);
    assert_eq!(empty_rep.coverage_pct, 0.0);
    assert_eq!(empty_rep.unknown_secs, 3600);
}

#[tokio::test]
async fn m5_scoped_recurring_maintenance_suppression_isolation() {
    let db = Database::new(":memory:").unwrap();
    let dev_a = Device {
        id: Some("m5-dev-a".into()),
        name: "Core-WAN-A".into(),
        ip: "10.50.0.1".into(),
        category: "WAN".into(),
        sensors: vec![SensorType::Ping],
        probe_policy: Some("allow_central_fallback".into()),
        ..Device::default()
    };
    let dev_b = Device {
        id: Some("m5-dev-b".into()),
        name: "Branch-LAN-B".into(),
        ip: "10.50.0.2".into(),
        category: "LAN".into(),
        sensors: vec![SensorType::Ping],
        probe_policy: Some("allow_central_fallback".into()),
        ..Device::default()
    };
    db.save_device(&dev_a).unwrap();
    db.save_device(&dev_b).unwrap();

    // Daily recurring maintenance anchored at 2026-12-09 09:00..10:00 UTC scoped ONLY to m5-dev-a
    db.add_scoped_maintenance_window(
        "Daily WAN-A Patch",
        "2026-12-09T09:00:00Z",
        "2026-12-09T10:00:00Z",
        "device",
        Some("m5-dev-a"),
        Some("daily"),
        "UTC",
    )
    .unwrap();

    // Check recurrence 2 days later (2026-12-11T09:30:00Z)
    let recur_iso = "2026-12-11T09:30:00Z";
    assert!(db.alerts_suppressed_for_device(Some(&dev_a), recur_iso).unwrap());
    assert!(!db.alerts_suppressed_for_device(Some(&dev_b), recur_iso).unwrap());
    assert!(!db.alerts_suppressed_for_device(Some(&dev_a), "2026-12-11T10:30:00Z").unwrap());

    // Push Down observations via pipeline at recurring window time: A suppressed, B opens ticket!
    let devices_arc: SharedDevices = Arc::new(Mutex::new(vec![dev_a.clone(), dev_b.clone()]));
    let email = EmailService::new();
    let res = apply_probe_results_pipeline_detailed(
        vec![
            models::ProbeDeviceResult {
                result_id: Some("m5-a-down".into()),
                device_id: "m5-dev-a".into(),
                device_name: "Core-WAN-A".into(),
                device_ip: "10.50.0.1".into(),
                health_status: "Down".into(),
                checked_at_utc: recur_iso.into(),
                ..Default::default()
            },
            models::ProbeDeviceResult {
                result_id: Some("m5-b-down".into()),
                device_id: "m5-dev-b".into(),
                device_name: "Branch-LAN-B".into(),
                device_ip: "10.50.0.2".into(),
                health_status: "Down".into(),
                checked_at_utc: recur_iso.into(),
                ..Default::default()
            },
        ],
        "local",
        &db,
        &devices_arc,
        &email,
        5,
        None,
        None,
    )
    .await;
    assert_eq!(res.accepted_ids.len(), 2);

    let confirmations = [&dev_a, &dev_b].into_iter().map(|device| models::ProbeDeviceResult {
        result_id: Some(format!("{}-down-confirmed", device.name)), device_id: device.id.clone().unwrap(),
        device_name: device.name.clone(), device_ip: device.ip.clone(),
        health_status: "Down".into(), checked_at_utc: "2026-12-11T09:30:05Z".into(),
        ..Default::default()
    }).collect();
    apply_probe_results_pipeline_detailed(confirmations, "local", &db, &devices_arc, &email, 5, None, None).await;
    let tickets = db.get_tickets().unwrap();
    assert!(tickets.iter().any(|t| t.device_id.as_deref() == Some("m5-dev-b")));
    assert!(
        !tickets.iter().any(|t| t.device_id.as_deref() == Some("m5-dev-a")),
        "Device A inside daily recurring device-scoped maintenance window must not open incident ticket"
    );

    // Also verify SLA summary tracks maintenance seconds separately on Device A
    let w_start = Utc.with_ymd_and_hms(2026, 12, 11, 9, 0, 0).unwrap();
    let w_end = Utc.with_ymd_and_hms(2026, 12, 11, 10, 0, 0).unwrap();
    let sla_a = db.compute_sla_summary(w_start, w_end, Some("m5-dev-a"), None, 300).unwrap();
    assert_eq!(sla_a.total_maintenance_secs, 3600);
}

#[rocket::async_test]
async fn m5_incident_ack_escalation_timeline_and_netpath_comparison() {
    let db = Database::new(":memory:").unwrap();
    let devices: SharedDevices = Arc::new(Mutex::new(Vec::new()));
    let stores = sensor_lab::SensorRuntimeStores::with_db(db.clone());
    let rocket = build_rocket(devices, db.clone(), EmailService::new(), stores);
    let client = Client::tracked(rocket).await.unwrap();

    assert_eq!(
        client
            .post("/api/login")
            .json(&json!({ "username": "admin", "password_hash": db::TEST_LOGIN }))
            .dispatch()
            .await
            .status(),
        Status::Ok
    );

    // Create two tickets on two different hosts
    let t1: models::IncidentTicket = client
        .post("/api/tickets")
        .json(&json!({
            "device_name": "DB-Primary",
            "device_ip": "10.60.0.10",
            "title": "PostgreSQL Slow Queries",
            "description": "P95 > 400ms",
            "severity": "warning"
        }))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    let t2: models::IncidentTicket = client
        .post("/api/tickets")
        .json(&json!({
            "device_name": "Core-BGP",
            "device_ip": "10.60.0.20",
            "title": "BGP Peer Flap",
            "description": "AS 64512 reset",
            "severity": "critical"
        }))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();

    // Acknowledge Ticket 1 -> timeline records 'acknowledged' and blocks auto-escalation
    let acked: models::IncidentTicket = client
        .post(format!("/api/tickets/{}/acknowledge", t1.id))
        .json(&json!({ "note": "Investigating query plan" }))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(acked.status, "acknowledged");
    assert!(acked.acknowledged_by.is_some());

    // Run auto-escalation 30 minutes later -> ONLY unacknowledged Ticket 2 escalates!
    let future_iso = (Utc::now() + ChronoDuration::minutes(30)).to_rfc3339();
    let esc_res: serde_json::Value = client
        .post("/api/tickets/run-escalations")
        .json(&json!({
            "max_unacked_secs": 900,
            "default_target": "noc-tier2",
            "as_of_utc": future_iso
        }))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(esc_res["escalated_count"], json!(1));
    assert_eq!(esc_res["escalated_tickets"][0]["id"], json!(t2.id));
    assert_eq!(esc_res["escalated_tickets"][0]["escalation_level"], json!(1));

    // Add comment and verify chronological timeline on Ticket 2
    assert_eq!(
        client
            .post(format!("/api/tickets/{}/comment", t2.id))
            .json(&json!({ "comment": "Paged ISP backbone team" }))
            .dispatch()
            .await
            .status(),
        Status::Ok
    );
    let timeline: Vec<models::IncidentTimelineEvent> = client
        .get(format!("/api/tickets/{}/timeline", t2.id))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    let types: Vec<&str> = timeline.iter().map(|e| e.event_type.as_str()).collect();
    assert_eq!(types, vec!["opened", "escalated", "comment"]);

    // Verify traceroute parser handles * * * timeouts explicitly without fabricating latency
    let parsed_hops = sla::parse_traceroute_output(
        "traceroute to 198.51.100.10\n 1  10.0.0.1  1.20 ms\n 2  * * *\n 3  198.51.100.10  14.50 ms\n",
        "198.51.100.10",
    );
    assert_eq!(parsed_hops.len(), 3);
    assert_eq!(parsed_hops[1].status, "timeout");
    assert_eq!(parsed_hops[1].hop_ip, None);
    assert_eq!(parsed_hops[1].rtt_ms, None);
    assert_eq!(parsed_hops[2].status, "dest");

    // Record two historical paths via API and compare hop-by-hop
    let tr1: models::ServicePathTrace = client
        .post("/api/service-paths/trace")
        .json(&json!({
            "target_host": "198.51.100.10",
            "source_probe_id": "probe-east",
            "protocol": "icmp",
            "observed_at_utc": "2026-12-09T11:00:00Z",
            "hops": [
                ServicePathHop { hop_ttl: 1, hop_ip: Some("10.0.0.1".into()), hostname: None, rtt_ms: Some(1.1), status: "ok".into() },
                ServicePathHop { hop_ttl: 2, hop_ip: None, hostname: None, rtt_ms: None, status: "timeout".into() },
                ServicePathHop { hop_ttl: 3, hop_ip: Some("198.51.100.10".into()), hostname: None, rtt_ms: Some(12.4), status: "dest".into() }
            ]
        }))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert!(!tr1.path_changed_from_prev);

    let tr2: models::ServicePathTrace = client
        .post("/api/service-paths/trace")
        .json(&json!({
            "target_host": "198.51.100.10",
            "source_probe_id": "probe-east",
            "protocol": "icmp",
            "observed_at_utc": "2026-12-09T11:15:00Z",
            "hops": [
                ServicePathHop { hop_ttl: 1, hop_ip: Some("10.0.0.1".into()), hostname: None, rtt_ms: Some(1.4), status: "ok".into() },
                ServicePathHop { hop_ttl: 2, hop_ip: Some("10.0.99.2".into()), hostname: None, rtt_ms: Some(6.0), status: "ok".into() },
                ServicePathHop { hop_ttl: 3, hop_ip: Some("198.51.100.10".into()), hostname: None, rtt_ms: Some(18.4), status: "dest".into() }
            ]
        }))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert!(tr2.path_changed_from_prev);

    let cmp: models::ServicePathCompareResponse = client
        .get(format!("/api/service-paths/compare?left_id={}&right_id={}", tr1.id, tr2.id))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(cmp.hops_changed, 1);
    assert_eq!(cmp.hop_diffs[1].left_ip, None);
    assert_eq!(cmp.hop_diffs[1].right_ip.as_deref(), Some("10.0.99.2"));
    assert_eq!(cmp.hop_diffs[2].delta_rtt_ms, Some(6.0));
}
