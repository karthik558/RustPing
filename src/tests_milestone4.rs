use crate::models::{Device, SensorType};
use crate::*;
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use rocket::http::Status;
use rocket::local::asynchronous::Client;
use serde_json::json;
use std::sync::Arc;
use tokio::sync::Mutex;

fn build_v9_template_pkt(source_id: u32, tpl_id: u16, fields: &[(u16, u16)]) -> Vec<u8> {
    let fset_len = 8 + fields.len() * 4;
    let mut pkt = vec![0u8; 20 + fset_len];
    pkt[0..2].copy_from_slice(&9u16.to_be_bytes());
    pkt[2..4].copy_from_slice(&1u16.to_be_bytes());
    pkt[16..20].copy_from_slice(&source_id.to_be_bytes());
    pkt[20..22].copy_from_slice(&0u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&(fset_len as u16).to_be_bytes());
    pkt[24..26].copy_from_slice(&tpl_id.to_be_bytes());
    pkt[26..28].copy_from_slice(&(fields.len() as u16).to_be_bytes());
    for (i, (ft, fl)) in fields.iter().enumerate() {
        let off = 28 + i * 4;
        pkt[off..off + 2].copy_from_slice(&ft.to_be_bytes());
        pkt[off + 2..off + 4].copy_from_slice(&fl.to_be_bytes());
    }
    pkt
}

fn build_v9_options_template_pkt(source_id: u32, tpl_id: u16, sampling_rate: u32) -> (Vec<u8>, Vec<u8>) {
    let mut opt_tpl = vec![0u8; 20 + 18];
    opt_tpl[0..2].copy_from_slice(&9u16.to_be_bytes());
    opt_tpl[2..4].copy_from_slice(&1u16.to_be_bytes());
    opt_tpl[16..20].copy_from_slice(&source_id.to_be_bytes());
    opt_tpl[20..22].copy_from_slice(&1u16.to_be_bytes()); // Options Template FlowSet ID = 1
    opt_tpl[22..24].copy_from_slice(&18u16.to_be_bytes());
    opt_tpl[24..26].copy_from_slice(&tpl_id.to_be_bytes());
    opt_tpl[26..28].copy_from_slice(&4u16.to_be_bytes());
    opt_tpl[28..30].copy_from_slice(&4u16.to_be_bytes());
    opt_tpl[30..32].copy_from_slice(&1u16.to_be_bytes());
    opt_tpl[32..34].copy_from_slice(&4u16.to_be_bytes());
    opt_tpl[34..36].copy_from_slice(&34u16.to_be_bytes()); // SAMPLING_INTERVAL
    opt_tpl[36..38].copy_from_slice(&4u16.to_be_bytes());

    let mut opt_data = vec![0u8; 20 + 12];
    opt_data[0..2].copy_from_slice(&9u16.to_be_bytes());
    opt_data[2..4].copy_from_slice(&1u16.to_be_bytes());
    opt_data[16..20].copy_from_slice(&source_id.to_be_bytes());
    opt_data[20..22].copy_from_slice(&tpl_id.to_be_bytes());
    opt_data[22..24].copy_from_slice(&12u16.to_be_bytes());
    opt_data[24..28].copy_from_slice(&source_id.to_be_bytes());
    opt_data[28..32].copy_from_slice(&sampling_rate.to_be_bytes());

    (opt_tpl, opt_data)
}

fn build_v5_pkt(src: [u8; 4], dst: [u8; 4], pkts: u32, bytes: u32, dport: u16, proto: u8) -> Vec<u8> {
    let mut pkt = vec![0u8; 24 + 48];
    pkt[0..2].copy_from_slice(&5u16.to_be_bytes());
    pkt[2..4].copy_from_slice(&1u16.to_be_bytes());
    let r = &mut pkt[24..72];
    r[0..4].copy_from_slice(&src);
    r[4..8].copy_from_slice(&dst);
    r[16..20].copy_from_slice(&pkts.to_be_bytes());
    r[20..24].copy_from_slice(&bytes.to_be_bytes());
    r[34..36].copy_from_slice(&dport.to_be_bytes());
    r[38] = proto;
    pkt
}

#[rocket::async_test]
async fn m4_exporters_isolate_templates_sampling_and_survive_restart() {
    let db_path = std::env::temp_dir().join(format!("rustping_m4_{}.db", uuid::Uuid::new_v4()));
    let db_str = db_path.to_string_lossy().to_string();
    {
        let db = Database::new(&db_str).unwrap();
        let stores = sensor_lab::SensorRuntimeStores::with_db(db);
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 14, 0, 0).unwrap();

        // Exporter A uses template ID 256: (src=8,4), (dst=12,4), (bytes=1,4), (pkts=2,4) + sampling 50
        let tpl_a = build_v9_template_pkt(1, 256, &[(8, 4), (12, 4), (1, 4), (2, 4)]);
        let (opt_tpl_a, opt_data_a) = build_v9_options_template_pkt(1, 260, 50);
        stores.ingest_udp_datagram_at("netflow", "10.10.1.1", &tpl_a, now).await;
        // Refresh same template ID once -> template_refreshes == 1
        stores.ingest_udp_datagram_at("netflow", "10.10.1.1", &tpl_a, now).await;
        stores.ingest_udp_datagram_at("netflow", "10.10.1.1", &opt_tpl_a, now).await;
        stores.ingest_udp_datagram_at("netflow", "10.10.1.1", &opt_data_a, now).await;

        let mut data_a = vec![0u8; 20 + 20];
        data_a[0..2].copy_from_slice(&9u16.to_be_bytes());
        data_a[2..4].copy_from_slice(&1u16.to_be_bytes());
        data_a[16..20].copy_from_slice(&1u32.to_be_bytes());
        data_a[20..22].copy_from_slice(&256u16.to_be_bytes());
        data_a[22..24].copy_from_slice(&20u16.to_be_bytes());
        data_a[24..28].copy_from_slice(&[192, 168, 1, 10]); // src
        data_a[28..32].copy_from_slice(&[192, 168, 1, 20]); // dst
        data_a[32..36].copy_from_slice(&2000u32.to_be_bytes()); // bytes
        data_a[36..40].copy_from_slice(&10u32.to_be_bytes()); // pkts
        stores.ingest_udp_datagram_at("netflow", "10.10.1.1", &data_a, now).await;

        // Exporter B ALSO uses template ID 256 with reversed/different layout: (dst=12,4), (src=8,4), (pkts=2,4), (bytes=1,4)
        let tpl_b = build_v9_template_pkt(1, 256, &[(12, 4), (8, 4), (2, 4), (1, 4)]);
        stores.ingest_udp_datagram_at("netflow", "10.10.2.2", &tpl_b, now).await;
        let mut data_b = vec![0u8; 20 + 20];
        data_b[0..2].copy_from_slice(&9u16.to_be_bytes());
        data_b[2..4].copy_from_slice(&1u16.to_be_bytes());
        data_b[16..20].copy_from_slice(&1u32.to_be_bytes());
        data_b[20..22].copy_from_slice(&256u16.to_be_bytes());
        data_b[22..24].copy_from_slice(&20u16.to_be_bytes());
        data_b[24..28].copy_from_slice(&[172, 16, 0, 2]); // dst
        data_b[28..32].copy_from_slice(&[172, 16, 0, 1]); // src
        data_b[32..36].copy_from_slice(&7u32.to_be_bytes()); // pkts
        data_b[36..40].copy_from_slice(&3500u32.to_be_bytes()); // bytes
        stores.ingest_udp_datagram_at("netflow", "10.10.2.2", &data_b, now).await;

        // Unsupported NetFlow version 99 from 10.10.3.3
        let mut unsup = vec![0u8; 24];
        unsup[0..2].copy_from_slice(&99u16.to_be_bytes());
        stores.ingest_udp_datagram_at("netflow", "10.10.3.3", &unsup, now).await;

        // Validations before restart
        let top_a = stores
            .get_toplists_filtered(None, None, Some("netflow_v9"), Some("10.10.1.1"), None)
            .await;
        assert_eq!(top_a.total_bytes, 2000);
        assert_eq!(top_a.total_adjusted_bytes, 100_000);
        assert_eq!(top_a.exporters[0].template_refreshes, 1);

        let top_b = stores
            .get_toplists_filtered(None, None, Some("netflow_v9"), Some("10.10.2.2"), None)
            .await;
        assert_eq!(top_b.total_bytes, 3500);
        assert_eq!(top_b.total_adjusted_bytes, 3500);
        assert_eq!(top_b.top_talkers[0].key, "172.16.0.1");
        assert_eq!(top_b.top_destinations[0].key, "172.16.0.2");
    }

    // Simulate process restart: load fresh DB & fresh SensorRuntimeStores::with_db
    {
        let db2 = Database::new(&db_str).unwrap();
        let stores2 = sensor_lab::SensorRuntimeStores::with_db(db2);
        let after_restart = Utc.with_ymd_and_hms(2026, 12, 9, 14, 0, 0).unwrap() + ChronoDuration::seconds(60);
        // Send ONLY Data FlowSet 256 from Exporter A (NO template packet!) -> must decode via persisted template + sampling 50
        let mut data_a2 = vec![0u8; 20 + 20];
        data_a2[0..2].copy_from_slice(&9u16.to_be_bytes());
        data_a2[2..4].copy_from_slice(&1u16.to_be_bytes());
        data_a2[16..20].copy_from_slice(&1u32.to_be_bytes());
        data_a2[20..22].copy_from_slice(&256u16.to_be_bytes());
        data_a2[22..24].copy_from_slice(&20u16.to_be_bytes());
        data_a2[24..28].copy_from_slice(&[192, 168, 1, 10]);
        data_a2[28..32].copy_from_slice(&[192, 168, 1, 20]);
        data_a2[32..36].copy_from_slice(&1000u32.to_be_bytes());
        data_a2[36..40].copy_from_slice(&5u32.to_be_bytes());
        stores2
            .ingest_udp_datagram_at("netflow", "10.10.1.1", &data_a2, after_restart)
            .await;

        let top_after = stores2
            .get_toplists_filtered(None, None, Some("netflow_v9"), Some("10.10.1.1"), None)
            .await;
        assert_eq!(top_after.total_bytes, 3000, "persisted 2000 + post-restart 1000");
        assert_eq!(
            top_after.total_adjusted_bytes, 150_000,
            "persisted sampling_rate=50 must survive restart"
        );
        let top_unsup = stores2
            .get_toplists_filtered(None, None, None, Some("10.10.3.3"), None)
            .await;
        assert_eq!(top_unsup.exporters.len(), 1);
        assert_eq!(top_unsup.exporters[0].unsupported_datagrams, 1);
    }

    let _ = std::fs::remove_file(&db_path);
}

#[rocket::async_test]
async fn m4_time_and_proto_filtered_toplists_and_syslog_trap_rule_linking() {
    let db = Database::new(":memory:").unwrap();
    let dev = Device {
        id: Some("edge-rtr-1".into()),
        name: "Edge-Router-1".into(),
        ip: "10.20.0.1".into(),
        category: "Routing".into(),
        sensors: vec![SensorType::Ping],
        probe_policy: Some("allow_central_fallback".into()),
        ..Device::default()
    };
    db.save_device(&dev).unwrap();
    let devices: SharedDevices = Arc::new(Mutex::new(vec![dev]));
    let stores = sensor_lab::SensorRuntimeStores::with_db(db.clone());
    let rocket = build_rocket(devices, db.clone(), EmailService::new(), stores);
    let client = Client::tracked(rocket).await.unwrap();

    let login = client
        .post("/api/login")
        .json(&json!({ "username": "admin", "password_hash": db::TEST_LOGIN }))
        .dispatch()
        .await;
    assert_eq!(login.status(), Status::Ok);

    // Create Syslog & SNMP Trap Alert Rules via API
    let sys_rule = client
        .post("/api/alert-rules")
        .json(&json!({
            "name": "Syslog Error Link Flap",
            "enabled": true,
            "device_id": "edge-rtr-1",
            "metric": "syslog_severity",
            "operator": "lte",
            "threshold_value": 3,
            "threshold_text": "link flap",
            "severity": "critical",
            "notify_email": true,
            "notify_webhook": false,
            "create_ticket": true
        }))
        .dispatch()
        .await;
    assert_eq!(sys_rule.status(), Status::Ok);

    let trap_rule = client
        .post("/api/alert-rules")
        .json(&json!({
            "name": "SNMP LinkDown Trap Rule",
            "enabled": true,
            "metric": "snmp_trap_oid",
            "operator": "contains",
            "threshold_value": 0,
            "threshold_text": "1.3.6.1.6.3.1.1.5.3",
            "severity": "critical",
            "notify_email": false,
            "notify_webhook": true,
            "create_ticket": true
        }))
        .dispatch()
        .await;
    assert_eq!(trap_rule.status(), Status::Ok);

    // Ingest NetFlow v5 at two timestamps + Syslog + SNMP Trap via HTTP endpoint
    let pkt1 = build_v5_pkt([10, 1, 0, 1], [10, 2, 0, 1], 4, 4000, 443, 6);
    let pkt1_hex: String = pkt1.iter().map(|b| format!("{b:02x}")).collect();
    let r1 = client
        .post("/api/flows/ingest")
        .json(&json!({
            "kind": "netflow",
            "exporter_ip": "10.20.0.1",
            "payload_hex": pkt1_hex,
            "observed_at_utc": "2026-12-09T10:00:00Z"
        }))
        .dispatch()
        .await;
    assert_eq!(r1.status(), Status::Ok);

    let pkt2 = build_v5_pkt([10, 1, 0, 2], [10, 2, 0, 2], 9, 9000, 53, 17);
    let pkt2_hex: String = pkt2.iter().map(|b| format!("{b:02x}")).collect();
    let r2 = client
        .post("/api/flows/ingest")
        .json(&json!({
            "kind": "netflow",
            "exporter_ip": "10.20.0.1",
            "payload_hex": pkt2_hex,
            "observed_at_utc": "2026-12-09T12:00:00Z"
        }))
        .dispatch()
        .await;
    assert_eq!(r2.status(), Status::Ok);

    // Syslog severity 3 (<131> -> facility 16, sev 3 = err) + severity 6 info (<134>)
    client
        .post("/api/flows/ingest")
        .json(&json!({
            "kind": "syslog",
            "exporter_ip": "10.20.0.1",
            "payload_text": "<131>1 2026-12-09T12:05:00Z Edge-Router-1 ifmgr - - - Interface Gi0/1 link flap down",
            "observed_at_utc": "2026-12-09T12:05:00Z"
        }))
        .dispatch()
        .await;
    client
        .post("/api/flows/ingest")
        .json(&json!({
            "kind": "syslog",
            "exporter_ip": "10.20.0.1",
            "payload_text": "<134>1 2026-12-09T12:06:00Z Edge-Router-1 cron - - - Routine job finished",
            "observed_at_utc": "2026-12-09T12:06:00Z"
        }))
        .dispatch()
        .await;

    // SNMP Trap containing OID 1.3.6.1.6.3.1.1.5.3 (ifLinkDown)
    let trap_hex = "300d06092b0601060301010503"; // SEQUENCE { OID 1.3.6.1.6.3.1.1.5.3 }
    client
        .post("/api/flows/ingest")
        .json(&json!({
            "kind": "trap",
            "exporter_ip": "10.20.0.1",
            "payload_hex": trap_hex,
            "observed_at_utc": "2026-12-09T12:10:00Z"
        }))
        .dispatch()
        .await;

    // Verify unfiltered totals (13000 bytes, 13 packets; syslog/trap excluded)
    let all_top: serde_json::Value = client.get("/api/flows/toplists").dispatch().await.into_json().await.unwrap();
    assert_eq!(all_top["total_bytes"], json!(13000));
    assert_eq!(all_top["total_packets"], json!(13));

    // Verify time-window filtering matches exact window total
    let win_top: serde_json::Value = client
        .get("/api/flows/toplists?start_utc=2026-12-09T11:30:00Z&end_utc=2026-12-09T12:30:00Z")
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(win_top["total_bytes"], json!(9000));
    assert_eq!(win_top["top_talkers"][0]["key"], json!("10.1.0.2"));

    // Verify protocol filtering matches exact subset
    let tcp_top: serde_json::Value = client
        .get("/api/flows/toplists?proto=TCP:443")
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(tcp_top["total_bytes"], json!(4000));
    assert_eq!(tcp_top["top_protocols"][0]["key"], json!("TCP:443"));

    // Verify Syslog filtering & rule/ticket/outbox linkage
    let sys_evts: Vec<models::StoredNetworkEvent> = client
        .get("/api/events?source_kind=syslog&severity_max=3")
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(sys_evts.len(), 1);
    assert_eq!(sys_evts[0].matched_rule_name.as_deref(), Some("Syslog Error Link Flap"));
    assert!(sys_evts[0].linked_ticket_id.is_some());
    assert!(sys_evts[0].linked_outbox_id.is_some());

    // Verify SNMP Trap OID filtering & rule linkage
    let trap_evts: Vec<models::StoredNetworkEvent> = client
        .get("/api/events?source_kind=snmp_trap&trap_oid=1.3.6.1.6.3.1.1.5.3")
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(trap_evts.len(), 1);
    assert_eq!(trap_evts[0].matched_rule_name.as_deref(), Some("SNMP LinkDown Trap Rule"));
    assert!(trap_evts[0].linked_ticket_id.is_some());
    assert!(trap_evts[0].linked_outbox_id.is_some());
}
