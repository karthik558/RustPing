use crate::models::{Device, SensorType};
use crate::*;
use rocket::http::Status;
use rocket::local::asynchronous::Client;
use serde_json::json;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

#[rocket::async_test]
async fn m7_ipam_churn_switch_ports_config_redaction_diff_and_consented_intune() {
    let db = Database::new(":memory:").unwrap();
    let sw = Device {
        id: Some("sw-core-1".into()),
        name: "Core-Switch-1".into(),
        ip: "10.90.0.2".into(),
        category: "Switching".into(),
        sensors: vec![SensorType::Ping],
        ..Device::default()
    };
    let host = Device {
        id: Some("srv-app-1".into()),
        name: "App-Server-1".into(),
        ip: "10.90.0.50".into(),
        category: "Servers".into(),
        sensors: vec![SensorType::Ping],
        ..Device::default()
    };
    db.save_device(&sw).unwrap();
    db.save_device(&host).unwrap();

    let devices: SharedDevices = Arc::new(Mutex::new(vec![sw, host]));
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

    // 1. IPAM subnet + DHCP churn protection
    let sub: models::IpamSubnet = client
        .post("/api/ipam/subnets")
        .json(&json!({
            "name": "Campus-LAN",
            "cidr": "10.90.0.12/24",
            "site_name": "HQ",
            "vlan_id": 10
        }))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(sub.cidr, "10.90.0.0/24");
    assert_eq!(sub.total_usable_hosts, 254);

    // Out-of-subnet IP rejected cleanly
    assert_eq!(
        client
            .post("/api/ipam/leases")
            .json(&json!({
                "subnet_id": sub.id,
                "ip_address": "192.168.5.5",
                "mac_address": "aa:bb:cc:00:00:01"
            }))
            .dispatch()
            .await
            .status(),
        Status::BadRequest
    );

    // First DHCP lease associates device srv-app-1 cleanly
    let l1: models::IpamLease = client
        .post("/api/ipam/leases")
        .json(&json!({
            "subnet_id": sub.id,
            "ip_address": "10.90.0.50",
            "mac_address": "AA-BB-CC-00-00-50",
            "hostname": "App-Server-1",
            "device_id": "srv-app-1",
            "evidence_source": "dhcp_lease"
        }))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(l1.mac_address, "aa:bb:cc:00:00:50");
    assert_eq!(l1.device_id.as_deref(), Some("srv-app-1"));

    // Second observation on SAME IP with DIFFERENT MAC triggers DHCP churn guard and unlinks srv-app-1
    let l2: models::IpamLease = client
        .post("/api/ipam/leases")
        .json(&json!({
            "subnet_id": sub.id,
            "ip_address": "10.90.0.50",
            "mac_address": "de:ad:be:ef:00:99",
            "hostname": "rogue-laptop",
            "evidence_source": "dhcp_lease"
        }))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(l2.state, "dhcp_churn");
    assert_eq!(l2.confidence, "low");
    assert_eq!(l2.dhcp_churn_count, 1);
    assert_eq!(l2.device_id, None, "Must unlink old static entity on dynamic MAC reuse");
    assert_eq!(l2.mac_history.len(), 2);

    // Also add stable lease for switch-port correlation test
    client
        .post("/api/ipam/leases")
        .json(&json!({
            "subnet_id": sub.id,
            "ip_address": "10.90.0.51",
            "mac_address": "00:11:22:33:44:51",
            "hostname": "Workstation-51",
            "evidence_source": "manual"
        }))
        .dispatch()
        .await;

    // 2. Switch-port MAC mapping & uplink detection
    let mapped: Vec<models::SwitchPortMapping> = client
        .post("/api/switch-ports/sync")
        .json(&json!({
            "switch_device_id": "sw-core-1",
            "entries": [
                { "if_index": 1, "port_name": "Gi1/0/1", "vlan_id": 10, "mac_address": "00:11:22:33:44:51" },
                { "if_index": 24, "port_name": "Te1/0/24", "vlan_id": 10, "mac_address": "00:11:22:33:44:71" },
                { "if_index": 24, "port_name": "Te1/0/24", "vlan_id": 10, "mac_address": "00:11:22:33:44:72" }
            ]
        }))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(mapped.len(), 3);
    assert_eq!(mapped[0].resolved_ip.as_deref(), Some("10.90.0.51"));
    assert!(!mapped[0].is_uplink);
    assert!(mapped[1].is_uplink && mapped[2].is_uplink);
    assert_eq!(mapped[1].confidence, "uplink_multi_mac");

    // 3. Config history redaction, unavailable vs empty separation, RBAC & audit logging, line diff
    let unavail: models::DeviceConfigRevision = client
        .post("/api/configs/capture")
        .json(&json!({
            "device_id": "sw-core-1",
            "retrieved_via": "ssh",
            "error_detail": "SSH authentication failed"
        }))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(unavail.status, "backup_unavailable");

    let rev1: models::DeviceConfigRevision = client
        .post("/api/configs/capture")
        .json(&json!({
            "device_id": "sw-core-1",
            "retrieved_via": "ssh",
            "raw_config": "hostname Core-Switch-1\nenable secret SuperTopSecret99\nsnmp-server community MyPrivateComm RW\ninterface Gi1/0/1\n description Access"
        }))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(rev1.status, "ok");
    assert_eq!(rev1.secret_redactions_count, 2);
    assert!(!rev1.content_redacted.contains("SuperTopSecret99"));
    assert!(!rev1.content_redacted.contains("MyPrivateComm"));

    let rev2: models::DeviceConfigRevision = client
        .post("/api/configs/capture")
        .json(&json!({
            "device_id": "sw-core-1",
            "retrieved_via": "ssh",
            "raw_config": "hostname Core-Switch-1\nenable secret AnotherSecret\nsnmp-server community MyPrivateComm RW\ninterface Gi1/0/1\n description Uplink Trunk\n switchport mode trunk"
        }))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert!(!rev2.content_redacted.contains("AnotherSecret"));

    let diff: models::ConfigDiffResponse = client
        .get(format!("/api/configs/diff?left_id={}&right_id={}", rev1.id, rev2.id))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(diff.removed_lines, 1);
    assert_eq!(diff.added_lines, 2);

    // Verify audit logs recorded capture and diff
    let audits = db.get_audit_logs().unwrap();
    assert!(audits.iter().any(|a| a.action == "CAPTURE_CONFIG_REVISION"));
    assert!(audits.iter().any(|a| a.action == "DIFF_CONFIG_REVISION"));

    // 4. Optional consented Intune / MECM link (requires consent_confirmed)
    assert_eq!(
        client
            .post("/api/endpoints/connectors")
            .json(&json!({
                "provider": "intune",
                "name": "Intune-Prod",
                "base_url": "http://127.0.0.1:9",
                "consent_confirmed": false,
                "enabled": true
            }))
            .dispatch()
            .await
            .status(),
        Status::BadRequest,
        "Cannot enable Intune connector without explicit consent"
    );

    // Mock Intune HTTP server
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let body = json!({
                "value": [{
                    "id": "intune-dev-1",
                    "deviceName": "App-Server-1",
                    "serialNumber": "SN-APP-001",
                    "wiFiMacAddress": "AA:BB:CC:DD:EE:FF",
                    "osVersion": "Windows 11 24H2",
                    "complianceState": "compliant",
                    "userPrincipalName": "alice@corp.local"
                }]
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let ep_conn: models::EndpointConnectorConfig = client
        .post("/api/endpoints/connectors")
        .json(&json!({
            "provider": "intune",
            "name": "Intune-ReadOnly",
            "base_url": format!("http://{addr}"),
            "consent_confirmed": true,
            "enabled": true,
            "bearer_token": "graph-readonly-tok"
        }))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert!(ep_conn.consent_confirmed);

    let sync_ep: serde_json::Value = client
        .post(format!("/api/endpoints/connectors/{}/sync", ep_conn.id))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(sync_ep["status"], json!("ok"));
    assert_eq!(sync_ep["links_synced"], json!(1));

    let ep_ov: serde_json::Value = client.get("/api/endpoints").dispatch().await.into_json().await.unwrap();
    assert_eq!(ep_ov["links"][0]["linked_device_id"], json!("srv-app-1"));
    assert_eq!(ep_ov["links"][0]["compliance_state"], json!("compliant"));
}
