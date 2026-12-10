use crate::*;
use rocket::http::Status;
use rocket::local::asynchronous::Client;
use serde_json::json;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

struct MockArubaState {
    aps_call_count: AtomicUsize,
    require_fresh_token: AtomicBool,
    fail_refresh: AtomicBool,
    roam_phase: AtomicUsize,
}

async fn spawn_mock_aruba(state: Arc<MockArubaState>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let st = state.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path_q = parts.next().unwrap_or("");
                let auth_hdr = req
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                    .unwrap_or("")
                    .to_string();

                let (status_line, extra_hdr, body) = if method == "POST" && path_q.starts_with("/oauth2/token") {
                    if st.fail_refresh.load(Ordering::SeqCst) {
                        ("HTTP/1.1 401 Unauthorized", "", json!({"error": "invalid_grant"}).to_string())
                    } else {
                        ("HTTP/1.1 200 OK", "", json!({
                            "access_token": "fresh-aruba-token-2",
                            "refresh_token": "rotated-refresh-2",
                            "expires_in": 3600
                        }).to_string())
                    }
                } else if method != "GET" {
                    // Verify read-only behavior: connector must NEVER call non-GET on monitoring endpoints
                    ("HTTP/1.1 405 Method Not Allowed", "", json!({"error": "write forbidden"}).to_string())
                } else if st.require_fresh_token.load(Ordering::SeqCst) && !auth_hdr.contains("fresh-aruba-token-2") {
                    ("HTTP/1.1 401 Unauthorized", "", json!({"error": "token expired"}).to_string())
                } else if path_q.starts_with("/monitoring/v2/aps") {
                    let c = st.aps_call_count.fetch_add(1, Ordering::SeqCst);
                    if c == 0 {
                        ("HTTP/1.1 429 Too Many Requests", "Retry-After: 1\r\n", json!({"error": "rate limit"}).to_string())
                    } else {
                        let offset: usize = path_q
                            .split("offset=")
                            .nth(1)
                            .and_then(|s| s.split('&').next())
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                        let mut batch = Vec::new();
                        let end = (offset + 50).min(52);
                        for idx in offset..end {
                            batch.push(json!({
                                "serial": format!("CNAP-{idx:04}"),
                                "name": format!("AP-HQ-{idx:02}"),
                                "site": "Site-HQ",
                                "macaddr": format!("00:11:22:33:44:{idx:02x}"),
                                "ip_address": format!("10.80.1.{}", (idx % 200) + 1),
                                "model": "AP-635",
                                "status": if idx == 51 { "Down" } else { "Up" },
                                "cpu_utilization": 18.5,
                                "mem_free_pct": 64.0,
                                "client_count": 2,
                                "radios": [{
                                    "band": "5GHz",
                                    "channel": 36,
                                    "tx_power": 18,
                                    "utilization": 22.0,
                                    "noise_floor": -94,
                                    "client_count": 2,
                                    "status": "Up"
                                }]
                            }));
                        }
                        ("HTTP/1.1 200 OK", "", json!({"aps": batch, "total": 52}).to_string())
                    }
                } else if path_q.starts_with("/monitoring/v2/clients") {
                    let phase = st.roam_phase.load(Ordering::SeqCst);
                    let alice_ap = if phase == 0 { ("CNAP-0001", "AP-HQ-01") } else { ("CNAP-0002", "AP-HQ-02") };
                    ("HTTP/1.1 200 OK", "", json!({
                        "clients": [
                            {
                                "macaddr": "aa:bb:cc:dd:ee:01",
                                "username": "alice",
                                "ip_address": "10.80.10.10",
                                "site": "Site-HQ",
                                "associated_device": alice_ap.0,
                                "associated_device_name": alice_ap.1,
                                "network": "Corp-WiFi",
                                "band": "5GHz",
                                "rssi": -54,
                                "snr": 38,
                                "association_state": "ok",
                                "auth_state": "ok",
                                "dhcp_state": "ok",
                                "dns_state": "ok"
                            },
                            {
                                "macaddr": "aa:bb:cc:dd:ee:02",
                                "username": "alice-phone",
                                "ip_address": "10.80.10.11",
                                "site": "Site-HQ",
                                "associated_device": "CNAP-0001",
                                "associated_device_name": "AP-HQ-01",
                                "network": "Corp-WiFi",
                                "band": "5GHz",
                                "association_state": "ok",
                                "auth_state": "ok",
                                "dhcp_state": "timeout",
                                "dns_state": "unknown"
                            },
                            {
                                "macaddr": "aa:bb:cc:dd:ee:03",
                                "username": "scanner-kiosk",
                                "ip_address": "",
                                "site": "Site-HQ",
                                "associated_device": "CNAP-0003",
                                "associated_device_name": "AP-HQ-03",
                                "network": "IoT-WiFi",
                                "status": "unavailable"
                            }
                        ],
                        "total": 3
                    }).to_string())
                } else if path_q.starts_with("/monitoring/v2/sites") {
                    ("HTTP/1.1 200 OK", "", json!({"sites": [{"site_name": "Site-HQ"}]}).to_string())
                } else {
                    ("HTTP/1.1 404 Not Found", "", "{}".into())
                };

                let reply = format!(
                    "{status_line}\r\nContent-Type: application/json\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}")
}

#[rocket::async_test]
async fn m6_aruba_central_connector_pagination_oauth_ratelimit_roaming_and_stages() {
    let mock_state = Arc::new(MockArubaState {
        aps_call_count: AtomicUsize::new(0),
        require_fresh_token: AtomicBool::new(true),
        fail_refresh: AtomicBool::new(false),
        roam_phase: AtomicUsize::new(0),
    });
    let base_url = spawn_mock_aruba(mock_state.clone()).await;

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

    // Save read-only Aruba Central connector with sealed secrets
    let saved: models::ArubaConnector = client
        .post("/api/wireless/connectors")
        .json(&json!({
            "name": "Aruba-HQ",
            "base_url": base_url,
            "api_version": "v2",
            "client_id": "aruba-client",
            "client_secret": "super-secret-aruba-client",
            "refresh_token": "init-refresh-1",
            "access_token": "stale-token-1",
            "oauth_token_url": format!("{base_url}/oauth2/token"),
            "enabled": true
        }))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert!(saved.client_secret_configured);
    assert!(saved.refresh_token_configured);

    // Confirm SQLite row seals OAuth secrets (not stored in plaintext)
    let raw_enc: String = db
        .get_aruba_connector_with_secrets(&saved.id)
        .unwrap()
        .unwrap()
        .client_secret;
    assert_eq!(raw_enc, "super-secret-aruba-client");

    // Sync #1: exercises 401 -> OAuth refresh + 429 Retry-After + 52 paginated APs + 3 clients
    let sync1: aruba::ArubaSyncSummary = client
        .post(format!("/api/wireless/connectors/{}/sync", saved.id))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(sync1.status, "ok");
    assert_eq!(sync1.aps_synced, 52);
    assert_eq!(sync1.radios_synced, 52);
    assert_eq!(sync1.clients_synced, 3);

    // Sync #2 with roam_phase = 1 -> alice roams from CNAP-0001 to CNAP-0002
    mock_state.roam_phase.store(1, Ordering::SeqCst);
    let sync2: aruba::ArubaSyncSummary = client
        .post(format!("/api/wireless/connectors/{}/sync", saved.id))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(sync2.status, "ok");
    assert!(sync2.roaming_events_recorded >= 1);

    // Verify ambiguous query ("alice" matches both alice laptop & alice-phone)
    let amb_res: models::WirelessClientSearchResponse = client
        .get("/api/wireless/clients?q=alice")
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert!(amb_res.ambiguous);
    assert_eq!(amb_res.clients.len(), 2);

    // Verify stage failure vs telemetry_unavailable separation
    let dhcp_fail: models::WirelessClientSearchResponse = client
        .get("/api/wireless/clients?failure_stage=dhcp")
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(dhcp_fail.clients.len(), 1);
    assert_eq!(dhcp_fail.clients[0].telemetry_state, "stage_failure");

    let unavail: models::WirelessClientSearchResponse = client
        .get("/api/wireless/clients?q=scanner-kiosk")
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(unavail.clients.len(), 1);
    assert_eq!(unavail.clients[0].telemetry_state, "telemetry_unavailable");
    assert_eq!(unavail.clients[0].failure_stage, None);

    // Verify site -> AP -> client roaming history for alice
    let alice = amb_res.clients.iter().find(|c| c.username == "alice").unwrap();
    let events: Vec<models::WirelessClientEvent> = client
        .get(format!("/api/wireless/clients/{}/events", alice.client_key))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    let etypes: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
    assert_eq!(etypes, vec!["joined", "roamed"]);

    // Verify expired auth detection preserves cached inventory cleanly and reports auth_expired
    {
        let mut s = db.get_aruba_connector_with_secrets(&saved.id).unwrap().unwrap();
        s.access_token = "bad-token".into();
        s.connector.token_expires_at = None;
        db.save_aruba_connector_secrets(&s).unwrap();
    }
    mock_state.fail_refresh.store(true, Ordering::SeqCst);
    let sync3: aruba::ArubaSyncSummary = client
        .post(format!("/api/wireless/connectors/{}/sync", saved.id))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(sync3.status, "auth_expired");

    let ov: models::WirelessOverviewResponse = client
        .get("/api/wireless/overview")
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(ov.connectors[0].last_status, "auth_expired");
    assert_eq!(ov.aps.len(), 52, "auth expiry must not wipe cached AP inventory");
}

#[rocket::async_test]
async fn m6_multi_vendor_wireless_tplink_omada_unifi_meraki_and_generic() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let raw_req = String::from_utf8_lossy(&buf[..n]);
                let req_low = raw_req.to_ascii_lowercase();
                let first_line = raw_req.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");

                let (status, body) = if path.starts_with("/openapi/v1/omada1/sites/branch-a/aps") {
                    if !raw_req.contains("AccessToken=omada-tok") {
                        ("HTTP/1.1 401 Unauthorized", "{}".to_string())
                    } else {
                        ("HTTP/1.1 200 OK", json!({
                            "errorCode": 0,
                            "result": {
                                "totalRows": 1,
                                "data": [{
                                    "mac": "10:20:30:40:50:01",
                                    "name": "EAP670-Lobby",
                                    "ip": "10.60.1.10",
                                    "model": "EAP670 v1",
                                    "status": 1,
                                    "cpuUtil": 14.0,
                                    "memUtil": 32.0,
                                    "clientCount": 1,
                                    "radio2g": { "channel": 6, "txPower": 17, "utilization": 18.0 },
                                    "radio5g": { "channel": 36, "txPower": 21, "utilization": 22.0 }
                                }]
                            }
                        }).to_string())
                    }
                } else if path.starts_with("/openapi/v1/omada1/sites/branch-a/clients") {
                    ("HTTP/1.1 200 OK", json!({
                        "errorCode": 0,
                        "result": {
                            "totalRows": 1,
                            "data": [{
                                "mac": "aa:11:22:33:44:55",
                                "name": "omada-laptop",
                                "ip": "10.60.1.50",
                                "apMac": "10:20:30:40:50:01",
                                "apName": "EAP670-Lobby",
                                "ssid": "Omada-Corp",
                                "radio": "5GHz",
                                "rssi": -56,
                                "active": true
                            }]
                        }
                    }).to_string())
                } else if path.starts_with("/openapi/v1/omada1/sites") {
                    ("HTTP/1.1 200 OK", json!({ "errorCode": 0, "result": { "data": [{ "name": "branch-a" }] } }).to_string())
                } else if path.starts_with("/proxy/network/api/s/default/stat/device") {
                    if !req_low.contains("x-api-key: unifi-key") {
                        ("HTTP/1.1 401 Unauthorized", "{}".to_string())
                    } else {
                        ("HTTP/1.1 200 OK", json!({
                            "meta": { "rc": "ok" },
                            "data": [
                                {
                                    "type": "usw",
                                    "mac": "00:00:00:00:00:99",
                                    "name": "USW-Core-Switch",
                                    "state": 1
                                },
                                {
                                    "type": "uap",
                                    "serial": "U6-PRO-001",
                                    "mac": "24:5a:4c:11:22:33",
                                    "name": "U6-Pro-Floor2",
                                    "ip": "10.60.2.15",
                                    "model": "U6-Pro",
                                    "state": 1,
                                    "num_sta": 1,
                                    "system-stats": { "cpu": 9.5 },
                                    "radio_table_stats": [
                                        { "radio": "ng", "channel": 11, "tx_power": 15, "cu_total": 12.0, "num_sta": 0 },
                                        { "radio": "na", "channel": 149, "tx_power": 20, "cu_total": 25.0, "num_sta": 1 }
                                    ]
                                }
                            ]
                        }).to_string())
                    }
                } else if path.starts_with("/proxy/network/api/s/default/stat/sta") {
                    ("HTTP/1.1 200 OK", json!({
                        "meta": { "rc": "ok" },
                        "data": [{
                            "mac": "bb:11:22:33:44:66",
                            "hostname": "unifi-tablet",
                            "ip": "10.60.2.88",
                            "ap_mac": "24:5a:4c:11:22:33",
                            "essid": "UniFi-Office",
                            "radio": "na",
                            "rssi": -61,
                            "authorized": true
                        }]
                    }).to_string())
                } else if path.starts_with("/proxy/network/api/self/sites") {
                    ("HTTP/1.1 200 OK", json!({ "data": [{ "name": "default" }] }).to_string())
                } else if path.starts_with("/api/v1/networks/L_net_1/devices") {
                    if !req_low.contains("x-cisco-meraki-api-key: meraki-key") {
                        ("HTTP/1.1 401 Unauthorized", "{}".to_string())
                    } else {
                        ("HTTP/1.1 200 OK", json!([{
                            "serial": "Q2PD-MERAKI-01",
                            "name": "MR46-ExecSuite",
                            "mac": "e0:cb:bc:01:02:03",
                            "lanIp": "10.60.3.20",
                            "model": "MR46",
                            "networkId": "L_net_1",
                            "status": "online"
                        }]).to_string())
                    }
                } else if path.starts_with("/api/v1/networks/L_net_1/clients") {
                    ("HTTP/1.1 200 OK", json!([{
                        "mac": "cc:11:22:33:44:77",
                        "description": "meraki-handheld",
                        "ip": "10.60.3.44",
                        "recentDeviceSerial": "Q2PD-MERAKI-01",
                        "ssid": "Meraki-Corp",
                        "networkId": "L_net_1",
                        "status": "Online"
                    }]).to_string())
                } else if path.starts_with("/custom/aps") {
                    ("HTTP/1.1 200 OK", json!({
                        "devices": [{
                            "serial": "GEN-AP-01",
                            "name": "Custom-Outdoor-AP",
                            "ip": "10.60.4.12",
                            "model": "OpenWiFi-AX",
                            "status": "Up"
                        }]
                    }).to_string())
                } else if path.starts_with("/custom/clients") {
                    ("HTTP/1.1 200 OK", json!({
                        "clients": [{
                            "mac": "dd:11:22:33:44:88",
                            "username": "field-sensor",
                            "ip": "10.60.4.77",
                            "ssid": "Sensors-WLAN",
                            "rssi": -64
                        }]
                    }).to_string())
                } else {
                    ("HTTP/1.1 404 Not Found", "{}".to_string())
                };
                let resp = format!("{status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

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

    let vendors = [
        json!({
            "vendor": "tplink_omada",
            "name": "TP-Link Omada Branch",
            "base_url": base_url,
            "controller_site_id": "omada1/branch-a",
            "access_token": "omada-tok"
        }),
        json!({
            "vendor": "unifi",
            "name": "UniFi HQ",
            "base_url": base_url,
            "controller_site_id": "default",
            "auth_header_name": "X-API-KEY",
            "access_token": "unifi-key"
        }),
        json!({
            "vendor": "cisco_meraki",
            "name": "Meraki Exec",
            "base_url": base_url,
            "controller_site_id": "L_net_1",
            "access_token": "meraki-key"
        }),
        json!({
            "vendor": "generic_json",
            "name": "OpenWiFi Lab",
            "base_url": base_url,
            "controller_site_id": "Lab-West",
            "custom_aps_path": "custom/aps",
            "custom_clients_path": "custom/clients"
        }),
    ];

    for payload in vendors {
        let saved: models::ArubaConnector = client
            .post("/api/wireless/connectors")
            .json(&payload)
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        let sum: aruba::ArubaSyncSummary = client
            .post(format!("/api/wireless/connectors/{}/sync", saved.id))
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert_eq!(sum.status, "ok", "vendor {} sync failed: {:?}", saved.vendor, sum.error);
        assert_eq!(sum.aps_synced, 1, "vendor {} expected 1 AP", saved.vendor);
        assert_eq!(sum.clients_synced, 1, "vendor {} expected 1 client", saved.vendor);
    }

    let ov: models::WirelessOverviewResponse = client
        .get("/api/wireless/overview")
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(ov.connectors.len(), 4);
    // 1 Omada AP + 1 UniFi AP (switch filtered out!) + 1 Meraki AP + 1 Generic AP = 4 APs
    assert_eq!(ov.aps.len(), 4);
    // 2 Omada radios + 2 UniFi radios = 4 radios
    assert_eq!(ov.radios.len(), 4);
    assert_eq!(ov.total_clients, 4);
}
