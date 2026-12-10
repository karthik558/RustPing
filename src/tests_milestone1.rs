// src/tests_milestone1.rs
//! End-to-end regression suite for Milestone 1 (P0-1..P0-4, P1-1..P1-5, P1-7).

#[cfg(test)]
mod tests {
    use crate::models::{
        Device, ProbeDeviceConfig, ProbeDeviceResult, SensorAttachment, SensorSettings, SensorType,
    };
    use crate::{db, discovery_cidr, probe_agent, reports_engine, sensor_lab, sensors, snmpv3};
    use chrono::{TimeZone, Utc};
    use rocket::http::{ContentType, Status};
    use rocket::local::asynchronous::Client;
    use serde_json::json;
    use std::collections::HashMap;
    use std::sync::Arc;
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::sync::Mutex;

    async fn m1_client() -> Client {
        let db = db::Database::new(":memory:").unwrap();
        let _ = db.ensure_default_templates();
        let _ = db.ensure_default_report_templates();
        let devices = Arc::new(Mutex::new(db.get_devices().unwrap_or_default()));
        let stores = sensor_lab::SensorRuntimeStores::new();
        let rocket = crate::build_rocket(devices, db, crate::email::EmailService::new(), stores);
        Client::tracked(rocket).await.unwrap()
    }

    #[rocket::async_test]
    async fn p0_2_core_dispatcher_exhaustively_dispatches_and_avoids_ping_fallback() {
        // Bind one open TCP port and leave another closed on reachable localhost (127.0.0.1).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                if listener.accept().await.is_err() {
                    break;
                }
            }
        });
        let closed_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_l.local_addr().unwrap().port();
        drop(closed_l);

        let cfg = ProbeDeviceConfig {
            id: "dev-p02".into(),
            name: "MultiInstanceHost".into(),
            ip: "127.0.0.1".into(),
            category: "Servers".into(),
            sensors: vec![SensorType::Ping],
            sensor_instances: vec![
                SensorAttachment {
                    id: "core:Ping".into(),
                    kind: "core".into(),
                    sensor_id: "Ping".into(),
                    object_id: None,
                },
                SensorAttachment {
                    id: "core:Port@open".into(),
                    kind: "core".into(),
                    sensor_id: "Port".into(),
                    object_id: Some("open".into()),
                },
                SensorAttachment {
                    id: "core:Port@closed".into(),
                    kind: "core".into(),
                    sensor_id: "Port".into(),
                    object_id: Some("closed".into()),
                },
                SensorAttachment {
                    id: "core:Dns@bad-dns".into(),
                    kind: "core".into(),
                    sensor_id: "Dns".into(),
                    object_id: Some("bad-dns".into()),
                },
                SensorAttachment {
                    id: "core:DiskSpace@missing-vol".into(),
                    kind: "core".into(),
                    sensor_id: "DiskSpace".into(),
                    object_id: Some("missing-vol".into()),
                },
            ],
            sensor_settings: HashMap::from([
                (
                    "core:Port@open".into(),
                    SensorSettings {
                        label: Some("OpenSvc".into()),
                        port: Some(open_port),
                        ..Default::default()
                    },
                ),
                (
                    "core:Port@closed".into(),
                    SensorSettings {
                        label: Some("ClosedSvc".into()),
                        port: Some(closed_port),
                        ..Default::default()
                    },
                ),
                (
                    "core:Dns@bad-dns".into(),
                    SensorSettings {
                        label: Some("BadDNS".into()),
                        target: Some("nonexistent.invalid.rustping.tld".into()),
                        ..Default::default()
                    },
                ),
                (
                    "core:DiskSpace@missing-vol".into(),
                    SensorSettings {
                        label: Some("MissingVol".into()),
                        param: Some("/nonexistent_mount_p02_xyz".into()),
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        };

        // Direct exhaustive protocol dispatch check across ALL 19 enum variants: none returns icmp_ping except Ping
        for st in [
            SensorType::Http,
            SensorType::Https,
            SensorType::Bandwidth,
            SensorType::Port,
            SensorType::Snmp,
            SensorType::SslCert,
            SensorType::Dns,
            SensorType::Database,
            SensorType::Ssh,
            SensorType::Smtp,
            SensorType::Ntp,
            SensorType::Ftp,
            SensorType::Jitter,
            SensorType::HttpLatency,
            SensorType::PacketLoss,
            SensorType::CpuLoad,
            SensorType::DiskSpace,
            SensorType::WebSocket,
        ] {
            let outcome = probe_agent::execute_core_sensor_instance(&cfg, st, "test-att", None).await;
            assert_ne!(outcome.protocol_called, "icmp_ping", "Variant {st:?} dispatched to icmp_ping!");
        }

        let stores = sensor_lab::SensorRuntimeStores::new();
        let res = probe_agent::execute_probe_device_checks_with_interval(&cfg, &stores, 1, Some(5.0)).await;
        assert_eq!(res.sensor_readings.get("core:Port@open").map(String::as_str), Some("Up"));
        assert_eq!(res.sensor_readings.get("core:Port@closed").map(String::as_str), Some("Down"));
        assert!(res
            .sensor_readings
            .get("core:Dns@bad-dns")
            .is_some_and(|v| v.starts_with("FAIL")), "Got: {:?}", res.sensor_readings);
        assert!(res
            .sensor_readings
            .get("core:DiskSpace@missing-vol")
            .is_some_and(|v| v.starts_with("FAIL")), "Got: {:?}", res.sensor_readings);
    }

    #[rocket::async_test]
    async fn p0_3_all_channels_and_warning_states_stay_separate_across_labels_and_renames() {
        let stores = sensor_lab::SensorRuntimeStores::new();
        // Record two separate ping jitter / HTTP checks and simulate Warning catalog response with multiple channels
        let db = db::Database::new(":memory:").unwrap();
        let mut dev = Device {
            id: Some("dev-p03".into()),
            name: "Original-Edge".into(),
            ip: "127.0.0.1".into(),
            category: "Network".into(),
            sensors: vec![SensorType::Ping],
            ..Default::default()
        };
        let dev_id = db.save_device(&dev).unwrap();
        dev.id = Some(dev_id.clone());

        let obs = Utc::now();
        let res = ProbeDeviceResult {
            result_id: Some("res-p03-1".into()),
            device_id: dev_id.clone(),
            device_name: dev.name.clone(),
            device_ip: dev.ip.clone(),
            health_status: "Warning".into(),
            ping_status: Some("Up".into()),
            ping_rtt_ms: Some(2.0),
            channel_readings: vec![
                crate::models::ChannelReadingReport {
                    attachment_id: "prtg:app_health@a".into(),
                    channel_id: "prtg:app_health@a::Latency".into(),
                    channel_name: "SameLabel:Latency".into(),
                    numeric_value: Some(12.5),
                    raw_counter: None,
                    unit: "ms".into(),
                    status: "Up".into(),
                    quality: "measured".into(),
                    observed_at_utc: obs.to_rfc3339(),
                },
                crate::models::ChannelReadingReport {
                    attachment_id: "prtg:app_health@a".into(),
                    channel_id: "prtg:app_health@a::QueueDepth".into(),
                    channel_name: "SameLabel:QueueDepth".into(),
                    numeric_value: Some(85.0),
                    raw_counter: Some(85),
                    unit: "items".into(),
                    status: "Warning".into(),
                    quality: "warning".into(),
                    observed_at_utc: obs.to_rfc3339(),
                },
                crate::models::ChannelReadingReport {
                    attachment_id: "prtg:app_health@b".into(),
                    channel_id: "prtg:app_health@b::QueueDepth".into(),
                    channel_name: "SameLabel:QueueDepth".into(), // Same display label, DIFFERENT attachment_id!
                    numeric_value: Some(9.0),
                    raw_counter: Some(9),
                    unit: "items".into(),
                    status: "Up".into(),
                    quality: "measured".into(),
                    observed_at_utc: obs.to_rfc3339(),
                },
            ],
            checked_at_utc: obs.to_rfc3339(),
            ..Default::default()
        };

        let ts_disp = obs.format("%Y-%m-%d %H:%M:%S").to_string();
        let out = db
            .commit_probe_observation_tx(&res, &dev.name, "res-p03-1", "local", obs, &obs.to_rfc3339(), &ts_disp, Some(5.0), false)
            .unwrap();
        assert!(matches!(out, db::ObsCommitOutcome::Committed { applied: true, .. }));

        // Rename device and query channel history + baselines -> both attachments remain separate AND warning channel status preserved!
        dev.name = "Renamed-Edge".into();
        db.save_device(&dev).unwrap();

        let baselines = db.get_channel_baselines().unwrap();
        assert_eq!(baselines.len(), 3);
        let a_warn = baselines
            .iter()
            .find(|b| b["channel_id"] == "prtg:app_health@a::QueueDepth")
            .unwrap();
        let b_up = baselines
            .iter()
            .find(|b| b["channel_id"] == "prtg:app_health@b::QueueDepth")
            .unwrap();
        assert_eq!(a_warn["status"], "Warning"); // Healthy Ping did NOT change QueueDepth status to Up!
        assert_eq!(a_warn["latest_raw_counter"], 85);
        assert_eq!(b_up["status"], "Up");
        assert_eq!(b_up["latest"], 9.0);

        let _ = stores;
    }

    #[rocket::async_test]
    async fn p0_4_atomic_commit_failure_rolls_back_and_retry_delivers_once() {
        let db = db::Database::new(":memory:").unwrap();
        let dev = Device {
            id: Some("dev-p04".into()),
            name: "CoreFW".into(),
            ip: "192.0.2.50".into(),
            category: "Network".into(),
            sensors: vec![SensorType::Ping, SensorType::Bandwidth],
            ..Default::default()
        };
        let did = db.save_device(&dev).unwrap();

        let t0 = Utc::now();
        let res = ProbeDeviceResult {
            result_id: Some("obs-p04-retry".into()),
            device_id: did.clone(),
            device_name: "CoreFW".into(),
            device_ip: "192.0.2.50".into(),
            health_status: "Down".into(),
            ping_status: Some("Down".into()),
            bandwidth_usage: Some(8.0),
            sample_interval_secs: Some(10.0),
            channel_readings: vec![crate::models::ChannelReadingReport {
                attachment_id: "core:Ping".into(),
                channel_id: "core:Ping::RTT".into(),
                channel_name: "RTT".into(),
                numeric_value: Some(0.0),
                unit: "ms".into(),
                status: "Down".into(),
                quality: "degraded".into(),
                observed_at_utc: t0.to_rfc3339(),
                ..Default::default()
            }],
            checked_at_utc: t0.to_rfc3339(),
            ..Default::default()
        };

        // Give the device a first failure so the transaction under test confirms the incident.
        let earlier = t0 - chrono::Duration::seconds(10);
        let mut first = res.clone();
        first.channel_readings.clear();
        first.sensor_readings.insert("core:Ping".into(), "Down".into());
        first.bandwidth_usage = None;
        first.sample_interval_secs = None;
        assert!(matches!(db.commit_probe_observation_tx(
            &first, "CoreFW", "obs-p04-first", "probe-branch",
            earlier, &earlier.to_rfc3339(), "2026-12-09 09:59:50", None, false,
        ).unwrap(), db::ObsCommitOutcome::Committed { alert_transition: None, .. }));

        // Inject DB failure right before commit -> claim, logs, channels, traffic, alert state, outbox MUST ALL roll back!
        let err_res = db.commit_probe_observation_tx(
            &res,
            "CoreFW",
            "obs-p04-retry",
            "probe-branch",
            t0,
            &t0.to_rfc3339(),
            "2026-12-09 10:00:00",
            None,
            true,
        );
        assert!(err_res.is_err());
        assert_eq!(db.get_sensor_logs(10).unwrap().len(), 1);
        assert_eq!(db.get_pending_outbox_items(10).unwrap().len(), 0);
        assert_eq!(db.sum_traffic_volume_mb(&did, "2020-01-01T00:00:00Z").unwrap().2, 0);

        // Retry after storage recovers -> MUST commit everything ONCE (NOT skipped by leftover claim!)
        let ok1 = db
            .commit_probe_observation_tx(
                &res,
                "CoreFW",
                "obs-p04-retry",
                "probe-branch",
                t0,
                &t0.to_rfc3339(),
                "2026-12-09 10:00:00",
                None,
                false,
            )
            .unwrap();
        assert!(matches!(ok1, db::ObsCommitOutcome::Committed { applied: true, alert_transition: Some(true), .. }));
        assert_eq!(db.get_sensor_logs(10).unwrap().len(), 2);
        assert_eq!(db.get_pending_outbox_items(10).unwrap().len(), 1);
        assert_eq!(db.sum_traffic_volume_mb(&did, "2020-01-01T00:00:00Z").unwrap().2, 1);

        // Re-submitting same result ID -> Duplicate, zero extra increments
        let dup = db
            .commit_probe_observation_tx(
                &res,
                "CoreFW",
                "obs-p04-retry",
                "probe-branch",
                t0,
                &t0.to_rfc3339(),
                "2026-12-09 10:00:00",
                None,
                false,
            )
            .unwrap();
        assert!(matches!(dup, db::ObsCommitOutcome::Duplicate));
        assert_eq!(db.get_sensor_logs(10).unwrap().len(), 2);
        assert_eq!(db.get_pending_outbox_items(10).unwrap().len(), 1);
    }

    #[rocket::async_test]
    async fn p1_2_and_p1_4_and_p1_7_api_and_crypto_workflows() {
        let client = m1_client().await;
        let db = client.rocket().state::<db::Database>().unwrap().clone();

        // P1-7: Verify admin stored hash uses Argon2id and raw DB hash cannot log in!
        let admin_user = db
            .get_users()
            .unwrap()
            .into_iter()
            .find(|u| u.username == "admin")
            .unwrap();
        assert!(admin_user.password_hash.starts_with("$argon2id$v=19$"));
        let stolen_login = client
            .post("/api/login")
            .json(&json!({"username": "admin", "password": admin_user.password_hash}))
            .dispatch()
            .await;
        assert_eq!(stolen_login.status(), Status::Unauthorized);

        // Legacy user with wrapped SHA-256 verifier: raw SHA-256 fails login, real plaintext succeeds & upgrades to native Argon2id!
        let legacy_sha = crate::auth_crypto::sha256_hex(b"BranchSecret99!");
        let legacy_user = db
            .add_user_wrapped_legacy_sha256(
                "legacyop",
                "legacy@example.invalid",
                &legacy_sha,
                crate::models::UserRole::Operator,
                &crate::models::UserPermissions::default(),
            )
            .unwrap();
        assert!(legacy_user.password_hash.starts_with("$argon2id-legacy$"));
        assert_eq!(
            client
                .post("/api/login")
                .json(&json!({"username": "legacyop", "password": legacy_sha}))
                .dispatch()
                .await
                .status(),
            Status::Unauthorized
        );
        assert_eq!(
            client
                .post("/api/login")
                .json(&json!({"username": "legacyop", "password": "BranchSecret99!"}))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        let upgraded = db
            .get_users()
            .unwrap()
            .into_iter()
            .find(|u| u.username == "legacyop")
            .unwrap();
        assert!(upgraded.password_hash.starts_with("$argon2id$v=19$"));

        // Password change immediately revokes prior session token via trigger!
        assert_eq!(
            client
                .post("/api/user/change-password")
                .json(&json!({
                    "username": "legacyop",
                    "old_password": "BranchSecret99!",
                    "new_password": "RotatedPassword42!"
                }))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        assert_eq!(client.get("/api/session").dispatch().await.status(), Status::Unauthorized);

        // Sign in as admin for device P1-2 & CIDR P1-4 tests
        assert_eq!(
            client
                .post("/api/login")
                .json(&json!({"username": "admin", "password": db::TEST_LOGIN}))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );

        // P1-2: Persist ws_url and disk_path via API & check probe sync + WebSocket/Disk execution
        let create_dev = json!({
            "name": "AppStream-1",
            "ip": "127.0.0.1",
            "category": "Servers",
            "sensors": ["WebSocket", "DiskSpace"],
            "ws_url": "ws://127.0.0.1:9009/stream?v=2",
            "disk_path": "/nonexistent_p12_volume"
        });
        assert_eq!(
            client.post("/devices").header(ContentType::JSON).body(create_dev.to_string()).dispatch().await.status(),
            Status::Ok
        );
        let list: Vec<Device> = client.get("/devices").dispatch().await.into_json().await.unwrap();
        let saved = list.iter().find(|d| d.name == "AppStream-1").unwrap();
        assert_eq!(saved.ws_url.as_deref(), Some("ws://127.0.0.1:9009/stream?v=2"));
        assert_eq!(saved.disk_path.as_deref(), Some("/nonexistent_p12_volume"));
        let pcfg = probe_agent::device_to_probe_config(saved);
        assert_eq!(pcfg.ws_url.as_deref(), Some("ws://127.0.0.1:9009/stream?v=2"));
        assert_eq!(pcfg.disk_path.as_deref(), Some("/nonexistent_p12_volume"));
        let disk_err = sensors::monitor_disk_space_with_creds("127.0.0.1", 161, &snmpv3::SnmpCredentials::default(), pcfg.disk_path.as_deref()).await;
        assert!(disk_err.contains("not found"), "Expected explicit missing volume, got {disk_err}");

        // P1-4: Malformed, oversized, and IPv6 CIDRs must NOT expand to /24 or autodetect!
        assert_eq!(client.get("/scan_network?subnet=bad-cidr").dispatch().await.status(), Status::BadRequest);
        assert_eq!(client.get("/scan_network?subnet=10.0.0.0/16").dispatch().await.status(), Status::BadRequest);
        let v6_resp = client.get("/scan_network?subnet=2001:db8::/126").dispatch().await;
        assert_eq!(v6_resp.status(), Status::UnprocessableEntity);
        let v6_body: serde_json::Value = v6_resp.into_json().await.unwrap();
        assert_eq!(v6_body["ipv6_supported"], false);
        assert_eq!(client.post("/scan_network/cancel").dispatch().await.status(), Status::Ok);
        let _ = discovery_cidr::DEFAULT_MAX_CIDR_HOSTS;
    }

    #[tokio::test]
    async fn p1_3_snmp_cpu_and_disk_use_device_community_and_selected_volume() {
        // Minimal mock SNMPv2c UDP agent enforcing community "corp-ro" and returning 2 CPU cores & 2 hrStorage volumes.
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let encode_len = |l: usize| -> Vec<u8> {
                if l < 128 {
                    vec![l as u8]
                } else {
                    vec![0x81, l as u8]
                }
            };
            let tlv = |tag: u8, val: &[u8]| -> Vec<u8> {
                let mut v = vec![tag];
                v.extend(encode_len(val.len()));
                v.extend_from_slice(val);
                v
            };
            let oid_bytes = |oid: &[u32]| -> Vec<u8> {
                let mut b = vec![(oid[0] * 40 + oid[1]) as u8];
                for &sub in &oid[2..] {
                    let mut x = sub;
                    let mut tmp = vec![(x & 0x7f) as u8];
                    x >>= 7;
                    while x > 0 {
                        tmp.push(((x & 0x7f) | 0x80) as u8);
                        x >>= 7;
                    }
                    tmp.reverse();
                    b.extend(tmp);
                }
                b
            };
            let int_bytes = |n: i64| -> Vec<u8> {
                if n == 0 {
                    return vec![0];
                }
                let be = n.to_be_bytes();
                let mut i = 0;
                while i < 7 && ((be[i] == 0 && (be[i + 1] & 0x80) == 0) || (be[i] == 0xff && (be[i + 1] & 0x80) != 0)) {
                    i += 1;
                }
                be[i..].to_vec()
            };

            let table: Vec<(Vec<u32>, u8, Vec<u8>)> = vec![
                // hrStorageDescr (1.3.6.1.2.1.25.2.3.1.3.1 & .2)
                (vec![1,3,6,1,2,1,25,2,3,1,3,1], 0x04, b"/".to_vec()),
                (vec![1,3,6,1,2,1,25,2,3,1,3,2], 0x04, b"/data".to_vec()),
                // hrStorageAllocationUnits (.4)
                (vec![1,3,6,1,2,1,25,2,3,1,4,1], 0x02, int_bytes(4096)),
                (vec![1,3,6,1,2,1,25,2,3,1,4,2], 0x02, int_bytes(4096)),
                // hrStorageSize (.5): / = 100, /data = 1000
                (vec![1,3,6,1,2,1,25,2,3,1,5,1], 0x02, int_bytes(100)),
                (vec![1,3,6,1,2,1,25,2,3,1,5,2], 0x02, int_bytes(1000)),
                // hrStorageUsed (.6): / = 90 (10% free), /data = 200 (80% free)
                (vec![1,3,6,1,2,1,25,2,3,1,6,1], 0x02, int_bytes(90)),
                (vec![1,3,6,1,2,1,25,2,3,1,6,2], 0x02, int_bytes(200)),
                // hrProcessorLoad (1.3.6.1.2.1.25.3.3.1.2.1 & .2): 15%, 45% -> avg 30.0%
                (vec![1,3,6,1,2,1,25,3,3,1,2,1], 0x02, int_bytes(15)),
                (vec![1,3,6,1,2,1,25,3,3,1,2,2], 0x02, int_bytes(45)),
            ];

            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let pkt = &buf[..n];
                fn read_tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
                    let tag = *b.first()?;
                    let lbyte = *b.get(1)?;
                    let (hdr_len, len) = if lbyte < 0x80 {
                        (2usize, lbyte as usize)
                    } else {
                        let nlen = (lbyte & 0x7f) as usize;
                        if nlen == 0 || b.len() < 2 + nlen {
                            return None;
                        }
                        let mut val = 0usize;
                        for &x in &b[2..2 + nlen] {
                            val = (val << 8) | (x as usize);
                        }
                        (2 + nlen, val)
                    };
                    if b.len() < hdr_len + len {
                        return None;
                    }
                    let val = &b[hdr_len..hdr_len + len];
                    let rest = &b[hdr_len + len..];
                    Some((tag, val, rest))
                }

                let Some((0x30, msg, _)) = read_tlv(pkt) else { continue; };
                let Some((_, _, rest)) = read_tlv(msg) else { continue; }; // version
                let Some((0x04, comm, rest)) = read_tlv(rest) else { continue; };
                if comm != b"corp-ro" {
                    continue; // Unauthorized community gets no reply
                }
                let Some((pdu_tag, pdu_bytes, _)) = read_tlv(rest) else { continue; };
                let Some((0x02, req_id_raw, rest)) = read_tlv(pdu_bytes) else { continue; };
                let req_id_bytes = req_id_raw.to_vec();
                let Some((_, _, rest)) = read_tlv(rest) else { continue; }; // error-status
                let Some((_, _, rest)) = read_tlv(rest) else { continue; }; // error-index
                let Some((0x30, vbl_bytes, _)) = read_tlv(rest) else { continue; };
                let Some((0x30, vb_bytes, _)) = read_tlv(vbl_bytes) else { continue; };
                let Some((0x06, ob, _)) = read_tlv(vb_bytes) else { continue; };
                if ob.is_empty() {
                    continue;
                }
                let mut req_oid = vec![(ob[0] / 40) as u32, (ob[0] % 40) as u32];
                let mut cur = 0u32;
                for &b in &ob[1..] {
                    cur = (cur << 7) | (b & 0x7f) as u32;
                    if (b & 0x80) == 0 {
                        req_oid.push(cur);
                        cur = 0;
                    }
                }

                let found = if pdu_tag == 0xa1 {
                    table.iter().find(|(o, _, _)| *o > req_oid)
                } else {
                    table.iter().find(|(o, _, _)| *o == req_oid)
                };
                let vb = if let Some((oid, vtag, vbytes)) = found {
                    let mut inner = tlv(0x06, &oid_bytes(oid));
                    inner.extend(tlv(*vtag, vbytes));
                    tlv(0x30, &inner)
                } else {
                    let mut inner = tlv(0x06, &oid_bytes(&req_oid));
                    inner.extend(tlv(0x82, &[])); // endOfMibView
                    tlv(0x30, &inner)
                };
                let vbl = tlv(0x30, &vb);
                let mut pdu_body = Vec::new();
                pdu_body.extend(tlv(0x02, &req_id_bytes));
                pdu_body.extend(tlv(0x02, &[0]));
                pdu_body.extend(tlv(0x02, &[0]));
                pdu_body.extend(vbl);
                let pdu = tlv(0xa2, &pdu_body);
                let mut msg_body = Vec::new();
                msg_body.extend(tlv(0x02, &[1])); // v2c
                msg_body.extend(tlv(0x04, b"corp-ro"));
                msg_body.extend(pdu);
                let reply = tlv(0x30, &msg_body);
                let _ = sock.send_to(&reply, peer).await;
            }
        });

        let bad_creds = snmpv3::SnmpCredentials::parse_from_fields(
            Some("v2c"), Some("wrong-comm"), None, None, None, None, None, None,
        );
        let good_creds = snmpv3::SnmpCredentials::parse_from_fields(
            Some("v2c"), Some("corp-ro"), None, None, None, None, None, None,
        );

        let cpu_bad = sensors::monitor_cpu_load_with_creds("127.0.0.1", port, &bad_creds).await;
        assert!(!cpu_bad.contains("CPU 30.0%"), "Wrong community succeeded: {cpu_bad}");

        let cpu_ok = sensors::monitor_cpu_load_with_creds("127.0.0.1", port, &good_creds).await;
        assert_eq!(cpu_ok, "CPU 30.0% (2 cores, SNMPv2c)");

        // Requesting "/data" MUST read 80% free (NOT 10% free of index 1 "/")!
        let disk_data = sensors::monitor_disk_space_with_creds("127.0.0.1", port, &good_creds, Some("/data")).await;
        assert!(disk_data.starts_with("80% free") && disk_data.contains("/data"), "Got: {disk_data}");
    }

    #[test]
    fn p1_5_reports_keep_dst_wall_clock_utc_boundaries_and_visible_section_errors() {
        // Daily schedule at 09:00 America/New_York across March 2026 spring-forward (2026-03-08)
        let before_dst = Utc.with_ymd_and_hms(2026, 3, 7, 14, 0, 0).unwrap(); // 09:00 EST (-05)
        let next_after = reports_engine::compute_next_run_iso_in_tz("daily", "America/New_York", before_dst);
        assert_eq!(next_after, "2026-03-08T13:00:00Z"); // 09:00 EDT (-04)!

        // Across Nov 2026 fall-back (2026-11-01)
        let before_fall = Utc.with_ymd_and_hms(2026, 10, 31, 13, 0, 0).unwrap(); // 09:00 EDT (-04)
        let next_fall = reports_engine::compute_next_run_iso_in_tz("daily", "America/New_York", before_fall);
        assert_eq!(next_fall, "2026-11-01T14:00:00Z"); // 09:00 EST (-05)!

        // UTC boundary: 2026-06-01T20:00:00Z is 2026-06-02 in Asia/Kolkata (+05:30), 2026-06-01 in America/New_York
        let tmp = std::env::temp_dir().join(format!("rustping-p15-{}.db", uuid::Uuid::new_v4()));
        let db = db::Database::new(tmp.to_str().unwrap()).unwrap();
        let dev = Device {
            id: Some("d-tz".into()),
            name: "TZ-Host".into(),
            ip: "10.0.0.1".into(),
            category: "Servers".into(),
            sensors: vec![SensorType::Ping],
            ..Default::default()
        };
        let did = db.save_device(&dev).unwrap();
        let mut dev_saved = dev;
        dev_saved.id = Some(did.clone());
        db.add_sensor_log_utc(
            Some(&did),
            "TZ-Host",
            "10.0.0.1",
            "Up",
            "N/A",
            "N/A",
            "2026-06-01 20:00:00",
            Some("2026-06-01T20:00:00Z"),
            Some("local"),
            Some("Up"),
        )
        .unwrap();

        let tpl = crate::models::ReportTemplate {
            id: "tpl-tz".into(),
            name: "TZ Report".into(),
            team: "Ops".into(),
            sla_target_pct: 99.0,
            format: "html".into(),
            ..Default::default()
        };
        let rep_ny = reports_engine::generate_report_for_dates_with_tz(
            &db, &[dev_saved.clone()], &tpl, "2026-06-01", "2026-06-01", "America/New_York", None, "",
        ).unwrap();
        let rep_ist = reports_engine::generate_report_for_dates_with_tz(
            &db, &[dev_saved.clone()], &tpl, "2026-06-02", "2026-06-02", "Asia/Kolkata", None, "",
        ).unwrap();
        assert_eq!(rep_ny.summary_json["total_checks"], 1);
        assert_eq!(rep_ist.summary_json["total_checks"], 1);

        // Inject DB query failure on `tickets` table -> report MUST record explicit error & incomplete banner (not empty "ok")!
        {
            let conn = rusqlite::Connection::open(&tmp).unwrap();
            conn.execute("DROP TABLE tickets", []).unwrap();
        }
        let rep_err = reports_engine::generate_report_for_dates_with_tz(
            &db, &[dev_saved], &tpl, "2026-06-01", "2026-06-01", "America/New_York", None, "",
        ).unwrap();
        assert_eq!(rep_err.summary_json["has_incomplete_sections"], true);
        assert_eq!(rep_err.summary_json["section_status"]["incidents"], "error");
        assert!(rep_err.rendered_html.contains("Incomplete Report Sections"));
        let _ = std::fs::remove_file(tmp);
    }
}
