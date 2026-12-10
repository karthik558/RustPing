#[cfg(test)]
mod tests {
    use crate::models::RetentionPolicy;
    use crate::*;
    use chrono::{Duration as ChronoDuration, TimeZone, Utc};
    use rocket::http::{ContentType, Status};
    use rocket::local::asynchronous::Client;
    use serde_json::json;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    #[tokio::test]
    async fn p1_6_probe_spool_survives_restart_protects_secrets_and_enforces_pinning() {
        let dir = std::env::temp_dir().join(format!("rp-spool-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let spool_path = dir.join("probe_spool_site_a.db");
        let pid = "probe-site-a";
        let tok = "super-secret-probe-token";

        {
            let spool = probe_agent::ProbeSpool::open(&spool_path, 2, 3600).unwrap();
            let sync = ProbeConfigSync {
                probe_id: pid.into(),
                probe_name: "Site A Probe".into(),
                config_version: 7,
                poll_interval_secs: 5,
                alerts_suppressed: false,
                server_time_utc: Utc::now().to_rfc3339(),
                devices: vec![models::ProbeDeviceConfig {
                    id: "dev-a".into(),
                    name: "Branch-Switch-A".into(),
                    ip: "10.50.0.10".into(),
                    category: "BranchA".into(),
                    sensors: vec![SensorType::Ping],
                    snmp_community: Some("secret-v2c-comm".into()),
                    snmp_auth_password: Some("v3-auth-secret-pass".into()),
                    credential_password: Some("winrm-secret-pass".into()),
                    probe_policy: Some("pinned".into()),
                    ..Default::default()
                }],
            };
            spool.save_cached_config(&sync, pid, tok).unwrap();

            // Verify secrets are encrypted at rest inside SQLite file
            let disk_bytes = std::fs::read(&spool_path).unwrap();
            let disk_str = String::from_utf8_lossy(&disk_bytes);
            assert!(!disk_str.contains("secret-v2c-comm"), "plaintext SNMP community found on disk");
            assert!(!disk_str.contains("v3-auth-secret-pass"), "plaintext v3 auth found on disk");
            assert!(!disk_str.contains("winrm-secret-pass"), "plaintext WinRM pass found on disk");

            // Wrong token fails decryption cleanly
            assert!(spool.load_cached_config(pid, "wrong-token").is_none());
            let loaded = spool.load_cached_config(pid, tok).unwrap();
            assert_eq!(loaded.devices[0].snmp_auth_password.as_deref(), Some("v3-auth-secret-pass"));

            // Enqueue 3 batches into max_batches=2 spool -> oldest evicted, discarded_count=1
            let now = Utc::now();
            for seq_i in 1..=3 {
                let batch = ProbeResultsBatch {
                    batch_id: Some(format!("b-{seq_i}")),
                    probe_id: pid.into(),
                    reported_at_utc: (now - ChronoDuration::seconds((4 - seq_i) * 10)).to_rfc3339(),
                    results: vec![
                        ProbeDeviceResult {
                            result_id: Some(format!("res-{seq_i}-a")),
                            device_id: "dev-a".into(),
                            device_name: "Branch-Switch-A".into(),
                            device_ip: "10.50.0.10".into(),
                            health_status: "Up".into(),
                            checked_at_utc: now.to_rfc3339(),
                            ..Default::default()
                        },
                        ProbeDeviceResult {
                            result_id: Some(format!("res-{seq_i}-b")),
                            device_id: "dev-a".into(),
                            device_name: "Branch-Switch-A".into(),
                            device_ip: "10.50.0.10".into(),
                            health_status: "Up".into(),
                            checked_at_utc: now.to_rfc3339(),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                };
                spool.enqueue_batch(batch, now).unwrap();
            }
            let m = spool.metrics(now);
            assert_eq!(m.queue_depth, 2);
            assert_eq!(m.discarded_count, 1);
            assert!(m.oldest_queued_age_secs >= 15);
        }

        // Simulate offline probe process restart by re-opening SQLite spool
        let spool2 = probe_agent::ProbeSpool::open(&spool_path, 2, 3600).unwrap();
        let recovered_cfg = spool2.load_cached_config(pid, tok).unwrap();
        assert_eq!(recovered_cfg.config_version, 7);
        let first = spool2.peek_oldest_batch(Utc::now()).unwrap();
        assert_eq!(first.batch.batch_id.as_deref(), Some("b-2"));
        assert_eq!(first.batch.results.len(), 2);

        // Partial ack removes res-2-a while keeping res-2-b for retry
        let partial_ack = ProbeBatchAck {
            status: "partial".into(),
            applied: 1,
            accepted_ids: vec!["res-2-a".into()],
            duplicate_ids: vec![],
            failed_ids: vec!["res-2-b".into()],
        };
        spool2.apply_ack_and_update(first.seq, Some(&partial_ack)).unwrap();
        let shrunk = spool2.peek_oldest_batch(Utc::now()).unwrap();
        assert_eq!(shrunk.seq, first.seq);
        assert_eq!(shrunk.batch.results.len(), 1);
        assert_eq!(shrunk.batch.results[0].result_id.as_deref(), Some("res-2-b"));

        // Full ack removes batch completely
        let ok_ack = ProbeBatchAck {
            status: "ok".into(),
            applied: 1,
            accepted_ids: vec!["res-2-b".into()],
            duplicate_ids: vec![],
            failed_ids: vec![],
        };
        spool2.apply_ack_and_update(shrunk.seq, Some(&ok_ack)).unwrap();
        assert_eq!(spool2.peek_oldest_batch(Utc::now()).unwrap().batch.batch_id.as_deref(), Some("b-3"));

        // Two-site overlapping private IP fixture: central MUST NOT substitute for pinned site-A probe!
        let db = Database::new(":memory:").unwrap();
        let offline_probe = RemoteProbe {
            id: pid.into(),
            name: "Site A".into(),
            location: "NYC-Branch".into(),
            status: "offline".into(),
            capabilities: vec![],
            assigned_groups: vec!["BranchA".into()],
            ..Default::default()
        };
        let online_alt_probe = RemoteProbe {
            id: "probe-alt".into(),
            name: "Site Alt".into(),
            location: "NYC-DR".into(),
            status: "online".into(),
            capabilities: vec![],
            assigned_groups: vec!["BranchAlt".into()],
            ..Default::default()
        };
        let dev_pinned = ModelDevice {
            id: Some("dev-pinned-a".into()),
            name: "Overlap-SiteA".into(),
            ip: "127.0.0.1".into(),
            category: "BranchA".into(),
            probe_id: Some(pid.into()),
            probe_policy: Some("pinned".into()),
            sensors: vec![SensorType::Ping],
            ..Default::default()
        };
        let dev_alt = ModelDevice {
            id: Some("dev-alt".into()),
            name: "Overlap-Alt".into(),
            ip: "127.0.0.1".into(),
            category: "BranchAlt".into(),
            probe_id: Some(pid.into()),
            probe_policy: Some("alternate_probe".into()),
            sensors: vec![SensorType::Ping],
            ..Default::default()
        };
        let probes = vec![offline_probe, online_alt_probe];
        assert_eq!(probe_agent::resolve_device_owner(&dev_pinned, &probes), pid);
        assert_eq!(probe_agent::resolve_device_owner(&dev_alt, &probes), "probe-alt");

        db.upsert_remote_probe_full(pid, "Site A", "NYC-Branch", "offline", 0, 0, Some("2.0.0"), &[], &["BranchA".into()], None).unwrap();
        let dev_id_saved = db.save_device(&dev_pinned).unwrap();
        let loaded_dev = db.get_devices().unwrap().into_iter().find(|d| d.id.as_deref() == Some(dev_id_saved.as_str())).unwrap();
        let devs_arc: SharedDevices = Arc::new(Mutex::new(vec![loaded_dev]));
        let sched = SharedSchedulerHealth::default();
        let email = EmailService::new();
        let stores = sensor_lab::SensorRuntimeStores::new();

        run_central_poll_cycle(&devs_arc, &db, &email, &stores, &sched, 5.0, 2000).await;
        let post = db.get_devices().unwrap().into_iter().find(|d| d.id.as_deref() == Some(dev_id_saved.as_str())).unwrap();
        // Pinned offline device is marked Unknown (visibility paused), NEVER polled from central as Up!
        assert_eq!(post.health_status.as_deref(), Some("Unknown"));
        assert_eq!(post.last_observing_probe.as_deref(), Some(pid));
        assert_eq!(post.observing_site.as_deref(), Some("NYC-Branch"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p1_9_time_retention_rollups_quiet_device_preservation_and_idempotency() {
        let db = Database::new(":memory:").unwrap();
        let quiet_dev = ModelDevice {
            id: Some("dev-quiet".into()),
            name: "Quiet-Branch-Router".into(),
            ip: "10.8.8.1".into(),
            category: "WAN".into(),
            sensors: vec![SensorType::Ping, SensorType::Bandwidth],
            ..Default::default()
        };
        let chatty_dev = ModelDevice {
            id: Some("dev-chatty".into()),
            name: "Chatty-Core".into(),
            ip: "10.8.8.2".into(),
            category: "Core".into(),
            sensors: vec![SensorType::Ping],
            ..Default::default()
        };
        let qid = db.save_device(&quiet_dev).unwrap();
        let cid = db.save_device(&chatty_dev).unwrap();

        let base = Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 0).unwrap();
        let now = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();

        // Quiet device: 4 samples on Dec 1 (9+ days old -> past default 7d raw retention) + 2 traffic samples
        for (idx, (mins, val)) in [(0, 10.0), (2, 20.0), (6, 30.0), (11, 40.0)].into_iter().enumerate() {
            let ts = (base + ChronoDuration::minutes(mins)).to_rfc3339();
            db.add_channel_sample_detailed(
                Some(&qid),
                Some("core:Ping"),
                Some("Ping RTT"),
                "Quiet-Branch-Router",
                "Ping RTT",
                val,
                None,
                "ms",
                "Up",
                "measured",
                Some("probe-wan"),
                &ts,
                Some(&ts),
            )
            .unwrap();
            db.add_sensor_log(
                Some(&qid),
                "Quiet-Branch-Router",
                "10.8.8.1",
                "Up (10 ms)",
                "Disabled",
                "N/A",
                &ts,
                Some("Up"),
            )
            .unwrap();
            if idx < 2 {
                let ws = (base + ChronoDuration::minutes(mins)).to_rfc3339();
                let we = (base + ChronoDuration::minutes(mins) + ChronoDuration::seconds(60)).to_rfc3339();
                db.record_traffic_volume_sample(
                    &qid,
                    "Quiet-Branch-Router",
                    "core:Bandwidth",
                    8.0,
                    5_000_000,
                    &we,
                    Some(&format!("t-{idx}")),
                    Some(&ws),
                    Some(&we),
                    60.0,
                    "measured_counter",
                    false,
                )
                .unwrap();
            }
        }

        // Chatty device: 60 recent samples on Dec 10 (within retention)
        for i in 0..60 {
            let ts = (now - ChronoDuration::minutes(i)).to_rfc3339();
            db.add_channel_sample_detailed(
                Some(&cid),
                Some("core:Ping"),
                Some("Ping RTT"),
                "Chatty-Core",
                "Ping RTT",
                2.0 + (i as f64 % 5.0),
                None,
                "ms",
                "Up",
                "measured",
                Some("local"),
                &ts,
                Some(&ts),
            )
            .unwrap();
        }

        let policy = RetentionPolicy {
            raw_channel_days: 7,
            raw_logs_days: 14,
            raw_traffic_days: 7,
            rollup_days: 365,
            probe_dedupe_days: 7,
            batch_delete_size: 2000,
        };
        let sum1 = db.compact_and_prune_history(&policy, now).unwrap();
        assert_eq!(sum1.raw_channels_pruned, 4);
        assert_eq!(sum1.raw_traffic_pruned, 2);
        assert!(sum1.channel_rollups_5m_written >= 3);
        assert!(sum1.traffic_rollups_written >= 1);

        // Idempotent second run must prune 0 and produce identical rollup aggregates
        let sum2 = db.compact_and_prune_history(&policy, now).unwrap();
        assert_eq!(sum2.raw_channels_pruned, 0);
        assert_eq!(sum2.raw_traffic_pruned, 0);

        // Stitched series coverage across Nov 30..Dec 11 returns quiet device rollups + accurate <100% coverage
        let start_w = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
        let end_w = Utc.with_ymd_and_hms(2026, 12, 11, 0, 0, 0).unwrap();
        let cov = db
            .query_channel_series_with_coverage(&qid, "Ping RTT", start_w, end_w, 60, 3600)
            .unwrap();
        assert_eq!(cov.raw_samples, 0);
        assert_eq!(cov.rollup_buckets, 1); // all 4 samples fell inside Dec 1 10:00..11:00 UTC hour bucket!
        assert_eq!(cov.observed_buckets, 1);
        assert!(cov.coverage_pct > 0.0 && cov.coverage_pct < 5.0, "Got coverage {}%", cov.coverage_pct);
        assert_eq!(cov.sum_val, Some(100.0)); // 10 + 20 + 30 + 40 preserved cleanly after compaction!

        // Baselines, traffic summary, and weekly report include rolled-up quiet-device history + coverage!
        let devs = db.get_devices().unwrap();
        let tpl = ReportTemplate {
            id: "tpl-weekly-cov".into(),
            name: "Weekly Rollup & Coverage".into(),
            team: "WAN".into(),
            description: "Weekly verification".into(),
            include_sections: vec!["uptime".into(), "traffic".into(), "baselines".into()],
            categories: vec![],
            device_ids: vec![qid.clone()],
            sla_target_pct: 99.0,
            format: "html".into(),
            header_note: String::new(),
            footer_note: String::new(),
            created_at: now.to_rfc3339(),
        };
        let rep = reports_engine::generate_report_for_dates(
            &db,
            &devs,
            &tpl,
            "2026-12-01",
            "2026-12-10",
            None,
            "",
        )
        .unwrap();
        assert!(rep.summary_json["baselines"].as_array().unwrap().iter().any(|b| b["device_id"] == qid));
        assert!(rep.summary_json["series_coverage"].as_array().unwrap().iter().any(|c| c["device_id"] == qid && c["coverage_pct"].as_f64().unwrap() > 0.0));
        let vol = rep.summary_json["devices"][0]["traffic_measured_mb"].as_f64().unwrap();
        assert!((vol - (10_000_000.0 / 1_048_576.0)).abs() < 0.05, "Expected rolled-up traffic ~9.54 MB, got {vol}");
    }

    #[tokio::test]
    async fn p2_1_capability_contracts_cisco_ipsla_and_os_ssh_accuracy() {
        let reg = sensor_lab::get_sensor_registry();
        assert_eq!(reg.len(), 364);
        for spec in reg {
            assert!(!spec.capability_contract.vantage_point.is_empty(), "{}", spec.id);
            assert!(!spec.capability_contract.evidence_type.is_empty(), "{}", spec.id);
            assert!(!spec.capability_contract.fixture_status.is_empty(), "{}", spec.id);
        }

        // cisco_ip_sla MUST NOT masquerade as local PingJitterQos / LiveVerified
        let ip_sla = sensor_lab::find_sensor_by_id("cisco_ip_sla").expect("cisco_ip_sla");
        assert_ne!(ip_sla.adapter, sensor_lab::CollectorAdapter::PingJitterQos);
        assert_ne!(ip_sla.lifecycle, sensor_lab::LifecycleState::LiveVerified);
        assert_eq!(ip_sla.capability_contract.vantage_point, "router_snmp_agent");
        assert!(ip_sla.capability_contract.missing_prerequisite.is_some());

        let stores = sensor_lab::SensorRuntimeStores::new();
        let res = sensor_lab::run_sensor_probe(
            &sensor_lab::SensorRunRequest {
                sensor_id: "cisco_ip_sla".into(),
                target: "127.0.0.1".into(),
                port: Some(1),
                ..Default::default()
            },
            &stores,
            1,
        )
        .await;
        assert_eq!(res.status, sensor_lab::ProbeStatus::Down);

        // Remote SSH host metrics over reachable TCP port 22 must report Blocked with explicit reason_code
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssh_port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let ssh_res = sensor_lab::run_sensor_probe(
            &sensor_lab::SensorRunRequest {
                sensor_id: "ssh_meminfo_v2".into(),
                target: "127.0.0.1".into(),
                port: Some(ssh_port),
                ..Default::default()
            },
            &stores,
            1,
        )
        .await;
        assert_eq!(ssh_res.status, sensor_lab::ProbeStatus::Blocked);
        assert_eq!(ssh_res.error_kind.as_deref(), Some("missing_dependency_or_platform"));
        assert!(ssh_res.summary.contains("SSH daemon reachable"), "Got: {}", ssh_res.summary);
        let _ = srv.await;
    }

    #[tokio::test]
    async fn scheduler_slow_target_isolation_and_ha_history_contract() {
        // 1. Slow-target isolation: 1 blackholed HTTP endpoint sleeping 1500ms must NOT delay fast device or stall cycle beyond budget!
        let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_port = slow_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = slow_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(tokio::time::Duration::from_millis(1500)).await;
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK").await;
                });
            }
        });

        let fast_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fast_port = fast_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = fast_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK").await;
                });
            }
        });

        let db = Database::new(":memory:").unwrap();
        let id_slow = db
            .save_device(&ModelDevice {
                name: "Slow-Endpoint".into(),
                ip: "127.0.0.1".into(),
                category: "Services".into(),
                http_path: Some(format!("http://127.0.0.1:{slow_port}/slow")),
                sensors: vec![SensorType::Http],
                ..Default::default()
            })
            .unwrap();
        let id_fast = db
            .save_device(&ModelDevice {
                name: "Fast-Endpoint".into(),
                ip: "127.0.0.1".into(),
                category: "Services".into(),
                port: Some(fast_port),
                sensors: vec![SensorType::Port],
                ..Default::default()
            })
            .unwrap();

        let devices: SharedDevices = Arc::new(Mutex::new(db.get_devices().unwrap()));
        let sched = SharedSchedulerHealth::default();
        let email = EmailService::new();
        let stores = sensor_lab::SensorRuntimeStores::new();

        let t0 = std::time::Instant::now();
        run_central_poll_cycle(&devices, &db, &email, &stores, &sched, 5.0, 400).await;
        let elapsed_ms = t0.elapsed().as_millis();
        assert!(elapsed_ms < 1000, "Cycle took too long ({elapsed_ms}ms) — slow target stalled healthy device!");

        let sh = sched.read().await.clone();
        assert!(sh.slow_targets_isolated >= 1, "Expected >=1 isolated slow target, got {}", sh.slow_targets_isolated);
        assert_eq!(sh.in_flight_polls, 0);
        let fast_after = db.get_devices().unwrap().into_iter().find(|d| d.id.as_deref() == Some(id_fast.as_str())).unwrap();
        assert_eq!(fast_after.health_status.as_deref(), Some("Up"));
        let slow_after = db.get_devices().unwrap().into_iter().find(|d| d.id.as_deref() == Some(id_slow.as_str())).unwrap();
        assert_ne!(slow_after.health_status.as_deref(), Some("Up"));

        // Verify Scheduler Health, Retention, and Coverage API endpoints via Rocket test client
        let cli = Client::tracked(build_rocket_with_scheduler(devices, db.clone(), email, stores, sched))
            .await
            .unwrap();
        assert_eq!(
            cli.post("/api/login")
                .json(&json!({"username":"admin","password_hash":db::TEST_LOGIN}))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        let sh_json: models::SchedulerHealth = cli.get("/api/system/scheduler-health").dispatch().await.into_json().await.unwrap();
        assert!(sh_json.slow_targets_isolated >= 1);
        let ret_post = cli
            .post("/api/system/retention")
            .header(ContentType::JSON)
            .json(&json!({"raw_channel_days": 10, "raw_logs_days": 21, "raw_traffic_days": 45, "rollup_days": 365, "probe_dedupe_days": 7, "batch_delete_size": 1500}))
            .dispatch()
            .await;
        assert_eq!(ret_post.status(), Status::Ok);
        assert_eq!(cli.post("/api/system/retention/compact").dispatch().await.status(), Status::Ok);

        // 2. HA Per-Table Replication Contract, Lag, Last Recoverable Obs, and Incremental History Tail Replication
        let dir = std::env::temp_dir().join(format!("rp-ha-tail-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_l = Database::new(dir.join("l.db").to_str().unwrap()).unwrap();
        let db_s = Database::new(dir.join("s.db").to_str().unwrap()).unwrap();
        let mut cfg_l = models::ClusterSettings::default();
        cfg_l.enabled = true;
        cfg_l.cluster_id = "ha-tail-test".into();
        cfg_l.node_id = "leader-a".into();
        cfg_l.node_name = "Leader A".into();
        db_l.save_cluster_settings(&cfg_l).unwrap();
        db_l.set_cluster_kv("cluster_term", "2").unwrap();
        db_l.set_cluster_kv("cluster_leader_id", "leader-a").unwrap();

        let mut cfg_s = models::ClusterSettings::default();
        cfg_s.enabled = true;
        cfg_s.cluster_id = "ha-tail-test".into();
        cfg_s.node_id = "standby-b".into();
        cfg_s.node_name = "Standby B".into();
        db_s.save_cluster_settings(&cfg_s).unwrap();

        let did = db_l.save_device(&ModelDevice {
            name: "HA-Core".into(),
            ip: "10.1.1.1".into(),
            category: "Core".into(),
            sensors: vec![SensorType::Ping],
            ..Default::default()
        }).unwrap();
        let obs_ts = "2026-12-09T11:30:00Z";
        db_l.add_channel_sample_detailed(Some(&did), Some("core:Ping"), Some("Ping RTT"), "HA-Core", "Ping RTT", 4.2, None, "ms", "Up", "measured", Some("local"), obs_ts, Some(obs_ts)).unwrap();
        db_l.add_sensor_log(Some(&did), "HA-Core", "10.1.1.1", "Up (4.2ms)", "Disabled", "N/A", obs_ts, Some("Up")).unwrap();
        db_l.open_incident_ticket_for_device(Some(&did), "HA-Core", "10.1.1.1", "HA incident test", "detail", "warning").unwrap();
        assert!(db_l.claim_probe_result_id("res-dedupe-ha-1", "probe-1", &did, obs_ts).unwrap());

        let snap = cluster::build_replication_snapshot(&db_l, &db_l.get_devices().unwrap());
        assert_eq!(snap.last_recoverable_obs_utc.as_deref(), Some(obs_ts));
        assert!(cluster::apply_replication_snapshot(&db_s, &cfg_s, &snap).unwrap());

        // Promoted standby retains recent channel samples, tickets, and probe dedupe receipt!
        assert_eq!(db_s.last_recoverable_observation_utc().as_deref(), Some(obs_ts));
        assert_eq!(db_s.get_tickets().unwrap().len(), 1);
        assert!(!db_s.claim_probe_result_id("res-dedupe-ha-1", "probe-1", &did, obs_ts).unwrap(), "probe dedupe lost across failover!");

        let st_l = cluster::evaluate_cluster_state(&db_l, &db_l.get_devices().unwrap(), Utc::now());
        assert!(st_l.per_table_contract.len() >= 4);
        assert_eq!(st_l.replication_lag_secs, Some(0));
        assert_eq!(st_l.last_recoverable_obs_utc.as_deref(), Some(obs_ts));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
