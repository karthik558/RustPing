#[cfg(test)]
mod tests {
    use crate::snmpv3::{SnmpCredentials, SnmpValue, SnmpVersion};
    use crate::*;
    use chrono::Utc;
    use rocket::http::Status;
    use rocket::local::asynchronous::Client;
    use serde_json::json;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex as StdMutex};
    use tokio::net::UdpSocket;
    use tokio::sync::Mutex;

    fn ber_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if val.len() < 128 {
            out.push(val.len() as u8);
        } else if val.len() < 256 {
            out.push(0x81);
            out.push(val.len() as u8);
        } else {
            out.push(0x82);
            out.push((val.len() >> 8) as u8);
            out.push((val.len() & 0xff) as u8);
        }
        out.extend_from_slice(val);
        out
    }

    fn ber_int(n: i64) -> Vec<u8> {
        if n == 0 {
            return ber_tlv(0x02, &[0]);
        }
        let be = n.to_be_bytes();
        let mut i = 0;
        while i < 7
            && ((be[i] == 0 && (be[i + 1] & 0x80) == 0)
                || (be[i] == 0xff && (be[i + 1] & 0x80) != 0))
        {
            i += 1;
        }
        ber_tlv(0x02, &be[i..])
    }

    fn ber_uint_tag(tag: u8, n: u64) -> Vec<u8> {
        if n == 0 {
            return ber_tlv(tag, &[0]);
        }
        let be = n.to_be_bytes();
        let mut i = 0;
        while i < 7 && be[i] == 0 {
            i += 1;
        }
        let mut bytes = be[i..].to_vec();
        if (bytes[0] & 0x80) != 0 {
            bytes.insert(0, 0);
        }
        ber_tlv(tag, &bytes)
    }

    fn ber_oid(oid: &[u32]) -> Vec<u8> {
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
        ber_tlv(0x06, &b)
    }

    fn read_tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let tag = *b.first()?;
        let lbyte = *b.get(1)?;
        let (hdr, len) = if lbyte < 0x80 {
            (2usize, lbyte as usize)
        } else {
            let n = (lbyte & 0x7f) as usize;
            if n == 0 || b.len() < 2 + n {
                return None;
            }
            let mut l = 0usize;
            for &x in &b[2..2 + n] {
                l = (l << 8) | (x as usize);
            }
            (2 + n, l)
        };
        if b.len() < hdr + len {
            return None;
        }
        Some((tag, &b[hdr..hdr + len], &b[hdr + len..]))
    }

    async fn spawn_mock_mib_agent(mib_state: Arc<StdMutex<Vec<(Vec<u32>, SnmpValue)>>>) -> u16 {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let pkt = &buf[..n];
                let Some((0x30, msg, _)) = read_tlv(pkt) else { continue; };
                let Some((_, _, rest)) = read_tlv(msg) else { continue; };
                let Some((0x04, comm, rest)) = read_tlv(rest) else { continue; };
                let Some((pdu_tag, pdu_bytes, _)) = read_tlv(rest) else { continue; };
                let Some((0x02, req_id_raw, rest)) = read_tlv(pdu_bytes) else { continue; };
                let Some((_, _, rest)) = read_tlv(rest) else { continue; };
                let Some((_, _, rest)) = read_tlv(rest) else { continue; };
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
                let reply_vb = {
                    let guard = mib_state.lock().unwrap();
                    let mut rows: Vec<_> = guard.iter().collect();
                    rows.sort_by(|a, b| a.0.cmp(&b.0));
                    let found = if pdu_tag == 0xa1 {
                        rows.into_iter().find(|(o, _)| *o > req_oid).cloned()
                    } else {
                        rows.into_iter().find(|(o, _)| *o == req_oid).cloned()
                    };
                    if let Some((oid, val)) = found {
                        let mut inner = ber_oid(&oid);
                        let v_tlv = match val {
                            SnmpValue::Integer(x) => ber_int(x),
                            SnmpValue::OctetString(b) => ber_tlv(0x04, &b),
                            SnmpValue::Counter32(x) => ber_uint_tag(0x41, x as u64),
                            SnmpValue::Unsigned32(x) => ber_uint_tag(0x42, x as u64),
                            SnmpValue::Timeticks(x) => ber_uint_tag(0x43, x as u64),
                            SnmpValue::Counter64(x) => ber_uint_tag(0x46, x),
                            _ => ber_tlv(0x05, &[]),
                        };
                        inner.extend(v_tlv);
                        ber_tlv(0x30, &inner)
                    } else {
                        let mut inner = ber_oid(&req_oid);
                        inner.extend(ber_tlv(0x82, &[]));
                        ber_tlv(0x30, &inner)
                    }
                };
                let vbl = ber_tlv(0x30, &reply_vb);
                let mut pdu_body = Vec::new();
                pdu_body.extend(ber_tlv(0x02, req_id_raw));
                pdu_body.extend(ber_int(0));
                pdu_body.extend(ber_int(0));
                pdu_body.extend(vbl);
                let pdu = ber_tlv(0xa2, &pdu_body);
                let mut msg_body = Vec::new();
                msg_body.extend(ber_int(1));
                msg_body.extend(ber_tlv(0x04, comm));
                msg_body.extend(pdu);
                let reply = ber_tlv(0x30, &msg_body);
                let _ = sock.send_to(&reply, peer).await;
            }
        });
        port
    }

    fn build_switch_mib(
        uptime: u64,
        gi_idx: u32,
        oper_st: i64,
        hspeed: u64,
        hc_in: u64,
        hc_out: u64,
        in_err: u64,
        in_disc: u64,
        rem_name: &str,
    ) -> Vec<(Vec<u32>, SnmpValue)> {
        vec![
            (vec![1,3,6,1,2,1,1,3,0], SnmpValue::Timeticks(uptime as u32)),
            // gi_idx: Gi0/1 with real MAC + IF-MIB + LLDP
            (vec![1,3,6,1,2,1,2,2,1,2,gi_idx], SnmpValue::OctetString(b"GigabitEthernet0/1".to_vec())),
            (vec![1,3,6,1,2,1,31,1,1,1,1,gi_idx], SnmpValue::OctetString(b"Gi0/1".to_vec())),
            (vec![1,3,6,1,2,1,31,1,1,1,18,gi_idx], SnmpValue::OctetString(b"Uplink-to-Core".to_vec())),
            (vec![1,3,6,1,2,1,2,2,1,6,gi_idx], SnmpValue::OctetString(vec![0x00,0x11,0x22,0x33,0x44,0x01])),
            (vec![1,3,6,1,2,1,2,2,1,7,gi_idx], SnmpValue::Integer(1)), // admin up
            (vec![1,3,6,1,2,1,2,2,1,8,gi_idx], SnmpValue::Integer(oper_st)),
            (vec![1,3,6,1,2,1,31,1,1,1,15,gi_idx], SnmpValue::Unsigned32(hspeed as u32)),
            (vec![1,3,6,1,2,1,31,1,1,1,6,gi_idx], SnmpValue::Counter64(hc_in)),
            (vec![1,3,6,1,2,1,31,1,1,1,10,gi_idx], SnmpValue::Counter64(hc_out)),
            (vec![1,3,6,1,2,1,2,2,1,14,gi_idx], SnmpValue::Counter32(in_err as u32)),
            (vec![1,3,6,1,2,1,2,2,1,13,gi_idx], SnmpValue::Counter32(in_disc as u32)),
            // index 99: Loopback with unknown capacity speed=0
            (vec![1,3,6,1,2,1,2,2,1,2,99], SnmpValue::OctetString(b"Loopback0".to_vec())),
            (vec![1,3,6,1,2,1,31,1,1,1,1,99], SnmpValue::OctetString(b"Lo0".to_vec())),
            (vec![1,3,6,1,2,1,2,2,1,6,99], SnmpValue::OctetString(vec![0,0,0,0,0,0])),
            (vec![1,3,6,1,2,1,2,2,1,7,99], SnmpValue::Integer(1)),
            (vec![1,3,6,1,2,1,2,2,1,8,99], SnmpValue::Integer(1)),
            (vec![1,3,6,1,2,1,2,2,1,5,99], SnmpValue::Unsigned32(0)),
            (vec![1,3,6,1,2,1,31,1,1,1,15,99], SnmpValue::Unsigned32(0)),
            // LLDP loc port + rem neighbor on gi_idx
            (vec![1,0,8802,1,1,2,1,3,7,1,3,gi_idx], SnmpValue::OctetString(b"Gi0/1".to_vec())),
            (vec![1,0,8802,1,1,2,1,4,1,1,5,100,gi_idx,1], SnmpValue::OctetString(vec![0xAA,0xBB,0xCC,0xDD,0xEE,0x99])),
            (vec![1,0,8802,1,1,2,1,4,1,1,7,100,gi_idx,1], SnmpValue::OctetString(b"Gi1/0/24".to_vec())),
            (vec![1,0,8802,1,1,2,1,4,1,1,9,100,gi_idx,1], SnmpValue::OctetString(rem_name.as_bytes().to_vec())),
        ]
    }

    #[tokio::test]
    async fn m3_interface_inventory_reconciles_ifindex_shifts_discontinuities_unknown_speed_and_lldp() {
        let db = Database::new(":memory:").unwrap();
        let dev = ModelDevice {
            name: "Edge-SW-1".into(),
            ip: "127.0.0.1".into(),
            category: "Network".into(),
            sensors: vec![SensorType::Snmp],
            ..Default::default()
        };
        let core_dev = ModelDevice {
            name: "Core-Dist-1".into(),
            ip: "10.9.0.1".into(),
            category: "Core".into(),
            sensors: vec![SensorType::Ping],
            ..Default::default()
        };
        let sw_id = db.save_device(&dev).unwrap();
        let core_id = db.save_device(&core_dev).unwrap();
        let mut sw = db.get_devices().unwrap().into_iter().find(|d| d.id.as_deref() == Some(sw_id.as_str())).unwrap();

        let mib = Arc::new(StdMutex::new(build_switch_mib(
            10000, 1, 1, 1000, 1_000_000, 500_000, 2, 0, "Core-Dist-1",
        )));
        let port = spawn_mock_mib_agent(mib.clone()).await;
        sw.port = Some(port);

        let creds = SnmpCredentials {
            version: SnmpVersion::V2c,
            community: "public".into(),
            ..Default::default()
        };

        // Poll 1: initial baseline (ifIndex=1, 1000 Mbps, oper=up)
        let t1 = Utc::now();
        let r1 = interfaces::poll_and_reconcile_interfaces(&db, &sw, port, &creds, t1).await.unwrap();
        assert_eq!(r1.interfaces.len(), 2);
        let gi_1 = r1.interfaces.iter().find(|i| i.if_name == "Gi0/1").unwrap().clone();
        let lo_1 = r1.interfaces.iter().find(|i| i.if_name == "Lo0").unwrap().clone();
        assert_eq!(gi_1.if_index, 1);
        assert_eq!(gi_1.speed_mbps, Some(1000.0));
        assert!(lo_1.speed_mbps.is_none()); // Unknown capacity stays None!
        assert!(lo_1.in_util_pct.is_none());
        assert_eq!(r1.lldp_links.len(), 1);
        assert_eq!(r1.lldp_links[0].remote_device_id.as_deref(), Some(core_id.as_str()));
        assert_eq!(r1.lldp_links[0].link_state, "up");

        // Poll 2 (+1s): Gi0/1 renumbered ifIndex 1 -> 7, flapped Down, speed changed 1000->100, errors +5, discards +4!
        *mib.lock().unwrap() = build_switch_mib(
            10100, 7, 2, 100, 1_125_000, 562_500, 7, 4, "Core-Dist-1",
        );
        let t2 = t1 + chrono::Duration::seconds(1);
        let r2 = interfaces::poll_and_reconcile_interfaces(&db, &sw, port, &creds, t2).await.unwrap();
        let gi_2 = r2.interfaces.iter().find(|i| i.if_name == "Gi0/1").unwrap().clone();
        // Stable interface_id preserved despite ifIndex renumbering!
        assert_eq!(gi_2.interface_id, gi_1.interface_id);
        assert_eq!(gi_2.if_index, 7);
        assert_eq!(gi_2.oper_status, "down");
        assert_eq!(gi_2.flap_count, 1);
        assert_eq!(gi_2.speed_mbps, Some(100.0));
        assert!(!gi_2.discontinuity_detected);
        // 125,000 bytes / 1s = 1,000,000 bps -> 1.0% on 100 Mbps link!
        assert!((gi_2.in_bps.unwrap() - 1_000_000.0).abs() < 10.0);
        assert!((gi_2.in_util_pct.unwrap() - 1.0).abs() < 0.05);
        // Port flap down updates physical LLDP link state to "down"!
        assert_eq!(r2.lldp_links[0].link_state, "down");
        let samples = db.get_interface_samples(&gi_1.interface_id, 10).unwrap();
        assert_eq!(samples[0].in_errors_delta, 5);
        assert_eq!(samples[0].in_discards_delta, 4);

        // Poll 3 (+1s): Counter discontinuity / reboot (sysUpTime resets to 50, hcIn drops to 10_000)
        *mib.lock().unwrap() = build_switch_mib(
            50, 7, 1, 1000, 10_000, 5_000, 0, 0, "Core-Dist-1",
        );
        let t3 = t2 + chrono::Duration::seconds(1);
        let r3 = interfaces::poll_and_reconcile_interfaces(&db, &sw, port, &creds, t3).await.unwrap();
        let gi_3 = r3.interfaces.iter().find(|i| i.if_name == "Gi0/1").unwrap().clone();
        assert!(gi_3.discontinuity_detected);
        assert!(gi_3.in_bps.is_none(), "Discontinuity must suppress bogus rate calculation");
        assert_eq!(gi_3.flap_count, 2);
        assert_eq!(r3.lldp_links[0].link_state, "up");
    }

    #[tokio::test]
    async fn m3_swapped_poll_order_similar_switches_and_site_aware_transitive_dependencies() {
        let db = Database::new(":memory:").unwrap();
        // Register Site B probe
        db.upsert_remote_probe_full("probe-b", "Site-B-Probe", "BranchB", "online", 5, 0, Some("2.0.0"), &[], &[], None).unwrap();

        // Two similar switches in different sites sharing identical IP "10.0.0.1"
        let root_a_id = db.save_device(&ModelDevice {
            name: "Core-GW-A".into(),
            ip: "10.0.0.1".into(),
            category: "SiteA".into(),
            sensors: vec![SensorType::Ping],
            ..Default::default()
        }).unwrap();
        let agg_a_id = db.save_device(&ModelDevice {
            name: "Agg-SW-A".into(),
            ip: "10.0.1.1".into(),
            category: "SiteA".into(),
            parent_device: Some("10.0.0.1".into()),
            sensors: vec![SensorType::Ping],
            ..Default::default()
        }).unwrap();
        let leaf_a_id = db.save_device(&ModelDevice {
            name: "Leaf-AP-A".into(),
            ip: "10.0.2.1".into(),
            category: "SiteA".into(),
            parent_device: Some("Agg-SW-A".into()),
            sensors: vec![SensorType::Ping],
            ..Default::default()
        }).unwrap();

        // Site B device also has upstream ref "10.0.0.1" matching Core-GW-B (NOT Core-GW-A!)
        let root_b_id = db.save_device(&ModelDevice {
            name: "Core-GW-B".into(),
            ip: "10.0.0.1".into(),
            category: "SiteB".into(),
            probe_id: Some("probe-b".into()),
            observing_site: Some("BranchB".into()),
            sensors: vec![SensorType::Ping],
            ..Default::default()
        }).unwrap();
        let leaf_b_id = db.save_device(&ModelDevice {
            name: "Leaf-SW-B".into(),
            ip: "10.0.3.1".into(),
            category: "SiteB".into(),
            probe_id: Some("probe-b".into()),
            observing_site: Some("BranchB".into()),
            parent_device: Some("10.0.0.1".into()),
            sensors: vec![SensorType::Ping],
            ..Default::default()
        }).unwrap();

        // Accidental cycle Cyc-1 <-> Cyc-2 must terminate cleanly with cycle_detected=true
        let cyc1_id = db.save_device(&ModelDevice {
            name: "Cyc-1".into(),
            ip: "10.99.0.1".into(),
            category: "Lab".into(),
            parent_device: Some("Cyc-2".into()),
            sensors: vec![SensorType::Ping],
            ..Default::default()
        }).unwrap();
        let cyc2_id = db.save_device(&ModelDevice {
            name: "Cyc-2".into(),
            ip: "10.99.0.2".into(),
            category: "Lab".into(),
            parent_device: Some("Cyc-1".into()),
            sensors: vec![SensorType::Ping],
            ..Default::default()
        }).unwrap();

        let devs = db.get_devices().unwrap();
        let devs_swapped: Vec<_> = devs.iter().cloned().rev().collect();
        let mut hmap = HashMap::new();
        hmap.insert(root_a_id.clone(), "Down".into());
        hmap.insert(agg_a_id.clone(), "Paused (Dependency)".into());
        hmap.insert(root_b_id.clone(), "Up".into());

        // Forward and swapped poll/inventory order produce identical site-isolated transitive suppressions!
        let sup_fwd = interfaces::compute_transitive_suppressions(&devs, &hmap);
        let sup_rev = interfaces::compute_transitive_suppressions(&devs_swapped, &hmap);
        assert_eq!(sup_fwd, sup_rev);
        assert_eq!(sup_fwd.get(&agg_a_id), Some(&root_a_id));
        assert_eq!(sup_fwd.get(&leaf_a_id), Some(&root_a_id), "Transitive grandchild suppressed even though intermediate Agg is Paused (Dependency)");
        assert!(!sup_fwd.contains_key(&leaf_b_id), "Site B Leaf-B must NOT be suppressed by Site A's shared 10.0.0.1");
        assert!(!cyc1_id.is_empty() && !cyc2_id.is_empty());

        let g = interfaces::compute_dependency_graph_with_health(&devs, &hmap);
        assert!(g.edges.iter().any(|e| e.child_id == cyc1_id && e.cycle_detected));

        // Pipeline execution: Root-A goes Down -> 1 ticket opened; Agg-A & Leaf-A become Paused (Dependency) with 0 tickets!
        let devices_arc: SharedDevices = Arc::new(Mutex::new(devs));
        let email = EmailService::new();
        let stores = sensor_lab::SensorRuntimeStores::new();
        let ts1 = "2026-12-09T12:00:00Z";
        let ack1 = apply_probe_results_pipeline_detailed(
            vec![
                ProbeDeviceResult {
                    result_id: Some("r-root-down".into()),
                    device_id: root_a_id.clone(),
                    device_name: "Core-GW-A".into(),
                    device_ip: "10.0.0.1".into(),
                    health_status: "Down".into(),
                    checked_at_utc: ts1.into(),
                    ..Default::default()
                },
                ProbeDeviceResult {
                    result_id: Some("r-agg-down".into()),
                    device_id: agg_a_id.clone(),
                    device_name: "Agg-SW-A".into(),
                    device_ip: "10.0.1.1".into(),
                    health_status: "Down".into(),
                    checked_at_utc: ts1.into(),
                    ..Default::default()
                },
                ProbeDeviceResult {
                    result_id: Some("r-leaf-down".into()),
                    device_id: leaf_a_id.clone(),
                    device_name: "Leaf-AP-A".into(),
                    device_ip: "10.0.2.1".into(),
                    health_status: "Down".into(),
                    checked_at_utc: ts1.into(),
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
        apply_probe_results_pipeline_detailed(vec![ProbeDeviceResult {
            result_id: Some("confirm-root_a_id-Down".into()), device_id: root_a_id.clone(),
            device_name: "Core-GW-A".into(), device_ip: "10.0.0.1".into(),
            health_status: "Down".into(), checked_at_utc: "2026-12-09T12:00:05Z".into(),
            ..Default::default()
        }], "local", &db, &devices_arc, &email, 5, None, None).await;
        assert_eq!(ack1.applied, 3);
        assert_eq!(db.get_tickets().unwrap().len(), 1);
        assert_eq!(db.get_device_alert_state(&leaf_a_id).unwrap().unwrap().last_health, "Paused (Dependency)");

        // Root-A recovers Up; Leaf-A recovers Up; Agg-A has genuine independent Down fault -> opens Agg-A's ticket cleanly!
        let ts2 = "2026-12-09T12:01:00Z";
        let _ = apply_probe_results_pipeline_detailed(
            vec![
                ProbeDeviceResult {
                    result_id: Some("r-root-up".into()),
                    device_id: root_a_id.clone(),
                    device_name: "Core-GW-A".into(),
                    device_ip: "10.0.0.1".into(),
                    health_status: "Up".into(),
                    checked_at_utc: ts2.into(),
                    ..Default::default()
                },
                ProbeDeviceResult {
                    result_id: Some("r-leaf-up".into()),
                    device_id: leaf_a_id.clone(),
                    device_name: "Leaf-AP-A".into(),
                    device_ip: "10.0.2.1".into(),
                    health_status: "Up".into(),
                    checked_at_utc: ts2.into(),
                    ..Default::default()
                },
                ProbeDeviceResult {
                    result_id: Some("r-agg-real-down".into()),
                    device_id: agg_a_id.clone(),
                    device_name: "Agg-SW-A".into(),
                    device_ip: "10.0.1.1".into(),
                    health_status: "Down".into(),
                    checked_at_utc: ts2.into(),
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
        apply_probe_results_pipeline_detailed(vec![ProbeDeviceResult {
            result_id: Some("confirm-root_a_id-Up".into()), device_id: root_a_id.clone(),
            device_name: "Core-GW-A".into(), device_ip: "10.0.0.1".into(),
            health_status: "Up".into(), checked_at_utc: "2026-12-09T12:01:05Z".into(),
            ..Default::default()
        }], "local", &db, &devices_arc, &email, 5, None, None).await;
        assert_eq!(db.get_device_alert_state(&root_a_id).unwrap().unwrap().last_health, "Up");
        assert!(!db.get_device_alert_state(&root_a_id).unwrap().unwrap().alerted_down);
        apply_probe_results_pipeline_detailed(vec![ProbeDeviceResult {
            result_id: Some("confirm-agg_a_id-Down".into()), device_id: agg_a_id.clone(),
            device_name: "Agg-SW-A".into(), device_ip: "10.0.1.1".into(),
            health_status: "Down".into(), checked_at_utc: "2026-12-09T12:01:06Z".into(),
            ..Default::default()
        }], "local", &db, &devices_arc, &email, 5, None, None).await;
        assert_eq!(db.get_device_alert_state(&agg_a_id).unwrap().unwrap().last_health, "Down");
        assert!(db.get_device_alert_state(&agg_a_id).unwrap().unwrap().alerted_down);
        // Because Agg-A itself is Down, Leaf-A remains suppressed under Agg-A cleanly!
        assert_eq!(db.get_device_alert_state(&leaf_a_id).unwrap().unwrap().last_health, "Paused (Dependency)");

        // Step 3: Agg-A recovers Up -> both Agg-A and Leaf-A clear cleanly to Up!
        let ts3 = "2026-12-09T12:02:00Z";
        let _ = apply_probe_results_pipeline_detailed(
            vec![
                ProbeDeviceResult {
                    result_id: Some("r-agg-up".into()),
                    device_id: agg_a_id.clone(),
                    device_name: "Agg-SW-A".into(),
                    device_ip: "10.0.1.1".into(),
                    health_status: "Up".into(),
                    checked_at_utc: ts3.into(),
                    ..Default::default()
                },
                ProbeDeviceResult {
                    result_id: Some("r-leaf-up-after-agg".into()),
                    device_id: leaf_a_id.clone(),
                    device_name: "Leaf-AP-A".into(),
                    device_ip: "10.0.2.1".into(),
                    health_status: "Up".into(),
                    checked_at_utc: ts3.into(),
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
        apply_probe_results_pipeline_detailed(vec![ProbeDeviceResult {
            result_id: Some("confirm-agg-up".into()), device_id: agg_a_id.clone(),
            device_name: "Agg-SW-A".into(), device_ip: "10.0.1.1".into(),
            health_status: "Up".into(), checked_at_utc: "2026-12-09T12:02:05Z".into(),
            ..Default::default()
        }], "local", &db, &devices_arc, &email, 5, None, None).await;
        assert_eq!(db.get_device_alert_state(&agg_a_id).unwrap().unwrap().last_health, "Up");
        assert!(!db.get_device_alert_state(&agg_a_id).unwrap().unwrap().alerted_down);
        assert_eq!(db.get_device_alert_state(&leaf_a_id).unwrap().unwrap().last_health, "Up");

        // Exercise API routes via Rocket test client
        let cli = Client::tracked(build_rocket(devices_arc, db, email, stores)).await.unwrap();
        assert_eq!(
            cli.post("/api/login")
                .json(&json!({"username":"admin","password_hash":db::TEST_LOGIN}))
                .dispatch()
                .await
                .status(),
            Status::Ok
        );
        assert_eq!(cli.get("/api/interfaces").dispatch().await.status(), Status::Ok);
        assert_eq!(cli.get("/api/topology/lldp-links").dispatch().await.status(), Status::Ok);
        let graph_res: models::DependencyGraphResponse = cli
            .get("/api/dependencies/graph")
            .dispatch()
            .await
            .into_json()
            .await
            .unwrap();
        assert!(graph_res.edges.iter().any(|e| e.child_id == leaf_a_id));
    }
}
