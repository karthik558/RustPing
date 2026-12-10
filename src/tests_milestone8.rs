use crate::models::{Device, SensorType};
use crate::*;
use rocket::http::{Header, Status};
use rocket::local::asynchronous::Client;
use serde_json::json;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

#[rocket::async_test]
async fn m8_oidc_pkce_site_scoped_rbac_service_tokens_audit_and_backup_restore() {
    let db = Database::new(":memory:").unwrap();
    let dev_hq = Device {
        id: Some("hq-fw-1".into()),
        name: "HQ-Firewall-1".into(),
        ip: "10.1.0.1".into(),
        category: "Security".into(),
        observing_site: Some("Site-HQ".into()),
        sensors: vec![SensorType::Ping],
        ..Device::default()
    };
    let dev_eu = Device {
        id: Some("eu-rtr-1".into()),
        name: "EU-Router-1".into(),
        ip: "10.2.0.1".into(),
        category: "Routing".into(),
        observing_site: Some("Site-EU".into()),
        sensors: vec![SensorType::Ping],
        ..Device::default()
    };
    db.save_device(&dev_hq).unwrap();
    db.save_device(&dev_eu).unwrap();

    let devices: SharedDevices = Arc::new(Mutex::new(vec![dev_hq, dev_eu]));
    let stores = sensor_lab::SensorRuntimeStores::with_db(db.clone());
    let rocket = build_rocket(devices, db.clone(), EmailService::new(), stores);
    let client = Client::tracked(rocket).await.unwrap();

    // 1. Local break-glass admin login always works independently of OIDC
    assert_eq!(
        client
            .post("/api/login")
            .json(&json!({ "username": "admin", "password_hash": db::TEST_LOGIN }))
            .dispatch()
            .await
            .status(),
        Status::Ok
    );

    // 2. Spawn mock OIDC provider verifying PKCE verifier & returning mapped groups + sub
    let oidc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let oidc_addr = oidc_listener.local_addr().unwrap();
    let oidc_base = format!("http://{oidc_addr}");
    let oidc_base_clone = oidc_base.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = oidc_listener.accept().await else {
                break;
            };
            let base = oidc_base_clone.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let (st, body) = if first.contains("/oauth/token") {
                    assert!(req.contains("code_verifier="), "PKCE code_verifier required");
                    (
                        "HTTP/1.1 200 OK",
                        json!({"access_token": "oidc-access-xyz", "token_type": "Bearer"}).to_string(),
                    )
                } else if first.contains("/userinfo") {
                    if req.to_ascii_lowercase().contains("authorization: bearer oidc-access-xyz") {
                        (
                            "HTTP/1.1 200 OK",
                            json!({
                                "iss": base,
                                "sub": "okta-user-991",
                                "email": "hana.hq@corp.local",
                                "preferred_username": "hana.hq",
                                "groups": ["HQ-Operators"]
                            })
                            .to_string(),
                        )
                    } else {
                        ("HTTP/1.1 401 Unauthorized", "{}".into())
                    }
                } else {
                    ("HTTP/1.1 404 Not Found", "{}".into())
                };
                let resp = format!(
                    "{st}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Configure OIDC provider mapped to HQ-Operators -> Role=operator, Site=["Site-HQ"]
    let prov: models::OidcProviderConfig = client
        .post("/api/sso/oidc/providers")
        .json(&json!({
            "name": "Corp-OIDC",
            "issuer_url": oidc_base,
            "authorization_endpoint": format!("{oidc_base}/authorize"),
            "token_endpoint": format!("{oidc_base}/oauth/token"),
            "userinfo_endpoint": format!("{oidc_base}/userinfo"),
            "client_id": "rustping-web",
            "client_secret": "oidc-secret-val",
            "group_role_map": { "HQ-Operators": "operator" },
            "allowed_sites_map": { "HQ-Operators": ["Site-HQ"] },
            "enabled": true
        }))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();

    // 3. Issue a site-scoped Service Identity while logged in as admin, then logout to test isolated auth
    let svc_res: models::ServiceIdentityCreatedResponse = client
        .post("/api/service-identities")
        .json(&json!({
            "name": "hq-sync-bot",
            "role": "operator",
            "allowed_sites": ["Site-HQ"]
        }))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert!(svc_res.token.starts_with("rp_svc_"));

    client.post("/api/logout").dispatch().await;
    assert_eq!(client.get("/devices").dispatch().await.status(), Status::Unauthorized);

    // Service token sees ONLY Site-HQ devices and gets 403 Forbidden trying to touch Site-EU device!
    let svc_devs: Vec<Device> = client
        .get("/devices")
        .header(Header::new("Authorization", format!("Bearer {}", svc_res.token)))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(svc_devs.len(), 1);
    assert_eq!(svc_devs[0].id.as_deref(), Some("hq-fw-1"));

    assert_eq!(
        client
            .post("/devices/eu-rtr-1/probe")
            .header(Header::new("Authorization", format!("Bearer {}", svc_res.token)))
            .dispatch()
            .await
            .status(),
        Status::Forbidden
    );

    // Re-login admin to disable service token -> immediate revocation (401 Unauthorized)
    client
        .post("/api/login")
        .json(&json!({ "username": "admin", "password_hash": db::TEST_LOGIN }))
        .dispatch()
        .await;
    assert_eq!(
        client
            .post(format!("/api/service-identities/{}/toggle", svc_res.identity.id))
            .json(&json!({ "enabled": false }))
            .dispatch()
            .await
            .status(),
        Status::Ok
    );
    client.post("/api/logout").dispatch().await;
    assert_eq!(
        client
            .get("/devices")
            .header(Header::new("Authorization", format!("Bearer {}", svc_res.token)))
            .dispatch()
            .await
            .status(),
        Status::Unauthorized,
        "Disabled service identity must be rejected immediately"
    );

    // 4. Complete PKCE OIDC flow for HQ-Operators -> logs in hana.hq scoped to Site-HQ!
    let start_res: serde_json::Value = client
        .get(format!("/api/sso/oidc/login/{}", prov.id))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    let state = start_res["state"].as_str().unwrap().to_string();
    assert!(start_res["auth_url"].as_str().unwrap().contains("code_challenge_method=S256"));

    let sso_resp = client
        .post("/api/sso/oidc/exchange")
        .json(&json!({ "code": "auth-code-123", "state": state }))
        .dispatch()
        .await;
    assert_eq!(sso_resp.status(), Status::Ok, "OIDC exchange should succeed");
    let sso_user: models::User = sso_resp.into_json().await.unwrap();
    assert_eq!(sso_user.username, "hana.hq");
    assert_eq!(sso_user.role, UserRole::Operator);
    assert_eq!(sso_user.allowed_sites, vec!["Site-HQ".to_string()]);

    // Replaying same state must fail (single-use PKCE state!)
    assert_eq!(
        client
            .post("/api/sso/oidc/exchange")
            .json(&json!({ "code": "auth-code-123", "state": state }))
            .dispatch()
            .await
            .status(),
        Status::Unauthorized
    );

    // OIDC user sees ONLY Site-HQ devices and SLA!
    let oidc_devs: Vec<Device> = client.get("/devices").dispatch().await.into_json().await.unwrap();
    assert_eq!(oidc_devs.len(), 1);
    assert_eq!(oidc_devs[0].id.as_deref(), Some("hq-fw-1"));

    let sla_res: models::SlaSummaryResponse = client
        .get("/api/sla/summary")
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(sla_res.devices.len(), 1);
    assert_eq!(sla_res.devices[0].device_id, "hq-fw-1");

    // 5. Admin exports audit CSV + creates verified hot SQLite backup & runs compatibility check
    client
        .post("/api/login")
        .json(&json!({ "username": "admin", "password_hash": db::TEST_LOGIN }))
        .dispatch()
        .await;
    let compat: serde_json::Value = client
        .get("/api/system/compatibility")
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(compat["probe_protocol_version"], json!("2.0.0"));
    assert_eq!(compat["break_glass_local_login_enabled"], json!(true));

    let audit_csv = client
        .get("/api/audit-logs/export?format=csv")
        .dispatch()
        .await
        .into_string()
        .await
        .unwrap();
    assert!(audit_csv.contains("OIDC_LOGIN"));
    assert!(audit_csv.contains("CREATE_SERVICE_IDENTITY"));

    let bk_path = std::env::temp_dir().join(format!("rustping_m8_bk_{}.db", uuid::Uuid::new_v4()));
    let bk_res: serde_json::Value = client
        .post("/api/system/backup")
        .json(&json!({ "dest_path": bk_path.to_string_lossy() }))
        .dispatch()
        .await
        .into_json()
        .await
        .unwrap();
    assert_eq!(bk_res["integrity_ok"], json!(true));
    assert!(bk_res["size_bytes"].as_u64().unwrap() > 0);
    let _ = std::fs::remove_file(&bk_path);
}

#[test]
fn m8_benchmark_harness_produces_valid_latency_disk_and_memory_metrics() {
    let m = benchmark::run_realistic_benchmark(40, 3);
    assert_eq!(m.device_count, 40);
    assert_eq!(m.cycles, 3);
    assert_eq!(m.total_observations, 120);
    assert!(m.p50_ingest_lag_ms >= 0.0);
    assert!(m.p95_ingest_lag_ms >= m.p50_ingest_lag_ms);
    assert!(m.p99_ingest_lag_ms >= m.p95_ingest_lag_ms);
    assert!(m.sqlite_db_bytes > 0);
}
