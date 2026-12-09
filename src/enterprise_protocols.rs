// src/enterprise_protocols.rs
//! Native enterprise protocol collectors for:
//! - Windows WMI & Hyper-V (local PowerShell CIM on Windows + remote WS-Man / WinRM SOAP WQL)
//! - VMware vSphere / ESXi (REST API + VI SDK SOAP XML + WBEM CIM-XML)
//! - Amazon Web Services (AWS Signature Version 4 + CloudWatch / EC2 / RDS / ELB / Cost)
//! - Vendor Hardware & Network Appliances (DMTF Redfish, Proxmox VE, FortiGate, NetApp ONTAP,
//!   Dell EMC / HPE 3PAR, Cisco Meraki, Docker Engine, and Vendor Enterprise SNMPv2c/v3 OIDs)

use crate::sensor_lab::{ChannelMetric, ProbeStatus, SensorDefinition, SensorProbeResult, SensorRunRequest};
use crate::snmpv3::{snmp_get, SnmpCredentials};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::Utc;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};
use tokio::process::Command;
use tokio::time::timeout;

fn make_res(
    spec: &SensorDefinition,
    target: &str,
    status: ProbeStatus,
    summary: String,
    latency_ms: u64,
    channels: Vec<ChannelMetric>,
    error_kind: Option<&str>,
) -> SensorProbeResult {
    SensorProbeResult {
        sensor_id: spec.id.clone(),
        sensor_name: spec.name.clone(),
        adapter: spec.adapter.clone(),
        target: target.to_string(),
        status,
        summary,
        latency_ms,
        channels,
        error_kind: error_kind.map(|s| s.to_string()),
        timestamp_utc: Utc::now().to_rfc3339(),
    }
}

fn build_client(url: &str, insecure_tls: bool, timeout_secs: u64) -> Result<reqwest::Client, String> {
    let builder = crate::sensors::http_client_for(url)
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::limited(5))
        .user_agent("RustPing-Enterprise-Collector/2.0");
    let builder = if insecure_tls {
        builder.danger_accept_invalid_certs(true)
    } else {
        builder
    };
    builder.build().map_err(|e| format!("HTTP client build error: {e}"))
}

fn clean_host(input: &str) -> String {
    let s = input.trim();
    let no_scheme = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    no_scheme
        .split('/')
        .next()
        .unwrap_or(no_scheme)
        .split(':')
        .next()
        .unwrap_or(no_scheme)
        .to_string()
}

fn build_base_url(target: &str, default_scheme: &str, default_port: Option<u16>) -> String {
    let t = target.trim();
    if t.starts_with("http://") || t.starts_with("https://") {
        // Keep base scheme://host(:port) if caller passed root or path
        if let Some(scheme_end) = t.find("://") {
            let rest = &t[scheme_end + 3..];
            let host_port = rest.split('/').next().unwrap_or(rest);
            return format!("{}://{}", &t[..scheme_end], host_port);
        }
        return t.trim_end_matches('/').to_string();
    }
    let host = clean_host(t);
    match default_port {
        Some(p) if !t.contains(':') => format!("{default_scheme}://{host}:{p}"),
        _ => format!("{default_scheme}://{}", t.trim_end_matches('/')),
    }
}

/// Extract text values for a namespace-insensitive XML tag `<ns:Tag>value</ns:Tag>` or `<Tag>value</Tag>`.
pub fn extract_xml_tags(xml: &str, tag_local_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = xml.to_ascii_lowercase();
    let target_l = tag_local_name.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(rel_lt) = lower[pos..].find('<') {
        let open_start = pos + rel_lt;
        let after_lt = &lower[open_start + 1..];
        let Some(rel_gt) = after_lt.find('>') else {
            break;
        };
        let tag_header = after_lt[..rel_gt].trim();
        let tag_word = tag_header.split_whitespace().next().unwrap_or("");
        let local = tag_word.rsplit(':').next().unwrap_or(tag_word);
        let content_start = open_start + 1 + rel_gt + 1;
        if local == target_l && !tag_header.ends_with('/') {
            // Look for matching closing </...:tag> or </tag>
            let mut search = content_start;
            while let Some(rel_close) = lower[search..].find("</") {
                let c_start = search + rel_close;
                let rest = &lower[c_start + 2..];
                if let Some(c_gt) = rest.find('>') {
                    let close_name = rest[..c_gt].trim();
                    let close_local = close_name.rsplit(':').next().unwrap_or(close_name);
                    if close_local == target_l {
                        let val = xml[content_start..c_start]
                            .trim()
                            .replace("&amp;", "&")
                            .replace("&lt;", "<")
                            .replace("&gt;", ">")
                            .replace("&quot;", "\"");
                        out.push(val);
                        pos = c_start + 2 + c_gt + 1;
                        break;
                    }
                    search = c_start + 2 + c_gt + 1;
                } else {
                    break;
                }
            }
            if pos <= open_start {
                pos = content_start;
            }
        } else {
            pos = content_start;
        }
    }
    out
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

// =========================================================================
// 1. AWS SigV4 CloudWatch / EC2 / RDS / ELB / EBS / Cost Explorer Collector
// =========================================================================

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn sign_aws_sigv4_headers(
    method: &str,
    host: &str,
    uri: &str,
    canonical_query: &str,
    service: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
    payload: &[u8],
    amz_date: &str,
) -> (String, String, String) {
    let date_stamp = &amz_date[..8];
    let payload_hash = hex_encode(&Sha256::digest(payload));
    let canonical_headers = format!("host:{host}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-date";
    let canonical_request = format!(
        "{method}\n{uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        hex_encode(&Sha256::digest(canonical_request.as_bytes()))
    );
    let k_secret = format!("AWS4{secret_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    let auth_header = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    (auth_header, amz_date.to_string(), payload_hash)
}

pub async fn run_aws_probe(spec: &SensorDefinition, req: &SensorRunRequest) -> SensorProbeResult {
    let start = Instant::now();
    let access_key = req
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok())
        .unwrap_or_default();
    let secret_key = req
        .password
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok())
        .unwrap_or_default();

    if access_key.is_empty() || secret_key.is_empty() {
        return make_res(
            spec,
            &req.target,
            ProbeStatus::Blocked,
            "AWS Access Key ID and Secret Access Key required".into(),
            0,
            vec![],
            Some("unsupported_configuration"),
        );
    }

    let region = req
        .region
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("us-east-1");
    let sid = spec.id.as_str();
    let service = if sid == "aws_cost" { "ce" } else { "monitoring" };

    // Determine target base URL (allow custom endpoint/LocalStack/emulator URLs in target!)
    let t = req.target.trim();
    let (base_url, resource_id) = if t.starts_with("http://") || t.starts_with("https://") {
        let base = build_base_url(t, "https", req.port);
        let id = req.param.as_deref().unwrap_or("").trim().to_string();
        (base, id)
    } else if t.contains("amazonaws.com") || t.contains('.') {
        (build_base_url(t, "https", req.port), req.param.as_deref().unwrap_or("").trim().to_string())
    } else {
        (format!("https://{service}.{region}.amazonaws.com"), t.to_string())
    };

    let host_header = base_url
        .split("://")
        .nth(1)
        .unwrap_or(base_url.as_str())
        .to_string();
    let now = Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let start_iso = (now - chrono::Duration::minutes(15))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let end_iso = now.format("%Y-%m-%dT%H:%M:%SZ").to_string();

    let (namespace, metric_name, dim_name) = match sid {
        "aws_ec2_v2" => ("AWS/EC2", "CPUUtilization", "InstanceId"),
        "aws_rds_v2" => ("AWS/RDS", "CPUUtilization", "DBInstanceIdentifier"),
        "aws_elb_v2" => ("AWS/ApplicationELB", "RequestCount", "LoadBalancer"),
        "aws_ebs_v2" => ("AWS/EBS", "VolumeQueueLength", "VolumeId"),
        _ => ("AWS/EC2", "CPUUtilization", "InstanceId"),
    };

    let query_params: Vec<(&str, String)> = if sid == "aws_alarm_v2" {
        let mut p = vec![
            ("Action", "DescribeAlarms".into()),
            ("Version", "2010-08-01".into()),
        ];
        if !resource_id.is_empty() {
            p.push(("AlarmNames.member.1", resource_id.clone()));
        }
        p
    } else {
        let mut p = vec![
            ("Action", "GetMetricStatistics".into()),
            ("EndTime", end_iso),
            ("MetricName", metric_name.into()),
            ("Namespace", namespace.into()),
            ("Period", "300".into()),
            ("StartTime", start_iso),
            ("Statistics.member.1", "Average".into()),
            ("Version", "2010-08-01".into()),
        ];
        if !resource_id.is_empty() {
            p.push(("Dimensions.member.1.Name", dim_name.into()));
            p.push(("Dimensions.member.1.Value", resource_id.clone()));
        }
        p
    };

    let mut sorted = query_params;
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let canonical_query = sorted
        .iter()
        .map(|(k, v)| format!("{}={}", pct_encode(k), pct_encode(v)))
        .collect::<Vec<_>>()
        .join("&");

    let (auth_header, amz_date_hdr, _) = sign_aws_sigv4_headers(
        "GET",
        &host_header,
        "/",
        &canonical_query,
        service,
        region,
        &access_key,
        &secret_key,
        b"",
        &amz_date,
    );

    let full_url = format!("{base_url}/?{canonical_query}");
    let client = match build_client(&full_url, req.insecure_tls, 8) {
        Ok(c) => c,
        Err(e) => return make_res(spec, &base_url, ProbeStatus::Down, e, 0, vec![], Some("collector_error")),
    };

    match client
        .get(&full_url)
        .header("Authorization", auth_header)
        .header("x-amz-date", amz_date_hdr)
        .send()
        .await
    {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let ms = start.elapsed().as_millis().max(1) as u64;
            let body = resp.text().await.unwrap_or_default();
            if code >= 400 {
                let err_msg = extract_xml_tags(&body, "Message")
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| format!("AWS HTTP {code}"));
                return make_res(spec, &base_url, ProbeStatus::Down, format!("AWS API error ({code}): {err_msg}"), ms, vec![], Some("unreachable_target"));
            }

            if sid == "aws_alarm_v2" {
                let states = extract_xml_tags(&body, "StateValue");
                let alarms = extract_xml_tags(&body, "AlarmName");
                let alarm_count = states.iter().filter(|s| s.as_str() == "ALARM").count();
                let insuff_count = states.iter().filter(|s| s.as_str() == "INSUFFICIENT_DATA").count();
                let status = if alarm_count > 0 {
                    ProbeStatus::Down
                } else if insuff_count > 0 || states.is_empty() {
                    ProbeStatus::Warning
                } else {
                    ProbeStatus::Up
                };
                return make_res(
                    spec,
                    &base_url,
                    status.clone(),
                    format!(
                        "AWS CloudWatch Alarms ({}): {} checked, {} in ALARM ({} ms)",
                        region,
                        alarms.len().max(states.len()),
                        alarm_count,
                        ms
                    ),
                    ms,
                    vec![
                        ChannelMetric {
                            name: "Alarms Checked".into(),
                            value: format!("{}", states.len()),
                            numeric_value: Some(states.len() as f64),
                            unit: "count".into(),
                            status: ProbeStatus::Up,
                        },
                        ChannelMetric {
                            name: "In ALARM State".into(),
                            value: format!("{}", alarm_count),
                            numeric_value: Some(alarm_count as f64),
                            unit: "count".into(),
                            status,
                        },
                    ],
                    None,
                );
            }

            let avgs = extract_xml_tags(&body, "Average");
            let latest_val = avgs.last().and_then(|v| v.parse::<f64>().ok());
            if let Some(val) = latest_val {
                let rounded = (val * 100.0).round() / 100.0;
                make_res(
                    spec,
                    &base_url,
                    ProbeStatus::Up,
                    format!("AWS {} {} = {} ({} ms)", region, metric_name, rounded, ms),
                    ms,
                    vec![ChannelMetric {
                        name: metric_name.to_string(),
                        value: format!("{rounded}"),
                        numeric_value: Some(rounded),
                        unit: if metric_name.contains("CPU") { "%" } else { "value" }.into(),
                        status: ProbeStatus::Up,
                    }],
                    None,
                )
            } else {
                make_res(
                    spec,
                    &base_url,
                    ProbeStatus::Warning,
                    format!("AWS CloudWatch SigV4 HTTP {} · No recent datapoints in last 15m ({} ms)", code, ms),
                    ms,
                    vec![],
                    None,
                )
            }
        }
        Err(e) => make_res(
            spec,
            &base_url,
            ProbeStatus::Down,
            format!("AWS endpoint unreachable: {e}"),
            start.elapsed().as_millis().max(1) as u64,
            vec![],
            Some("unreachable_target"),
        ),
    }
}

// =========================================================================
// 2. Windows WMI & Hyper-V Collector (Local PowerShell CIM + WinRM WS-Man)
// =========================================================================

pub fn wmi_wql_for_sensor(sensor_id: &str, custom_param: Option<&str>) -> (&'static str, String) {
    if sensor_id == "wmi_custom" || sensor_id == "wmi_custom_string" {
        if let Some(p) = custom_param.map(str::trim).filter(|s| !s.is_empty()) {
            let safe = if p.to_ascii_uppercase().starts_with("SELECT ") {
                p.to_string()
            } else {
                format!("SELECT Name, Status FROM Win32_Service WHERE Name LIKE '%{}%'", p.replace('\'', ""))
            };
            return ("root\\cimv2", safe);
        }
    }
    if sensor_id.starts_with("hyper_v") {
        if sensor_id.contains("virtual_machine") {
            return ("root\\virtualization\\v2", "SELECT ElementName, EnabledState, HealthState FROM Msvm_ComputerSystem".into());
        }
        if sensor_id.contains("network") {
            return ("root\\cimv2", "SELECT Name, BytesTotalPersec FROM Win32_PerfFormattedData_NvspNicStats_HyperVVirtualNetworkAdapter".into());
        }
        if sensor_id.contains("shared_volume") || sensor_id.contains("storage") {
            return ("root\\cimv2", "SELECT DeviceID, FreeSpace, Size FROM Win32_LogicalDisk WHERE DriveType=3".into());
        }
        return ("root\\cimv2", "SELECT Name, NumberOfLogicalProcessors, TotalPhysicalMemory FROM Win32_ComputerSystem".into());
    }
    if sensor_id.contains("cpu") {
        ("root\\cimv2", "SELECT LoadPercentage, Name FROM Win32_Processor".into())
    } else if sensor_id.contains("memory") || sensor_id.contains("pagefile") {
        ("root\\cimv2", "SELECT FreePhysicalMemory, TotalVisibleMemorySize FROM Win32_OperatingSystem".into())
    } else if sensor_id.contains("disk") || sensor_id.contains("volume") || sensor_id.contains("hdd") {
        ("root\\cimv2", "SELECT DeviceID, FreeSpace, Size FROM Win32_LogicalDisk WHERE DriveType=3".into())
    } else if sensor_id.contains("service") {
        ("root\\cimv2", "SELECT Name, State FROM Win32_Service".into())
    } else if sensor_id.contains("uptime") {
        ("root\\cimv2", "SELECT SystemUpTime FROM Win32_PerfFormattedData_PerfOS_System".into())
    } else if sensor_id.contains("network") {
        ("root\\cimv2", "SELECT Name, BytesTotalPersec, CurrentBandwidth FROM Win32_PerfFormattedData_Tcpip_NetworkInterface".into())
    } else {
        ("root\\cimv2", "SELECT CSName, Caption, FreePhysicalMemory, TotalVisibleMemorySize FROM Win32_OperatingSystem".into())
    }
}

pub async fn run_winrm_wql(
    target: &str,
    port: u16,
    username: &str,
    password: &str,
    namespace: &str,
    wql: &str,
    insecure_tls: bool,
) -> Result<(String, u64), String> {
    let scheme = if port == 5986 { "https" } else { "http" };
    let url = if target.starts_with("http://") || target.starts_with("https://") {
        if target.contains("/wsman") {
            target.to_string()
        } else {
            format!("{}/wsman", target.trim_end_matches('/'))
        }
    } else {
        let host = clean_host(target);
        format!("{scheme}://{host}:{port}/wsman")
    };

    let msg_id = uuid::Uuid::new_v4().to_string();
    let ns_uri = format!(
        "http://schemas.microsoft.com/wbem/wsman/1/wmi/{}",
        namespace.replace('\\', "/")
    );
    let soap_envelope = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration"
            xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">
  <s:Header>
    <wsa:To>{url_esc}</wsa:To>
    <wsman:ResourceURI s:mustUnderstand="true">{ns_uri}/*</wsman:ResourceURI>
    <wsa:ReplyTo><wsa:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo>
    <wsa:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate</wsa:Action>
    <wsman:MaxEnvelopeSize s:mustUnderstand="true">153600</wsman:MaxEnvelopeSize>
    <wsa:MessageID>uuid:{msg_id}</wsa:MessageID>
    <wsman:OptimizeEnumeration/>
    <wsman:MaxElements>64</wsman:MaxElements>
  </s:Header>
  <s:Body>
    <wsen:Enumerate>
      <wsman:Filter Dialect="http://schemas.microsoft.com/wbem/wsman/1/WQL">{wql_esc}</wsman:Filter>
    </wsen:Enumerate>
  </s:Body>
</s:Envelope>"#,
        url_esc = xml_escape(&url),
        wql_esc = xml_escape(wql)
    );

    let client = build_client(&url, insecure_tls, 8)?;
    let start = Instant::now();
    let auth_val = format!("Basic {}", BASE64.encode(format!("{username}:{password}")));
    let resp = client
        .post(&url)
        .header("Content-Type", "application/soap+xml;charset=UTF-8")
        .header("Authorization", auth_val)
        .body(soap_envelope)
        .send()
        .await
        .map_err(|e| format!("WinRM request error: {e}"))?;
    let code = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    let ms = start.elapsed().as_millis().max(1) as u64;
    if code >= 400 {
        return Err(format!("WinRM HTTP {code} from {url}"));
    }
    Ok((text, ms))
}

pub async fn run_wmi_hyperv_probe(
    spec: &SensorDefinition,
    req: &SensorRunRequest,
) -> SensorProbeResult {
    let host = clean_host(&req.target);
    let is_local = host == "127.0.0.1" || host == "localhost" || host == "::1" || host.is_empty();
    let start = Instant::now();

    if cfg!(target_os = "windows") && is_local && req.username.as_deref().unwrap_or("").is_empty() {
        let (_, wql) = wmi_wql_for_sensor(&spec.id, req.param.as_deref());
        let ps = format!(
            "Get-CimInstance -Query \"{}\" | Select-Object -First 8 | ConvertTo-Json -Compress",
            wql.replace('"', "")
        );
        if let Ok(Ok(out)) = timeout(
            Duration::from_secs(5),
            Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
                .output(),
        )
        .await
        {
            let ms = start.elapsed().as_millis().max(1) as u64;
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if out.status.success() && !text.is_empty() {
                return make_res(
                    spec,
                    "localhost",
                    ProbeStatus::Up,
                    format!("Windows CIM WMI OK ({ms} ms)"),
                    ms,
                    vec![],
                    None,
                );
            }
        }
    }

    let username = req.username.as_deref().unwrap_or("").trim();
    let password = req.password.as_deref().unwrap_or("");
    if username.is_empty() || password.is_empty() {
        return make_res(
            spec,
            &req.target,
            ProbeStatus::Blocked,
            "Blocked on non-Windows host without WinRM credentials (username/password required)".into(),
            0,
            vec![],
            Some("missing_dependency_or_platform"),
        );
    }

    let port = req.port.unwrap_or(5985);
    let (ns, wql) = wmi_wql_for_sensor(&spec.id, req.param.as_deref());
    match run_winrm_wql(
        &req.target,
        port,
        username,
        password,
        ns,
        &wql,
        req.insecure_tls,
    )
    .await
    {
        Ok((xml, ms)) => {
            let mut channels = Vec::new();
            let mut summary_parts = Vec::new();
            for tag in [
                "LoadPercentage",
                "FreePhysicalMemory",
                "TotalVisibleMemorySize",
                "FreeSpace",
                "Size",
                "SystemUpTime",
                "BytesTotalPersec",
            ] {
                let vals = extract_xml_tags(&xml, tag);
                if let Some(first) = vals.first().and_then(|v| v.parse::<f64>().ok()) {
                    let unit = match tag {
                        "LoadPercentage" => "%",
                        "FreePhysicalMemory" | "TotalVisibleMemorySize" => "KB",
                        "FreeSpace" | "Size" => "bytes",
                        "SystemUpTime" => "s",
                        _ => "value",
                    };
                    channels.push(ChannelMetric {
                        name: tag.to_string(),
                        value: format!("{first}"),
                        numeric_value: Some(first),
                        unit: unit.into(),
                        status: ProbeStatus::Up,
                    });
                    summary_parts.push(format!("{tag}={first}"));
                }
            }
            if spec.id.starts_with("hyper_v") && spec.id.contains("virtual_machine") {
                let vms = extract_xml_tags(&xml, "ElementName");
                let states = extract_xml_tags(&xml, "EnabledState");
                let running = states.iter().filter(|s| s.as_str() == "2").count();
                channels.push(ChannelMetric {
                    name: "Hyper-V VMs".into(),
                    value: format!("{} ({running} running)", vms.len()),
                    numeric_value: Some(vms.len() as f64),
                    unit: "vms".into(),
                    status: ProbeStatus::Up,
                });
                summary_parts.push(format!("{} Hyper-V VMs ({running} running)", vms.len()));
            }
            let summary = if summary_parts.is_empty() {
                format!("WinRM/WMI query succeeded on {}:{} ({ms} ms)", clean_host(&req.target), port)
            } else {
                format!("WinRM WMI: {} ({ms} ms)", summary_parts.join(" · "))
            };
            make_res(spec, &req.target, ProbeStatus::Up, summary, ms, channels, None)
        }
        Err(e) => make_res(
            spec,
            &req.target,
            ProbeStatus::Down,
            e,
            start.elapsed().as_millis().max(1) as u64,
            vec![],
            Some("unreachable_target"),
        ),
    }
}

// =========================================================================
// 3. VMware vSphere REST / VI SDK SOAP / WBEM Collector
// =========================================================================

pub async fn run_vmware_probe(spec: &SensorDefinition, req: &SensorRunRequest) -> SensorProbeResult {
    let start = Instant::now();
    let default_port = if spec.id.contains("wbem") { Some(5989) } else { req.port };
    let base = build_base_url(&req.target, "https", default_port);
    let client = match build_client(&base, req.insecure_tls, 8) {
        Ok(c) => c,
        Err(e) => return make_res(spec, &base, ProbeStatus::Down, e, 0, vec![], Some("collector_error")),
    };
    let username = req.username.as_deref().unwrap_or("").trim();
    let password = req.password.as_deref().unwrap_or("");

    // Mode A: SOAP VI SDK (`/sdk`)
    if spec.id.contains("soap") {
        let sdk_url = format!("{base}/sdk");
        let soap = r#"<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:urn="urn:vim25">
  <soapenv:Body>
    <urn:RetrieveServiceContent>
      <urn:_this type="ServiceInstance">ServiceInstance</urn:_this>
    </urn:RetrieveServiceContent>
  </soapenv:Body>
</soapenv:Envelope>"#;
        let mut r = client
            .post(&sdk_url)
            .header("Content-Type", "text/xml; charset=utf-8")
            .header("SOAPAction", "\"urn:vim25/7.0\"")
            .body(soap);
        if !username.is_empty() {
            r = r.basic_auth(username, Some(password));
        }
        return match r.send().await {
            Ok(resp) => {
                let code = resp.status().as_u16();
                let ms = start.elapsed().as_millis().max(1) as u64;
                let xml = resp.text().await.unwrap_or_default();
                if code >= 400 {
                    return make_res(spec, &sdk_url, ProbeStatus::Down, format!("VMware SOAP HTTP {code}"), ms, vec![], Some("unreachable_target"));
                }
                let full_name = extract_xml_tags(&xml, "fullName")
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| "VMware VI SDK".into());
                let api_ver = extract_xml_tags(&xml, "apiVersion")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                make_res(
                    spec,
                    &sdk_url,
                    ProbeStatus::Up,
                    format!("{full_name} {api_ver} SOAP OK ({ms} ms)"),
                    ms,
                    vec![ChannelMetric {
                        name: "API Latency".into(),
                        value: format!("{ms} ms"),
                        numeric_value: Some(ms as f64),
                        unit: "ms".into(),
                        status: ProbeStatus::Up,
                    }],
                    None,
                )
            }
            Err(e) => make_res(
                spec,
                &sdk_url,
                ProbeStatus::Down,
                format!("VMware SOAP connection failed: {e}"),
                start.elapsed().as_millis().max(1) as u64,
                vec![],
                Some("unreachable_target"),
            ),
        };
    }

    // Mode B: WBEM CIM-XML (`/cimom`)
    if spec.id.contains("wbem") {
        let cim_url = format!("{base}/cimom");
        let cim_req = r#"<?xml version="1.0" encoding="utf-8"?>
<CIM CIMVERSION="2.0" DTDVERSION="2.0"><MESSAGE ID="1001" PROTOCOLVERSION="1.0"><SIMPLEREQ><IMETHODCALL NAME="EnumerateInstances"><LOCALNAMESPACEPATH><NAMESPACE NAME="root"/><NAMESPACE NAME="cimv2"/></LOCALNAMESPACEPATH><IPARAMVALUE NAME="ClassName"><CLASSNAME NAME="CIM_NumericSensor"/></IPARAMVALUE></IMETHODCALL></SIMPLEREQ></MESSAGE></CIM>"#;
        let mut r = client
            .post(&cim_url)
            .header("Content-Type", "application/xml; charset=utf-8")
            .header("CIMOperation", "MethodCall")
            .header("CIMMethod", "EnumerateInstances")
            .body(cim_req);
        if !username.is_empty() {
            r = r.basic_auth(username, Some(password));
        }
        return match r.send().await {
            Ok(resp) => {
                let code = resp.status().as_u16();
                let ms = start.elapsed().as_millis().max(1) as u64;
                let text = resp.text().await.unwrap_or_default();
                if code >= 400 {
                    return make_res(spec, &cim_url, ProbeStatus::Down, format!("WBEM HTTP {code}"), ms, vec![], Some("unreachable_target"));
                }
                let instances = extract_xml_tags(&text, "INSTANCE").len();
                make_res(
                    spec,
                    &cim_url,
                    ProbeStatus::Up,
                    format!("VMware WBEM CIM-XML OK ({instances} sensors, {ms} ms)"),
                    ms,
                    vec![ChannelMetric {
                        name: "CIM Sensors".into(),
                        value: format!("{instances}"),
                        numeric_value: Some(instances as f64),
                        unit: "count".into(),
                        status: ProbeStatus::Up,
                    }],
                    None,
                )
            }
            Err(e) => make_res(spec, &cim_url, ProbeStatus::Down, format!("WBEM failed: {e}"), start.elapsed().as_millis().max(1) as u64, vec![], Some("unreachable_target")),
        };
    }

    // Mode C: vSphere Automation REST API (`/api/session` + `/api/vcenter/*`)
    let mut session_id: Option<String> = None;
    if !username.is_empty() {
        let sess_url = format!("{base}/api/session");
        if let Ok(resp) = client.post(&sess_url).basic_auth(username, Some(password)).send().await {
            if resp.status().is_success() {
                if let Ok(tok) = resp.json::<serde_json::Value>().await {
                    session_id = tok
                        .as_str()
                        .map(ToOwned::to_owned)
                        .or_else(|| tok.get("value").and_then(|v| v.as_str()).map(ToOwned::to_owned));
                }
            }
        }
    }

    let endpoint = if spec.id.contains("datastore") {
        "/api/vcenter/datastore"
    } else if spec.id.contains("virtual_machine") {
        "/api/vcenter/vm"
    } else {
        "/api/vcenter/host"
    };
    let full = format!("{base}{endpoint}");
    let mut r = client.get(&full);
    if let Some(ref sid) = session_id {
        r = r.header("vmware-api-session-id", sid);
    } else if !username.is_empty() {
        r = r.basic_auth(username, Some(password));
    }

    match r.send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let ms = start.elapsed().as_millis().max(1) as u64;
            let body = resp.text().await.unwrap_or_default();
            if code >= 400 {
                return make_res(spec, &full, ProbeStatus::Down, format!("vSphere REST HTTP {code}"), ms, vec![], Some("unreachable_target"));
            }
            let json: serde_json::Value = serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
            let arr = json
                .as_array()
                .or_else(|| json.get("value").and_then(|v| v.as_array()));
            let count = arr.map(|a| a.len()).unwrap_or(0);
            let mut channels = vec![ChannelMetric {
                name: "Objects".into(),
                value: format!("{count}"),
                numeric_value: Some(count as f64),
                unit: "count".into(),
                status: ProbeStatus::Up,
            }];
            let mut extra = String::new();
            if let Some(items) = arr {
                if spec.id.contains("datastore") {
                    if let Some(first) = items.first() {
                        if let (Some(cap), Some(free)) = (
                            first.get("capacity").and_then(|v| v.as_f64()),
                            first.get("free_space").and_then(|v| v.as_f64()),
                        ) {
                            if cap > 0.0 {
                                let pct = ((free / cap) * 1000.0).round() / 10.0;
                                channels.push(ChannelMetric {
                                    name: "Free Space".into(),
                                    value: format!("{pct}%"),
                                    numeric_value: Some(pct),
                                    unit: "%".into(),
                                    status: if pct < 10.0 { ProbeStatus::Warning } else { ProbeStatus::Up },
                                });
                                extra = format!(" · Free {pct}%");
                            }
                        }
                    }
                } else if spec.id.contains("virtual_machine") {
                    let on = items
                        .iter()
                        .filter(|v| v.get("power_state").and_then(|s| s.as_str()) == Some("POWERED_ON"))
                        .count();
                    channels.push(ChannelMetric {
                        name: "Powered On VMs".into(),
                        value: format!("{on}"),
                        numeric_value: Some(on as f64),
                        unit: "vms".into(),
                        status: ProbeStatus::Up,
                    });
                    extra = format!(" · {on} powered on");
                }
            }
            make_res(
                spec,
                &full,
                ProbeStatus::Up,
                format!("VMware vSphere REST: {count} items{extra} ({ms} ms)"),
                ms,
                channels,
                None,
            )
        }
        Err(e) => make_res(
            spec,
            &full,
            ProbeStatus::Down,
            format!("VMware REST unreachable: {e}"),
            start.elapsed().as_millis().max(1) as u64,
            vec![],
            Some("unreachable_target"),
        ),
    }
}

// =========================================================================
// 4. Vendor-Specific Hardware & Network Appliances (Redfish, Proxmox,
//    FortiGate, NetApp, Dell/HPE, Cisco Meraki, Docker, Vendor SNMP)
// =========================================================================

pub async fn run_vendor_hardware_probe(
    spec: &SensorDefinition,
    req: &SensorRunRequest,
) -> SensorProbeResult {
    let start = Instant::now();
    let sid = spec.id.as_str();

    // A. Vendor SNMP Enterprise Sensors (v2c or v3)
    if sid.starts_with("snmp_") || sid == "cisco_ip_sla" || sid == "cisco_wlc_access_point_overview" {
        let host = clean_host(&req.target);
        let port = req.port.unwrap_or(161);
        let creds = SnmpCredentials::parse_from_fields(
            req.snmp_version.as_deref(),
            req.community.as_deref(),
            req.snmp_username.as_deref().or(req.username.as_deref()),
            req.snmp_security_level.as_deref(),
            req.snmp_auth_protocol.as_deref(),
            req.snmp_auth_password.as_deref().or(req.password.as_deref()),
            req.snmp_priv_protocol.as_deref(),
            req.snmp_priv_password.as_deref(),
        );
        let oid: Vec<u32> = if let Some(custom) = req.param.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            crate::snmpv3::parse_oid(custom).unwrap_or_else(|_| vec![1,3,6,1,2,1,1,3,0])
        } else if sid == "snmp_apc_hardware" {
            vec![1,3,6,1,4,1,318,1,1,1,4,2,3,0] // upsAdvOutputLoad
        } else if sid.starts_with("snmp_synology") {
            vec![1,3,6,1,4,1,6574,1,1,0] // systemStatus
        } else if sid.starts_with("snmp_qnap") {
            vec![1,3,6,1,4,1,24681,1,2,5,0] // CPU/system temp
        } else if sid.starts_with("snmp_juniper") {
            vec![1,3,6,1,4,1,2636,3,1,13,1,8,9,1,0,0] // jnxOperatingCPU
        } else if sid.starts_with("snmp_buffalo") {
            vec![1,3,6,1,4,1,5227,27,1,1,0]
        } else if sid == "cisco_ip_sla" {
            vec![1,3,6,1,4,1,9,9,42,1,2,10,1,1,1]
        } else if sid == "cisco_wlc_access_point_overview" {
            vec![1,3,6,1,4,1,9,9,109,1,1,1,1,8,1]
        } else {
            vec![1,3,6,1,2,1,1,3,0]
        };

        return match snmp_get(&host, port, &creds, &oid).await {
            Ok(val) => {
                let ms = start.elapsed().as_millis().max(1) as u64;
                let disp = val.display();
                let num = val.as_f64();
                make_res(
                    spec,
                    &format!("{host}:{port}"),
                    ProbeStatus::Up,
                    format!("{} OID {} = {disp} ({ms} ms)", spec.name, crate::snmpv3::format_oid(&oid)),
                    ms,
                    vec![ChannelMetric {
                        name: spec.name.clone(),
                        value: disp,
                        numeric_value: num,
                        unit: "value".into(),
                        status: ProbeStatus::Up,
                    }],
                    None,
                )
            }
            Err(e) => make_res(
                spec,
                &format!("{host}:{port}"),
                ProbeStatus::Down,
                e,
                start.elapsed().as_millis().max(1) as u64,
                vec![],
                Some("unreachable_target"),
            ),
        };
    }

    let default_port = if sid.starts_with("proxmox_") {
        Some(8006)
    } else if sid == "docker_container_status" {
        Some(2375)
    } else {
        req.port
    };
    let scheme = if sid == "docker_container_status" { "http" } else { "https" };
    let base = build_base_url(&req.target, scheme, default_port);
    let client = match build_client(&base, req.insecure_tls, 8) {
        Ok(c) => c,
        Err(e) => return make_res(spec, &base, ProbeStatus::Down, e, 0, vec![], Some("collector_error")),
    };

    let path = if sid == "redfish_temperature" {
        "/redfish/v1/Chassis/1/Thermal"
    } else if sid == "redfish_fan_status" {
        "/redfish/v1/Chassis/1/Thermal"
    } else if sid == "redfish_power_supply" {
        "/redfish/v1/Chassis/1/Power"
    } else if sid == "redfish_virtual_disk" {
        "/redfish/v1/Systems/1/Storage"
    } else if sid.starts_with("redfish_") {
        "/redfish/v1/Systems/1"
    } else if sid.starts_with("proxmox_") {
        "/api2/json/cluster/resources"
    } else if sid == "fortigate_vpn_overview" {
        "/api/v2/monitor/vpn/ipsec"
    } else if sid.starts_with("fortigate_") {
        "/api/v2/monitor/system/resource/usage"
    } else if sid.starts_with("netapp_") {
        if sid.contains("aggregate") {
            "/api/storage/aggregates"
        } else if sid.contains("volume") {
            "/api/storage/volumes"
        } else {
            "/api/cluster"
        }
    } else if sid == "docker_container_status" {
        "/containers/json?all=1"
    } else if sid.starts_with("cisco_meraki") {
        "/api/v1/organizations"
    } else if sid.starts_with("dell_emc") {
        "/api/types/system/instances"
    } else if sid.starts_with("hpe_3par") {
        "/api/v1/system"
    } else {
        "/"
    };

    let url = format!("{base}{path}");
    let mut builder = client.get(&url);
    if let (Some(u), Some(p)) = (req.username.as_deref(), req.password.as_deref()) {
        if sid.starts_with("fortigate_") && !p.is_empty() {
            builder = builder.bearer_auth(p);
        } else if sid.starts_with("cisco_meraki") && !p.is_empty() {
            builder = builder.header("X-Cisco-Meraki-API-Key", p);
        } else if sid.starts_with("proxmox_") && !p.is_empty() && p.contains('=') {
            builder = builder.header("Authorization", format!("PVEAPIToken={p}"));
        } else if !u.is_empty() {
            builder = builder.basic_auth(u, Some(p));
        } else if !p.is_empty() {
            builder = builder.bearer_auth(p);
        }
    }

    match builder.send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let ms = start.elapsed().as_millis().max(1) as u64;
            let body = resp.text().await.unwrap_or_default();
            if code >= 400 {
                return make_res(
                    spec,
                    &url,
                    ProbeStatus::Down,
                    format!("{} HTTP {code}", spec.name),
                    ms,
                    vec![],
                    Some("unreachable_target"),
                );
            }
            let json: serde_json::Value = serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
            let mut channels = Vec::new();
            let mut status = ProbeStatus::Up;
            let mut summary = format!("{} REST HTTP {code} ({ms} ms)", spec.name);

            if sid.starts_with("redfish_") {
                if let Some(health) = json
                    .get("Status")
                    .and_then(|s| s.get("Health").or_else(|| s.get("HealthRollup")))
                    .and_then(|v| v.as_str())
                {
                    if health.eq_ignore_ascii_case("Critical") {
                        status = ProbeStatus::Down;
                    } else if health.eq_ignore_ascii_case("Warning") {
                        status = ProbeStatus::Warning;
                    }
                    summary = format!("Redfish Health: {health} ({ms} ms)");
                }
                if let Some(temps) = json.get("Temperatures").and_then(|v| v.as_array()) {
                    let max_c = temps
                        .iter()
                        .filter_map(|t| t.get("ReadingCelsius").and_then(|v| v.as_f64()))
                        .fold(0.0_f64, f64::max);
                    if max_c > 0.0 {
                        channels.push(ChannelMetric {
                            name: "Max Temperature".into(),
                            value: format!("{max_c} °C"),
                            numeric_value: Some(max_c),
                            unit: "°C".into(),
                            status: if max_c > 85.0 { ProbeStatus::CriticalOrDown() } else { ProbeStatus::Up },
                        });
                        summary = format!("Redfish Thermal Max {max_c} °C across {} sensors ({ms} ms)", temps.len());
                    }
                }
                if let Some(fans) = json.get("Fans").and_then(|v| v.as_array()) {
                    if let Some(rpm) = fans.first().and_then(|f| f.get("Reading").and_then(|v| v.as_f64())) {
                        channels.push(ChannelMetric {
                            name: "Primary Fan Speed".into(),
                            value: format!("{rpm} RPM"),
                            numeric_value: Some(rpm),
                            unit: "RPM".into(),
                            status: ProbeStatus::Up,
                        });
                        summary = format!("Redfish Fans ({} units, {rpm} RPM, {ms} ms)", fans.len());
                    }
                }
                if let Some(psus) = json.get("PowerSupplies").and_then(|v| v.as_array()) {
                    let watts: f64 = psus
                        .iter()
                        .filter_map(|p| p.get("LastPowerOutputWatts").and_then(|v| v.as_f64()))
                        .sum();
                    channels.push(ChannelMetric {
                        name: "PSU Power Draw".into(),
                        value: format!("{watts} W"),
                        numeric_value: Some(watts),
                        unit: "W".into(),
                        status: ProbeStatus::Up,
                    });
                    summary = format!("Redfish Power ({} PSUs, {watts} W, {ms} ms)", psus.len());
                }
            } else if sid.starts_with("proxmox_") {
                if let Some(items) = json.get("data").and_then(|v| v.as_array()) {
                    let nodes = items.iter().filter(|x| x.get("type").and_then(|v| v.as_str()) == Some("node")).count();
                    let vms = items.iter().filter(|x| matches!(x.get("type").and_then(|v| v.as_str()), Some("qemu" | "lxc")) && x.get("status").and_then(|v| v.as_str()) == Some("running")).count();
                    channels.push(ChannelMetric {
                        name: "Online Nodes".into(),
                        value: format!("{nodes}"),
                        numeric_value: Some(nodes as f64),
                        unit: "count".into(),
                        status: ProbeStatus::Up,
                    });
                    channels.push(ChannelMetric {
                        name: "Running VMs/CTs".into(),
                        value: format!("{vms}"),
                        numeric_value: Some(vms as f64),
                        unit: "count".into(),
                        status: ProbeStatus::Up,
                    });
                    summary = format!("Proxmox VE: {nodes} nodes, {vms} running guests ({ms} ms)");
                }
            } else if sid.starts_with("fortigate_") {
                let cpu = json
                    .get("results")
                    .and_then(|r| r.get("cpu"))
                    .and_then(|c| c.get("current").and_then(|v| v.as_f64()));
                let mem = json
                    .get("results")
                    .and_then(|r| r.get("mem"))
                    .and_then(|m| m.get("current").and_then(|v| v.as_f64()));
                if let Some(c) = cpu {
                    channels.push(ChannelMetric {
                        name: "FortiGate CPU".into(),
                        value: format!("{c}%"),
                        numeric_value: Some(c),
                        unit: "%".into(),
                        status: ProbeStatus::Up,
                    });
                }
                if let Some(m) = mem {
                    channels.push(ChannelMetric {
                        name: "FortiGate Memory".into(),
                        value: format!("{m}%"),
                        numeric_value: Some(m),
                        unit: "%".into(),
                        status: ProbeStatus::Up,
                    });
                }
                if let Some(c) = cpu {
                    summary = format!("FortiGate CPU {c}% ({ms} ms)");
                }
            } else if sid == "docker_container_status" {
                if let Some(arr) = json.as_array() {
                    let running = arr
                        .iter()
                        .filter(|c| c.get("State").and_then(|v| v.as_str()) == Some("running"))
                        .count();
                    channels.push(ChannelMetric {
                        name: "Running Containers".into(),
                        value: format!("{running}/{}", arr.len()),
                        numeric_value: Some(running as f64),
                        unit: "count".into(),
                        status: ProbeStatus::Up,
                    });
                    summary = format!("Docker Engine: {running}/{} containers running ({ms} ms)", arr.len());
                }
            } else if sid.starts_with("netapp_") {
                if let Some(recs) = json.get("records").and_then(|v| v.as_array()) {
                    channels.push(ChannelMetric {
                        name: "ONTAP Records".into(),
                        value: format!("{}", recs.len()),
                        numeric_value: Some(recs.len() as f64),
                        unit: "count".into(),
                        status: ProbeStatus::Up,
                    });
                    summary = format!("NetApp ONTAP REST: {} records ({ms} ms)", recs.len());
                }
            }

            if channels.is_empty() {
                channels.push(ChannelMetric {
                    name: "Response Time".into(),
                    value: format!("{ms} ms"),
                    numeric_value: Some(ms as f64),
                    unit: "ms".into(),
                    status: status.clone(),
                });
            }
            make_res(spec, &url, status, summary, ms, channels, None)
        }
        Err(e) => make_res(
            spec,
            &url,
            ProbeStatus::Down,
            format!("Vendor endpoint unreachable: {e}"),
            start.elapsed().as_millis().max(1) as u64,
            vec![],
            Some("unreachable_target"),
        ),
    }
}

trait CriticalHelper {
    #[allow(non_snake_case)]
    fn CriticalOrDown() -> ProbeStatus {
        ProbeStatus::Down
    }
}
impl CriticalHelper for ProbeStatus {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sensor_lab::{run_sensor_probe, SensorRuntimeStores};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn serve_http_once(
        listener: &TcpListener,
        status: &str,
        ctype: &str,
        body: &str,
        capture_headers: bool,
    ) -> String {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 8192];
        let n = sock.read(&mut buf).await.unwrap_or(0);
        let req_raw = String::from_utf8_lossy(&buf[..n]).to_string();
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = sock.write_all(resp.as_bytes()).await;
        if capture_headers {
            req_raw
        } else {
            String::new()
        }
    }

    #[tokio::test]
    async fn aws_sigv4_cloudwatch_probe_signs_and_parses_xml() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            serve_http_once(
                &l,
                "200 OK",
                "text/xml",
                "<GetMetricStatisticsResponse><GetMetricStatisticsResult><Datapoints><member><Average>42.5</Average><Unit>Percent</Unit></member></Datapoints></GetMetricStatisticsResult></GetMetricStatisticsResponse>",
                true,
            ).await
        });

        let stores = SensorRuntimeStores::new();
        let res = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "aws_ec2_v2".into(),
                target: format!("http://127.0.0.1:{port}"),
                username: Some("AKIAEXAMPLE123".into()),
                password: Some("secret-key-xyz".into()),
                region: Some("eu-central-1".into()),
                param: Some("i-0abc12345".into()),
                ..Default::default()
            },
            &stores,
            1,
        )
        .await;
        let captured = srv.await.unwrap();
        assert!(captured.to_ascii_lowercase().contains("authorization: aws4-hmac-sha256"));
        assert!(captured.contains("Credential=AKIAEXAMPLE123/"));
        assert!(captured.contains("/eu-central-1/monitoring/aws4_request"));
        assert_eq!(res.status, ProbeStatus::Up);
        assert!(res.channels.iter().any(|c| c.numeric_value == Some(42.5)));
    }

    #[tokio::test]
    async fn winrm_wmi_and_hyperv_soap_wql_probes_and_missing_creds_blocked() {
        let stores = SensorRuntimeStores::new();
        // Without credentials on non-Windows -> Blocked cleanly
        if !cfg!(target_os = "windows") {
            let blk = run_sensor_probe(
                &SensorRunRequest {
                    sensor_id: "hyper_v_virtual_machine".into(),
                    target: "10.0.0.55".into(),
                    ..Default::default()
                },
                &stores,
                1,
            )
            .await;
            assert_eq!(blk.status, ProbeStatus::Blocked);
        }

        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            serve_http_once(
                &l,
                "200 OK",
                "application/soap+xml",
                "<Envelope><Body><EnumerateResponse><Items><Win32_Processor><LoadPercentage>27</LoadPercentage></Win32_Processor></Items></EnumerateResponse></Body></Envelope>",
                true,
            ).await
        });
        let res = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "wmi_cpu_load_v2".into(),
                target: "127.0.0.1".into(),
                port: Some(port),
                username: Some("Administrator".into()),
                password: Some("winrm-pass".into()),
                ..Default::default()
            },
            &stores,
            1,
        )
        .await;
        let raw = srv.await.unwrap();
        assert!(raw.contains("POST /wsman"));
        assert!(raw.contains("LoadPercentage"));
        assert_eq!(res.status, ProbeStatus::Up);
        assert!(res.channels.iter().any(|c| c.numeric_value == Some(27.0)));
    }

    #[tokio::test]
    async fn vmware_soap_and_redfish_and_proxmox_vendor_probes() {
        let stores = SensorRuntimeStores::new();
        // 1. VMware VI SDK SOAP
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p1 = l1.local_addr().unwrap().port();
        tokio::spawn(async move {
            serve_http_once(
                &l1,
                "200 OK",
                "text/xml",
                "<Envelope><Body><RetrieveServiceContentResponse><returnval><about><fullName>VMware ESXi 8.0.2</fullName><apiVersion>8.0.2.0</apiVersion></about></returnval></RetrieveServiceContentResponse></Body></Envelope>",
                false,
            ).await;
        });
        let vmw = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "vmware_host_hardware_status_soap".into(),
                target: format!("http://127.0.0.1:{p1}"),
                ..Default::default()
            },
            &stores,
            1,
        )
        .await;
        assert_eq!(vmw.status, ProbeStatus::Up);
        assert!(vmw.summary.contains("VMware ESXi 8.0.2"));

        // 2. Redfish Thermal JSON
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p2 = l2.local_addr().unwrap().port();
        tokio::spawn(async move {
            serve_http_once(
                &l2,
                "200 OK",
                "application/json",
                r#"{"Temperatures":[{"Name":"CPU1 Temp","ReadingCelsius":54.5}]}"#,
                false,
            ).await;
        });
        let rf = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "redfish_temperature".into(),
                target: format!("http://127.0.0.1:{p2}"),
                ..Default::default()
            },
            &stores,
            1,
        )
        .await;
        assert_eq!(rf.status, ProbeStatus::Up);
        assert!(rf.channels.iter().any(|c| c.numeric_value == Some(54.5)));

        // 3. Proxmox VE Cluster Resources
        let l3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p3 = l3.local_addr().unwrap().port();
        tokio::spawn(async move {
            serve_http_once(
                &l3,
                "200 OK",
                "application/json",
                r#"{"data":[{"type":"node","node":"pve1","status":"online"},{"type":"qemu","vmid":101,"status":"running"}]}"#,
                false,
            ).await;
        });
        let pve = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "proxmox_ve_cluster_health".into(),
                target: format!("http://127.0.0.1:{p3}"),
                ..Default::default()
            },
            &stores,
            1,
        )
        .await;
        assert_eq!(pve.status, ProbeStatus::Up);
        assert!(pve.summary.contains("1 nodes, 1 running guests"));
    }
}
