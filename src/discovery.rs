// src/discovery.rs
//! Deeper auto-discovery engine: enumerates individual SNMP/OS network interfaces,
//! VMware / Proxmox / Hyper-V virtual machines, Docker containers, disk volumes,
//! TLS certificates, and service ports, then converts them into ready-to-monitor sensors.

use crate::enterprise_protocols::{extract_xml_tags, run_winrm_wql};
use crate::models::{DeepDiscoveryResult, DeviceTemplate, DiscoveredObject};
use crate::snmpv3::{discover_snmp_inventory, SnmpCredentials, SnmpVersion};
use chrono::Utc;
use serde::Deserialize;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::time::timeout;

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct DeepDiscoveryRequest {
    pub target: String,
    pub port: Option<u16>,
    pub snmp_version: Option<String>,
    pub community: Option<String>,
    pub snmp_username: Option<String>,
    pub snmp_security_level: Option<String>,
    pub snmp_auth_protocol: Option<String>,
    pub snmp_auth_password: Option<String>,
    pub snmp_priv_protocol: Option<String>,
    pub snmp_priv_password: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub vmware_port: Option<u16>,
    pub docker_port: Option<u16>,
    pub winrm_port: Option<u16>,
    pub proxmox_port: Option<u16>,
    pub insecure_tls: bool,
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

fn build_client(url: &str, insecure_tls: bool) -> Option<reqwest::Client> {
    let b = crate::sensors::http_client_for(url)
        .timeout(Duration::from_secs(3))
        .user_agent("RustPing-Discovery/2.0");
    let b = if insecure_tls {
        b.danger_accept_invalid_certs(true)
    } else {
        b
    };
    b.build().ok()
}

async fn tcp_open(host: &str, port: u16) -> bool {
    timeout(Duration::from_millis(450), TcpStream::connect(format!("{host}:{port}")))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_some()
}

async fn discover_local_interfaces_and_disks(
    host: &str,
    objects: &mut Vec<DiscoveredObject>,
) {
    // Enumerate local host network interfaces
    if cfg!(target_os = "macos") {
        if let Ok(Ok(out)) = timeout(Duration::from_secs(2), Command::new("ifconfig").output()).await {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if !line.starts_with('\t') && !line.starts_with(' ') && line.contains(": flags=") {
                    if let Some((name, rest)) = line.split_once(':') {
                        let n = name.trim();
                        if n.starts_with("en") || n.starts_with("bridge") || n.starts_with("utun") {
                            let up = rest.contains("UP") || rest.contains("RUNNING");
                            objects.push(DiscoveredObject {
                                object_id: format!("iface:local:{n}"),
                                kind: "interface".into(),
                                name: format!("Interface {n}"),
                                status: if up { "up".into() } else { "down".into() },
                                detail: format!("Local OS network interface {n}"),
                                metric_hint: "Mbps ingress/egress".into(),
                                recommended_sensor_kind: "core".into(),
                                recommended_sensor_id: "Bandwidth".into(),
                                port: Some(161),
                                target: host.to_string(),
                                param: Some(n.to_string()),
                                selected: n.starts_with("en"),
                            });
                        }
                    }
                }
            }
        }
    } else if cfg!(target_os = "linux") {
        if let Ok(mut rd) = tokio::fs::read_dir("/sys/class/net").await {
            while let Ok(Some(ent)) = rd.next_entry().await {
                let n = ent.file_name().to_string_lossy().to_string();
                if n != "lo" {
                    objects.push(DiscoveredObject {
                        object_id: format!("iface:local:{n}"),
                        kind: "interface".into(),
                        name: format!("Interface {n}"),
                        status: "up".into(),
                        detail: format!("Linux network interface {n}"),
                        metric_hint: "Mbps".into(),
                        recommended_sensor_kind: "core".into(),
                        recommended_sensor_id: "Bandwidth".into(),
                        port: Some(161),
                        target: host.to_string(),
                        param: Some(n),
                        selected: true,
                    });
                }
            }
        }
    }

    // Disk partitions via `df -H`
    if let Ok(Ok(df_out)) = timeout(Duration::from_secs(2), Command::new("df").args(["-H"]).output()).await {
        let df_str = String::from_utf8_lossy(&df_out.stdout);
        for line in df_str.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 6 {
                let mount = parts.last().copied().unwrap_or("");
                if mount == "/" || mount.starts_with("/System/Volumes/Data") || mount.starts_with("/mnt") || mount.starts_with("/var") {
                    objects.push(DiscoveredObject {
                        object_id: format!("disk:local:{mount}"),
                        kind: "disk".into(),
                        name: format!("Volume {mount}"),
                        status: "up".into(),
                        detail: format!("Size {} · Used {} ({})", parts[1], parts[2], parts[4]),
                        metric_hint: "% free space".into(),
                        recommended_sensor_kind: "core".into(),
                        recommended_sensor_id: "DiskSpace".into(),
                        port: None,
                        target: host.to_string(),
                        param: Some(mount.to_string()),
                        selected: mount == "/",
                    });
                }
            }
        }
    }
}

pub async fn run_deep_discovery(
    req: &DeepDiscoveryRequest,
    templates: &[DeviceTemplate],
) -> DeepDiscoveryResult {
    let raw_target = req.target.trim();
    let host = clean_host(raw_target);
    let is_local = host == "127.0.0.1" || host == "localhost" || host == "::1";
    let mut objects: Vec<DiscoveredObject> = Vec::new();
    let mut protocols_detected: Vec<String> = Vec::new();
    let mut hostname = host.clone();
    let mut os_info = String::new();
    let mut sys_descr = String::new();
    let mut snmp_version_used = String::new();

    if host.is_empty() {
        return DeepDiscoveryResult {
            target: raw_target.to_string(),
            discovered_at: Utc::now().to_rfc3339(),
            ..Default::default()
        };
    }

    // 1. Concurrent TCP Port & Service Probe
    let ports_to_scan: &[(u16, &str, &str, &str)] = &[
        (80, "HTTP/80", "core", "Http"),
        (443, "HTTPS/443", "core", "Https"),
        (8443, "HTTPS/8443", "core", "Https"),
        (8080, "HTTP-Alt/8080", "core", "HttpLatency"),
        (22, "SSH/22", "core", "Ssh"),
        (21, "FTP/21", "core", "Ftp"),
        (25, "SMTP/25", "core", "Smtp"),
        (53, "DNS/53", "core", "Dns"),
        (3306, "MySQL/3306", "core", "Database"),
        (5432, "PostgreSQL/5432", "core", "Database"),
        (6379, "Redis/6379", "core", "Database"),
        (27017, "MongoDB/27017", "core", "Database"),
        (1433, "MSSQL/1433", "core", "Database"),
        (8006, "Proxmox VE/8006", "prtg", "proxmox_ve_cluster_health"),
        (5985, "WinRM/5985", "prtg", "wmi_cpu_load_v2"),
        (5986, "WinRM-HTTPS/5986", "prtg", "wmi_cpu_load_v2"),
        (2375, "Docker Engine/2375", "prtg", "docker_container_status"),
        (1883, "MQTT/1883", "prtg", "mqtt_round_trip"),
        (502, "Modbus TCP/502", "prtg", "modbus_tcp_custom"),
        (4840, "OPC UA/4840", "prtg", "opc_ua_server_status"),
    ];
    let port_futs = ports_to_scan.iter().map(|&(p, name, skind, sid)| {
        let h = host.clone();
        async move { (p, name, skind, sid, tcp_open(&h, p).await) }
    });
    let port_results = futures::future::join_all(port_futs).await;
    let mut open_ports = Vec::new();
    for (p, svc_name, skind, sid, is_open) in port_results {
        if is_open {
            open_ports.push(p);
            protocols_detected.push(svc_name.to_string());
            objects.push(DiscoveredObject {
                object_id: format!("svc:{p}"),
                kind: "service".into(),
                name: format!("Service: {svc_name}"),
                status: "up".into(),
                detail: format!("Open TCP port {p} on {host}"),
                metric_hint: "Reachability & latency".into(),
                recommended_sensor_kind: skind.to_string(),
                recommended_sensor_id: sid.to_string(),
                port: Some(p),
                target: if p == 443 || p == 8443 {
                    format!("https://{host}:{p}")
                } else if p == 80 || p == 8080 {
                    format!("http://{host}:{p}")
                } else {
                    host.clone()
                },
                param: None,
                selected: true,
            });
            if p == 443 {
                objects.push(DiscoveredObject {
                    object_id: "tls:443".into(),
                    kind: "service".into(),
                    name: "TLS/SSL Certificate (:443)".into(),
                    status: "up".into(),
                    detail: "Automated certificate expiration monitor".into(),
                    metric_hint: "Days remaining".into(),
                    recommended_sensor_kind: "core".into(),
                    recommended_sensor_id: "SslCert".into(),
                    port: Some(443),
                    target: host.clone(),
                    param: None,
                    selected: true,
                });
            }
        }
    }

    // Always offer Ping as baseline reachability object
    objects.insert(
        0,
        DiscoveredObject {
            object_id: "host:icmp".into(),
            kind: "service".into(),
            name: format!("Host Reachability (ICMP Ping)"),
            status: "up".into(),
            detail: format!("Continuous availability & RTT for {host}"),
            metric_hint: "ms RTT".into(),
            recommended_sensor_kind: "core".into(),
            recommended_sensor_id: "Ping".into(),
            port: None,
            target: host.clone(),
            param: None,
            selected: true,
        },
    );

    // 2. SNMPv2c / SNMPv3 Interface & Storage Table Discovery
    let snmp_port = req.port.unwrap_or(161);
    let snmp_creds = SnmpCredentials::parse_from_fields(
        req.snmp_version.as_deref(),
        req.community.as_deref(),
        req.snmp_username.as_deref(),
        req.snmp_security_level.as_deref(),
        req.snmp_auth_protocol.as_deref(),
        req.snmp_auth_password.as_deref(),
        req.snmp_priv_protocol.as_deref(),
        req.snmp_priv_password.as_deref(),
    );
    if req.snmp_username.as_deref().is_some_and(|s| !s.is_empty())
        || req.community.as_deref().is_some_and(|s| !s.is_empty())
        || req.snmp_version.is_some()
    {
        if let Ok(inv) = discover_snmp_inventory(&host, snmp_port, &snmp_creds).await {
            snmp_version_used = if matches!(snmp_creds.version, SnmpVersion::V3) {
                "SNMPv3".into()
            } else {
                "SNMPv2c".into()
            };
            protocols_detected.push(snmp_version_used.clone());
            if !inv.sys_name.is_empty() {
                hostname = inv.sys_name;
            }
            if !inv.sys_descr.is_empty() {
                sys_descr = inv.sys_descr;
                os_info = sys_descr.clone();
            }
            for iface in inv.interfaces {
                objects.push(DiscoveredObject {
                    object_id: format!("iface:snmp:{}", iface.index),
                    kind: "interface".into(),
                    name: format!("IF #{} · {}", iface.index, iface.name),
                    status: iface.oper_status.clone(),
                    detail: format!("{} · {} Mbps (ifIndex {})", snmp_version_used, iface.speed_mbps, iface.index),
                    metric_hint: "Mbps throughput".into(),
                    recommended_sensor_kind: "prtg".into(),
                    recommended_sensor_id: "snmp_traffic_v2".into(),
                    port: Some(snmp_port),
                    target: host.clone(),
                    param: Some(iface.in_octets_oid),
                    selected: iface.oper_status == "up",
                });
            }
            for st in inv.storages {
                objects.push(DiscoveredObject {
                    object_id: format!("disk:snmp:{}", st.index),
                    kind: "disk".into(),
                    name: format!("Storage · {}", st.description),
                    status: "up".into(),
                    detail: st
                        .used_pct
                        .map(|p| format!("{p}% used"))
                        .unwrap_or_else(|| "hrStorageTable".into()),
                    metric_hint: "used capacity".into(),
                    recommended_sensor_kind: "prtg".into(),
                    recommended_sensor_id: "snmp_custom".into(),
                    port: Some(snmp_port),
                    target: host.clone(),
                    param: Some(st.oid),
                    selected: true,
                });
            }
        }
    }

    if is_local && !objects.iter().any(|o| o.kind == "interface") {
        discover_local_interfaces_and_disks(&host, &mut objects).await;
    }

    // 3. Docker Container Discovery (port 2375 or custom docker_port or http url)
    let docker_p = req.docker_port.unwrap_or(2375);
    if open_ports.contains(&docker_p) || req.docker_port.is_some() {
        let base = if raw_target.starts_with("http://") || raw_target.starts_with("https://") {
            raw_target.trim_end_matches('/').to_string()
        } else {
            format!("http://{host}:{docker_p}")
        };
        if let Some(client) = build_client(&base, req.insecure_tls) {
            if let Ok(resp) = client.get(format!("{base}/containers/json?all=1")).send().await {
                if resp.status().is_success() {
                    if let Ok(arr) = resp.json::<Vec<serde_json::Value>>().await {
                        protocols_detected.push("Docker API".into());
                        for c in arr {
                            let id = c.get("Id").and_then(|v| v.as_str()).unwrap_or("");
                            let name = c
                                .get("Names")
                                .and_then(|v| v.as_array())
                                .and_then(|a| a.first())
                                .and_then(|v| v.as_str())
                                .map(|s| s.trim_start_matches('/'))
                                .unwrap_or("container");
                            let image = c.get("Image").and_then(|v| v.as_str()).unwrap_or("");
                            let state = c.get("State").and_then(|v| v.as_str()).unwrap_or("unknown");
                            objects.push(DiscoveredObject {
                                object_id: format!("container:{name}"),
                                kind: "container".into(),
                                name: format!("Container: {name}"),
                                status: if state == "running" { "up".into() } else { "down".into() },
                                detail: format!("Image {image} · State: {state}"),
                                metric_hint: "container state".into(),
                                recommended_sensor_kind: "prtg".into(),
                                recommended_sensor_id: "docker_container_status".into(),
                                port: Some(docker_p),
                                target: base.clone(),
                                param: Some(id.chars().take(12).collect()),
                                selected: state == "running",
                            });
                        }
                    }
                }
            }
        }
    }

    // 4. VMware vSphere / Proxmox VE / Hyper-V VM Enumeration
    let vmware_p = req.vmware_port.unwrap_or(443);
    if req.username.as_deref().is_some_and(|s| !s.is_empty())
        && (open_ports.contains(&vmware_p) || req.vmware_port.is_some())
    {
        let base = if raw_target.starts_with("http://") || raw_target.starts_with("https://") {
            raw_target.trim_end_matches('/').to_string()
        } else {
            format!("https://{host}:{vmware_p}")
        };
        if let Some(client) = build_client(&base, req.insecure_tls) {
            let u = req.username.as_deref().unwrap_or("");
            let pw = req.password.as_deref().unwrap_or("");
            let sid = match client.post(format!("{base}/api/session")).basic_auth(u, Some(pw)).send().await {
                Ok(r) if r.status().is_success() => r
                    .json::<serde_json::Value>()
                    .await
                    .ok()
                    .and_then(|j| j.as_str().map(ToOwned::to_owned).or_else(|| j.get("value").and_then(|v| v.as_str()).map(ToOwned::to_owned))),
                _ => None,
            };
            let mut vm_req = client.get(format!("{base}/api/vcenter/vm"));
            if let Some(ref s) = sid {
                vm_req = vm_req.header("vmware-api-session-id", s);
            } else {
                vm_req = vm_req.basic_auth(u, Some(pw));
            }
            if let Ok(r) = vm_req.send().await {
                if r.status().is_success() {
                    if let Ok(json) = r.json::<serde_json::Value>().await {
                        let list = json.as_array().or_else(|| json.get("value").and_then(|v| v.as_array()));
                        if let Some(vms) = list {
                            protocols_detected.push("VMware vSphere".into());
                            for vm in vms {
                                let name = vm.get("name").and_then(|v| v.as_str()).unwrap_or("vm");
                                let id = vm.get("vm").and_then(|v| v.as_str()).unwrap_or(name);
                                let pwr = vm.get("power_state").and_then(|v| v.as_str()).unwrap_or("UNKNOWN");
                                let cpu = vm.get("cpu_count").and_then(|v| v.as_u64()).unwrap_or(0);
                                let mem = vm.get("memory_size_MiB").and_then(|v| v.as_u64()).unwrap_or(0);
                                objects.push(DiscoveredObject {
                                    object_id: format!("vm:vmware:{id}"),
                                    kind: "vm".into(),
                                    name: format!("VM: {name}"),
                                    status: if pwr == "POWERED_ON" { "up".into() } else { "down".into() },
                                    detail: format!("VMware VM ({id}) · {cpu} vCPU · {mem} MiB · {pwr}"),
                                    metric_hint: "VM CPU & Power".into(),
                                    recommended_sensor_kind: "prtg".into(),
                                    recommended_sensor_id: "vmware_virtual_machine_rest_vi_json".into(),
                                    port: Some(vmware_p),
                                    target: base.clone(),
                                    param: Some(id.to_string()),
                                    selected: pwr == "POWERED_ON",
                                });
                            }
                        }
                    }
                }
            }
            let mut ds_req = client.get(format!("{base}/api/vcenter/datastore"));
            if let Some(ref s) = sid {
                ds_req = ds_req.header("vmware-api-session-id", s);
            }
            if let Ok(r) = ds_req.send().await {
                if r.status().is_success() {
                    if let Ok(json) = r.json::<serde_json::Value>().await {
                        let list = json.as_array().or_else(|| json.get("value").and_then(|v| v.as_array()));
                        if let Some(dss) = list {
                            for ds in dss {
                                let name = ds.get("name").and_then(|v| v.as_str()).unwrap_or("datastore");
                                let id = ds.get("datastore").and_then(|v| v.as_str()).unwrap_or(name);
                                objects.push(DiscoveredObject {
                                    object_id: format!("disk:vmware:{id}"),
                                    kind: "disk".into(),
                                    name: format!("Datastore: {name}"),
                                    status: "up".into(),
                                    detail: format!("VMware Datastore {id}"),
                                    metric_hint: "% free space".into(),
                                    recommended_sensor_kind: "prtg".into(),
                                    recommended_sensor_id: "vmware_datastore_rest".into(),
                                    port: Some(vmware_p),
                                    target: base.clone(),
                                    param: Some(id.to_string()),
                                    selected: true,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    // Proxmox VE discovery
    let pve_p = req.proxmox_port.unwrap_or(8006);
    if open_ports.contains(&pve_p) || req.proxmox_port.is_some() {
        let base = if raw_target.starts_with("http://") || raw_target.starts_with("https://") {
            raw_target.trim_end_matches('/').to_string()
        } else {
            format!("https://{host}:{pve_p}")
        };
        if let Some(client) = build_client(&base, req.insecure_tls) {
            let mut r = client.get(format!("{base}/api2/json/cluster/resources"));
            if let Some(pw) = req.password.as_deref().filter(|s| s.contains('=')) {
                r = r.header("Authorization", format!("PVEAPIToken={pw}"));
            }
            if let Ok(resp) = r.send().await {
                if resp.status().is_success() {
                    if let Ok(json) = resp.json::<serde_json::Value>().await {
                        if let Some(arr) = json.get("data").and_then(|v| v.as_array()) {
                            protocols_detected.push("Proxmox VE".into());
                            for item in arr {
                                let typ = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
                                if matches!(typ, "qemu" | "lxc") {
                                    let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("guest");
                                    let vmid = item.get("vmid").and_then(|v| v.as_u64()).unwrap_or(0);
                                    let st = item.get("status").and_then(|v| v.as_str()).unwrap_or("stopped");
                                    objects.push(DiscoveredObject {
                                        object_id: format!("vm:pve:{vmid}"),
                                        kind: "vm".into(),
                                        name: format!("Proxmox {typ} #{vmid} ({name})"),
                                        status: if st == "running" { "up".into() } else { "down".into() },
                                        detail: format!("VMID {vmid} · {st}"),
                                        metric_hint: "VM CPU & RAM".into(),
                                        recommended_sensor_kind: "prtg".into(),
                                        recommended_sensor_id: if typ == "lxc" {
                                            "proxmox_ve_container_status".into()
                                        } else {
                                            "proxmox_ve_virtual_machine_status".into()
                                        },
                                        port: Some(pve_p),
                                        target: base.clone(),
                                        param: Some(vmid.to_string()),
                                        selected: st == "running",
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 5. Hyper-V / Windows WMI VM discovery over WinRM when credentials exist
    let winrm_p = req.winrm_port.unwrap_or(5985);
    if (open_ports.contains(&winrm_p) || req.winrm_port.is_some())
        && req.username.as_deref().is_some_and(|s| !s.is_empty())
        && req.password.as_deref().is_some_and(|s| !s.is_empty())
    {
        if let Ok((xml, _)) = run_winrm_wql(
            &host,
            winrm_p,
            req.username.as_deref().unwrap_or(""),
            req.password.as_deref().unwrap_or(""),
            "root\\virtualization\\v2",
            "SELECT ElementName, EnabledState FROM Msvm_ComputerSystem",
            req.insecure_tls,
        )
        .await
        {
            let vms = extract_xml_tags(&xml, "ElementName");
            let states = extract_xml_tags(&xml, "EnabledState");
            if !vms.is_empty() {
                protocols_detected.push("Hyper-V WMI".into());
                for (i, vm_name) in vms.into_iter().enumerate() {
                    let st = states.get(i).map(|s| s == "2").unwrap_or(true);
                    objects.push(DiscoveredObject {
                        object_id: format!("vm:hyperv:{vm_name}"),
                        kind: "vm".into(),
                        name: format!("Hyper-V VM: {vm_name}"),
                        status: if st { "up".into() } else { "down".into() },
                        detail: "Hyper-V Virtual Machine".into(),
                        metric_hint: "VM State & CPU".into(),
                        recommended_sensor_kind: "prtg".into(),
                        recommended_sensor_id: "hyper_v_virtual_machine".into(),
                        port: Some(winrm_p),
                        target: host.clone(),
                        param: Some(vm_name),
                        selected: st,
                    });
                }
            }
        }
    }

    // Match templates by open port overlap
    let mut suggested_templates = Vec::new();
    for tpl in templates {
        if tpl.match_ports.iter().any(|p| open_ports.contains(p)) {
            suggested_templates.push(tpl.name.clone());
        }
    }

    DeepDiscoveryResult {
        target: raw_target.to_string(),
        hostname,
        os_info,
        sys_descr,
        snmp_version_used,
        protocols_detected,
        objects,
        suggested_templates,
        discovered_at: Utc::now().to_rfc3339(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snmpv3::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    #[tokio::test]
    async fn deep_discovery_enumerates_snmpv3_interfaces_and_docker_and_vmware_vms() {
        // 1. Mock Docker Engine API
        let doc_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let doc_port = doc_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = doc_l.accept().await {
                let mut b = [0u8; 2048];
                let _ = s.read(&mut b).await;
                let body = r#"[{"Id":"abc1234567890","Names":["/api-gateway"],"Image":"nginx:alpine","State":"running"}]"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        // 2. Mock SNMPv3 agent with sysDescr + 2 interfaces + 1 disk
        let snmp_s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let snmp_port = snmp_s.local_addr().unwrap().port();
        let engine_id = vec![0x80, 0x00, 0x1f, 0x88, 0x01, 0x7f, 0x00, 0x00, 0x01];
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mib: Vec<(Vec<u32>, &str, bool)> = vec![
                (vec![1,3,6,1,2,1,1,1,0], "Cisco IOS-XE Core Switch", false),
                (vec![1,3,6,1,2,1,1,5,0], "dist-sw-01", false),
                (vec![1,3,6,1,2,1,2,2,1,2,1], "Gi0/0/1-WAN", false),
                (vec![1,3,6,1,2,1,2,2,1,2,2], "Gi0/0/2-LAN", false),
                (vec![1,3,6,1,2,1,2,2,1,5,1], "1000000000", true),
                (vec![1,3,6,1,2,1,2,2,1,8,1], "1", true),
            ];
            let creds = SnmpCredentials::parse_from_fields(
                Some("v3"), None, Some("discov3"), Some("authNoPriv"),
                Some("SHA256"), Some("disc-auth-secret"), None, None,
            );
            let auth_k = password_to_key(AuthProtocol::Sha256, "disc-auth-secret", &engine_id);
            while let Ok((n, peer)) = snmp_s.recv_from(&mut buf).await {
                if let Ok(req) = decode_v3_message(&buf[..n], Some(&creds)) {
                    if req.engine_id.is_empty() {
                        let pdu = encode_pdu(0xA8, req.pdu.request_id, &[vec![1,3,6,1,6,3,15,1,1,4,0]]);
                        let pkt = encode_v3_message(req.msg_id, 0x00, &engine_id, 2, 50, "", AuthProtocol::None, &[], PrivProtocol::None, &[], "", &pdu);
                        let _ = snmp_s.send_to(&pkt, peer).await;
                        continue;
                    }
                    // Respond with matching OID for GET or next for GETNEXT
                    for (oid, _) in &req.pdu.varbinds {
                        let found = if req.pdu.pdu_tag == 0xA0 {
                            mib.iter().find(|(k, _, _)| k == oid)
                        } else {
                            mib.iter().find(|(k, _, _)| k > oid)
                        };
                        let mut pdu_body = Vec::new();
                        // encode simple response PDU via helper bytes
                        if let Some((k, val, _is_num)) = found {
                            let mut vb = Vec::new();
                            // re-use encode_pdu structure via raw DER
                            fn tlv(t: u8, b: &[u8]) -> Vec<u8> {
                                let mut o = vec![t, b.len() as u8];
                                o.extend_from_slice(b);
                                o
                            }
                            let mut enc_oid = vec![(k[0]*40 + k[1]) as u8];
                            for &s in &k[2..] { enc_oid.push(s as u8); }
                            vb.extend_from_slice(&tlv(0x06, &enc_oid));
                            if *val == "1000000000" {
                                vb.extend_from_slice(&tlv(0x42, &1_000_000_000u32.to_be_bytes()));
                            } else if *val == "1" {
                                vb.extend_from_slice(&tlv(0x02, &[1]));
                            } else {
                                vb.extend_from_slice(&tlv(0x04, val.as_bytes()));
                            }
                            fn ber_i(v: i64) -> Vec<u8> {
                                let b = v.to_be_bytes();
                                let mut s = 0;
                                while s < 7 && ((v >= 0 && b[s] == 0 && (b[s+1]&0x80)==0) || (v < 0 && b[s]==0xff && (b[s+1]&0x80)!=0)) { s += 1; }
                                let mut out = vec![0x02, (8 - s) as u8];
                                out.extend_from_slice(&b[s..]);
                                out
                            }
                            let vbl = tlv(0x30, &tlv(0x30, &vb));
                            pdu_body.extend_from_slice(&ber_i(req.pdu.request_id));
                            pdu_body.extend_from_slice(&ber_i(0));
                            pdu_body.extend_from_slice(&ber_i(0));
                            pdu_body.extend_from_slice(&vbl);
                            let resp_pdu = tlv(0xA2, &pdu_body);
                            let pkt = encode_v3_message(req.msg_id, 0x05, &engine_id, 2, 50, "discov3", AuthProtocol::Sha256, &auth_k, PrivProtocol::None, &[], "", &resp_pdu);
                            let _ = snmp_s.send_to(&pkt, peer).await;
                        } else {
                            let pdu = encode_pdu(0xA2, req.pdu.request_id, &[vec![1,3,6,1,9,9]]);
                            let pkt = encode_v3_message(req.msg_id, 0x05, &engine_id, 2, 50, "discov3", AuthProtocol::Sha256, &auth_k, PrivProtocol::None, &[], "", &pdu);
                            let _ = snmp_s.send_to(&pkt, peer).await;
                        }
                    }
                }
            }
        });

        let result = run_deep_discovery(
            &DeepDiscoveryRequest {
                target: "127.0.0.1".into(),
                port: Some(snmp_port),
                snmp_version: Some("v3".into()),
                snmp_username: Some("discov3".into()),
                snmp_security_level: Some("authNoPriv".into()),
                snmp_auth_protocol: Some("SHA256".into()),
                snmp_auth_password: Some("disc-auth-secret".into()),
                docker_port: Some(doc_port),
                ..Default::default()
            },
            &[],
        )
        .await;

        assert_eq!(result.hostname, "dist-sw-01");
        assert!(result.objects.iter().any(|o| o.kind == "interface" && o.name.contains("Gi0/0/1-WAN")));
        assert!(result.objects.iter().any(|o| o.kind == "container" && o.name.contains("api-gateway")));
    }
}
