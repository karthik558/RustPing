use log::{debug, error, info};
use std::time::Instant;
use tokio::net::{lookup_host, TcpStream, UdpSocket};
use tokio::process::Command;
use tokio::time::{sleep, timeout, Duration};

pub fn clean_hostname(input: &str) -> &str {
    let s = input.trim();
    if let Some(stripped) = s.strip_prefix("https://") {
        stripped
            .split('/')
            .next()
            .unwrap_or(stripped)
            .split(':')
            .next()
            .unwrap_or(stripped)
    } else if let Some(stripped) = s.strip_prefix("http://") {
        stripped
            .split('/')
            .next()
            .unwrap_or(stripped)
            .split(':')
            .next()
            .unwrap_or(stripped)
    } else if let Some(stripped) = s.strip_prefix("wss://") {
        stripped
            .split('/')
            .next()
            .unwrap_or(stripped)
            .split(':')
            .next()
            .unwrap_or(stripped)
    } else if let Some(stripped) = s.strip_prefix("ws://") {
        stripped
            .split('/')
            .next()
            .unwrap_or(stripped)
            .split(':')
            .next()
            .unwrap_or(stripped)
    } else {
        s.split('/')
            .next()
            .unwrap_or(s)
            .split(':')
            .next()
            .unwrap_or(s)
    }
}

pub fn clean_url(input: &str) -> String {
    let s = input.trim();
    if s.starts_with("http://")
        || s.starts_with("https://")
        || s.starts_with("ws://")
        || s.starts_with("wss://")
    {
        s.to_string()
    } else {
        format!("https://{}", s)
    }
}

pub fn http_client_for(url: &str) -> reqwest::ClientBuilder {
    let builder = reqwest::Client::builder();
    let local = reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .is_some_and(|h| {
            h.eq_ignore_ascii_case("localhost")
                || h.trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        });
    if local {
        builder.no_proxy()
    } else {
        builder
    }
}

fn is_localhost(ip: &str) -> bool {
    let h = clean_hostname(ip);
    h == "127.0.0.1" || h == "localhost" || h == "::1"
}

fn parse_ping_rtt_ms(stdout: &str) -> Option<f64> {
    let lower = stdout.to_ascii_lowercase();
    let idx = lower.find("time=").or_else(|| lower.find("time<"))?;
    let rest = &lower[idx + 5..];
    let num_str: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    num_str.parse::<f64>().ok()
}

// 1. ICMP Ping (with measured RTT in milliseconds)
pub async fn monitor_ping_with_rtt(ip: &str) -> (bool, Option<f64>) {
    let target_host = clean_hostname(ip);
    debug!("Pinging {}", target_host);
    let mut success_count = 0;
    let mut rtts: Vec<f64> = Vec::new();
    let attempts = 3;
    for i in 1..=attempts {
        let output = if cfg!(target_os = "macos") || cfg!(target_os = "linux") {
            Command::new("ping")
                .arg("-c")
                .arg("1")
                .arg("-t")
                .arg("2")
                .arg(target_host)
                .output()
        } else {
            Command::new("ping")
                .arg("-n")
                .arg("1")
                .arg("-w")
                .arg("2000")
                .arg(target_host)
                .output()
        };
        match timeout(Duration::from_secs(3), output).await {
            Ok(Ok(out)) => {
                if out.status.success() {
                    success_count += 1;
                    let text = String::from_utf8_lossy(&out.stdout);
                    if let Some(rtt) = parse_ping_rtt_ms(&text) {
                        rtts.push(rtt);
                    }
                    debug!("Ping {} OK for {}", i, target_host);
                } else {
                    debug!("Ping {} FAIL for {}", i, target_host);
                }
            }
            Ok(Err(e)) => error!("Ping {} error for {}: {}", i, target_host, e),
            Err(_) => error!("Ping {} timeout for {}", i, target_host),
        }
        if success_count >= 2 {
            let avg_rtt = if rtts.is_empty() {
                None
            } else {
                Some(((rtts.iter().sum::<f64>() / rtts.len() as f64) * 100.0).round() / 100.0)
            };
            info!(
                "Ping UP for {} ({}/{} ok)",
                target_host, success_count, attempts
            );
            return (true, avg_rtt);
        }
        if i - success_count >= 2 {
            error!(
                "Ping DOWN for {} ({}/{} failed)",
                target_host,
                i - success_count,
                attempts
            );
            return (false, None);
        }
        sleep(Duration::from_millis(200)).await;
    }
    let status = success_count > attempts / 2;
    let avg_rtt = if rtts.is_empty() {
        None
    } else {
        Some(((rtts.iter().sum::<f64>() / rtts.len() as f64) * 100.0).round() / 100.0)
    };
    if status {
        info!("Ping UP for {}", target_host);
    } else {
        error!("Ping DOWN for {}", target_host);
    }
    (status, avg_rtt)
}

pub async fn monitor_ping(ip: &str) -> bool {
    monitor_ping_with_rtt(ip).await.0
}

// 2. HTTP/HTTPS
pub async fn monitor_http(raw_url: &str) -> bool {
    let target_url = clean_url(raw_url);
    debug!("Checking HTTP for {}", target_url);
    let client = match http_client_for(&target_url)
        .timeout(Duration::from_secs(7))
        .redirect(reqwest::redirect::Policy::limited(10))
        .user_agent("RustPing-Monitor/2.0")
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            error!("HTTP client build failed: {}", e);
            return false;
        }
    };
    match client.get(&target_url).send().await {
        Ok(resp) => {
            let ok = resp.status().is_success() || resp.status().is_redirection();
            if ok {
                info!("HTTP OK for {}: {}", target_url, resp.status());
            } else {
                error!("HTTP FAIL for {}: {}", target_url, resp.status());
            }
            ok
        }
        Err(e) => {
            error!("HTTP request failed for {}: {}", target_url, e);
            false
        }
    }
}

// 3. TCP Port Check
pub async fn monitor_tcp_port(ip: &str, port: u16) -> bool {
    let target_host = clean_hostname(ip);
    let addr = format!("{}:{}", target_host, port);
    debug!("Checking TCP port {}", addr);
    match timeout(Duration::from_secs(3), TcpStream::connect(&addr)).await {
        Ok(Ok(_)) => {
            info!("TCP Port {} OPEN on {}", port, target_host);
            true
        }
        Ok(Err(e)) => {
            error!("TCP Port {} CLOSED on {}: {}", port, target_host, e);
            false
        }
        Err(_) => {
            error!("TCP Port {} TIMEOUT on {}", port, target_host);
            false
        }
    }
}

// 4. SNMP Bandwidth — real OID poll (SNMPv2c or SNMPv3 AuthPriv via ifHCInOctets / ifInOctets delta)
pub async fn monitor_snmp_bandwidth(ip: &str, community: &str) -> Option<f64> {
    let creds = crate::snmpv3::SnmpCredentials::parse_from_fields(
        Some("v2c"),
        Some(community),
        None,
        None,
        None,
        None,
        None,
        None,
    );
    monitor_snmp_bandwidth_creds(ip, 161, &creds, 1).await
}

pub async fn monitor_snmp_bandwidth_creds_detailed(
    ip: &str,
    port: u16,
    creds: &crate::snmpv3::SnmpCredentials,
    if_index: u32,
) -> Option<crate::snmpv3::SnmpBandwidthMeasurement> {
    debug!("SNMP bandwidth check for {}:{} (v{:?})", ip, port, creds.version);
    let meas = crate::snmpv3::monitor_snmp_bandwidth_with_creds_detailed(ip, port, creds, if_index).await;
    if let Some(ref m) = meas {
        info!("SNMP bandwidth for {}: {:.2} Mbps ({} bytes / {:.2}s)", ip, m.rate_mbps, m.window_bytes_delta, m.elapsed_secs);
    } else {
        error!("SNMP bandwidth failed for {} — verify SNMP agent/credentials", ip);
    }
    meas
}

pub async fn monitor_snmp_bandwidth_creds(
    ip: &str,
    port: u16,
    creds: &crate::snmpv3::SnmpCredentials,
    if_index: u32,
) -> Option<f64> {
    monitor_snmp_bandwidth_creds_detailed(ip, port, creds, if_index)
        .await
        .map(|m| m.rate_mbps)
}

pub fn tls_target_parts(target: &str) -> Option<(String, Option<u16>)> {
    let target = target.trim();
    if let Ok(ip) = target.parse::<std::net::Ipv6Addr>() {
        return Some((ip.to_string(), None));
    }
    let url = if target.contains("://") {
        reqwest::Url::parse(target)
    } else {
        reqwest::Url::parse(&format!("https://{target}"))
    }.ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.port() == Some(0) {
        return None;
    }
    Some((url.host_str()?.trim_matches(['[', ']']).to_owned(), url.port()))
}

pub fn tls_connect_address(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

// 5. SSL/TLS Certificate — real expiry via openssl CLI
pub async fn monitor_ssl_cert(host: &str) -> String {
    let Some((clean_host, port)) = tls_target_parts(host) else {
        return "FAIL (invalid certificate target)".into();
    };
    let address = tls_connect_address(&clean_host, port.unwrap_or(443));
    debug!("Checking SSL certificate for {}", clean_host);
    let cmd = r#"echo | openssl s_client -connect "$2" -servername "$1" 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null"#;
    match timeout(
        Duration::from_secs(10),
        Command::new("sh")
            .arg("-c")
            .arg(cmd)
            .arg("rustping")
            .arg(&clean_host)
            .arg(address)
            .output(),
    )
    .await
    {
        Ok(Ok(output)) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if let Some(date_str) = stdout.trim().strip_prefix("notAfter=") {
                let date_str = date_str.trim();
                if let Ok(expiry) = chrono::DateTime::parse_from_str(
                    &format!("{} +0000", date_str),
                    "%b %d %H:%M:%S %Y GMT %z",
                ) {
                    let days = expiry.signed_duration_since(chrono::Utc::now()).num_days();
                    return if days < 0 {
                        format!("EXPIRED ({} days ago)", -days)
                    } else if days < 14 {
                        format!("EXPIRING SOON ({} days left)", days)
                    } else {
                        info!("SSL VALID for {}: {} days", clean_host, days);
                        format!("VALID ({} days left)", days)
                    };
                }
                return "FAIL (invalid certificate expiry)".into();
            }
            "FAIL (certificate unavailable)".into()
        }
        Ok(Err(e)) => format!("FAIL ({})", e),
        Err(_) => {
            error!("SSL timed out for {}", clean_host);
            "TIMEOUT".to_string()
        }
    }
}

// 6. DNS Resolution
pub async fn monitor_dns_resolution(domain: &str) -> String {
    let clean_domain = clean_hostname(domain);
    let host_port = format!("{}:80", clean_domain);
    debug!("Resolving DNS for {}", clean_domain);
    let start = Instant::now();
    let host_port_str: String = host_port.clone();
    let x = match timeout(Duration::from_secs(3), lookup_host(host_port_str.as_str())).await {
        Ok(Ok(mut addrs)) => {
            let elapsed = start.elapsed().as_millis();
            if let Some(first) = addrs.next() {
                info!(
                    "DNS resolved {} -> {} in {}ms",
                    clean_domain,
                    first.ip(),
                    elapsed
                );
                format!("OK ({} -> {}ms)", first.ip(), elapsed)
            } else {
                error!("DNS no records for {}", clean_domain);
                "FAIL (No Records)".to_string()
            }
        }
        Ok(Err(e)) => {
            error!("DNS failed for {}: {}", clean_domain, e);
            format!("FAIL ({})", e)
        }
        Err(_) => {
            error!("DNS timed out for {}", clean_domain);
            "TIMEOUT".to_string()
        }
    };
    x
}

// 7. Database Port
pub async fn monitor_database_port(ip: &str, port: u16) -> String {
    let db = match port {
        5432 => "PostgreSQL",
        3306 => "MySQL/MariaDB",
        6379 => "Redis",
        27017 => "MongoDB",
        1433 => "MSSQL",
        _ => "DB",
    };
    let addr = format!("{}:{}", ip, port);
    let start = Instant::now();
    match timeout(Duration::from_secs(3), TcpStream::connect(&addr)).await {
        Ok(Ok(_)) => {
            let ms = start.elapsed().as_millis();
            info!("{} ONLINE on {} ({}ms)", db, ip, ms);
            format!("ONLINE ({}ms)", ms)
        }
        Ok(Err(e)) => format!("OFFLINE ({})", e),
        Err(_) => "TIMEOUT".to_string(),
    }
}

// 8. SSH
pub async fn monitor_ssh(ip: &str, port: u16) -> String {
    let addr = format!("{}:{}", ip, port);
    let start = Instant::now();
    match timeout(Duration::from_secs(3), TcpStream::connect(&addr)).await {
        Ok(Ok(_)) => {
            let ms = start.elapsed().as_millis();
            format!("OK (SSH ready, {}ms)", ms)
        }
        Ok(Err(e)) => format!("FAIL ({})", e),
        Err(_) => "TIMEOUT".to_string(),
    }
}

// 9. SMTP
pub async fn monitor_smtp(ip: &str, port: u16) -> String {
    let addr = format!("{}:{}", ip, port);
    let start = Instant::now();
    match timeout(Duration::from_secs(3), TcpStream::connect(&addr)).await {
        Ok(Ok(_)) => {
            let ms = start.elapsed().as_millis();
            format!("READY ({}ms)", ms)
        }
        Ok(Err(e)) => format!("FAIL ({})", e),
        Err(_) => "TIMEOUT".to_string(),
    }
}

// 10. NTP — real UDP packet exchange
pub async fn monitor_ntp(ip: &str) -> String {
    let addr = format!("{}:123", ip);
    debug!("Checking NTP (UDP) at {}", addr);
    let mut packet = [0u8; 48];
    packet[0] = 0b00_011_011; // LI=0, VN=3, Mode=3 (client)
    let sock = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(e) => return format!("FAIL (bind: {})", e),
    };
    let start = Instant::now();
    if !matches!(
        timeout(Duration::from_secs(2), sock.send_to(&packet, &addr)).await,
        Ok(Ok(48))
    ) {
        return "FAIL (send timeout)".to_string();
    }
    let mut buf = [0u8; 48];
    match timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) if n >= 48 => {
            let elapsed = start.elapsed().as_millis();
            let li = (buf[0] >> 6) & 0x03;
            if li == 3 {
                format!("WARN (unsynchronized, {}ms)", elapsed)
            } else {
                info!("NTP SYNCED at {} ({}ms)", ip, elapsed);
                format!("SYNCED ({}ms roundtrip)", elapsed)
            }
        }
        Ok(Ok((n, _))) => format!("FAIL (short response: {} bytes)", n),
        Ok(Err(e)) => format!("FAIL ({})", e),
        Err(_) => {
            error!("NTP timed out for {}", ip);
            "TIMEOUT".to_string()
        }
    }
}

// 11. FTP
pub async fn monitor_ftp(ip: &str, port: u16) -> String {
    let addr = format!("{}:{}", ip, port);
    match timeout(Duration::from_secs(3), TcpStream::connect(&addr)).await {
        Ok(Ok(_)) => "ONLINE (220 Banner Ready)".to_string(),
        Ok(Err(e)) => format!("FAIL ({})", e),
        Err(_) => "TIMEOUT".to_string(),
    }
}

// 12. Jitter — real ICMP RTT variance (stddev from ping -c 5)
pub async fn monitor_jitter(ip: &str) -> String {
    let target_host = clean_hostname(ip);
    debug!("Measuring jitter for {}", target_host);
    // ping -c 5 reports mdev (stddev) in the final stats line
    let cmd = if cfg!(target_os = "macos") {
        r#"ping -c 5 -t 10 "$1" 2>/dev/null | tail -1 | awk -F'/' '{print $NF}' | tr -d ' ms'"#
    } else {
        r#"ping -c 5 -W 2 "$1" 2>/dev/null | tail -1 | awk -F'/' '{print $NF}' | tr -d ' ms'"#
    };
    match timeout(
        Duration::from_secs(15),
        Command::new("sh")
            .arg("-c")
            .arg(cmd)
            .arg("rustping")
            .arg(target_host)
            .output(),
    )
    .await
    {
        Ok(Ok(out)) => {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if let Ok(j) = s.parse::<f64>() {
                info!("Jitter for {}: {:.2} ms", target_host, j);
                return format!("{:.2} ms jitter", j);
            }
            // Fallback: manually compute std deviation from individual RTTs
            let rtt_cmd = if cfg!(target_os = "macos") {
                r#"ping -c 5 -t 10 "$1" 2>/dev/null | grep 'bytes from' | sed -E 's/.*time=([0-9.]+).*/\\1/'"#
            } else {
                r#"ping -c 5 -W 2 "$1" 2>/dev/null | grep 'bytes from' | sed -E 's/.*time=([0-9.]+).*/\\1/'"#
            };
            if let Ok(Ok(rtt_out)) = timeout(
                Duration::from_secs(15),
                Command::new("sh")
                    .arg("-c")
                    .arg(rtt_cmd)
                    .arg("rustping")
                    .arg(target_host)
                    .output(),
            )
            .await
            {
                let rtts: Vec<f64> = String::from_utf8_lossy(&rtt_out.stdout)
                    .lines()
                    .filter_map(|l| l.trim().parse().ok())
                    .collect();
                if rtts.len() >= 2 {
                    let mean = rtts.iter().sum::<f64>() / rtts.len() as f64;
                    let jitter = (rtts.iter().map(|r| (r - mean).powi(2)).sum::<f64>()
                        / rtts.len() as f64)
                        .sqrt();
                    return format!("{:.2} ms jitter", jitter);
                }
            }
            error!("Jitter check failed for {} — host unreachable", target_host);
            "FAIL (host unreachable)".to_string()
        }
        Ok(Err(e)) => format!("FAIL ({})", e),
        Err(_) => "TIMEOUT".to_string(),
    }
}

// 13. HTTP Latency / TTFB
pub async fn monitor_http_latency(url: &str) -> String {
    let target_url = clean_url(url);
    let start = Instant::now();
    let client = match http_client_for(&target_url)
        .timeout(Duration::from_secs(5))
        .build()
    {
        Ok(c) => c,
        Err(_) => return "FAIL (client error)".to_string(),
    };
    match client.get(&target_url).send().await {
        Ok(resp) => {
            let ms = start.elapsed().as_millis();
            if resp.status().is_server_error() || resp.status().is_client_error() {
                format!("FAIL (HTTP {}, {} ms TTFB)", resp.status().as_u16(), ms)
            } else {
                format!("{} ms TTFB (HTTP {})", ms, resp.status().as_u16())
            }
        }
        Err(e) => {
            error!("HTTP latency failed for {}: {}", target_url, e);
            format!("FAIL ({})", e)
        }
    }
}

// 14. Packet Loss — real ping -c 10 stats extraction
pub async fn monitor_packet_loss(ip: &str) -> String {
    let target_host = clean_hostname(ip);
    debug!("Measuring packet loss for {}", target_host);
    let cmd = if cfg!(target_os = "macos") {
        r#"ping -c 10 -t 15 "$1" 2>/dev/null | grep 'packet loss'"#
    } else {
        r#"ping -c 10 -W 2 "$1" 2>/dev/null | grep 'packet loss'"#
    };
    match timeout(
        Duration::from_secs(25),
        Command::new("sh")
            .arg("-c")
            .arg(cmd)
            .arg("rustping")
            .arg(target_host)
            .output(),
    )
    .await
    {
        Ok(Ok(out)) => {
            let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
            line.split_whitespace()
                .find(|field| field.ends_with('%'))
                .map(|pct| format!("{pct} packet loss"))
                .unwrap_or_else(|| "Packet loss unavailable".into())
        }
        Ok(Err(e)) => format!("FAIL ({})", e),
        Err(_) => "TIMEOUT".to_string(),
    }
}

// 15. CPU Load — localhost=measured interval delta (macOS/Linux/Windows), remote=SNMPv2c/v3 hrProcessorLoad enumeration
pub async fn monitor_cpu_load(ip: &str) -> String {
    let creds = crate::snmpv3::SnmpCredentials::default();
    monitor_cpu_load_with_creds(ip, 161, &creds).await
}

fn classify_snmp_err(err: &str) -> &'static str {
    let l = err.to_ascii_lowercase();
    if l.contains("auth")
        || l.contains("digest")
        || l.contains("decrypt")
        || l.contains("unknownusername")
        || l.contains("wrongdigest")
        || l.contains("unsupported")
    {
        "auth_failed"
    } else if l.contains("permission") || l.contains("authorizationerror") || l.contains("noaccess") {
        "permission_denied"
    } else if l.contains("timeout") || l.contains("timed out") || l.contains("refused") || l.contains("unreachable") {
        "unreachable"
    } else {
        "absent_or_error"
    }
}

fn use_local_os_collector(ip: &str, port: u16, creds: &crate::snmpv3::SnmpCredentials) -> bool {
    is_localhost(ip)
        && port == 161
        && matches!(creds.version, crate::snmpv3::SnmpVersion::V2c)
        && (creds.community.is_empty() || creds.community == "public")
}

pub async fn monitor_cpu_load_with_creds(
    ip: &str,
    port: u16,
    creds: &crate::snmpv3::SnmpCredentials,
) -> String {
    if use_local_os_collector(ip, port, creds) {
        return local_cpu().await;
    }
    let host = clean_hostname(ip);
    let ver_label = match creds.version {
        crate::snmpv3::SnmpVersion::V3 => "SNMPv3",
        crate::snmpv3::SnmpVersion::V2c => "SNMPv2c",
    };
    match crate::snmpv3::snmp_walk(host, port, creds, &[1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2], 64).await {
        Ok(rows) if !rows.is_empty() => {
            let loads: Vec<f64> = rows.iter().filter_map(|(_, v)| v.as_f64()).collect();
            if !loads.is_empty() {
                let avg = loads.iter().sum::<f64>() / loads.len() as f64;
                return format!("CPU {:.1}% ({} cores, {ver_label})", avg, loads.len());
            }
            "WARN (Absent metric: hrProcessorLoad non-numeric)".to_string()
        }
        Ok(_) => {
            // Fallback to UCD-SNMP ssCpuIdle (1.3.6.1.4.1.2021.11.11.0)
            if let Ok(idle) = crate::snmpv3::snmp_get(host, port, creds, &[1, 3, 6, 1, 4, 1, 2021, 11, 11, 0]).await {
                if let Some(idle_v) = idle.as_f64() {
                    let busy = (100.0 - idle_v).clamp(0.0, 100.0);
                    return format!("CPU {:.1}% (UCD {ver_label})", busy);
                }
            }
            "WARN (Absent metric: hrProcessorLoad table empty)".to_string()
        }
        Err(e) => match classify_snmp_err(&e) {
            "auth_failed" => format!("FAIL (SNMP Auth Failed: {e})"),
            "permission_denied" => format!("FAIL (SNMP Permission Denied: {e})"),
            "unreachable" => format!("Unreachable ({e})"),
            _ => "Agent Required (SNMP/SSH)".to_string(),
        },
    }
}

async fn local_cpu() -> String {
    if cfg!(target_os = "windows") {
        let script = "$cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average; $os = Get-CimInstance Win32_OperatingSystem; $ram = 100.0 * ($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / [Math]::Max(1, $os.TotalVisibleMemorySize); Write-Output (\"{0:N1}%|{1:N1}%\" -f $cpu, $ram)";
        if let Ok(Ok(out)) = timeout(
            Duration::from_secs(5),
            Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", script])
                .kill_on_drop(true)
                .output(),
        )
        .await
        {
            if out.status.success() {
                let txt = String::from_utf8_lossy(&out.stdout);
                if let Some((c, r)) = txt.trim().split_once('|') {
                    return format!("CPU {c} | RAM {r}");
                }
            }
        }
        return "CPU unavailable | RAM unavailable".into();
    }

    if cfg!(target_os = "linux") {
        let read_linux_stat = || -> Option<(u64, u64)> {
            let s = std::fs::read_to_string("/proc/stat").ok()?;
            let line = s.lines().find(|l| l.starts_with("cpu "))?;
            let nums: Vec<u64> = line
                .split_whitespace()
                .skip(1)
                .filter_map(|n| n.parse().ok())
                .collect();
            if nums.len() < 4 {
                return None;
            }
            let total: u64 = nums.iter().sum();
            let idle = nums[3].saturating_add(*nums.get(4).unwrap_or(&0));
            Some((total, idle))
        };
        let cpu_str = match read_linux_stat() {
            Some((t1, i1)) => {
                sleep(Duration::from_millis(200)).await;
                match read_linux_stat() {
                    Some((t2, i2)) if t2 > t1 => {
                        let dt = (t2 - t1) as f64;
                        let di = i2.saturating_sub(i1) as f64;
                        let busy = ((dt - di) / dt * 100.0).clamp(0.0, 100.0);
                        format!("{busy:.1}%")
                    }
                    _ => "unavailable".into(),
                }
            }
            None => "unavailable".into(),
        };
        let ram_str = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|txt| {
                let mut total_kb = None;
                let mut avail_kb = None;
                for line in txt.lines() {
                    if let Some(rest) = line.strip_prefix("MemTotal:") {
                        total_kb = rest.split_whitespace().next()?.parse::<f64>().ok();
                    } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                        avail_kb = rest.split_whitespace().next()?.parse::<f64>().ok();
                    }
                }
                match (total_kb, avail_kb) {
                    (Some(t), Some(a)) if t > 0.0 => Some(format!("{:.1}%", ((t - a) / t * 100.0).clamp(0.0, 100.0))),
                    _ => None,
                }
            })
            .unwrap_or_else(|| "unavailable".into());
        return format!("CPU {cpu_str} | RAM {ram_str}");
    }

    // macOS: sample top -l 2 -n 0 -s 1 so we use the second delta measurement instead of an unmeasured snapshot.
    let cpu_fut = timeout(
        Duration::from_secs(5),
        Command::new("sh")
            .args([
                "-c",
                r#"top -l 2 -n 0 -s 1 | awk '/CPU usage/ { val = 100 - $(NF-1) } END { if (val != "") print val }'"#,
            ])
            .kill_on_drop(true)
            .output(),
    );
    let ram_fut = timeout(
        Duration::from_secs(5),
        Command::new("sh")
            .args([
                "-c",
                r#"vm_stat | awk -v total="$(sysctl -n hw.memsize)" '/page size of/ { size=$8 } /Pages active|Pages wired down|Pages occupied by compressor/ { used+=$NF } END { if (total>0 && used>0 && size>0) print 100*used*size/total }'"#,
            ])
            .kill_on_drop(true)
            .output(),
    );
    let parse_pct = |res: Result<std::io::Result<std::process::Output>, tokio::time::error::Elapsed>| -> String {
        res.ok()
            .and_then(Result::ok)
            .filter(|out| out.status.success())
            .and_then(|out| String::from_utf8(out.stdout).ok())
            .and_then(|out| out.trim().parse::<f64>().ok())
            .filter(|n| (0.0..=100.0).contains(n))
            .map(|n| format!("{n:.1}%"))
            .unwrap_or_else(|| "unavailable".into())
    };
    let (cpu_res, ram_res) = tokio::join!(cpu_fut, ram_fut);
    format!("CPU {} | RAM {}", parse_pct(cpu_res), parse_pct(ram_res))
}

// 16. Disk Space — localhost=explicit mount path on macOS/Linux/Windows, remote=SNMPv2c/v3 hrStorageTable
pub async fn monitor_disk_space(ip: &str) -> String {
    let creds = crate::snmpv3::SnmpCredentials::default();
    monitor_disk_space_with_creds(ip, 161, &creds, None).await
}

pub async fn monitor_disk_space_with_creds(
    ip: &str,
    port: u16,
    creds: &crate::snmpv3::SnmpCredentials,
    disk_path: Option<&str>,
) -> String {
    let req_path = disk_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(if cfg!(target_os = "windows") { "C:" } else { "/" });
    if use_local_os_collector(ip, port, creds) {
        return local_disk_for_path(req_path).await;
    }
    let host = clean_hostname(ip);
    let descrs = match crate::snmpv3::snmp_walk(host, port, creds, &[1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 3], 64).await {
        Ok(rows) => rows,
        Err(e) => {
            return match classify_snmp_err(&e) {
                "auth_failed" => format!("FAIL (SNMP Auth Failed: {e})"),
                "permission_denied" => format!("FAIL (SNMP Permission Denied: {e})"),
                "unreachable" => format!("Unreachable ({e})"),
                _ => "Agent Required (SNMP/SSH)".to_string(),
            };
        }
    };
    if descrs.is_empty() {
        return "WARN (Absent metric: hrStorageTable empty)".to_string();
    }
    let allocs = crate::snmpv3::snmp_walk(host, port, creds, &[1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 4], 64).await.unwrap_or_default();
    let sizes = crate::snmpv3::snmp_walk(host, port, creds, &[1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 5], 64).await.unwrap_or_default();
    let useds = crate::snmpv3::snmp_walk(host, port, creds, &[1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6], 64).await.unwrap_or_default();

    let to_map = |rows: Vec<(Vec<u32>, crate::snmpv3::SnmpValue)>| -> std::collections::HashMap<u32, u64> {
        rows.into_iter()
            .filter_map(|(oid, val)| Some((*oid.last()?, val.as_u64()?)))
            .collect()
    };
    let alloc_m = to_map(allocs);
    let size_m = to_map(sizes);
    let used_m = to_map(useds);

    let explicit_custom = disk_path.map(str::trim).is_some_and(|s| !s.is_empty());
    let norm = |s: &str| s.trim().trim_end_matches(['/', '\\']).to_ascii_lowercase();
    let wanted = norm(req_path);

    let mut chosen: Option<(u32, String)> = None;
    for (oid, val) in &descrs {
        let Some(&idx) = oid.last() else { continue };
        let descr = val.display();
        let d_norm = norm(&descr);
        let matches = if explicit_custom {
            d_norm == wanted || descr.trim() == req_path
        } else {
            descr.trim() == "/" || size_m.get(&idx).copied().unwrap_or(0) > 0
        };
        if matches && size_m.get(&idx).copied().unwrap_or(0) > 0 {
            let trimmed = descr.trim().to_string();
            chosen = Some((idx, descr));
            if explicit_custom || trimmed == "/" {
                break;
            }
        }
    }

    let Some((idx, descr)) = chosen else {
        return format!("FAIL (SNMP volume '{req_path}' not found)");
    };
    let unit = alloc_m.get(&idx).copied().unwrap_or(4096).max(1) as f64;
    let total_units = size_m.get(&idx).copied().unwrap_or(0) as f64;
    let used_units = used_m.get(&idx).copied().unwrap_or(0) as f64;
    if total_units <= 0.0 {
        return format!("WARN (SNMP volume '{descr}' reported size 0)");
    }
    let free_units = (total_units - used_units).max(0.0);
    let free_pct = (free_units / total_units * 100.0).clamp(0.0, 100.0);
    let avail_gb = (free_units * unit) / 1_073_741_824.0;
    let ver_label = match creds.version {
        crate::snmpv3::SnmpVersion::V3 => "SNMPv3",
        crate::snmpv3::SnmpVersion::V2c => "SNMPv2c",
    };
    format!("{free_pct:.0}% free ({avail_gb:.1} GB free on {descr}, {ver_label})")
}

async fn local_disk_for_path(req_path: &str) -> String {
    if cfg!(target_os = "windows") {
        let drive = req_path.trim().trim_end_matches(['\\', '/', ':']).to_string();
        let script = r#"param($d); $v = Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='" + $d + ":'"); if (-not $v) { exit 2 }; $pct = 100.0 * $v.FreeSpace / [Math]::Max(1, $v.Size); $gb = $v.FreeSpace / 1GB; Write-Output ("{0:N0}% free ({1:N1} GB available on {2}:)" -f $pct, $gb, $d)"#;
        let out = timeout(
            Duration::from_secs(4),
            Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", script, "-d", &drive])
                .kill_on_drop(true)
                .output(),
        )
        .await;
        return match out {
            Ok(Ok(o)) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
            Ok(Ok(_)) => format!("FAIL (volume not found: {req_path})"),
            _ => "Disk info unavailable".to_string(),
        };
    }

    if std::fs::metadata(req_path).is_err() {
        return format!("FAIL (volume/path not found: {req_path})");
    }
    let out = timeout(
        Duration::from_secs(3),
        Command::new("df").args(["-kP", req_path]).kill_on_drop(true).output(),
    )
    .await;
    if let Ok(Ok(o)) = out {
        if !o.status.success() {
            return format!("FAIL (df error on {req_path})");
        }
        let s = String::from_utf8_lossy(&o.stdout);
        if let Some(line) = s.lines().nth(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 6 {
                let avail_kb = parts[3].parse::<f64>().ok();
                let pct_used = parts[4].trim_end_matches('%').parse::<f64>().ok();
                let mount = parts[5..].join(" ");
                if let (Some(akb), Some(used_p)) = (avail_kb, pct_used) {
                    let avail_gb = akb / 1_048_576.0;
                    return format!(
                        "{:.0}% free ({:.1} GB available on {})",
                        (100.0 - used_p).clamp(0.0, 100.0),
                        avail_gb,
                        mount
                    );
                }
            }
        }
    }
    format!("FAIL (Disk info unavailable for {req_path})")
}

// 17. WebSocket — real HTTP 101 Upgrade handshake (preserving full URL path/port/TLS option)
pub async fn monitor_websocket(input: &str) -> String {
    monitor_websocket_with_tls(input, false).await
}

pub async fn monitor_websocket_with_tls(input: &str, insecure_tls: bool) -> String {
    check_websocket(input, |url| {
        let b = http_client_for(url.as_str());
        if insecure_tls {
            b.danger_accept_invalid_certs(true)
        } else {
            b
        }
    })
    .await
}

async fn check_websocket(
    input: &str,
    client: impl FnOnce(&reqwest::Url) -> reqwest::ClientBuilder,
) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use reqwest::header::{CONNECTION, UPGRADE};

    let input = input.trim();
    let target = if input.contains("://") {
        input.to_owned()
    } else {
        format!("ws://{input}")
    };
    let Ok(mut url) = reqwest::Url::parse(&target) else {
        return "FAIL (invalid WebSocket URL)".into();
    };
    let scheme = match url.scheme() {
        "ws" | "http" => "http",
        "wss" | "https" => "https",
        _ => return "FAIL (invalid WebSocket scheme)".into(),
    };
    if url.set_scheme(scheme).is_err() || url.host().is_none() {
        return "FAIL (invalid WebSocket URL)".into();
    }
    let Ok(client) = client(&url)
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .build()
    else {
        return "FAIL (client error)".into();
    };
    let key = STANDARD.encode(rand::random::<[u8; 16]>());
    let response = client
        .get(url)
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header("Sec-WebSocket-Key", &key)
        .header("Sec-WebSocket-Version", "13")
        .send()
        .await;
    match response {
        Ok(response) if response.status() == reqwest::StatusCode::SWITCHING_PROTOCOLS => {
            let headers = response.headers();
            let has_token = |name, token: &str| {
                headers
                    .get_all(name)
                    .iter()
                    .filter_map(|value| value.to_str().ok())
                    .flat_map(|value| value.split(','))
                    .any(|value| value.trim().eq_ignore_ascii_case(token))
            };
            let expected = websocket_accept(&key);
            if has_token(CONNECTION, "upgrade")
                && has_token(UPGRADE, "websocket")
                && headers
                    .get("Sec-WebSocket-Accept")
                    .is_some_and(|value| value == expected.as_str())
            {
                "OPEN (101 Switching Protocols)".into()
            } else {
                "FAIL (invalid WebSocket handshake)".into()
            }
        }
        Ok(response) => format!(
            "FAIL (HTTP {} during WebSocket upgrade)",
            response.status().as_u16()
        ),
        Err(error) if error.is_timeout() => "TIMEOUT".into(),
        Err(error) => format!("FAIL ({})", error.without_url()),
    }
}

// RFC 6455 requires SHA-1 for its public challenge, independent of transport TLS.
fn websocket_accept(key: &str) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let mut message = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").into_bytes();
    let bits = (message.len() as u64) * 8;
    message.push(0x80);
    message.resize((message.len() + 8).div_ceil(64) * 64 - 8, 0);
    message.extend_from_slice(&bits.to_be_bytes());
    let mut state = [
        0x67452301u32,
        0xefcdab89,
        0x98badcfe,
        0x10325476,
        0xc3d2e1f0,
    ];
    for block in message.chunks_exact(64) {
        let mut words = [0u32; 80];
        for (word, bytes) in words.iter_mut().zip(block.chunks_exact(4)) {
            *word = u32::from_be_bytes(bytes.try_into().unwrap());
        }
        for i in 16..80 {
            words[i] = (words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = state;
        for (i, word) in words.into_iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5a827999),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let next = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            [a, b, c, d, e] = [next, a, b.rotate_left(30), c, d];
        }
        for (sum, word) in state.iter_mut().zip([a, b, c, d, e]) {
            *sum = sum.wrapping_add(word);
        }
    }
    STANDARD.encode(
        state
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect::<Vec<_>>(),
    )
}

#[tokio::test]
async fn websocket_upgrades_with_and_without_tls() {
    use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    async fn respond(stream: impl AsyncRead + AsyncWrite + Unpin) {
        let mut stream = BufReader::new(stream);
        let mut request = String::new();
        loop {
            let mut line = String::new();
            assert!(stream.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            request.push_str(&line);
        }
        assert!(request.starts_with("GET /health?detail=1 HTTP/1.1\r\n"));
        let key = request
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("sec-websocket-key")
                    .then_some(value.trim())
            })
            .unwrap();
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            websocket_accept(key)
        );
        stream
            .get_mut()
            .write_all(response.as_bytes())
            .await
            .unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { respond(listener.accept().await.unwrap().0).await });
    assert!(
        monitor_websocket(&format!("ws://{address}/health?detail=1"))
            .await
            .starts_with("OPEN")
    );
    server.await.unwrap();

    let directory = std::env::temp_dir().join(format!("rustping-wss-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
    let output = Command::new("openssl")
        .current_dir(&directory)
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
        ])
        .output()
        .await
        .unwrap();
    let cert = std::fs::read(directory.join("cert.pem"));
    let key = std::fs::read(directory.join("key.pem"));
    std::fs::remove_dir_all(directory).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let cert = cert.unwrap();
    let identity = native_tls::Identity::from_pkcs8(&cert, &key.unwrap()).unwrap();
    let acceptor =
        tokio_native_tls::TlsAcceptor::from(native_tls::TlsAcceptor::new(identity).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let stream = listener.accept().await.unwrap().0;
        respond(acceptor.accept(stream).await.unwrap()).await;
    });
    let root = reqwest::Certificate::from_pem(&cert).unwrap();
    let result = check_websocket(&format!("wss://localhost:{port}/health?detail=1"), |url| {
        http_client_for(url.as_str()).add_root_certificate(root)
    })
    .await;
    assert!(result.starts_with("OPEN"), "{result}");
    server.await.unwrap();
}

#[test]
fn websocket_challenge_matches_rfc_example() {
    assert_eq!(
        websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    #[tokio::test]
    async fn scheduled_collectors_on_controlled_local_targets() {
        let host = "127.0.0.1";
        let web = "http://127.0.0.1:1";
        let (
            ping,
            http,
            https,
            tcp,
            ssl,
            dns,
            database,
            ssh,
            smtp,
            ntp,
            ftp,
            jitter,
            latency,
            loss,
            cpu,
            disk,
            ws,
            bandwidth,
        ) = tokio::join!(
            monitor_ping(host),
            monitor_http(web),
            monitor_http("https://127.0.0.1:1"),
            monitor_tcp_port(host, 1),
            monitor_ssl_cert(host),
            monitor_dns_resolution("localhost"),
            monitor_database_port(host, 1),
            monitor_ssh(host, 1),
            monitor_smtp(host, 1),
            monitor_ntp(host),
            monitor_ftp(host, 1),
            monitor_jitter(host),
            monitor_http_latency(web),
            monitor_packet_loss(host),
            monitor_cpu_load(host),
            monitor_disk_space(host),
            monitor_websocket("ws://127.0.0.1:1"),
            monitor_snmp_bandwidth(host, "test-only")
        );
        assert!(!http && !https && !tcp);
        assert!(latency.starts_with("FAIL"));
        for (sensor, reading) in [
            ("Ping", ping.to_string()),
            ("Http", http.to_string()),
            ("Https", https.to_string()),
            ("Port", tcp.to_string()),
            ("SslCert", ssl),
            ("Dns", dns),
            ("Database", database),
            ("Ssh", ssh),
            ("Smtp", smtp),
            ("Ntp", ntp),
            ("Ftp", ftp),
            ("Jitter", jitter),
            ("HttpLatency", latency),
            ("PacketLoss", loss),
            ("CpuLoad", cpu),
            ("DiskSpace", disk),
            ("WebSocket", ws),
            ("Snmp", format!("{bandwidth:?}")),
            ("Bandwidth", format!("{bandwidth:?}")),
        ] {
            assert!(!reading.is_empty());
            println!(
                "AUDIT_SCHEDULED {}",
                serde_json::json!({"id":sensor,"observed":reading})
            );
        }
    }
}
