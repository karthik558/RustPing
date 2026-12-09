# RustPing — Enterprise Network & Infrastructure Monitoring Console

<p align="center">
  <a href="https://rustping.samsproject.in/">
    <img src="https://img.shields.io/badge/Live%20Demo-rustping.samsproject.in-007acc?style=flat&logo=nginx&logoColor=white" alt="Live Demo" />
  </a>
  <a href="https://www.rust-lang.org/">
    <img src="https://img.shields.io/badge/Rust-1.70+-000000?style=flat&logo=rust&logoColor=white" alt="Rust" />
  </a>
  <a href="https://rocket.rs/">
    <img src="https://img.shields.io/badge/Rocket-0.5.1-E83E8C?style=flat&logo=rocket&logoColor=white" alt="Rocket" />
  </a>
  <a href="https://vuejs.org/">
    <img src="https://img.shields.io/badge/Vue.js-3.5-4FC08D?style=flat&logo=vuedotjs&logoColor=white" alt="Vue.js" />
  </a>
  <a href="https://www.sqlite.org/">
    <img src="https://img.shields.io/badge/SQLite-3-003B57?style=flat&logo=sqlite&logoColor=white" alt="SQLite" />
  </a>
  <a href="https://opensource.org/licenses/MIT">
    <img src="https://img.shields.io/badge/License-MIT-02569B?style=flat" alt="License: MIT" />
  </a>
</p>

**RustPing** is a self-hosted network device monitoring and operations console built with **Rust (Rocket)** and **Vue 3**. It combines continuous infrastructure polling across 19 device sensor types with a **364-entry reference registry and Sensor Lab** backed by 18 real-protocol adapters, interactive network topology mapping, custom-date SLA & data reports, branded HTML SMTP email alerts, SQLite-synced notifications, role-based access control, status pages, and one-click `run.sh` / `run.bat` launchers — all in a single responsive web application with no cloud dependency.

🌐 **Production Deployment:** [https://rustping.samsproject.in/](https://rustping.samsproject.in/)

---

## Screenshots

### Operations Dashboard
| Dark Mode | Light Mode |
| :---: | :---: |
| <img src="screenshots/dashboardHome-dark.png" width="500" alt="Dashboard Dark" /> | <img src="screenshots/dashboardHome-light.png" width="500" alt="Dashboard Light" /> |

### Network Topology Map
| Dark Mode | Light Mode |
| :---: | :---: |
| <img src="screenshots/topology-dark.png" width="500" alt="Topology Dark" /> | <img src="screenshots/topology-light.png" width="500" alt="Topology Light" /> |

### SLA & Analytics Reports
| Dark Mode | Light Mode |
| :---: | :---: |
| <img src="screenshots/reports-dark.png" width="500" alt="Reports Dark" /> | <img src="screenshots/reports-light.png" width="500" alt="Reports Light" /> |

### Device Inventory & Management
| Dark Mode | Light Mode |
| :---: | :---: |
| <img src="screenshots/devDashBoard-dark.png" width="500" alt="Devices Dark" /> | <img src="screenshots/devDashBoard-light.png" width="500" alt="Devices Light" /> |

### Diagnostic Event Stream
| Dark Mode | Light Mode |
| :---: | :---: |
| <img src="screenshots/liveLog-dark.png" width="500" alt="Event Stream Dark" /> | <img src="screenshots/liveLog-light.png" width="500" alt="Event Stream Light" /> |

### Authentication Console
| Dark Mode | Light Mode |
| :---: | :---: |
| <img src="screenshots/loginDark.png" width="500" alt="Login Dark" /> | <img src="screenshots/loginLight.png" width="500" alt="Login Light" /> |

---

## Table of Contents

- [Key Features](#key-features)
- [Sensor Registry and Sensor Lab](#sensor-registry-and-sensor-lab)
- [Sensor Catalog](#sensor-catalog)
- [Prerequisites](#prerequisites)
- [Installation & Build Guide](#installation--build-guide)
- [Quick Start](#quick-start)
- [Default Login Credentials](#default-login-credentials)
- [Device Configuration](#device-configuration)
- [REST API Reference](#rest-api-reference)
- [Role-Based Access Control](#role-based-access-control)
- [Auto Network Discovery](#auto-network-discovery)
- [Host System Telemetry](#host-system-telemetry)
- [Status Pages](#status-pages)
- [Maintenance Windows](#maintenance-windows)
- [Alerting & Notifications](#alerting--notifications)
- [Automated Testing](#automated-testing)
- [License](#license)

---

## Key Features

| Category | Features |
| :--- | :--- |
| **Monitoring Engine** | Multi-threaded async sensor loop via Tokio; 19 continuous probe types + 364-entry Sensor Lab dispatcher (`src/sensor_lab.rs`) |
| **Sensor Lab (`#/sensors`)** | 12 pre-configured live/local test items, Run All suite, Push & Syslog tester, searchable 364-sensor catalog, custom Probe Runner Modal |
| **Network Sensors** | ICMP Ping (3-attempt majority vote), Ping Jitter & MOS, Traceroute, TCP Port / Port Range, HTTP/HTTPS, DNS resolution |
| **Application Sensors** | SSL/TLS certificate expiry (real days remaining), WebSocket handshake, REST JSON path extraction, HTTP Content match, Apache ModStatus |
| **Infrastructure & IIoT** | SNMPv2c (`snmp`), SSH local OS (`uptime`, `df`), SMTP/IMAP/POP3, NTP (UDP 123), FTP, LDAP BER, RADIUS, SIP, PostgreSQL/MySQL, MQTT, Modbus TCP, OPC UA, HL7 MLLP, DICOM |
| **Topology Engine** | Ring, Star Hub, Grid Mesh, Tree Hierarchy — interactive SVG canvas with search highlight & host inspector |
| **SLA & Data Reports** | Tabular outage, uptime, & latency analytics with custom website-styled date picker, category/device filters, CSV/print export |
| **Auto Discovery** | Subnet auto-detection (`/detect_subnet`) + concurrent CIDR ping sweep & open port detection (`/scan_network`) |
| **Host Telemetry** | Live hostname, OS name/version, CPU brand, RAM, disk partitions, uptime, and active network interfaces |
| **Status Pages** | Public-facing hosted status pages per workspace with custom slugs |
| **Maintenance Windows** | Scheduled maintenance with alert suppression during windows |
| **RBAC & Audit** | Owner / Admin / Operator / Viewer roles with granular permissions and SQLite audit log trail |
| **SMTP & Notifications** | Branded HTML SMTP email alerts on state transitions + SQLite-persisted notification center (per-item clear & clear-all sync) |
| **Themes & UI** | Enterprise Light Mode default in console; standardized Dark Home/Login landing pages; website-styled custom dropdowns & date pickers; full-width layout |
| **One-Click Launchers** | `run.sh` (macOS/Linux) & `run.bat` (Windows) with online git pull / offline bypass, dependency auto-build, and browser launch |

---

## Sensor Registry and Sensor Lab

The [registry](sensor-catalog.json) lists 364 sensor definitions. The scheduler supports 19 device sensor types.

- **18 Shared Protocol Adapters**: `icmp_ping`, `ping_jitter_qos`, `traceroute_hops`, `tcp_port`, `http_web`, `http_push_receiver`, `tls_security`, `dns_lookup`, `sntp_time`, `mail_protocol` (SMTP/IMAP/POP3), `directory_auth` (LDAP/RADIUS/SIP/TFTP), `database_wire` (PostgreSQL/MySQL/TCP), `storage_file_ftp` (FTP/File Content/Folder), `snmp_protocol` (SNMPv2c), `packet_flow_listener` (NetFlow/IPFIX/sFlow/Syslog/Trap), `os_ssh_host`, `industrial_healthcare` (MQTT/Modbus TCP/OPC UA/HL7 MLLP/DICOM), and `internal_custom`.
- **Sensor Lab (`#/sensors`)**: Catalog with implementation and lifecycle filters, one-click **Run All Test Items**, **Test Push & Syslog** verification, Category & Lifecycle dropdown filters, and a configurable **Probe Runner Modal**.
- **Strict Honesty & Opt-In Safety**:
  - Windows WMI / vendor appliance / missing external dependency sensors explicitly report `blocked` rather than fabricated healthy metrics (requirements vary by sensor).
  - Custom script execution (`exe_script`, `exe_script_advanced`, `script_v2`) is **blocked by default** (`ProbeStatus::Blocked`) unless the operator sets `RUSTPING_ALLOW_SCRIPTS=1` and `RUSTPING_SCRIPT_EXECUTABLE` to a trusted executable.

---

## Sensor Catalog

RustPing supports **19 probe types** that can be combined per device:

| Sensor | Key | Protocol | What It Checks | Notes |
| :--- | :--- | :--- | :--- | :--- |
| ICMP Ping | `Ping` | ICMP | Host reachability (3-attempt majority vote) | Requires raw socket permissions on Linux |
| HTTP Check | `Http` | HTTP | Web service response code (2xx/3xx = UP) | Follows up to 10 redirects |
| HTTPS Check | `Https` | HTTPS | Secure web service response | TLS certificate validation enabled |
| TCP Port | `Port` | TCP | Arbitrary TCP port reachability | Specify port number in device config |
| SNMP Bandwidth | `Bandwidth` | SNMP UDP | `ifInOctets` delta → Mbps throughput | Requires SNMPv2c agent; community string per device |
| SSL Certificate | `SslCert` | TLS | Real certificate expiry date (days remaining) | Uses `openssl s_client`; warns at < 14 days |
| DNS Resolution | `Dns` | UDP 53 | Hostname resolution latency + resolved IP | Reports resolved IP and round-trip time |
| Database | `Database` | TCP | Port reachability for Postgres/MySQL/Redis/MongoDB | Auto-names by port number |
| SSH | `Ssh` | TCP 22 | SSH daemon port availability | Configurable port |
| SMTP | `Smtp` | TCP 25/587 | Mail server port availability | Configurable port |
| NTP | `Ntp` | **UDP 123** | Real NTP packet exchange + sync status | Validates server synchronization flag |
| FTP | `Ftp` | TCP 21 | FTP server banner availability | Configurable port |
| Jitter | `Jitter` | ICMP | RTT standard deviation from 5 pings (ms) | Uses ping mdev field |
| HTTP Latency | `HttpLatency` | HTTP | Time-to-first-byte (TTFB) in ms | Reports HTTP status code |
| Packet Loss | `PacketLoss` | ICMP | Real % packet loss from 10-ping test | Reports exact percentage |
| CPU Load | `CpuLoad` | OS / SNMP | CPU % + RAM % utilization | Localhost: reads OS; Remote: SNMP OID or "Agent Required" |
| Disk Space | `DiskSpace` | OS / SNMP | Free disk percentage + available space | Localhost: reads `df`; Remote: SNMP OID or "Agent Required" |
| WebSocket | `WebSocket` | TCP + HTTP | Real HTTP 101 Upgrade handshake | Verifies "Switching Protocols" response |
| SNMP | `Snmp` | SNMP UDP | General SNMP device availability | Community string per device |

> [!NOTE]
> **Remote CPU/Disk sensors** require either (a) an SNMP agent (e.g., `snmpd`) running on the target host with community `public`, or (b) a future SSH-based agent. For the monitoring host itself (`127.0.0.1` / `localhost`), real OS metrics are always available.

> [!NOTE]
> **SNMP Bandwidth** requires the target device to have SNMPv2c enabled. The default community string is `public`; set a custom string per device in the Add Device modal.

---

## Prerequisites

| Requirement | Version | Purpose |
| :--- | :--- | :--- |
| **Rust** | 1.70+ | Build backend binary |
| **Node.js** | 18+ | Build Vue 3 frontend |
| **npm** | 9+ | Package management |
| **OpenSSL CLI** | Any | Real SSL cert expiry checks (`openssl s_client`) |
| **ping** | System | ICMP ping, jitter, packet loss probes |
| **snmpget** | Optional | Remote CPU/Disk SNMP probes (`brew install net-snmp` / `apt install snmp`) |
| **osx-cpu-temp** | Optional (macOS) | Host thermal sensor (`brew install osx-cpu-temp`) |

**Linux only:** ICMP ping requires raw socket permissions:
```bash
sudo setcap cap_net_raw=+ep ./target/release/RustPing
```

---

## Installation & Build Guide

### Linux (Ubuntu / Debian / RHEL)

```bash
# 1. Clone the repository
git clone https://github.com/karthik558/Rust-Ping.git
cd Rust-Ping

# 2. Install Node.js dependencies and build the Vue 3 frontend
npm install
npm run build

# 3. Build the Rust backend release binary
cargo build --release

# 4. Grant ICMP raw socket permissions (required for ping probes)
sudo setcap cap_net_raw=+ep ./target/release/RustPing

# 5. (Optional) Install SNMP tools for remote CPU/Disk probes
sudo apt install snmp

# 6. Start RustPing
./target/release/RustPing
```

### macOS (Apple Silicon & Intel)

```bash
# 1. Clone the repository
git clone https://github.com/karthik558/Rust-Ping.git
cd Rust-Ping

# 2. Build frontend assets
npm install
npm run build

# 3. (Optional) Install tools for enhanced telemetry
brew install osx-cpu-temp   # Host CPU temperature sensor
brew install net-snmp       # snmpget for remote SNMP probes

# 4. Build and run
cargo run --release
```

### Windows 10 / 11

1. Install **Rust** via [rustup.rs](https://rustup.rs/) (`x86_64-pc-windows-msvc` toolchain).
2. Install **Node.js** from [nodejs.org](https://nodejs.org/).

```powershell
git clone https://github.com/karthik558/Rust-Ping.git
cd Rust-Ping
npm install
npm run build
cargo build --release
.\target\release\RustPing.exe
```

> [!NOTE]
> On Windows, run the executable as Administrator for ICMP ping to work correctly.

---

## Quick Start

### One-Click Launcher (Recommended)
Run the platform script to check connectivity, pull updates if online (with stash preservation), install missing npm/build dependencies if needed, compile the UI and Rust release binary, and open RustPing automatically:

- **macOS / Linux:** `./run.sh`
- **Windows:** `run.bat`

### Manual Start
1. Start RustPing: `./target/release/RustPing` (or `cargo run` for development; use `ROCKET_PORT=8001 ./target/release/RustPing` to override port `8000`)
2. Open a browser and navigate to:
   ```
   http://127.0.0.1:8000/
   ```
3. Log in with your bootstrap credentials, then add devices via **+ Add Device**, **Auto Discovery**, or run built-in checks in **Sensor Lab** (`#/sensors`).

---

## First administrator login

Before starting a fresh database, set `RUSTPING_INITIAL_ADMIN_SHA256` to the lowercase SHA-256 digest of a unique admin password. For example, in Bash:

```bash
read -rsp 'New admin password: ' rustping_password
echo
export RUSTPING_INITIAL_ADMIN_SHA256="$(printf %s "$rustping_password" | openssl dgst -sha256 -r | cut -d' ' -f1)"
unset rustping_password
```

Sign in as `admin` with the password you chose. Existing installations retain their accounts. Rotate any legacy default password before exposing the service. Use HTTPS for remote access.

---

## Device Configuration

Devices are managed via the Web UI or by editing `devices.json` at the project root:

```json
[
  {
    "name": "Core Router",
    "ip": "192.168.1.1",
    "category": "Network",
    "sensors": ["Ping", "Http", "Dns"],
    "http_path": "http://192.168.1.1",
    "parent_device": null
  },
  {
    "name": "Web Server",
    "ip": "192.168.1.50",
    "category": "Services",
    "sensors": ["Ping", "Https", "SslCert", "HttpLatency"],
    "http_path": "https://myapp.example.com",
    "parent_device": "Core Router"
  },
  {
    "name": "Database",
    "ip": "192.168.1.100",
    "category": "Database",
    "sensors": ["Ping", "Database", "DiskSpace"],
    "port": 5432,
    "parent_device": "Core Router"
  },
  {
    "name": "NAS Storage",
    "ip": "192.168.1.200",
    "category": "Storage",
    "sensors": ["Ping", "Ssh", "DiskSpace"],
    "snmp_community": "public"
  }
]
```

### Device Fields

| Field | Required | Description |
| :--- | :--- | :--- |
| `name` | ✅ | Display name in the console |
| `ip` | ✅ | IP address or hostname |
| `category` | ✅ | Grouping label (any string) |
| `sensors` | ✅ | Array of sensor keys from the sensor catalog |
| `http_path` | For Http/Https/SslCert | Full URL to probe |
| `port` | For Port/Database sensors | TCP port number |
| `snmp_community` | For Snmp/Bandwidth | SNMPv2c community string (default: `public`) |
| `parent_device` | Optional | Name of parent device; suppresses child alerts when parent is down |

---

## REST API Reference

The console uses session-cookie authentication. Login, public display settings, and explicitly published status pages are accessible without a session.

### Device Management

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/devices` | List all monitored devices with current status |
| `POST` | `/devices` | Add a new device to the monitoring inventory |
| `PUT` | `/devices/<id>` | Update a device's configuration |
| `DELETE` | `/devices/<id>` | Remove a device from monitoring |
| `POST` | `/devices/<id>/probe` | Run the device’s manual probes |
| `PUT` | `/devices/<id>/sensors/<key>` | Save optional settings for one attached sensor |
| `DELETE` | `/devices/<id>/sensors/<key>` | Remove one sensor from a device |

### Log & Event Management

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/logs_json` | Retrieve recent monitoring log entries as JSON |
| `DELETE` | `/logs` | Clear all historical event logs (Admin only) |
| `GET` | `/export_log` | Export filtered logs as CSV or plaintext |

### Sensor Lab Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/sensors/catalog` | Full 364-sensor catalog metadata & lifecycle status |
| `GET` | `/api/sensors/test-presets` | List 12 pre-configured Sensor Lab test items |
| `POST` | `/api/sensors/test` | Execute a single real-protocol or emulator probe |
| `POST` | `/api/sensors/test-all` | Execute all 12 pre-configured Sensor Lab test items concurrently |
| `POST` | `/api/sensors/push/<token>` | Ingest JSON metrics using a device-management session and bucket identifier |
| `POST` | `/api/sensors/packet/<kind>` | Record sample Syslog/Flow/Trap packet counts for receiver probes |

### Email, Alerts & Notifications

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/email/config` | Get current SMTP alert configuration |
| `POST` / `PUT` | `/api/email/config` | Save SMTP server credentials and recipients |
| `POST` | `/api/email/config/test` | Send a branded HTML test alert email |
| `GET` | `/api/notifications` | Fetch SQLite-persisted system alerts & notifications |
| `DELETE` | `/api/notifications/<id>` | Dismiss a single notification in SQLite |
| `DELETE` | `/api/notifications` | Clear all persisted notifications in SQLite |

### User Management, Status Pages & Maintenance

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/login` | Authenticate and create session |
| `GET` / `POST` | `/api/users` | List or create operator accounts |
| `DELETE` | `/api/users/<username>` | Remove an operator account |
| `POST` | `/api/user/change-password` | Update current operator password |
| `GET` / `POST` | `/api/status-pages` | List or create status pages with settings permission |
| `PUT` | `/api/status-pages/<id>` | Edit, publish, or unpublish a status page |
| `GET` | `/status/<slug>` | Render a public status page (no auth required) |
| `GET` / `POST` | `/api/maintenance` | List or create maintenance windows |

### Reports, Settings, Telemetry & Discovery

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/report` | Query per-device availability, daily check trends, and monitored-device bandwidth (`start_date`, `end_date`, `category`, `device`) |
| `GET` | `/api/host-traffic` | Recent receive and send rates for the RustPing host’s default interface |
| `GET` | `/api/settings` | Retrieve public display settings |
| `GET` | `/api/settings/integrations` | Read alert settings and webhook configuration status with settings permission |
| `POST` | `/api/settings` | Update supplied settings fields. Send a null webhook URL to clear it. |
| `GET` | `/api/audit-logs` | Retrieve system audit trail |
| `GET` | `/system_info` | Real-time host OS, CPU, RAM, disk, and network info |
| `GET` | `/detect_subnet` | Auto-detect local host IPv4 CIDR subnet |
| `GET` | `/scan_network?subnet=<CIDR>` | Scan a subnet CIDR and return live hosts with open ports |

---

## Role-Based Access Control

| Role | Manage Devices | View Logs | Change Settings | Manage Users |
| :--- | :---: | :---: | :---: | :---: |
| **Owner** | ✅ | ✅ | ✅ | ✅ |
| **Admin** | ✅ | ✅ | ✅ | ✅ |
| **Operator** | ✅ | ✅ | ✅ | ❌ |
| **Viewer** | ❌ | ✅ | ❌ | ❌ |

Manage users under **Settings → Operators**.

---

## Auto Network Discovery

Navigate to **Auto Discovery** in the sidebar to scan your local subnet for live hosts:

1. Enter a CIDR range (e.g., `192.168.1.0/24`) or leave blank to auto-detect.
2. Click **Scan Subnet** — RustPing concurrently pings up to 30 IPs and checks common service ports (80, 443, 22, 3306, 5432, 27017).
3. Click **+ Import** next to any discovered host to pre-fill the Add Device form.

---

## Host System Telemetry

Navigate to **Host System** to view real-time metrics for the machine running RustPing:

| Metric | Data Source |
| :--- | :--- |
| Hostname | `hostname` command |
| OS Name & Version | `sw_vers` (macOS) / `/etc/os-release` (Linux) |
| CPU Brand & Cores | `sysctl machdep.cpu.brand_string` / `/proc/cpuinfo` |
| CPU Load % | `top -l 1` (macOS) / `/proc/stat` (Linux) |
| RAM Used / Total | `vm_stat` (macOS) / `free` (Linux) |
| CPU Temperature | `osx-cpu-temp` (macOS, optional) / `/sys/class/thermal` (Linux) |
| Disk Partitions | `df -H` |
| Network Interfaces | `ifconfig` (macOS) / `ip addr` (Linux) |
| System Uptime | `uptime` |

> [!TIP]
> Install `osx-cpu-temp` on macOS for real thermal readings: `brew install osx-cpu-temp`

---

## Status Pages

Create public-facing status pages for your services under **Settings → Status Pages**:

- Each page has a unique **slug** (e.g., `/status/my-service`)
- Keep a page as a draft while choosing which devices to display. Operators with settings permission can preview drafts. Pages created before public sharing was enabled migrate as drafts.
- Publishing makes the selected device names and health states visible at `http://your-server:8000/status/<slug>`. Unpublish the page to revoke public access.

---

## Maintenance Windows

Schedule planned maintenance windows under **Settings → Maintenance**:

- Set a title, start time, and end time
- Enable **Suppress Alerts** to mute email notifications during the window
- Maintenance windows are visible in the console for all operators

---

## Alerting & Notifications

RustPing sends SMTP email alerts when a device's status changes to DOWN.

### Configuration

1. Go to **Settings → Email Alerts**
2. Enter your SMTP server details:
   - **SMTP Server** (e.g., `smtp.gmail.com`)
   - **Port** (587 for TLS, 465 for SSL)
   - **Username / Password**
   - **From Address** and **Alert Recipients**
3. Click **Save**, then **Send Test Email** to verify

> [!IMPORTANT]
> For Gmail: use an **App Password** (not your regular password). Enable 2FA on your Google account, then generate an App Password under Security → App Passwords.

> [!NOTE]
> Alerts are suppressed for child devices when their configured `parent_device` is already DOWN — preventing alert storms during upstream outages.

---

## Visual Network Topology

Navigate to **Network Map** to view your infrastructure relationships:

| View | Layout |
| :--- | :--- |
| **Ring** | Circular loop — nodes linked to adjacent neighbours |
| **Star Hub** | Radial spokes — all nodes connected to a central hub |
| **Grid Mesh** | Matrix — each node connected to neighbours in a grid |
| **Tree** | Hierarchical parent–child dependency tree |

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                         RustPing Server                          │
│                                                                  │
│  ┌──────────────┐   ┌──────────────┐   ┌────────────────────┐  │
│  │  Rocket Web  │   │ Monitor Loop │   │  SQLite (rusqlite) │  │
│  │   (Async)    │   │  (Tokio) +   │   │  Devices · Logs    │  │
│  │  REST API    │   │  Sensor Lab  │   │  Alerts · Settings │  │
│  └──────┬───────┘   └──────┬───────┘   └────────────────────┘  │
│         │                  │                                     │
│         │ 19 Core + 364 Lab Sensors (18 Protocol Adapters)      │
│         │  ┌────────────────┴─────────────────────────────────┐  │
│         │  │ ICMP · HTTP/REST · TLS · DNS · SNTP · SNMP · SSH │  │
│         │  │ SMTP/IMAP/POP3 · LDAP · DB · FTP · MQTT · Modbus │  │
│         │  └──────────────────────────────────────────────────┘  │
└─────────┼───────────────────────────────────────────────────────┘
          │
          ▼ HTTP (port 8000)
┌─────────────────────────────────┐
│            Vue 3 SPA            │
│          (Vite bundled)         │
│  Dashboard · Sensor Lab · Topo  │
│  Reports · Discovery · SMTP     │
└─────────────────────────────────┘
```

---

## Automated Testing

Run the unit, protocol emulator (HTTP, REST JSON, ModStatus, SMTP, IMAP, POP3, FTP, LDAP, RADIUS, SIP, PostgreSQL, MySQL, MQTT, Modbus TCP, OPC UA, HL7, DICOM, SNTP), and Rocket REST API E2E test suite:

```bash
npm run build
cargo test
```

Protocol emulator tests require local TCP and UDP sockets. CI also runs the database recovery check after building the release binary.

---

## License

Distributed under the **MIT License**. See [`LICENSE.md`](LICENSE.md) for details.

Maintained by the RustPing Project | [https://rustping.samsproject.in/](https://rustping.samsproject.in/)
