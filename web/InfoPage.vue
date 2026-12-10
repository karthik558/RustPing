<script setup>
import { computed } from 'vue'
import licenseText from '../LICENSE.md?raw'

const props = defineProps({
  page: { type: String, required: true },
  signedIn: { type: Boolean, default: false },
})
defineEmits(['navigate'])

const isGuide = computed(() => props.page === 'guide' || props.page === 'how-to-use')

const pages = [
  { id: 'guide', label: 'How to Use' },
  { id: 'terms', label: 'Terms & conditions' },
  { id: 'privacy', label: 'Privacy' },
  { id: 'help', label: 'Help & license' },
]

const shot = name => `/screenshots/${name}`

const guideSections = [
  { id: 'guide-demo', label: 'Demo & Setup' },
  { id: 'guide-overview', label: 'Overview' },
  { id: 'guide-devices', label: 'Devices & Groups' },
  { id: 'guide-sensors', label: 'Sensors & Discovery' },
  { id: 'guide-topology', label: 'Topology & Alerts' },
  { id: 'guide-reports', label: 'Reports & Boards' },
  { id: 'guide-enterprise', label: 'HA, Network & Auth' },
  { id: 'guide-appearance', label: 'Themes & Accents' },
]

function scrollToSection(id) {
  if (typeof document === 'undefined') return
  document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'start' })
}
</script>

<template>
  <main :class="['info-page', { 'info-page-guide': isGuide }]">
    <div class="page-title">
      <div v-if="page === 'terms'"><h1>Terms &amp; conditions</h1><p>Using a self-hosted RustPing instance</p></div>
      <div v-else-if="page === 'privacy'"><h1>Privacy</h1><p>How a self-hosted RustPing instance handles information</p></div>
      <div v-else-if="page === 'help'"><h1>Help &amp; license</h1><p>Find operating instructions and project support.</p></div>
      <div v-else-if="isGuide">
        <small>COMPLETE OPERATOR HANDBOOK</small>
        <h1>How to Use &amp; Configure RustPing</h1>
        <p>Step-by-step walkthrough for every console module: Overview, Devices &amp; Groups, Sensors, Auto Discovery, Topology, Alerts, Reports, Custom Boards, HA Cluster, Appearance, and Enterprise Operations.</p>
      </div>
      <div v-else><h1>Page not found</h1><p>Error 404. This RustPing page may have moved or been removed.</p></div>
      <button v-if="isGuide" type="button" class="signal-button compact" @click="$emit('navigate', signedIn ? 'dashboard' : 'login')">
        {{ signedIn ? 'Back to Console' : 'Sign in' }}
      </button>
    </div>

    <section v-if="page === 'terms'" class="panel info-content" aria-label="Terms and conditions">
      <h2>Software license</h2>
      <p>RustPing is distributed under the MIT License. Its terms are available on the Help &amp; license page.</p>
      <h2>Authorized monitoring</h2>
      <p>Use RustPing to monitor devices, services, and networks you own or have permission to monitor. Use an authorized account and follow the rules of the organization operating your instance.</p>
      <h2>Operating your instance</h2>
      <p>The operator manages installation, access, retention, backups, and integrations. Monitoring results depend on configuration and network reachability. Confirm important incidents before taking action.</p>
    </section>

    <section v-else-if="page === 'privacy'" class="panel info-content" aria-label="Privacy information">
      <h2>Information used by the instance</h2>
      <p>RustPing uses account and session information for sign-in. It records monitored targets, sensor readings, and events to show device health, generate reports, and diagnose changes. It stores a session cookie in your browser and uses local storage for console preferences.</p>
      <h2>Where information goes</h2>
      <p>The instance stores its records in the operator’s environment. Configured email, webhook, and remote-probe integrations may send relevant information to the destinations the operator configures. Public dashboards and status pages can expose information when the operator publishes them.</p>
      <h2>Access and retention</h2>
      <p>Contact your instance administrator for its retention rules, integration destinations, and questions about access or deletion.</p>
    </section>

    <section v-else-if="page === 'help'" class="panel info-content" aria-label="RustPing help and license">
      <h2>Using the console</h2>
      <p>Use Devices to manage monitored targets, the Sensor catalog to add specific checks, and Event Stream to review changes. Open the <a href="/#/guide" style="color:var(--lime)">How to Use</a> guide for full configuration steps and screenshots.</p>
      <h2>Project support</h2>
      <p>Read the setup guide or report a reproducible software issue through the project repository.</p>
      <div class="info-actions">
        <a class="outline-button compact" href="https://github.com/karthik558/Rust-Ping#readme">Project documentation</a>
        <a class="outline-button compact" href="https://github.com/karthik558/Rust-Ping/issues">Project issues</a>
      </div>
      <details class="device-modal-options">
        <summary>MIT License</summary>
        <pre>{{ licenseText.replace(/^# MIT License\s+/, '') }}</pre>
      </details>
    </section>

    <div v-else-if="isGuide" aria-label="How to use and configure RustPing">
      <nav class="guide-toc" aria-label="Guide sections">
        <button v-for="sec in guideSections" :key="sec.id" type="button" class="guide-toc-btn" @click="scrollToSection(sec.id)">
          {{ sec.label }}
        </button>
      </nav>

      <!-- 1. Quick Start & Demo -->
      <article id="guide-demo" class="panel info-content guide-section">
        <div class="guide-section-head">
          <div><small>01 · FIRST LAUNCH &amp; LIVE DEMO</small><h2>Quick Start, Launchers &amp; Sign-In</h2></div>
          <a class="outline-button compact" href="https://rustping.samsproject.in/" target="_blank" rel="noopener noreferrer">Open Online Demo</a>
        </div>
        <div class="guide-grid">
          <div class="guide-step-card">
            <h3>Start the Server in One Click</h3>
            <ol>
              <li>Run <code>./run.sh</code> on macOS/Linux or <code>run.bat</code> on Windows to build the Vue frontend and Rust binary automatically.</li>
              <li>Or run manually: <code>npm run build &amp;&amp; cargo build --release &amp;&amp; ./target/release/RustPing</code>.</li>
              <li>Open <code>http://127.0.0.1:8000/</code> (set <code>ROCKET_PORT=8080</code> to change ports).</li>
            </ol>
          </div>
          <div class="guide-step-card">
            <h3>Bootstrap &amp; Authentication</h3>
            <ul>
              <li><strong>Local Default:</strong> Fresh local installs with default <code>admin/admin</code> auto-authenticate into the console without showing a repetitive login prompt.</li>
              <li><strong>Production Bootstrap:</strong> Export <code>RUSTPING_INITIAL_ADMIN_PASSWORD</code> or <code>RUSTPING_INITIAL_ADMIN_SHA256</code> before first startup. Once changed from default, the Login screen is enforced.</li>
              <li><strong>Command Palette:</strong> Press <code>⌘K</code> / <code>Ctrl+K</code> anywhere to jump between views or run quick actions.</li>
            </ul>
          </div>
        </div>
        <div class="guide-shot-grid">
          <figure class="guide-shot-card">
            <img :src="shot('loginDark.png')" alt="RustPing Login Screen Dark Mode" loading="lazy" />
            <figcaption>Authentication Console — Carbon Dark default mode with How to Use footer link</figcaption>
          </figure>
          <figure class="guide-shot-card">
            <img :src="shot('loginLight.png')" alt="RustPing Login Screen Light Mode" loading="lazy" />
            <figcaption>Authentication Console — Clean Enterprise Light mode with toggleable password visibility</figcaption>
          </figure>
        </div>
      </article>

      <!-- 2. Overview -->
      <article id="guide-overview" class="panel info-content guide-section">
        <div class="guide-section-head">
          <div><small>02 · REAL-TIME NOC TELEMETRY</small><h2>Network Overview (Dashboard)</h2></div>
          <button v-if="signedIn" type="button" class="outline-button compact" @click="$emit('navigate', 'dashboard')">Open Overview</button>
        </div>
        <p>Overview summarizes live fleet status every polling cycle (default 5s) with adaptive Accent Color indicators while keeping <strong>Global Latency</strong> in distinct sky-blue for instant readability.</p>
        <div class="guide-grid">
          <div class="guide-step-card">
            <h3>Top KPIs &amp; Time-Series Charts</h3>
            <ul>
              <li><strong>KPI Cards:</strong> Click <em>Total Devices</em>, <em>Operational</em>, or <em>Incidents</em> to drill straight into filtered Devices.</li>
              <li><strong>Throughput &amp; Receive/Send:</strong> Live ingress + egress Mbps sampled from the host's default active interface.</li>
              <li><strong>Global Latency:</strong> Average ICMP/HTTP response time across all monitored hosts (Bar, Line, or Area selectable).</li>
            </ul>
          </div>
          <div class="guide-step-card">
            <h3>Health, Inventory &amp; Timeline</h3>
            <ul>
              <li><strong>Overall Health Donut:</strong> Percentage of operational devices (color synced to your chosen Accent Color).</li>
              <li><strong>Sensor Inventory &amp; Category Availability:</strong> Breakdown of Up/Down/Warning/Paused sensor instances and group SLA bars.</li>
              <li><strong>Check Availability Timeline &amp; Response Leaderboard:</strong> Rolling check blocks, Recent Events, Alert Rule breaches, 24h Traffic Volume, and Remote Probes status.</li>
            </ul>
          </div>
        </div>
        <div class="guide-shot-grid">
          <figure class="guide-shot-card">
            <img :src="shot('dashboardHome-dark.png')" alt="RustPing Network Overview Carbon Dark" loading="lazy" />
            <figcaption>Overview — Carbon Dark default surface with live Throughput, Global Latency, Donut, and Sensor Inventory</figcaption>
          </figure>
          <figure class="guide-shot-card">
            <img :src="shot('dashboardHome-light.png')" alt="RustPing Network Overview Light Mode" loading="lazy" />
            <figcaption>Overview — Enterprise Light mode</figcaption>
          </figure>
        </div>
      </article>

      <!-- 3. Devices & Groups -->
      <article id="guide-devices" class="panel info-content guide-section">
        <div class="guide-section-head">
          <div><small>03 · MULTI-GROUP INVENTORY &amp; INSPECTOR</small><h2>Devices &amp; Group Tree — How to Add &amp; Manage</h2></div>
          <button v-if="signedIn" type="button" class="outline-button compact" @click="$emit('navigate', 'devices')">Open Devices</button>
        </div>
        <div class="guide-grid">
          <div class="guide-step-card">
            <h3>How to Create Nested Device Groups</h3>
            <ol>
              <li>Open <strong>Devices</strong> in the navigation and click <strong>New Group</strong>.</li>
              <li>Enter a Group Name (for example <em>Core Infrastructure</em> or <em>Branch Routers</em>), optional Description, and optional Parent Group to create nested hierarchies.</li>
              <li>Use the status filter pills (<em>All · Up · Warning · Down · Paused</em>) or Group dropdown to focus on any branch.</li>
            </ol>
          </div>
          <div class="guide-step-card">
            <h3>How to Add a Monitored Device</h3>
            <ol>
              <li>Click <strong>Add Device</strong> (top-right). Enter <strong>Device Name</strong>, <strong>IP or Hostname</strong>, and choose or type a <strong>Group / Category</strong>.</li>
              <li>Pick Core Sensors (<em>Ping, HTTP/HTTPS, SSL Cert, TCP Port, DNS, Database, SSH, SNMP, CPU/Disk, WebSocket, Jitter, Packet Loss</em>) or attach entries from the <strong>364-sensor catalog</strong>.</li>
              <li>Under optional expandable sections, configure <strong>Target URL / Port</strong>, <strong>SNMPv2c or SNMPv3 Auth/Priv</strong>, <strong>WinRM/WMI/VMware/AWS</strong> credentials, <strong>Parent Dependency</strong> (suppresses child alerts on upstream outage), and <strong>Execution Probe</strong>.</li>
            </ol>
          </div>
          <div class="guide-step-card">
            <h3>Using the 7-Tab Device Inspector</h3>
            <ul>
              <li><strong>Overview:</strong> Real-time channel gauges, SLA uptime %, 24h transferred MB, and Last Message banner.</li>
              <li><strong>Channel list:</strong> Individual sensor channel values (Last, Min, Max) with unit bars.</li>
              <li><strong>Graph:</strong> Historical Bandwidth, SLA %, and SQLite per-channel time-series charts.</li>
              <li><strong>Info · Log · About · Settings:</strong> Inspect dependency/probe policies, check logs, edit credentials/SNMPv3, pause monitoring, trigger <em>Scan Device</em>, or edit/remove individual sensors without losing device history.</li>
            </ul>
          </div>
        </div>
        <div class="guide-shot-grid">
          <figure class="guide-shot-card">
            <img :src="shot('devDashBoard-dark.png')" alt="Device and Group Tree Dark Mode" loading="lazy" />
            <figcaption>Devices — Split Group Tree with per-device badges and 7-tab channel gauge inspector</figcaption>
          </figure>
          <figure class="guide-shot-card">
            <img :src="shot('devDashBoard-light.png')" alt="Device and Group Tree Light Mode" loading="lazy" />
            <figcaption>Devices — Light mode group tree and inline channel gauges</figcaption>
          </figure>
        </div>
      </article>

      <!-- 4. Sensors & Discovery -->
      <article id="guide-sensors" class="panel info-content guide-section">
        <div class="guide-section-head">
          <div><small>04 · 364 SENSOR CATALOG &amp; AUTO DISCOVERY</small><h2>Sensors, Sensor Lab &amp; Deep Auto Discovery</h2></div>
        </div>
        <div class="guide-grid">
          <div class="guide-step-card">
            <h3>Sensors &amp; Sensor Lab (#/sensors)</h3>
            <ol>
              <li>Switch between <strong>Monitored Sensors</strong> (every active instance attached to your hosts) and <strong>Sensor Lab &amp; 364 Catalog</strong>.</li>
              <li>Click <strong>Run All Test Items</strong> to exercise local protocol checks, or open any catalog entry to test a single host/port live before attaching.</li>
              <li>Use <strong>Test Push &amp; Syslog</strong> to verify webhook-push buckets and UDP Syslog/Flow listeners. Missing credentials or unconfigured agents report honestly as <code>blocked</code> rather than fake passing metrics.</li>
            </ol>
          </div>
          <div class="guide-step-card">
            <h3>How to Run Auto Discovery (#/discovery)</h3>
            <ol>
              <li>Open <strong>Auto Discovery</strong> and click <strong>Detect Subnet</strong> (or enter a CIDR like <code>192.168.1.0/24</code>) and click <strong>Scan Subnet</strong> to find active hosts and open TCP ports.</li>
              <li>For deep object discovery, select <strong>SNMPv3</strong>, <strong>Docker</strong>, <strong>VMware / Hyper-V</strong>, or <strong>Windows WMI</strong>, supply credentials, and run <strong>Inspect Target</strong>.</li>
              <li>Tick the individual interfaces, VMs, or containers you want (each keeps its own unique identity), choose a Group, and click <strong>Provision Selected</strong>.</li>
            </ol>
          </div>
        </div>
        <div class="guide-shot-grid">
          <figure class="guide-shot-card">
            <img :src="shot('sensors-dark.png')" alt="Sensors and 364 Sensor Catalog" loading="lazy" />
            <figcaption>Sensors — Monitored inventory filter chips and Sensor Lab catalog</figcaption>
          </figure>
          <figure class="guide-shot-card">
            <img :src="shot('discovery-dark.png')" alt="Deep Auto Discovery Console" loading="lazy" />
            <figcaption>Auto Discovery — Subnet scan plus SNMPv3, VMware, Docker, and WMI deep inspection</figcaption>
          </figure>
        </div>
      </article>

      <!-- 5. Topology & Alert Rules -->
      <article id="guide-topology" class="panel info-content guide-section">
        <div class="guide-section-head">
          <div><small>05 · VISUAL MAP, ALERT RULES &amp; SMTP</small><h2>Topology Map, Alert Rules &amp; Encrypted SMTP</h2></div>
        </div>
        <div class="guide-grid">
          <div class="guide-step-card">
            <h3>Topology Map (#/map)</h3>
            <ul>
              <li>Switch layouts between <strong>Ring</strong>, <strong>Star Hub</strong>, <strong>Grid Mesh</strong>, and <strong>Tree Hierarchy</strong> (rendered automatically from <code>parent_device</code> dependencies).</li>
              <li>Use keyword search and zoom controls, or click any node to inspect sensor statuses and jump straight to Event Stream.</li>
            </ul>
          </div>
          <div class="guide-step-card">
            <h3>How to Configure Alert Rules (#/alerts)</h3>
            <ol>
              <li>Choose a target <strong>Device</strong>, <strong>Sensor Key</strong>, and <strong>Condition Metric</strong>: <em>Status Down</em>, <em>Latency / Response (ms)</em>, <em>Sustained Condition (seconds)</em>, <em>Traffic Rate (Mbps)</em>, or <em>24h Transferred Volume (MB)</em>.</li>
              <li>Set thresholds, cooldown minutes, and optional SMTP / Webhook flags, then click <strong>Create Rule</strong>.</li>
              <li>Monitor <strong>Active Breaches</strong> and exact byte-delta <strong>Traffic Volume Ledger</strong> totals below.</li>
            </ol>
          </div>
          <div class="guide-step-card">
            <h3>Encrypted SMTP Alerts &amp; Integrations (#/integrations)</h3>
            <ol>
              <li>Open <strong>Integrations</strong> and enter SMTP Server, Port (587/465), Username, Password, From Address, and Recipients. Credentials save encrypted with AES-256-GCM (<code>email_config.json</code> + auto-generated <code>.email_config.key</code>).</li>
              <li>Use the <strong>SMTP Alerts Enabled / Paused</strong> toggle to temporarily pause outgoing emails without erasing saved credentials.</li>
              <li>Click <strong>Send Test Email</strong> to test delivery, or configure <strong>Global Webhooks</strong> and <strong>Alert Escalation Delay</strong>.</li>
            </ol>
          </div>
        </div>
        <div class="guide-shot-grid">
          <figure class="guide-shot-card">
            <img :src="shot('topology-dark.png')" alt="Network Topology Map" loading="lazy" />
            <figcaption>Topology Map — Interactive SVG hub/dependency canvas with node inspector</figcaption>
          </figure>
          <figure class="guide-shot-card">
            <img :src="shot('alerts-dark.png')" alt="Alert Rules and Traffic Volume" loading="lazy" />
            <figcaption>Alert Rules — Threshold, sustained-condition, traffic rate, and transferred volume rules</figcaption>
          </figure>
        </div>
      </article>

      <!-- 6. Reports & Custom Boards -->
      <article id="guide-reports" class="panel info-content guide-section">
        <div class="guide-section-head">
          <div><small>06 · SLA ANALYTICS &amp; PUBLISHABLE BOARDS</small><h2>SLA &amp; Scheduled Reports + Custom Boards</h2></div>
        </div>
        <div class="guide-grid">
          <div class="guide-step-card">
            <h3>SLA &amp; Scheduled Reports (#/reports)</h3>
            <ol>
              <li>Filter by Start Date, End Date, Category/Group, or Device to view <strong>Per-Device SLA</strong>, <strong>Daily Trends</strong>, and <strong>Device Bandwidth</strong> (empty periods cleanly report <em>Insufficient data</em>).</li>
              <li>Export bounded results via <strong>Export CSV</strong> or click <strong>Print Report</strong>.</li>
              <li>Open the <strong>Scheduled Reports</strong> tab to build team report templates (SLA, Bandwidth, Incidents, Baselines) and schedule Hourly, Daily, Weekly, or Monthly deliveries with per-channel SMTP/Webhook outcome tracking and one-click retry.</li>
            </ol>
          </div>
          <div class="guide-step-card">
            <h3>How to Build Custom Dashboards (#/boards)</h3>
            <ol>
              <li>Click <strong>New Board</strong>, set a Title and unique URL slug (e.g. <code>noc-wallboard</code>), and toggle <strong>Public</strong> if it should render at <code>/dashboard/&lt;slug&gt;</code>.</li>
              <li>Add widgets from the builder: <strong>KPI Summary</strong>, <strong>Device Status Grid</strong>, <strong>Metric Chart</strong>, <strong>Alert Feed</strong>, <strong>Traffic Volume</strong>, or <strong>External Embed / Image</strong>, then adjust columns/rows.</li>
              <li>Connect map nodes with normal, dashed, or critical links and click <strong>Save Board</strong> — published views preserve exact placement and scope.</li>
            </ol>
          </div>
        </div>
        <div class="guide-shot-grid">
          <figure class="guide-shot-card">
            <img :src="shot('reports-dark.png')" alt="SLA and Scheduled Reports" loading="lazy" />
            <figcaption>Reports — Date-bounded SLA availability, check counts, and Scheduled Report automation</figcaption>
          </figure>
          <figure class="guide-shot-card">
            <img :src="shot('boards-dark.png')" alt="Custom Boards and Map Builder" loading="lazy" />
            <figcaption>Custom Boards — Publishable NOC widget builder with map connections</figcaption>
          </figure>
        </div>
      </article>

      <!-- 7. HA, Logs & Enterprise Modules -->
      <article id="guide-enterprise" class="panel info-content guide-section">
        <div class="guide-section-head">
          <div><small>07 · HA CLUSTER, PROBES, LOGS &amp; ENTERPRISE MODULES</small><h2>High Availability, Event Stream &amp; Network Intelligence</h2></div>
        </div>
        <div class="guide-grid">
          <div class="guide-step-card">
            <h3>HA Cluster &amp; Remote Probes (#/ha_cluster)</h3>
            <ul>
              <li><strong>HA Failover:</strong> Enable Cluster mode on Primary &amp; Standby nodes with a shared <code>X-Cluster-Secret</code>, priority, heartbeat cadence, and lease TTL. Standby nodes replicate versioned state atomically with fencing protection.</li>
              <li><strong>Distributed Probes:</strong> Create a Remote Probe entry to get a bearer token, then run <code>./target/release/RustPing --probe --server http://HOST:8000 --probe-id ID --probe-token TOKEN</code> at branch sites. Offline checks spool safely to disk.</li>
            </ul>
          </div>
          <div class="guide-step-card">
            <h3>Event Stream, Incidents &amp; Web Errors (#/logs)</h3>
            <ul>
              <li><strong>Event Stream:</strong> Live chronological stream of PASS/FAIL checks filterable by status, host, and time window, plus CSV export.</li>
              <li><strong>Incident Tickets &amp; Baselines:</strong> Track Down incidents through Open → Acknowledged → Resolved states and inspect latency anomaly baselines.</li>
              <li><strong>System &amp; Errors:</strong> Review Rocket &amp; engine errors directly in the browser without cluttering terminal output.</li>
            </ul>
          </div>
          <div class="guide-step-card">
            <h3>Interfaces, Flows, Assurance, Wireless &amp; IPAM</h3>
            <ul>
              <li><strong>Interfaces &amp; Links (#/interfaces):</strong> Monitor <code>ifIndex</code> persistence, counter discontinuities, LLDP neighbors, and topology cycles.</li>
              <li><strong>Flows &amp; Events (#/flows_events):</strong> NetFlow v5/v9, IPFIX, and sFlow top talkers plus Syslog/SNMP Trap rules.</li>
              <li><strong>Service Assurance (#/assurance):</strong> NetPath hop diagnostics, SLI/SLO error budgets, and scheduled maintenance calendars.</li>
              <li><strong>Wireless (#/wireless) &amp; IPAM/Configs (#/inventory_ext):</strong> Multi-vendor WLC connectors (Aruba, UniFi, Omada, Meraki), IPAM subnet allocations, switch port maps, and redacted config diffs.</li>
            </ul>
          </div>
        </div>
        <div class="guide-shot-grid">
          <figure class="guide-shot-card">
            <img :src="shot('haCluster-dark.png')" alt="HA Cluster and Remote Branch Probes" loading="lazy" />
            <figcaption>HA &amp; Probes — Failover election readiness, peer replication, and remote branch probes</figcaption>
          </figure>
          <figure class="guide-shot-card">
            <img :src="shot('liveLog-dark.png')" alt="Event Stream and Diagnostic Logs" loading="lazy" />
            <figcaption>Event Stream — Live PASS/FAIL stream, Incident Tickets, and web System &amp; Errors tab</figcaption>
          </figure>
        </div>
      </article>

      <!-- 8. Appearance, Themes & RBAC -->
      <article id="guide-appearance" class="panel info-content guide-section">
        <div class="guide-section-head">
          <div><small>08 · APPEARANCE, LIVE PREVIEW &amp; ENTERPRISE AUTH</small><h2>Themes, Accent Colors, Background Tones &amp; Users</h2></div>
        </div>
        <div class="guide-grid">
          <div class="guide-step-card">
            <h3>Customizing Appearance (#/settings)</h3>
            <ul>
              <li><strong>Default Dark Theme:</strong> Dark Mode opens on neutral <strong>Carbon Dark</strong> (no heavy blue cast).</li>
              <li><strong>8 Accent Colors:</strong> Choose <em>Emerald, Cobalt Blue, Royal Indigo, Vivid Violet, Crimson Signal, Solar Gold, Ocean Teal</em>, or inverted <strong>Black &amp; White</strong> — updating buttons, badges, charts, donuts, active nav items, and the SVG favicon everywhere while preserving distinct sky-blue latency charts.</li>
              <li><strong>5 Background Tones:</strong> Switch between <em>Carbon Dark, Slate Blue, True Black, Lighter Charcoal</em>, and <em>Warm Stone</em> across both Dark &amp; Light modes.</li>
              <li><strong>Navigation Layout &amp; Live Preview:</strong> Switch <em>Sidebar</em> vs <em>Top Bar</em>, chart types, and colors — changes preview live right on Settings without saving until you click <strong>Save Preferences</strong> (navigating away or clicking <strong>Reset</strong> discards unsaved previews).</li>
            </ul>
          </div>
          <div class="guide-step-card">
            <h3>Users, Enterprise Auth &amp; Host System</h3>
            <ul>
              <li><strong>Users (#/users):</strong> Open the <strong>Access</strong> tab to create <em>Admin, Operator</em>, or read-only <em>Viewer</em> accounts, edit user details/permissions, or reset any user's password in the database, or open the <strong>Security</strong> tab to update your own password.</li>
              <li><strong>Enterprise Auth (#/enterprise_admin):</strong> Configure OIDC PKCE single sign-on, site-scoped device boundaries, hashed Service Tokens, and downloadable SQLite backups.</li>
              <li><strong>Status Pages (#/settings) &amp; Host System (#/system_health):</strong> Publish public <code>/status/&lt;slug&gt;</code> pages or inspect host CPU/RAM/disk/temperature telemetry.</li>
            </ul>
          </div>
        </div>
        <div class="guide-shot-grid">
          <figure class="guide-shot-card">
            <img :src="shot('settings-appearance-dark.png')" alt="Settings Appearance and Polling" loading="lazy" />
            <figcaption>Settings — 8 Accent Colors (including Black &amp; White), 5 Background Tones, Top Bar layout &amp; Live Preview</figcaption>
          </figure>
          <figure class="guide-shot-card">
            <img :src="shot('dashboardHome-indigo-topbar.png')" alt="Top Bar Layout with Royal Indigo Accent" loading="lazy" />
            <figcaption>Top Bar Navigation + Royal Indigo Accent — Full accent coverage with sky-blue Global Latency</figcaption>
          </figure>
          <figure class="guide-shot-card">
            <img :src="shot('dashboardHome-mono-obsidian.png')" alt="Black and White Accent with True Black Background" loading="lazy" />
            <figcaption>Black &amp; White Monochrome Accent + True Black Background Tone</figcaption>
          </figure>
        </div>
      </article>
    </div>

    <div class="info-actions">
      <button type="button" class="signal-button compact" @click="$emit('navigate', signedIn ? 'dashboard' : 'login')">
        {{ signedIn ? 'Overview' : 'Sign in' }}
      </button>
      <nav class="footer-links" aria-label="RustPing information">
        <a v-for="entry in pages" :key="entry.id" :href="'/#/' + entry.id" :aria-current="page === entry.id || (isGuide && entry.id === 'guide') ? 'page' : undefined">{{ entry.label }}</a>
      </nav>
    </div>
  </main>
</template>
