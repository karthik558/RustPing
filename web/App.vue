<script setup>
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch, nextTick } from 'vue'
import CustomSelect from './CustomSelect.vue'
import InfoPage from './InfoPage.vue'
import CustomMultiSelect from './CustomMultiSelect.vue'
import CustomDatePicker from './CustomDatePicker.vue'
import {
  Activity, ArrowRight, ChevronsLeft, Bell, Check, ChevronDown, ChevronRight, CircleGauge,
  CloudCog, Database, Download, Eye, EyeOff, FileClock, FolderPlus, Gauge, History, Info, LayoutDashboard, Lock, LogOut,
  Menu, Mail, Moon, Network, Pause, Play, Plus, Radio, RefreshCw, Router, Search, Server, ShieldCheck,
  Signal, Sun, TerminalSquare, Trash2, X, Zap, Settings, Sliders, Layout, Clock,
  PieChart, Wifi, Users, Pencil, Map as MapIcon, BarChart2, Webhook, Eraser, Cpu, HardDrive, Thermometer, Folder,
  ZoomIn, ZoomOut, Maximize2, Calendar, LayoutGrid
} from 'lucide-vue-next'
import DeepDiscoveryPanel from './DeepDiscoveryPanel.vue'
import CustomBoardsView from './CustomBoardsView.vue'
import AlertRulesView from './AlertRulesView.vue'
import ScheduledReportsPanel from './ScheduledReportsPanel.vue'
import ClusterProbesView from './ClusterProbesView.vue'
import InterfacesLinksView from './InterfacesLinksView.vue'
import FlowsEventsView from './FlowsEventsView.vue'
import ServiceAssuranceView from './ServiceAssuranceView.vue'
import WirelessView from './WirelessView.vue'
import InventoryExtView from './InventoryExtView.vue'
import EnterpriseAdminView from './EnterpriseAdminView.vue'
import { computeLogicalTopologyLayout } from './topology.mjs'

const appRoutes = ['dashboard', 'devices', 'interfaces', 'flows_events', 'assurance', 'wireless', 'inventory_ext', 'enterprise_admin', 'sensors', 'boards', 'alerts', 'ha_cluster', 'map', 'reports', 'integrations', 'logs', 'settings', 'users', 'discovery', 'system_health']
const brandLogo = '/static/app/rustping-logo.png'
const brandIcon = '/static/app/favicon.svg'
const informationRoutes = ['terms', 'privacy', 'help', '404']
const pageTitles = {
  dashboard: 'Overview',
  devices: 'Devices',
  interfaces: 'Interfaces & Links',
  flows_events: 'Flows & Events',
  assurance: 'Service Assurance',
  wireless: 'Wireless Controllers',
  inventory_ext: 'IPAM & Configs',
  enterprise_admin: 'Enterprise Auth & Ops',
  sensors: 'Sensors',
  boards: 'Custom Boards',
  alerts: 'Alert Rules',
  ha_cluster: 'HA & Probes',
  map: 'Topology Map',
  reports: 'Reports',
  integrations: 'Integrations',
  logs: 'Event Stream',
  settings: 'Settings',
  users: 'Operators',
  discovery: 'Auto Discovery',
  system_health: 'Host System',
  terms: 'Terms & Conditions',
  privacy: 'Privacy',
  help: 'Help & License',
  404: 'Page Not Found',
}
function readPageRoute() {
  const { hash, pathname } = window.location
  const page = hash.startsWith('#/') ? hash.slice(2) || 'home'
    : pathname?.replace(/^\/|\/$/g, '') || 'home'
  return [...appRoutes, ...informationRoutes, 'home', 'login'].includes(page) ? page : '404'
}
const route = ref(readPageRoute())
const verifyingSession = ref(
  typeof document !== 'undefined' &&
  typeof window !== 'undefined' &&
  typeof window.requestAnimationFrame === 'function'
)
const sidebarStateKey = 'rustping-sidebar-collapsed'
const sidebarCollapsed = ref(window.sessionStorage?.getItem(sidebarStateKey) === 'true')
const sidebarLogo = ref(null)
function resolveInitialTheme() {
  const stored = localStorage.getItem('rustping-theme')
  if (stored === 'dark' || stored === 'light') return stored
  try {
    const saved = JSON.parse(localStorage.getItem('rustping-settings') || '{}')
    if (saved?.theme === 'Dark') return 'dark'
    if (saved?.theme === 'Light') return 'light'
  } catch {}
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    if (window.matchMedia('(prefers-color-scheme: dark)').matches) return 'dark'
  }
  return 'light'
}
const theme = ref(resolveInitialTheme())
const settingsSection = ref('all')
watch([route, settingsSection, verifyingSession], ([page, section, verifying]) => {
  if (typeof document === 'undefined' || verifying) return
  const title = page === 'settings' && section === 'smtp' ? 'SMTP Alerts' : pageTitles[page]
  document.title = title ? `RustPing - ${title}` : 'RustPing'
}, { immediate: true })
const webhookUrl = ref('')
const webhookConfigured = ref(null)
localStorage.removeItem('rustping-webhook-url')
const statusPages = ref([])
const statusPagesError = ref('')
const statusPageBusy = ref(false)
const statusPageForm = reactive({ id: null, title: '', slug: '', description: '', is_public: false, device_ids: [] })
function setSidebarCollapsed(collapsed) {
  sidebarCollapsed.value = collapsed
  window.sessionStorage?.setItem(sidebarStateKey, String(collapsed))
}

async function collapseSidebar() {
  setSidebarCollapsed(true)
  await nextTick()
  sidebarLogo.value?.focus()
}

function openSidebarFromLogo() {
  if (sidebarCollapsed.value) {
    setSidebarCollapsed(false)
    return
  }
  go('dashboard')
}
const currentUser = ref(null)
const devices = ref([])
const logs = ref([])
const loading = ref(false)
const deviceReadError = ref(false)
const lastDeviceRead = ref(null)
let deviceReadRequest = 0
const notice = ref('')
const search = ref('')
const statusFilter = ref('all')
const selectedCategoryFilter = ref('all')

// SLA & Reports Filter State (Real Data + Custom Date Range)
function isoDateOffset(daysAgo) {
  const d = new Date()
  d.setDate(d.getDate() - daysAgo)
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
}

const reportPreset = ref('7d')
const reportStartDate = ref(isoDateOffset(6))
const reportEndDate = ref(isoDateOffset(0))
const selectedReportCategory = ref('all')
const selectedReportDevice = ref('all')
const reportLogFilter = ref('all')
const reportView = ref('availability')
const reportSort = ref('name')
let reportRequest = 0
const reportLoading = ref(false)
const reportData = reactive({
  summary: {
    start_date: '',
    end_date: '',
    device_count: 0,
    online_count: 0,
    offline_count: 0,
    total_checks: 0,
    passed_checks: 0,
    failed_checks: 0,
    uptime_pct: null,
    avg_bandwidth_mbps: null
  },
  devices: [],
  logs: [],
  daily: []
})

function applyReportPreset(preset) {
  reportPreset.value = preset
  const today = isoDateOffset(0)
  if (preset === 'today') {
    reportStartDate.value = today
    reportEndDate.value = today
  } else if (preset === '7d') {
    reportStartDate.value = isoDateOffset(6)
    reportEndDate.value = today
  } else if (preset === '30d') {
    reportStartDate.value = isoDateOffset(29)
    reportEndDate.value = today
  } else if (preset === 'all') {
    reportStartDate.value = ''
    reportEndDate.value = ''
  }
  loadReportData()
}

function onCustomDateChange(which = null) {
  if (reportStartDate.value && reportEndDate.value && reportStartDate.value > reportEndDate.value) {
    if (which === 'start') reportEndDate.value = reportStartDate.value
    else reportStartDate.value = reportEndDate.value
  }
  reportPreset.value = (reportStartDate.value || reportEndDate.value) ? 'custom' : 'all'
  loadReportData()
}

const reportFilteredDevices = computed(() => {
  return devices.value.filter(d => {
    const matchesCat = selectedReportCategory.value === 'all' || d.category === selectedReportCategory.value
    const matchesDev = selectedReportDevice.value === 'all' || d.id === selectedReportDevice.value
    return matchesCat && matchesDev
  })
})

async function loadReportData() {
  const request = ++reportRequest
  reportLoading.value = true
  try {
    const params = new URLSearchParams()
    if (reportStartDate.value) params.set('start_date', reportStartDate.value)
    if (reportEndDate.value) params.set('end_date', reportEndDate.value)
    if (selectedReportCategory.value && selectedReportCategory.value !== 'all') params.set('category', selectedReportCategory.value)
    if (selectedReportDevice.value && selectedReportDevice.value !== 'all') params.set('device', selectedReportDevice.value)

    const res = await fetch(`/api/report?${params.toString()}`, { headers: { Accept: 'application/json' } })
    if (!res.ok) throw new Error('Report request failed')
    const data = await res.json()
    if (request !== reportRequest) return
    Object.assign(reportData.summary, data.summary || {})
    reportData.devices = data.devices || []
    reportData.logs = data.logs || []
    reportData.daily = data.daily || []
  } catch {
    if (request !== reportRequest) return
    reportData.devices = []
    reportData.logs = []
    reportData.daily = []
    reportData.summary = { uptime_pct: null, avg_bandwidth_mbps: null, total_checks: 0, passed_checks: 0, failed_checks: 0, online_count: 0, offline_count: 0 }
    flash('Report data is unavailable.')
  } finally {
    if (request === reportRequest) reportLoading.value = false
  }
}

const reportDisplayedLogs = computed(() => {
  if (reportLogFilter.value === 'fail') {
    return reportData.logs.filter(l => l.down)
  }
  return reportData.logs
})

const reportDeviceRows = computed(() => [...reportData.devices].sort((a, b) => {
  if (reportSort.value === 'failures') return b.failed_checks - a.failed_checks || a.name.localeCompare(b.name)
  return a.name.localeCompare(b.name)
}))
const reportBandwidthRows = computed(() => reportData.devices.filter(device => device.bandwidth_samples > 0)
  .sort((a, b) => b.peak_bandwidth_mbps - a.peak_bandwidth_mbps || a.name.localeCompare(b.name)))

function exportReportCsv() {
  let rows
  if (reportView.value === 'daily') {
    rows = [
      ['Date', 'Checks', 'Failed', 'Check success %', 'Bandwidth samples', 'Average Mbps', 'Peak Mbps'],
      ...reportData.daily.map(d => [d.date, d.total_checks, d.failed_checks, d.uptime_pct,
        d.bandwidth_samples, d.avg_bandwidth_mbps, d.peak_bandwidth_mbps])
    ]
  } else if (reportView.value === 'bandwidth') {
    rows = [
      ['Device', 'IP Address', 'Category', 'Bandwidth samples', 'Average Mbps', 'Peak Mbps', 'Last Check'],
      ...reportBandwidthRows.value.map(d => [d.name, d.ip, d.category, d.bandwidth_samples,
        d.avg_bandwidth_mbps, d.peak_bandwidth_mbps, d.last_checked])
    ]
  } else {
    rows = [
      ['Device', 'IP Address', 'Category', 'Current Status', 'Checks', 'Passed', 'Failed', 'Check success %', 'Average Mbps', 'Last Check'],
      ...reportDeviceRows.value.map(d => [d.name, d.ip, d.category, d.current_status, d.total_checks,
        d.passed_checks, d.failed_checks, d.uptime_pct, d.avg_bandwidth_mbps, d.last_checked])
    ]
  }
  const csv = rows.map(row => row.map(cell => {
    const value = String(cell ?? '')
    const safe = typeof cell === 'string' && /^[\s]*[=+@-]/.test(value) ? `'${value}` : value
    return `"${safe.replace(/"/g, '""')}"`
  }).join(',')).join('\r\n')
  const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8;' }))
  const a = document.createElement('a')
  a.href = url
  a.download = `rustping-${reportView.value}-${reportStartDate.value || 'all'}-to-${reportEndDate.value || 'now'}.csv`
  a.click()
  URL.revokeObjectURL(url)
}

function generateCustomReport() {
  loadReportData()
  flash(`Report refreshed for ${reportStartDate.value || 'all dates'} to ${reportEndDate.value || 'today'}.`)
}


// Tag Filter State (Feature 5)
const selectedTagFilter = ref('all')
const availableTags = computed(() => {
  const tagsSet = new Set(['prod', 'aws', 'k8s', 'db', 'gateway', 'storage'])
  devices.value.forEach(d => {
    if (Array.isArray(d.tags)) {
      d.tags.forEach(t => tagsSet.add(t))
    }
  })
  return Array.from(tagsSet)
})

// Subnet Grouping (Feature 3)
const subnetGroups = computed(() => {
  const groups = {}
  devices.value.forEach(d => {
    const parts = (d.ip || '').split('.')
    const subnet = parts.length === 4 ? `${parts[0]}.${parts[1]}.${parts[2]}.x` : 'Other'
    if (!groups[subnet]) groups[subnet] = []
    groups[subnet].push(d)
  })
  return groups
})

// Dashboard Layout Customization (Feature 1)
const dashboardWidgets = reactive([
  { id: 'throughput', name: 'Throughput Load', enabled: true },
  { id: 'health', name: 'Overall Health', enabled: true },
  { id: 'latency', name: 'Global Latency', enabled: true },
  { id: 'traffic', name: 'Network Traffic', enabled: true },
  { id: 'category', name: 'Category Breakdown', enabled: true }
])

const logSearch = ref('')
const logStatusFilter = ref('all')
const faqOpen = ref(0)
const mobileMenu = ref(false)

function toggleMobileMenu() {
  mobileMenu.value = !mobileMenu.value
}

// Command Palette State
const showCmdPalette = ref(false)
const cmdQuery = ref('')
const cmdSelectedIndex = ref(0)
const bulkSelectedDevices = ref([])

function toggleCmdPalette() {
  showCmdPalette.value = !showCmdPalette.value
  cmdQuery.value = ''
  cmdSelectedIndex.value = 0
}

function handleGlobalKeydown(e) {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault()
    toggleCmdPalette()
  } else if (e.key === 'Escape' && showCmdPalette.value) {
    showCmdPalette.value = false
  }
}

const commandPaletteItems = computed(() => {
  const perms = currentUser.value?.permissions || {}
  const items = [
    { type: 'nav', label: 'Go to Dashboard', icon: LayoutDashboard, action: () => go('dashboard') },
    { type: 'nav', label: 'Go to Device Inventory', icon: Server, action: () => go('devices') },
    { type: 'nav', label: 'Go to Sensors', icon: CircleGauge, action: () => go('sensors') },
    { type: 'nav', label: 'Go to Network Map', icon: Network, action: () => go('map') },
    ...(perms.view_logs ? [{ type: 'nav', label: 'Go to SLA Reports', icon: BarChart2, action: () => go('reports') }] : []),
    { type: 'nav', label: 'Go to System Telemetry', icon: Cpu, action: () => go('system_health') },
    { type: 'nav', label: 'Go to Auto Discovery', icon: Search, action: () => go('discovery') },
    { type: 'action', label: 'Toggle Light/Dark Theme', icon: Sun, action: () => toggleTheme() },
    ...(perms.manage_devices ? [{ type: 'action', label: 'Add New Device', icon: Plus, action: () => { openAddDeviceModal(); go('devices'); } }] : [])
  ]
  
  if (cmdQuery.value) {
    const q = cmdQuery.value.toLowerCase()
    devices.value.forEach(d => {
      if (d.name.toLowerCase().includes(q) || d.ip.toLowerCase().includes(q)) {
        items.unshift({
          type: 'device',
          label: 'Device: ' + d.name + ' (' + d.ip + ')',
          icon: Server,
          action: () => { search.value = d.name; go('devices'); }
        })
      }
    })
    return items.filter(i => i.label.toLowerCase().includes(q))
  }
  return items
})

function executeCmdItem(item) {
  item.action()
  showCmdPalette.value = false
}

const showDeviceModal = ref(false)
const showUserModal = ref(false)
const appUsers = ref([])
localStorage.removeItem('users')

const loginForm = reactive({ username: 'admin', password: '', error: '' })
const showLoginPassword = ref(false)
const deviceForm = reactive({ name: '', ip: '', category: 'Network', tags: [], tagInput: '', sensors: ['Ping'], prtg_sensors: [], http_path: '', port: null, snmp_community: 'public', snmp_version: 'v2c', snmp_username: '', snmp_security_level: 'authPriv', snmp_auth_protocol: 'SHA256', snmp_auth_password: '', snmp_priv_protocol: 'AES128', snmp_priv_password: '', credential_username: '', credential_password: '', cloud_region: 'us-east-1', insecure_tls: false, probe_id: '', probe_policy: 'pinned', parent_device: '', db_type: 'PostgreSQL', ws_url: '', disk_path: '/', custom_category_active: false })
const deviceSensorSearch = ref('')
const deviceSensorCategoryFilter = ref([])
const deviceSensorPickerView = ref('recommended')

const coreSensorSpecs = [
  { key: 'Ping', name: 'ICMP Ping (Continuous)', group: 'Core · Network', kind: 'core', adapter: 'icmp' },
  { key: 'Jitter', name: 'Ping Jitter (Continuous)', group: 'Core · Network', kind: 'core', adapter: 'icmp' },
  { key: 'PacketLoss', name: 'Packet Loss % (Continuous)', group: 'Core · Network', kind: 'core', adapter: 'icmp' },
  { key: 'Dns', name: 'DNS Resolution (Continuous)', group: 'Core · Network', kind: 'core', adapter: 'dns' },
  { key: 'Http', name: 'HTTP Check (Continuous)', group: 'Core · Web & SSL', kind: 'core', adapter: 'http' },
  { key: 'Https', name: 'HTTPS Check (Continuous)', group: 'Core · Web & SSL', kind: 'core', adapter: 'http' },
  { key: 'HttpLatency', name: 'HTTP TTFB Latency (Continuous)', group: 'Core · Web & SSL', kind: 'core', adapter: 'http' },
  { key: 'SslCert', name: 'SSL Certificate Expiry (Continuous)', group: 'Core · Web & SSL', kind: 'core', adapter: 'tls' },
  { key: 'WebSocket', name: 'WebSocket Handshake (Continuous)', group: 'Core · Web & SSL', kind: 'core', adapter: 'ws' },
  { key: 'Database', name: 'Database Port Check (Continuous)', group: 'Core · Infrastructure & Ports', kind: 'core', adapter: 'tcp' },
  { key: 'Port', name: 'Custom TCP Port (Continuous)', group: 'Core · Infrastructure & Ports', kind: 'core', adapter: 'tcp' },
  { key: 'Ssh', name: 'SSH Port 22 (Continuous)', group: 'Core · Infrastructure & Ports', kind: 'core', adapter: 'tcp' },
  { key: 'Smtp', name: 'SMTP Port 25/587 (Continuous)', group: 'Core · Infrastructure & Ports', kind: 'core', adapter: 'tcp' },
  { key: 'Ftp', name: 'FTP Port 21 (Continuous)', group: 'Core · Infrastructure & Ports', kind: 'core', adapter: 'tcp' },
  { key: 'Ntp', name: 'NTP UDP 123 (Continuous)', group: 'Core · Infrastructure & Ports', kind: 'core', adapter: 'udp' },
  { key: 'Snmp', name: 'SNMP Availability (Continuous)', group: 'Core · Infrastructure & Ports', kind: 'core', adapter: 'snmp' },
  { key: 'CpuLoad', name: 'CPU Load % (Continuous)', group: 'Core · Host Telemetry', kind: 'core', adapter: 'os/snmp' },
  { key: 'DiskSpace', name: 'Disk Space % (Continuous)', group: 'Core · Host Telemetry', kind: 'core', adapter: 'os/snmp' },
  { key: 'Bandwidth', name: 'SNMP Bandwidth Mbps (Continuous)', group: 'Core · Host Telemetry', kind: 'core', adapter: 'snmp' },
]

const deviceSensorCategoryOptions = computed(() => {
  const counts = Object.create(null)
  coreSensorSpecs.forEach(s => { counts[s.group] = (counts[s.group] || 0) + 1 })
  sensorCatalog.value.forEach(s => {
    (s.categories || ['Uncategorized']).forEach(c => {
      counts[c] = (counts[c] || 0) + 1
    })
  })
  return Object.entries(counts)
    .sort((a, b) => {
      const aCore = a[0].startsWith('Core · ')
      const bCore = b[0].startsWith('Core · ')
      if (aCore !== bCore) return aCore ? -1 : 1
      return a[0].localeCompare(b[0])
    })
    .map(([value, count]) => ({ label: value, value, count }))
})

const unifiedDeviceSensors = computed(() => {
  const coreItems = coreSensorSpecs.map(c => ({
    uid: `core:${c.key}`,
    key: c.key,
    name: c.name,
    categories: [c.group],
    adapter: c.adapter,
    kind: 'core',
  }))
  const prtgItems = sensorCatalog.value.map(s => ({
    uid: `prtg:${s.id}`,
    key: s.id,
    name: s.name,
    categories: s.categories && s.categories.length ? s.categories : ['PRTG Sensor'],
    adapter: s.adapter || 'collector',
    kind: 'prtg',
    spec: s,
  }))
  return [...coreItems, ...prtgItems]
})

const sensorUsage = computed(() => {
  const usage = new Map()
  for (const { device, sensor } of monitoredSensorRows.value) {
    const key = sensor.kind + ':' + sensor.key
    if (!usage.has(key)) usage.set(key, new Set())
    usage.get(key).add(device.id)
  }
  return usage
})

function sensorDeviceCount(item) {
  return sensorUsage.value.get(item.uid)?.size || 0
}

const rankedDeviceSensors = computed(() => [...unifiedDeviceSensors.value].sort((a, b) =>
  sensorDeviceCount(b) - sensorDeviceCount(a)
))
const recommendedDeviceSensors = computed(() => {
  const used = rankedDeviceSensors.value.filter(item => sensorDeviceCount(item) > 0)
  if (used.length) return used.slice(0, 6)
  const starterTypes = ['Ping', 'Https', 'Dns', 'SslCert', 'Port', 'Snmp']
  return starterTypes.map(key => unifiedDeviceSensors.value.find(item => item.uid === 'core:' + key))
})
const deviceHasSensorDefaults = computed(() => deviceForm.sensors.some(sensor =>
  ['Database', 'WebSocket', 'DiskSpace', 'Snmp', 'Port', 'Ssh', 'Smtp', 'Ftp', 'Http', 'Https', 'HttpLatency', 'SslCert'].includes(sensor)
))

const visibleDeviceModalSensors = computed(() => {
  const q = deviceSensorSearch.value.trim().toLowerCase()
  const selectedCats = deviceSensorCategoryFilter.value || []
  const items = deviceSensorPickerView.value === 'recommended' ? recommendedDeviceSensors.value : rankedDeviceSensors.value
  return items.filter(item => {
    if (selectedCats.length > 0 && !item.categories.some(c => selectedCats.includes(c))) {
      return false
    }
    if (!q) return true
    return (
      item.name.toLowerCase().includes(q) ||
      item.key.toLowerCase().includes(q) ||
      item.adapter.toLowerCase().includes(q) ||
      item.categories.some(c => c.toLowerCase().includes(q))
    )
  })
})

function isUnifiedSensorSelected(item) {
  return item.kind === 'core'
    ? deviceForm.sensors.includes(item.key)
    : deviceForm.prtg_sensors.includes(item.key)
}

function toggleUnifiedSensor(item) {
  if (item.kind === 'core') {
    toggleSensor(item.key)
  } else {
    deviceForm.prtg_sensors = deviceForm.prtg_sensors.includes(item.key)
      ? deviceForm.prtg_sensors.filter(k => k !== item.key)
      : [...deviceForm.prtg_sensors, item.key]
  }
}

function selectVisibleModalSensors() {
  const coreSet = new Set(deviceForm.sensors)
  const prtgSet = new Set(deviceForm.prtg_sensors)
  visibleDeviceModalSensors.value.forEach(item => {
    if (item.kind === 'core') coreSet.add(item.key)
    else prtgSet.add(item.key)
  })
  deviceForm.sensors = [...coreSet]
  deviceForm.prtg_sensors = [...prtgSet]
}

function clearVisibleModalSensors() {
  const visibleCore = new Set(visibleDeviceModalSensors.value.filter(i => i.kind === 'core').map(i => i.key))
  const visiblePrtg = new Set(visibleDeviceModalSensors.value.filter(i => i.kind === 'prtg').map(i => i.key))
  deviceForm.sensors = deviceForm.sensors.filter(k => !visibleCore.has(k))
  deviceForm.prtg_sensors = deviceForm.prtg_sensors.filter(k => !visiblePrtg.has(k))
}

function clearAllModalSensors() {
  deviceForm.sensors = []
  deviceForm.prtg_sensors = []
}

function applySensorPack(pack) {
  if (pack === 'web') {
    deviceForm.sensors = Array.from(new Set([...deviceForm.sensors, 'Ping', 'Http', 'Https', 'HttpLatency', 'SslCert']))
    deviceForm.prtg_sensors = Array.from(new Set([...deviceForm.prtg_sensors, 'http_content', 'ssl_tls_certificate', 'rest_json_data']))
  } else if (pack === 'network') {
    deviceForm.sensors = Array.from(new Set([...deviceForm.sensors, 'Ping', 'Jitter', 'PacketLoss', 'Dns', 'Snmp']))
    deviceForm.prtg_sensors = Array.from(new Set([...deviceForm.prtg_sensors, 'ping_jitter_v2', 'dns_v2', 'sntp_v2']))
  } else if (pack === 'infra') {
    deviceForm.sensors = Array.from(new Set([...deviceForm.sensors, 'Ping', 'Database', 'Port', 'Ssh', 'CpuLoad', 'DiskSpace']))
    deviceForm.prtg_sensors = Array.from(new Set([...deviceForm.prtg_sensors, 'ssh_load_average_v2', 'ssh_disk_free_v2']))
  }
}

function catalogNameLookup() {
  const byId = Object.create(null)
  sensorCatalog.value.forEach(s => { byId[s.id] = s.name })
  return byId
}

const selectedModalSensorBadges = computed(() => {
  const byId = catalogNameLookup()
  const core = deviceForm.sensors.map(k => ({ kind: 'core', key: k, label: k }))
  const prtg = deviceForm.prtg_sensors.map(id => ({ kind: 'prtg', key: id, label: byId[id] || id }))
  return [...core, ...prtg]
})

function deviceSensorSummaryBadges(device) {
  const byId = catalogNameLookup()
  const core = (device.sensors || []).map(s => s)
  const prtg = (device.prtg_sensors || []).map(id => byId[id] || id)
  return [...core, ...prtg]
}
const isEditingDevice = ref(false)
const editingDeviceId = ref(null)

const deviceGroups = ref([])
const showGroupForm = ref(false)
const groupForm = reactive({ name: '', description: '', parent_group: 'Root' })
const expandedGroups = ref(Object.create(null))
const expandedDevices = ref(Object.create(null))
const selectedDeviceId = ref(null)
const selectedSensorKey = ref(null)
const sensorEditOpen = ref(false)
const sensorSaving = ref(false)
const sensorEditForm = reactive({
  label: '', target: '', port: '', param: '', community: '', inheritCommunity: false, paused: false,
  snmp_version: '', snmp_username: '', snmp_security_level: 'authPriv', snmp_auth_protocol: 'SHA256', snmp_auth_password: '', snmp_priv_protocol: 'AES128', snmp_priv_password: '',
  username: '', password: '', region: '', insecure_tls: false
})
const activeDeviceTab = ref('overview')
const deviceGraphRange = ref('live')
const deviceScanLoading = ref(false)
const deviceProbeResults = ref(Object.create(null))
const deviceChannelHistory = ref([])
const dashboardExtras = reactive({ alertStates: [], volumeRows: [], boards: [] })
const discoveryInitial = reactive({ target: '', name: '', category: 'Network', snmpVersion: 'v2c', snmpUsername: '' })

const snmpVersionOptions = [
  { label: 'SNMPv2c (Community)', value: 'v2c' },
  { label: 'SNMPv3 (USM Auth / Priv)', value: 'v3' }
]
const snmpSecLevelOptions = [
  { label: 'authPriv (Auth + Privacy)', value: 'authPriv' },
  { label: 'authNoPriv (Auth Only)', value: 'authNoPriv' },
  { label: 'noAuthNoPriv', value: 'noAuthNoPriv' }
]
const snmpAuthProtoOptions = ['SHA256', 'SHA1', 'MD5', 'SHA512']
const snmpPrivProtoOptions = ['AES128', 'AES192', 'AES256', 'DES']
const remoteProbeSelectOptions = computed(() => [
  { label: 'Central Primary Server', value: '' },
  ...remoteProbes.value.map(p => ({ label: `${p.name} (${p.location})`, value: p.id }))
])

const deviceLatencyStats = computed(() => {
  return devices.value.slice(0, 8).map(d => {
    const ms = extractMsFloat(d.ping_status) || extractMsFloat(d.http_latency) || (d.health_status === 'Up' ? 2 : 0)
    return {
      id: d.id,
      name: d.name,
      ms: Number(ms.toFixed(1)),
      down: d.health_status === 'Down',
      warn: d.health_status === 'Warning' || ms > 150
    }
  }).sort((a, b) => b.ms - a.ms)
})
const maxDeviceLatencyMs = computed(() => Math.max(10, ...deviceLatencyStats.value.map(d => d.ms)))

const selectedDeviceVolumeMb = computed(() => {
  const dev = selectedDevice.value
  if (!dev) return 0
  return dashboardExtras.volumeRows
    .filter(v => v.device_name === dev.name)
    .reduce((acc, v) => acc + Number(v.transferred_mb || 0), 0)
    .toFixed(2)
})
const selectedDeviceActiveAlerts = computed(() => {
  const dev = selectedDevice.value
  if (!dev) return 0
  return dashboardExtras.alertStates.filter(s => s.active_alert && (s.device_id === dev.id || s.device_name === dev.name)).length
})

async function loadDashboardExtras() {
  if (!isAuthenticated.value) return
  try {
    const [aRes, vRes, bRes] = await Promise.all([
      fetch('/api/alert-rules'),
      fetch('/api/analytics/traffic-volume?window_minutes=1440'),
      fetch('/api/dashboards')
    ])
    if (aRes.ok) {
      const a = await aRes.json()
      dashboardExtras.alertStates = a.states || []
    }
    if (vRes.ok) dashboardExtras.volumeRows = await vRes.json()
    if (bRes.ok) dashboardExtras.boards = await bRes.json()
  } catch { /* ignore */ }
}

function openDeviceDeepDiscovery(dev) {
  if (!dev) return
  discoveryInitial.target = dev.ip || ''
  discoveryInitial.name = dev.name || ''
  discoveryInitial.category = dev.category || 'Network'
  discoveryInitial.snmpVersion = dev.snmp_version || 'v2c'
  discoveryInitial.snmpUsername = dev.snmp_username || ''
  go('discovery')
}

const probePolicyOptions = [
  { label: 'Pinned to Site/Probe (never substitute central)', value: 'pinned' },
  { label: 'Alternate Online Site Probe Only', value: 'alternate_probe' },
  { label: 'Allow Central Fallback if Offline', value: 'allow_central_fallback' }
]

const inlineSettingsForm = reactive({
  name: '', ip: '', category: 'Network', port: null, http_path: '', snmp_community: '',
  snmp_version: 'v2c', snmp_username: '', snmp_security_level: 'authPriv', snmp_auth_protocol: 'SHA256', snmp_auth_password: '', snmp_priv_protocol: 'AES128', snmp_priv_password: '',
  credential_username: '', credential_password: '', cloud_region: 'us-east-1', insecure_tls: false, probe_id: '', probe_policy: 'pinned',
  parent_device: '', paused: false
})

const deviceInspectorTabs = [
  { id: 'overview', label: 'Overview' },
  { id: 'channels', label: 'Channel list' },
  { id: 'graph', label: 'Graph' },
  { id: 'info', label: 'Info' },
  { id: 'log', label: 'Log' },
  { id: 'about', label: 'About Device' },
  { id: 'settings', label: 'Settings' }
]

const availableCategories = computed(() => {
  const defaults = ['Network', 'Services', 'Storage', 'External', 'Database', 'Security', 'Telemetry']
  const groups = deviceGroups.value.map(g => g.name).filter(Boolean)
  const existing = devices.value.map(d => d.category).filter(Boolean)
  return Array.from(new Set([...defaults, ...groups, ...existing]))
})

async function loadDeviceGroups() {
  if (!isAuthenticated.value) return
  try {
    const res = await fetch('/api/groups', { headers: { Accept: 'application/json' } })
    if (res.ok) {
      deviceGroups.value = await res.json()
      deviceGroups.value.forEach(g => {
        if (expandedGroups.value[g.name] === undefined) expandedGroups.value[g.name] = (g.name === 'Network')
      })
      if (expandedGroups.value['Network'] === undefined) expandedGroups.value['Network'] = true
    }
  } catch { /* ignore */ }
}

async function createDeviceGroup() {
  const name = groupForm.name.trim()
  if (!name) {
    flash('Group name is required.')
    return
  }
  try {
    const res = await fetch('/api/groups', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name,
        description: groupForm.description.trim(),
        parent_group: groupForm.parent_group || 'Root'
      })
    })
    if (!res.ok) throw new Error()
    await loadDeviceGroups()
    expandedGroups.value[name] = true
    groupForm.name = ''
    groupForm.description = ''
    showGroupForm.value = false
    flash(`Group "${name}" created.`)
  } catch {
    flash('Could not create group.')
  }
}

async function deleteDeviceGroup(group) {
  const inUse = devices.value.some(d => (d.category || 'Uncategorized') === group.name)
  if (inUse && !window.confirm(`Group "${group.name}" still contains devices. Remove the group record anyway?`)) return
  if (!inUse && !window.confirm(`Delete group "${group.name}"?`)) return
  try {
    const res = await fetch(`/api/groups/${encodeURIComponent(group.id)}`, { method: 'DELETE' })
    if (!res.ok) throw new Error()
    await loadDeviceGroups()
    flash(`Removed group "${group.name}".`)
  } catch {
    flash('Could not remove group.')
  }
}

function getDeviceSensorStatus(device, sensorName, kind, attachmentId = null) {
  const attachmentKey = attachmentId || `${kind}:${sensorName}`
  if (device.sensor_settings?.[attachmentKey]?.paused || deviceAggregateState(device) === 'paused') return { state: 'paused', label: 'Paused', reading: 'Paused' }
  const cached = deviceProbeResults.value[device.id]?.results?.find(r => r.attachment_key === attachmentKey)
  if (cached && kind !== 'core') {
    const state = cached.status === 'Down' ? 'down' : (cached.status === 'Warning' || cached.status === 'Blocked') ? 'warning' : 'up'
    const firstCh = cached.channels && cached.channels.length ? `${cached.channels[0].value} ${cached.channels[0].unit || ''}`.trim() : cached.status
    return { state, label: cached.status, reading: firstCh }
  }
  const directReading = device.sensor_readings?.[attachmentKey]
  if (directReading != null) {
    if (/^(down|fail|expired|offline|timeout|100(?:\.0+)?% packet loss)\b/i.test(directReading)) {
      return { state: 'down', label: 'Down', reading: String(directReading) }
    }
    if (/^(warn|expiring|agent)\b|unavailable/i.test(directReading)) {
      return { state: 'warning', label: 'Warning', reading: String(directReading) }
    }
    return { state: 'up', label: 'Up', reading: String(directReading) }
  }
  const hasExplicitObjectId = Boolean(attachmentId && attachmentId.includes('@'))
  if (kind === 'core' && !hasExplicitObjectId) {
    const rawMap = {
      Ping: device.ping_status,
      Port: device.port_status,
      Snmp: device.bandwidth_usage != null ? `${device.bandwidth_usage} Mbps` : null,
      Http: device.http_status,
      Https: device.http_status,
      SslCert: device.ssl_status,
      Dns: device.dns_status,
      Database: device.db_status,
      Ssh: device.ssh_status,
      Smtp: device.smtp_status,
      Ntp: device.ntp_status,
      Ftp: device.ftp_status,
      Jitter: device.jitter_status,
      HttpLatency: device.http_latency,
      PacketLoss: device.packet_loss,
      CpuLoad: device.cpu_load,
      DiskSpace: device.disk_space,
      WebSocket: device.ws_status,
      Bandwidth: device.bandwidth_usage != null ? `${Number(device.bandwidth_usage).toFixed(1)} Mbps` : null
    }
    const raw = rawMap[sensorName]
    if (!raw) return { state: 'warning', label: 'No reading', reading: '—' }
    if (/^(down|fail|expired|offline|timeout|100(?:\.0+)?% packet loss)\b/i.test(raw)) {
      return { state: 'down', label: 'Down', reading: String(raw) }
    }
    if (/^(warn|expiring|agent)\b|unavailable/i.test(raw)) {
      return { state: 'warning', label: 'Warning', reading: String(raw) }
    }
    return { state: 'up', label: 'Up', reading: String(raw) }
  }
  return { state: 'warning', label: 'Awaiting manual probe', reading: '—' }
}

function getDeviceAttachedSensors(device) {
  if (!device) return []
  const instances = [...(device.sensor_instances || [])]
  ;(device.sensors || []).forEach(key => {
    const uid = `core:${key}`
    if (!instances.some(a => a.id === uid || (a.kind === 'core' && a.sensor_id === key))) {
      instances.push({ id: uid, kind: 'core', sensor_id: key, object_id: null })
    }
  })
  ;(device.prtg_sensors || []).forEach(id => {
    const uid = `prtg:${id}`
    if (!instances.some(a => a.id === uid || (a.kind === 'prtg' && a.sensor_id === id))) {
      instances.push({ id: uid, kind: 'prtg', sensor_id: id, object_id: null })
    }
  })
  return instances.map(att => {
    const status = getDeviceSensorStatus(device, att.sensor_id, att.kind, att.id)
    if (att.kind === 'core') {
      const spec = coreSensorSpecs.find(c => c.key === att.sensor_id)
      const base = spec?.name || att.sensor_id
      return {
        uid: att.id,
        key: att.sensor_id,
        object_id: att.object_id || null,
        name: device.sensor_settings?.[att.id]?.label || (att.object_id ? `${base} (${att.object_id})` : base),
        defaultName: base,
        kind: 'core',
        adapter: spec ? spec.adapter : 'probe',
        group: spec ? spec.group : 'Core Monitor',
        support_tier: 'live_verified',
        ...status
      }
    }
    const meta = sensorCatalogById.value.get(att.sensor_id)
    const base = meta?.name || att.sensor_id
    return {
      uid: att.id,
      key: att.sensor_id,
      object_id: att.object_id || null,
      name: device.sensor_settings?.[att.id]?.label || (att.object_id ? `${base} (${att.object_id})` : base),
      defaultName: base,
      fields: meta?.config_fields || [],
      kind: 'prtg',
      adapter: meta ? meta.adapter : 'collector',
      group: meta && meta.categories?.length ? meta.categories.join(', ') : 'PRTG Catalog',
      support_tier: meta ? (meta.support_tier || 'catalog') : 'catalog',
      ...status
    }
  })
}

function deviceAggregateState(device) {
  if (device.paused) return 'paused'
  return { Up: 'up', Down: 'down', Warning: 'warning', Paused: 'paused',
    'Paused (Dependency)': 'paused' }[device.health_status] || 'checking'
}

const deviceStatusCounts = computed(() => {
  const counts = { all: devices.value.length, up: 0, warn: 0, down: 0, paused: 0 }
  devices.value.forEach(d => {
    const st = deviceAggregateState(d)
    if (st === 'paused') counts.paused++
    else if (st === 'down') counts.down++
    else if (st === 'warning') counts.warn++
    else if (st === 'up') counts.up++
  })
  return counts
})

function onCategorySelectChange(e) {
  if (e.target.value === '__NEW__') {
    deviceForm.custom_category_active = true
    deviceForm.category = ''
  }
}
const userForm = reactive({ username: '', password: '', role: 'Operator', permissions: { manage_devices: false, view_logs: true, manage_settings: false, manage_users: false } })
const showNotificationWindow = ref(false)
const notifications = ref([])
const notifArea = ref(null)
const hoverTooltip = reactive({ visible: false, x: 0, y: 0, title: '', val: '', sub: '' })

async function loadNotifications() {
  if (!isAuthenticated.value) return
  try {
    const res = await fetch('/api/notifications', { headers: { Accept: 'application/json' } })
    if (res.ok) {
      notifications.value = await res.json()
    }
  } catch { /* ignore when disconnected */ }
}

async function dismissNotification(id) {
  notifications.value = notifications.value.filter(n => n.id !== id)
  try {
    await fetch(`/api/notifications/${encodeURIComponent(id)}`, { method: 'DELETE' })
  } catch { /* ignore */ }
}

async function clearAllNotifications() {
  notifications.value = []
  try {
    const res = await fetch('/api/notifications', { method: 'DELETE' })
    if (res.ok) flash('All notifications cleared from database.')
  } catch {
    flash('Notifications cleared.')
  }
}

function handleNotifOutsideClick(e) {
  if (showNotificationWindow.value && notifArea.value && !notifArea.value.contains(e.target)) {
    showNotificationWindow.value = false
  }
}

// Auto Network Discovery State
const scanningNetwork = ref(false)
const scanSubnet = ref('')
const scanScopeInfo = ref(null)
const scanError = ref('')
const discoveredDevices = ref([])
const hasScannedNetwork = ref(false)

async function detectLocalSubnet() {
  try {
    const res = await fetch('/detect_subnet')
    if (res.ok) {
      const data = await res.json()
      if (data.subnet && !scanSubnet.value) {
        scanSubnet.value = data.subnet
      }
    }
  } catch {
    if (!scanSubnet.value) scanSubnet.value = '192.168.1.0/24'
  }
}

async function cancelNetworkScan() {
  try {
    await fetch('/scan_network/cancel', { method: 'POST' })
    flash('Cancelling active network scan...')
  } catch { /* ignore */ }
}

async function runNetworkScan() {
  scanningNetwork.value = true
  hasScannedNetwork.value = true
  scanError.value = ''
  scanScopeInfo.value = null
  discoveredDevices.value = []
  const target = (scanSubnet.value || '').trim()
  flash(target ? `Scanning exact CIDR scope ${target}...` : 'Detecting local subnet and scanning...')
  try {
    const subnet = encodeURIComponent(target)
    const res = await fetch(`/scan_network?subnet=${subnet}`)
    const data = await res.json().catch(() => ({}))
    if (res.ok) {
      if (data.subnet) {
        scanSubnet.value = data.subnet
      }
      scanScopeInfo.value = data.scope || null
      discoveredDevices.value = (data.hosts || []).map(h => ({...h, added: false}))
      const statusText = data.cancelled
        ? `Scan cancelled after ${data.probed_count || 0} probes. ${discoveredDevices.value.length} host(s) found.`
        : `Scan complete (${data.subnet || target}). ${discoveredDevices.value.length} active device${discoveredDevices.value.length !== 1 ? 's' : ''} discovered.`
      flash(statusText)
    } else {
      scanError.value = data.message || 'Scan failed. Check CIDR syntax and size limit (max 1024 hosts).'
      flash(scanError.value)
    }
  } catch (e) {
    scanError.value = 'Scan error: ' + e.message
    flash(scanError.value)
  } finally {
    scanningNetwork.value = false
  }
}

// Host System Telemetry State
const systemTelemetry = reactive({
  hostname: '—',
  os_name: '—',
  os_version: '—',
  os_type: '—',
  cpu_brand: '—',
  cpu_percent: 0,
  cpu_cores: 0,
  thermal_celsius: 0,
  thermal_status: 'N/A',
  ram_used_gb: 0,
  ram_total_gb: 0,
  ram_percent: 0,
  uptime: '—',
  disks: [],
  network_interfaces: []
})

async function loadSystemInfo() {
  try {
    const res = await fetch('/system_info')
    if (res.ok) {
      const data = await res.json()
      Object.assign(systemTelemetry, data)
    }
  } catch (e) {
    console.warn('System info not available:', e)
  }
}

// ==========================================
// SENSORS
// ==========================================
const sensorCatalog = ref([])
const sensorCatalogById = computed(() => new Map(sensorCatalog.value.map(spec => [spec.id, spec])))
const sensorCatalogError = ref(false)
let sensorCatalogRequest
const sensorPage = ref('monitored')
const sensorToAttach = ref(null)
const sensorAttachDeviceId = ref('')
const sensorAttachDevices = computed(() => {
  const item = sensorToAttach.value
  if (!item) return []
  return devices.value.map(device => {
    const existing = getDeviceAttachedSensors(device).find(sensor => sensor.kind === item.kind && sensor.key === item.key)
    return { value: device.id, device, existing }
  })
})
const sensorAttachGroups = computed(() => {
  const groups = new Map()
  for (const option of sensorAttachDevices.value) {
    const category = option.device.category || 'Network'
    if (!groups.has(category)) groups.set(category, [])
    groups.get(category).push(option)
  }
  return [...groups].sort(([a], [b]) => a.localeCompare(b))
})
const selectedSensorAttachDevice = computed(() =>
  sensorAttachDevices.value.find(option => option.value === sensorAttachDeviceId.value)
)
const sensorAttachForm = ref({})
const sensorAttachSaving = ref(false)
const sensorAttachError = ref('')
function isCertificateSensor(item) {
  return item?.key === 'SslCert' || item?.key === 'ssl_tls_certificate'
}
const sensorAttachFields = computed(() => {
  const item = sensorToAttach.value
  if (!item) return []
  if (isCertificateSensor(item)) {
    return [{ key: 'target', label: 'Website URL', placeholder: 'https://example.com', type: 'url', required: true }]
  }
  if (item.spec?.config_fields?.length) {
    return item.spec.config_fields.map(field => ({
      ...field,
      type: ['password', 'community'].includes(field.key) ? 'password' : field.key === 'port' ? 'number' : 'text',
      required: field.required && !['username', 'password', 'target'].includes(field.key),
    }))
  }
  const fields = [{ key: 'target', label: ['http', 'ws'].includes(item.adapter) ? 'Endpoint URL' : 'Target host or IP address' }]
  if (item.adapter === 'tcp') fields.push({ key: 'port', label: 'Port', type: 'number' })
  if (item.adapter.includes('snmp')) fields.push({ key: 'community', label: 'SNMP community', type: 'password' })
  if (item.key === 'DiskSpace') fields[0] = { key: 'target', label: 'Path or device address' }
  return fields
})
watch([sensorToAttach, sensorAttachDeviceId, () => selectedSensorAttachDevice.value?.existing?.uid], () => {
  const selected = selectedSensorAttachDevice.value
  const settings = selected?.device.sensor_settings?.[selected.existing?.uid] || {}
  sensorAttachForm.value = { ...settings }
  sensorAttachError.value = ''
})
const sensorStatusBadge = {
  up: 'prtg-badge-up',
  warning: 'prtg-badge-warn',
  down: 'prtg-badge-down',
  paused: 'prtg-badge-paused',
  unreachable: 'prtg-badge-warn',
  blocked: 'prtg-badge-warn',
}
const monitoredSensorSearch = ref('')
const monitoredSensorStatus = ref('all')
const monitoredSensorRows = computed(() => devices.value.flatMap(device =>
  getDeviceAttachedSensors(device).map(sensor => ({ device, sensor }))
))
const monitoredSensorCounts = computed(() => {
  const counts = { all: monitoredSensorRows.value.length, up: 0, down: 0, warning: 0, paused: 0 }
  for (const { sensor } of monitoredSensorRows.value) counts[sensor.state]++
  return counts
})
const filteredMonitoredSensors = computed(() => {
  const query = monitoredSensorSearch.value.trim().toLowerCase()
  return monitoredSensorRows.value.filter(({ device, sensor }) =>
    (monitoredSensorStatus.value === 'all' || sensor.state === monitoredSensorStatus.value) &&
    (!query || [sensor.name, sensor.defaultName, device.name, device.ip].some(value => value?.toLowerCase().includes(query)))
  )
})
const monitoredSensorFilters = [
  { value: 'all', label: 'All sensors', icon: CircleGauge },
  { value: 'up', label: 'Up', icon: Check },
  { value: 'down', label: 'Down', icon: Bell },
  { value: 'warning', label: 'Needs attention', icon: Info },
  { value: 'paused', label: 'Paused', icon: Pause },
]
const catalogLimit = ref(30)
const sensorPresets = ref([])
const presetResults = reactive({})
const presetLoadError = ref(false)
const presetLoading = ref(false)
const presetRunError = ref('')
const presetErrors = reactive({})
const runningPresetId = ref('')
const runningAllPresets = ref(false)
const sensorSearch = ref('')
const sensorCategoryFilter = ref('all')
const sensorLifecycleFilter = ref('all')
const showSensorProbeModal = ref(false)
const activeSensorSpec = ref(null)
const runningCustomProbe = ref(false)
const customProbeResult = ref(null)
const customProbeError = ref('')
const probeFields = computed(() => activeSensorSpec.value?.config_fields || [])
const isSnmpProbe = computed(() => probeFields.value.some(field => field.key === 'community'))
const extraProbeFields = computed(() => [
  { key: 'port', label: 'Port', placeholder: 'Default port' },
  { key: 'param', label: 'Sensor parameter' },
  { key: 'username', label: 'Username or access key' },
  { key: 'password', label: 'Password or secret' },
  { key: 'region', label: 'Cloud region' },
  { key: 'warning_ms', label: 'Warning threshold (ms)' },
  { key: 'critical_ms', label: 'Critical threshold (ms)' },
].filter(field => !probeFields.value.some(primaryField => primaryField.key === field.key)))
const sensorProbeForm = reactive({
  sensor_id: '',
  target: '',
  port: null,
  param: '',
  community: 'public',
  snmp_version: 'v2c',
  snmp_username: '',
  snmp_security_level: 'authPriv',
  snmp_auth_protocol: 'SHA256',
  snmp_auth_password: '',
  snmp_priv_protocol: 'AES128',
  snmp_priv_password: '',
  username: '',
  password: '',
  region: 'us-east-1',
  insecure_tls: false,
  warning_ms: null,
  critical_ms: null,
  allow_opt_in: false,
})

const sensorLifecycleOptions = [
  { label: 'All support levels', value: 'all' },
  { label: 'Essential monitoring', value: 'essential' },
  { label: 'Live verified', value: 'live_verified' },
  { label: 'Integration tested', value: 'integration_tested' },
  { label: 'Implemented', value: 'implemented' },
  { label: 'Fixture tested', value: 'fixture_tested' },
  { label: 'Requires opt-in', value: 'opt_in' },
  { label: 'Environment required', value: 'blocked' },
  { label: 'Not applicable', value: 'not_applicable' },
]
const sensorLifecycleLabels = Object.fromEntries(sensorLifecycleOptions.map(option => [option.value, option.label]))
watch([sensorSearch, sensorCategoryFilter, sensorLifecycleFilter], () => { catalogLimit.value = 30 })

const filteredCatalogSensors = computed(() => {
  const q = sensorSearch.value.trim().toLowerCase()
  return rankedDeviceSensors.value.filter(item => {
    const support = item.spec?.lifecycle || 'essential'
    if (sensorCategoryFilter.value !== 'all' && !item.categories.includes(sensorCategoryFilter.value)) return false
    if (sensorLifecycleFilter.value === 'opt_in' && !item.spec?.opt_in_required) return false
    if (!['all', 'opt_in'].includes(sensorLifecycleFilter.value) && support !== sensorLifecycleFilter.value) return false
    return !q || [item.name, item.key, item.adapter, ...item.categories].some(value => value.toLowerCase().includes(q))
  })
})

async function loadSensorCatalog() {
  if (!sensorCatalogRequest) {
    sensorCatalogRequest = fetch('/api/sensors/catalog')
      .then(async response => {
        if (!response.ok) throw new Error()
        const { sensors } = await response.json()
        if (!Array.isArray(sensors)) throw new Error()
        sensorCatalog.value = sensors
        sensorCatalogError.value = false
      })
      .catch(() => { sensorCatalogError.value = true })
      .finally(() => { sensorCatalogRequest = null })
  }
  return sensorCatalogRequest
}

async function loadSensorPresets() {
  if (presetLoading.value) return
  presetLoading.value = true
  presetLoadError.value = false
  try {
    const response = await fetch('/api/sensors/test-presets')
    if (!response.ok) throw new Error()
    sensorPresets.value = await response.json()
  } catch {
    presetLoadError.value = true
  } finally {
    presetLoading.value = false
  }
}

function showSensorPage(page) {
  sensorPage.value = page
  if (page === 'catalog' && !sensorCatalog.value.length) loadSensorCatalog()
  if (page === 'diagnostics' && !sensorPresets.value.length) loadSensorPresets()
}

function chooseSensorDevice(item) {
  sensorToAttach.value = item
  const options = sensorAttachDevices.value
  sensorAttachDeviceId.value = (options.find(option => !option.existing) || options[0])?.value || ''
}

async function saveCatalogSensor() {
  const item = sensorToAttach.value
  const selected = selectedSensorAttachDevice.value
  if (!item || !selected || sensorAttachSaving.value) return
  const { device, existing } = selected
  const settings = { ...sensorAttachForm.value }
  for (const key of ['label', ...sensorAttachFields.value.map(field => field.key)]) {
    settings[key] = typeof settings[key] === 'string' ? settings[key].trim() || null : settings[key] ?? null
  }
  if (settings.port != null) settings.port = Number(settings.port)
  if (isCertificateSensor(item)) {
    try {
      const url = new URL(settings.target || '')
      if (url.protocol !== 'https:' || !url.hostname || url.username || url.password || url.port === '0') throw new Error()
    } catch {
      sensorAttachError.value = 'Enter a valid HTTPS website URL, such as https://example.com.'
      return
    }
  }

  sensorAttachSaving.value = true
  sensorAttachError.value = ''
  try {
    const path = `/devices/${encodeURIComponent(device.id)}/sensors`
    const response = await fetch(existing ? `${path}/${encodeURIComponent(existing.uid)}` : path, {
      method: existing ? 'PUT' : 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(existing ? settings : { kind: item.kind, sensor_id: item.key, settings }),
    })
    if (response.status === 409) {
      await loadDevices()
      sensorAttachError.value = 'This sensor was already added. Review its current settings before saving.'
      return
    }
    if (response.status === 404) {
      await loadDevices()
      const currentDevice = devices.value.find(entry => entry.id === device.id)
      if (deviceReadError.value) {
        sensorAttachError.value = 'RustPing could not refresh the device list. Try again when the server is reachable.'
      } else if (!currentDevice) {
        sensorAttachError.value = 'This device is no longer in the device list. Choose another device.'
      } else if (existing && !getDeviceAttachedSensors(currentDevice).some(sensor => sensor.uid === existing.uid)) {
        sensorAttachError.value = 'This sensor was removed. Review the device selection and try again.'
      } else {
        sensorAttachError.value = 'The running RustPing server lacks this sensor endpoint. Launch the current build and try again.'
      }
      return
    }
    if (!response.ok) {
      sensorAttachError.value = ({
        400: 'Check the sensor fields and try again.',
        401: 'Your session has expired. Sign in again to save this sensor.',
        403: 'Your account needs Manage Devices permission to save this sensor.',
        422: 'Check the sensor fields and try again.',
      })[response.status] || 'Could not save the sensor. Try again.'
      return
    }
    const previousScan = deviceProbeResults.value[device.id]
    if (previousScan && existing) {
      previousScan.results = previousScan.results.filter(result => result.attachment_key !== existing.uid)
    }
    sensorToAttach.value = null
    await loadDevices()
    flash(existing ? 'Sensor settings saved.' : `Added ${item.name} to ${device.name}.`)
  } catch {
    sensorAttachError.value = 'Could not reach RustPing. Try again.'
  } finally {
    sensorAttachSaving.value = false
  }
}

function showSensorDetails(device, sensor) {
  search.value = ''
  statusFilter.value = 'all'
  selectedCategoryFilter.value = 'all'
  selectTreeDevice(device, sensor.uid)
  go('devices')
}

async function runSensorPreset(preset) {
  runningPresetId.value = preset.id
  delete presetErrors[preset.id]
  delete presetResults[preset.id]
  try {
    const res = await fetch('/api/sensors/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        sensor_id: preset.sensor_id,
        target: preset.target,
        port: preset.port,
        param: preset.param,
      })
    })
    if (!res.ok) throw new Error('HTTP ' + res.status)
    presetResults[preset.id] = await res.json()
  } catch (e) {
    presetErrors[preset.id] = 'Test could not be completed. ' + (e?.message || 'Network error.')
  } finally {
    runningPresetId.value = ''
  }
}

async function runAllSensorPresets() {
  runningAllPresets.value = true
  presetRunError.value = ''
  for (const preset of sensorPresets.value) {
    delete presetErrors[preset.id]
    delete presetResults[preset.id]
  }
  try {
    const res = await fetch('/api/sensors/test-all', { method: 'POST' })
    if (!res.ok) throw new Error()
    const results = await res.json()
    sensorPresets.value.forEach((preset, index) => {
      if (results[index]) presetResults[preset.id] = results[index]
    })
    flash(`Ran ${results.length} diagnostic presets.`)
  } catch {
    presetRunError.value = 'Could not run the diagnostic presets. Try again.'
  } finally {
    runningAllPresets.value = false
  }
}

// ==========================================
// ENTERPRISE TEMPLATES, TICKETS, PROBES, TOPLISTS & BASELINES
// ==========================================
const deviceTemplates = ref([])
const selectedTemplateId = ref('')
const incidentTickets = ref([])
const logsTab = ref('events')
const systemLogs = ref([])
const systemLogLevel = ref('ALL')
const systemLogSearch = ref('')
const systemLogsErrorCount = computed(() => systemLogs.value.filter(l => l.level === 'ERROR').length)
const filteredSystemLogs = computed(() => {
  const q = systemLogSearch.value.trim().toLowerCase()
  return systemLogs.value.filter(item => {
    if (systemLogLevel.value !== 'ALL' && item.level !== systemLogLevel.value) return false
    if (!q) return true
    return (
      String(item.message || '').toLowerCase().includes(q) ||
      String(item.target || '').toLowerCase().includes(q) ||
      String(item.level || '').toLowerCase().includes(q) ||
      String(item.timestamp || '').toLowerCase().includes(q)
    )
  })
})
const remoteProbes = ref([])
const flowToplists = reactive({
  total_packets: 0,
  total_bytes: 0,
  listener_ports: {},
  top_talkers: [],
  top_destinations: [],
  top_protocols: [],
  recent_records: []
})
const channelBaselines = ref([])

const openTicketsCount = computed(() => incidentTickets.value.filter(t => t.status !== 'resolved').length)

async function loadDeviceTemplates() {
  try {
    const res = await fetch('/api/templates')
    if (res.ok) deviceTemplates.value = await res.json()
  } catch { /* ignore */ }
}

function applyDeviceTemplate(tplId) {
  const tpl = deviceTemplates.value.find(t => t.id === tplId)
  if (!tpl) return
  deviceForm.category = tpl.category || deviceForm.category
  deviceForm.sensors = Array.isArray(tpl.sensors) && tpl.sensors.length ? [...tpl.sensors] : ['Ping']
  deviceForm.prtg_sensors = Array.isArray(tpl.prtg_sensors) ? [...tpl.prtg_sensors] : []
  if (tpl.port) deviceForm.port = tpl.port
  flash(`Applied template: ${tpl.name}`)
}

async function saveCurrentAsTemplate() {
  const defaultName = deviceForm.name ? `${deviceForm.name} Template` : `${deviceForm.category} Template`
  const name = window.prompt('Save template name:', defaultName)
  if (!name || !name.trim()) return
  try {
    const res = await fetch('/api/templates', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: name.trim(),
        category: deviceForm.category || 'Network',
        sensors: [...deviceForm.sensors],
        prtg_sensors: [...(deviceForm.prtg_sensors || [])],
        port: deviceForm.port ? Number(deviceForm.port) : null,
        http_path: deviceForm.http_path || null,
        match_ports: deviceForm.port ? [Number(deviceForm.port)] : []
      })
    })
    if (res.ok) {
      await loadDeviceTemplates()
      flash(`Saved reusable template "${name.trim()}".`)
    } else {
      flash('Select at least one sensor to save a template.')
    }
  } catch {
    flash('Could not save device template.')
  }
}

async function loadTickets() {
  try {
    const res = await fetch('/api/tickets')
    if (res.ok) incidentTickets.value = await res.json()
  } catch { /* ignore */ }
}

async function updateTicketStatus(ticket, nextStatus) {
  try {
    const res = await fetch(`/api/tickets/${encodeURIComponent(ticket.id)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        status: nextStatus,
        assignee: currentUser.value?.username || 'admin',
        notes: ticket.notes || `Marked ${nextStatus} by ${currentUser.value?.username || 'admin'}`
      })
    })
    if (res.ok) {
      ticket.status = nextStatus
      ticket.assignee = currentUser.value?.username || 'admin'
      flash(`Ticket "${ticket.title}" marked ${nextStatus}.`)
    }
  } catch {
    flash('Failed to update ticket.')
  }
}

async function loadFlowToplists() {
  try {
    const res = await fetch('/api/flows/toplists')
    if (res.ok) Object.assign(flowToplists, await res.json())
  } catch { /* ignore */ }
}

async function loadChannelBaselines() {
  try {
    const res = await fetch('/api/analytics/baselines')
    if (res.ok) channelBaselines.value = await res.json()
  } catch { /* ignore */ }
}

async function loadRemoteProbes() {
  try {
    const res = await fetch('/api/probes')
    if (res.ok) remoteProbes.value = await res.json()
  } catch { /* ignore */ }
}

async function registerLocalEdgeProbe() {
  try {
    const res = await fetch('/api/probes/heartbeat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id: 'probe-local-core',
        name: 'Primary Edge Probe',
        location: systemTelemetry.hostname || 'localhost',
        status: 'online',
        latency_ms: 1,
        queue_depth: 0
      })
    })
    if (res.ok) {
      await loadRemoteProbes()
      flash('Remote/Edge probe heartbeat recorded.')
    }
  } catch {
    flash('Failed to record probe heartbeat.')
  }
}

function openSensorProbeModal(spec) {
  activeSensorSpec.value = spec
  customProbeResult.value = null
  customProbeError.value = ''
  Object.assign(sensorProbeForm, {
    sensor_id: spec.id,
    target: '',
    port: spec.default_port || null,
    param: '',
    community: 'public',
    snmp_version: 'v2c',
    snmp_username: '',
    snmp_security_level: 'authPriv',
    snmp_auth_protocol: 'SHA256',
    snmp_auth_password: '',
    snmp_priv_protocol: 'AES128',
    snmp_priv_password: '',
    username: '',
    password: '',
    region: 'us-east-1',
    insecure_tls: false,
    warning_ms: null,
    critical_ms: null,
    allow_opt_in: false,
  })
  showSensorProbeModal.value = true
}

async function executeCustomSensorProbe() {
  runningCustomProbe.value = true
  customProbeResult.value = null
  customProbeError.value = ''
  try {
    const res = await fetch('/api/sensors/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...sensorProbeForm,
        port: sensorProbeForm.port || null,
        warning_ms: sensorProbeForm.warning_ms === '' ? null : sensorProbeForm.warning_ms,
        critical_ms: sensorProbeForm.critical_ms === '' ? null : sensorProbeForm.critical_ms,
      })
    })
    if (res.ok) {
      customProbeResult.value = await res.json()
    } else {
      customProbeError.value = 'Test could not be completed (HTTP ' + res.status + ').'
    }
  } catch {
    customProbeError.value = 'Could not reach RustPing. Try again.'
  } finally {
    runningCustomProbe.value = false
  }
}

function importDiscoveredDevice(dev) {
  dev.added = true
  openAddDeviceModal()
  deviceForm.name = dev.hostname && dev.hostname !== dev.ip ? dev.hostname : dev.ip
  deviceForm.ip = dev.ip
  const hn = (dev.hostname || '').toLowerCase()
  const ports = Array.isArray(dev.ports) ? dev.ports : []
  const portNames = ports.map(p => p.split('/')[0].toUpperCase())

  const sensors = new Set(['Ping'])
  if (portNames.includes('HTTP')) {
    sensors.add('Http')
    deviceForm.http_path = `http://${dev.ip}`
  }
  if (portNames.includes('HTTPS')) {
    sensors.add('Https')
    deviceForm.http_path = `https://${dev.ip}`
  }
  if (portNames.includes('SSH')) {
    sensors.add('Ssh')
    deviceForm.port = 22
  }
  if (portNames.includes('FTP')) {
    sensors.add('Ftp')
    deviceForm.port = 21
  }
  if (portNames.includes('SMTP')) {
    sensors.add('Smtp')
    deviceForm.port = 25
  }
  if (portNames.includes('POSTGRESQL')) {
    sensors.add('Database')
    deviceForm.db_type = 'PostgreSQL'
    deviceForm.port = 5432
  } else if (portNames.includes('MYSQL')) {
    sensors.add('Database')
    deviceForm.db_type = 'MySQL'
    deviceForm.port = 3306
  } else if (portNames.includes('REDIS')) {
    sensors.add('Database')
    deviceForm.db_type = 'Redis'
    deviceForm.port = 6379
  } else if (portNames.includes('MONGODB')) {
    sensors.add('Database')
    deviceForm.db_type = 'MongoDB'
    deviceForm.port = 27017
  }

  deviceForm.category = hn.includes('nas') || hn.includes('storage') ? 'Storage'
    : sensors.has('Database') || hn.includes('db') || hn.includes('sql') || hn.includes('mongo') ? 'Database'
    : sensors.has('Http') || sensors.has('Https') || hn.includes('api') || hn.includes('web') ? 'Services'
    : hn.includes('router') || hn.includes('gateway') || hn.includes('gw') ? 'Network'
    : 'Network'

  deviceForm.sensors = Array.from(sensors)
}

function showGraphHover(e, title, val, sub) {
  const rect = e.currentTarget.getBoundingClientRect()
  hoverTooltip.x = rect.left + rect.width / 2
  hoverTooltip.y = rect.top - 10
  hoverTooltip.title = title
  hoverTooltip.val = val
  hoverTooltip.sub = sub
  hoverTooltip.visible = true
}

function handleGraphMouseMove(e, dataset, titlePrefix, unit, subInfo, timestamps = chartTimestamps.value) {
  if (!dataset.length) return
  const container = e.currentTarget
  const rect = container.getBoundingClientRect()
  const mouseX = Math.min(Math.max(0, e.clientX - rect.left), rect.width)
  const percent = mouseX / rect.width
  const index = Math.min(Math.max(0, Math.floor(percent * dataset.length)), dataset.length - 1)
  const val = dataset[index]

  const timestamp = timestamps[index] || new Date().toLocaleTimeString('en-US', { hour12: false })

  let displayVal = val
  if (typeof val === 'number' && unit === 'Mbps') displayVal = `${Number(val.toPrecision(3))} Mbps`
  else if (typeof val === 'number' && unit === 'ms') displayVal = `${val} ms`
  else if (typeof val === 'boolean') displayVal = val ? '100% Operational' : 'Incident Logged'

  hoverTooltip.x = e.clientX
  hoverTooltip.y = e.clientY - 15
  hoverTooltip.title = `${titlePrefix} · TIME ${timestamp}`
  hoverTooltip.val = displayVal
  hoverTooltip.sub = subInfo
  hoverTooltip.visible = true
}

function showNodeTooltip(e, node) {
  const rect = e.currentTarget.getBoundingClientRect()
  const statusStr = formatStatus(node)
  const sensorsStr = Array.isArray(node.sensors) ? node.sensors.join(', ') : 'Ping'
  const latStr = node.response_time || node.last_ping_ms ? `${node.response_time || node.last_ping_ms} ms` : 'N/A'
  const bwStr = node.bandwidth_usage != null ? `${Number(node.bandwidth_usage).toFixed(1)} Mbps` : 'N/A'
  
  hoverTooltip.x = rect.left + rect.width / 2
  hoverTooltip.y = rect.top - 12
  hoverTooltip.title = `${node.name} (${node.ip})`
  hoverTooltip.val = `STATUS: ${statusStr} · LATENCY: ${latStr}`
  hoverTooltip.sub = `Category: ${node.category} · Sensors: ${sensorsStr} · Bandwidth: ${bwStr}`
  hoverTooltip.visible = true
}

function hideTooltip() {
  hoverTooltip.visible = false
}

function openDeviceDetails(node) {
  hideTooltip()
  editDevice(node)
}

function hideGraphHover() {
  hoverTooltip.visible = false
}

const changePasswordForm = reactive({ old_password: '', new_password: '', confirm_password: '' })
const emailForm = reactive({
  smtp_server: '', smtp_port: '587', smtp_username: '', smtp_password: '',
  from_email: '', to_email: '', test_email: ''
})
const defaultSettings = {
  theme: 'Light',
  graphStyle: 'Area',
  density: 'Comfortable',
  refreshRate: 5000,
  timeFormat: '24h'
}
const savedSettings = JSON.parse(localStorage.getItem('rustping-settings') || '{}')
const userSettings = reactive({ ...defaultSettings, ...savedSettings })
const draftSettings = reactive({
  theme: theme.value === 'dark' ? 'Dark' : 'Light',
  graphStyle: userSettings.graphStyle || 'Area',
  density: userSettings.density || 'Comfortable',
  refreshRate: Number(userSettings.refreshRate || 5000),
  timeFormat: userSettings.timeFormat || '24h'
})

const hasUnsavedSettings = computed(() => (
  draftSettings.theme !== (theme.value === 'dark' ? 'Dark' : 'Light') ||
  draftSettings.graphStyle !== userSettings.graphStyle ||
  draftSettings.density !== userSettings.density ||
  Number(draftSettings.refreshRate) !== Number(userSettings.refreshRate) ||
  draftSettings.timeFormat !== userSettings.timeFormat
))

function syncDraftFromActive() {
  draftSettings.theme = theme.value === 'dark' ? 'Dark' : 'Light'
  draftSettings.graphStyle = userSettings.graphStyle
  draftSettings.density = userSettings.density
  draftSettings.refreshRate = Number(userSettings.refreshRate)
  draftSettings.timeFormat = userSettings.timeFormat
}

async function saveInterfaceSettings() {
  const next = { ...draftSettings, refreshRate: Number(draftSettings.refreshRate) }
  try {
    await saveSettingsUpdate({
      graph_style: next.graphStyle,
      density: next.density,
      refresh_rate: next.refreshRate,
      time_format: next.timeFormat
    })
  } catch {
    flash('Could not save display and monitoring preferences.')
    return
  }
  theme.value = next.theme === 'Dark' ? 'dark' : 'light'
  Object.assign(userSettings, next)
  localStorage.setItem('rustping-theme', theme.value)
  localStorage.setItem('rustping-settings', JSON.stringify(userSettings))
  flash('Display and monitoring preferences saved.')
}

async function saveSettingsUpdate(fields) {
  const response = await fetch('/api/settings', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(fields)
  })
  if (!response.ok) throw new Error('Settings update failed')
}

function formatClockTime(ts) {
  if (!ts) return '—'
  const raw = String(ts).trim()
  if (userSettings.timeFormat === '12h') {
    const parsed = new Date(raw.includes('T') || raw.includes('-') ? raw.replace(' ', 'T') : `1970-01-01T${raw}`)
    if (!Number.isNaN(parsed.getTime())) {
      return parsed.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit', second: '2-digit', hour12: true })
    }
  }
  return raw.includes(' ') ? raw.split(' ')[1] : raw
}

const chartTimestamps = ref(
  Array.from({ length: 24 }, (_, i) => {
    const d = new Date(Date.now() - (23 - i) * 5 * 1000)
    return d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false })
  })
)

const chartAxisLabels = computed(() => {
  const ts = chartTimestamps.value
  if (!ts.length) return ['--:--', '--:--', '--:--', 'NOW']
  const picks = [ts[0], ts[Math.floor(ts.length * 0.33)], ts[Math.floor(ts.length * 0.66)], ts[ts.length - 1]]
  return picks.map(t => formatClockTime(t))
})

const hostTraffic = ref({ interface: null, available: false, samples: [] })
const hostTrafficLoading = ref(false)
const hostTrafficError = ref(null)
const trafficSamples = computed(() => hostTraffic.value.samples)
const trafficTimes = computed(() => trafficSamples.value.map(sample =>
  new Date(sample.timestamp).toLocaleTimeString('en-US', {
    hour: 'numeric', minute: '2-digit', second: '2-digit', hour12: userSettings.timeFormat === '12h'
  })
))
const trafficAxis = computed(() => {
  const times = trafficTimes.value
  if (times.length < 2) return times
  return [...new Set([0, Math.floor((times.length - 1) / 3), Math.floor((times.length - 1) * 2 / 3), times.length - 1])]
    .map(index => times[index])
})
const trafficStatus = computed(() => {
  if (hostTrafficError.value) return hostTrafficError.value
  if (hostTrafficLoading.value && !hostTraffic.value.available) return 'Reading interface counters'
  if (hostTraffic.value.available) return hostTraffic.value.interface || 'Default interface'
  return hostTraffic.value.interface ? 'Waiting for the next sample' : 'No default interface readings'
})
function readableRate(value) {
  return value == null ? '—' : `${Number(value.toPrecision(3))} Mbps`
}
function trafficScale(...values) {
  const max = Math.max(...values, 0.001)
  const step = 10 ** Math.floor(Math.log10(max))
  return Number((Math.ceil(max / step) * step).toPrecision(3))
}
async function loadHostTraffic() {
  if (hostTrafficLoading.value) return
  hostTrafficLoading.value = true
  try {
    const response = await fetch('/api/host-traffic', {
      cache: 'no-store',
      headers: { Accept: 'application/json' }
    })
    if (response.status === 404) {
      hostTrafficError.value = 'Restart RustPing with the latest build to enable traffic monitoring.'
      return
    }
    if (response.status === 401 || response.status === 403) {
      hostTrafficError.value = 'Sign in to view traffic readings.'
      return
    }
    if (!response.ok) throw new Error()
    hostTraffic.value = await response.json()
    hostTrafficError.value = null
  } catch {
    hostTrafficError.value = 'Could not reach the RustPing traffic service.'
  } finally {
    hostTrafficLoading.value = false
  }
}

const throughputData = computed(() => trafficSamples.value.map(sample => sample.ingress_mbps + sample.egress_mbps))
const throughputMax = computed(() => trafficScale(...throughputData.value))
const polylinePoints = computed(() => {
  const raw = throughputData.value.length === 1 ? [throughputData.value[0], throughputData.value[0]] : throughputData.value
  if (!raw.length) return '44,148 548,148'
  const max = throughputMax.value
  return raw.map((n, i) => {
    const x = 44 + (i / Math.max(1, raw.length - 1)) * 504
    const y = 148 - (Math.min(n, max) / max) * 132
    return `${x.toFixed(1)},${y.toFixed(1)}`
  }).join(' ')
})
const polygonPoints = computed(() => `44,148 ${polylinePoints.value} 548,148`)

const latencyData = ref([])
const latencyMax = computed(() => {
  const max = Math.max(...latencyData.value, 2)
  return max <= 5 ? Math.ceil(max) : Math.ceil(max / 5) * 5
})
const latencyPolyline = computed(() => {
  const raw = latencyData.value.length === 1 ? [latencyData.value[0], latencyData.value[0]] : latencyData.value
  if (!raw.length) return '44,148 548,148'
  const max = latencyMax.value
  return raw.map((n, i) => {
    const x = 44 + (i / Math.max(1, raw.length - 1)) * 504
    const y = 148 - (Math.min(n, max) / max) * 132
    return `${x.toFixed(1)},${y.toFixed(1)}`
  }).join(' ')
})
const latencyPolygon = computed(() => `44,148 ${latencyPolyline.value} 548,148`)

const uptimeHistory = ref([])

const trafficIngress = computed(() => trafficSamples.value.map(sample => sample.ingress_mbps))
const trafficEgress = computed(() => trafficSamples.value.map(sample => sample.egress_mbps))
const trafficMax = computed(() => trafficScale(...trafficIngress.value, ...trafficEgress.value))
const ingressPolyline = computed(() => {
  const raw = trafficIngress.value.length === 1 ? [trafficIngress.value[0], trafficIngress.value[0]] : trafficIngress.value
  if (!raw.length) return '36,138 352,138'
  const max = trafficMax.value
  return raw.map((n, i) => {
    const x = 36 + (i / Math.max(1, raw.length - 1)) * 316
    const y = 138 - (Math.min(n, max) / max) * 122
    return `${x.toFixed(1)},${y.toFixed(1)}`
  }).join(' ')
})
const ingressPolygon = computed(() => `36,138 ${ingressPolyline.value} 352,138`)
const egressPolyline = computed(() => {
  const raw = trafficEgress.value.length === 1 ? [trafficEgress.value[0], trafficEgress.value[0]] : trafficEgress.value
  if (!raw.length) return '36,138 352,138'
  const max = trafficMax.value
  return raw.map((n, i) => {
    const x = 36 + (i / Math.max(1, raw.length - 1)) * 316
    const y = 138 - (Math.min(n, max) / max) * 122
    return `${x.toFixed(1)},${y.toFixed(1)}`
  }).join(' ')
})
const egressPolygon = computed(() => `36,138 ${egressPolyline.value} 352,138`)

const latestThroughput = computed(() => hostTrafficError.value || !hostTraffic.value.available ? null : throughputData.value.at(-1))
const latestLatency = computed(() => latencyData.value[latencyData.value.length - 1] ?? 0)
const latestIngress = computed(() => hostTrafficError.value || !hostTraffic.value.available ? null : trafficIngress.value.at(-1))
const latestEgress = computed(() => hostTrafficError.value || !hostTraffic.value.available ? null : trafficEgress.value.at(-1))
const uptimePercent = computed(() => {
  if (!uptimeHistory.value.length) return '—'
  const ok = uptimeHistory.value.filter(Boolean).length
  return ((ok / uptimeHistory.value.length) * 100).toFixed(1)
})

function extractMsFloat(str) {
  if (!str) return null
  const m = String(str).match(/(\d+(?:\.\d+)?)\s*ms/i)
  return m ? parseFloat(m[1]) : null
}

function updateChartMetrics() {
  if (!devices.value.length) return

  const nowTime = new Date().toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false })
  chartTimestamps.value.shift()
  chartTimestamps.value.push(nowTime)

  let totalLatency = 0, latencyCount = 0

  devices.value.forEach(d => {
    const candidates = [
      d.response_time,
      d.last_ping_ms,
      d.latency,
      extractMsFloat(d.http_latency),
      extractMsFloat(d.dns_status),
      extractMsFloat(d.db_status),
      extractMsFloat(d.jitter_status)
    ]
    const latVal = candidates.find(v => v != null && !isNaN(parseFloat(v)))
    if (latVal !== undefined) {
      totalLatency += parseFloat(latVal)
      latencyCount++
    }
  })

  // Also include real probe latency baselines recorded in channel_samples
  channelBaselines.value.forEach(b => {
    if (String(b.unit || '').toLowerCase() === 'ms' && b.latest != null && !isNaN(Number(b.latest))) {
      totalLatency += Number(b.latest)
      latencyCount++
    }

  })

  const append = (series, value) => {
    if (series.value.length >= 24) series.value.shift()
    series.value.push(value)
  }

  const currentLat = latencyCount ? Number((totalLatency / latencyCount).toFixed(2)) : 0
  append(latencyData, currentLat)
  if (latencyData.value.length === 1) latencyData.value.push(currentLat)

  const allUp = devices.value.every(d => deviceAggregateState(d) === 'up')
  append(uptimeHistory, allUp)
}

const categoryStats = computed(() => {
  const source = route.value === 'reports' ? reportFilteredDevices.value : devices.value
  if (!source.length) return []
  const counts = source.reduce((acc, d) => {
    const cat = d.category || 'Uncategorized'
    if (!acc[cat]) acc[cat] = { count: 0, online: 0 }
    acc[cat].count += 1
    if (deviceAggregateState(d) === 'up') acc[cat].online += 1
    return acc
  }, {})
  return Object.entries(counts)
    .map(([name, info]) => ({
      name,
      count: info.count,
      online: info.online,
      healthPct: Math.round((info.online / info.count) * 100),
      percent: Math.round((info.count / source.length) * 100)
    }))
    .sort((a, b) => b.count - a.count)
})

const sensorInventory = computed(() => {
  const types = new Set()
  const hosts = new Set()
  for (const { device, sensor } of monitoredSensorRows.value) {
    types.add(sensor.kind + ':' + sensor.key)
    hosts.add(device.id)
  }
  return { types: types.size, devices: hosts.size }
})

let refreshTimer

const sampleDevices = [
  { name: 'Core Gateway', ip: '10.0.0.1', category: 'Network', sensors: ['Ping', 'Http'], ping_status: 'Up', http_status: 'Up', bandwidth_usage: 84.2 },
  { name: 'Production API', ip: '10.0.1.22', category: 'Services', sensors: ['Ping', 'Https'], ping_status: 'Up', http_status: 'Up', bandwidth_usage: 61.8 },
  { name: 'Primary NAS', ip: '10.0.2.14', category: 'Storage', sensors: ['Ping'], ping_status: 'Up', http_status: null, bandwidth_usage: 46.4 },
  { name: 'Office Gateway', ip: '10.0.3.1', category: 'Network', sensors: ['Ping', 'Http'], ping_status: 'Down', http_status: 'Down', bandwidth_usage: 12.1 },
  { name: 'Cloudflare DNS', ip: '1.1.1.1', category: 'External', sensors: ['Ping', 'Https'], ping_status: 'Up', http_status: 'Up', bandwidth_usage: 32.8 },
]

const features = [
  { icon: Zap, label: 'Async-native engine', tag: 'CORE', copy: 'Concurrent checks with minimal overhead.' },
  { icon: FileClock, label: 'Live event stream', tag: 'REAL TIME', copy: 'Status changes without page refreshes.' },
  { icon: ShieldCheck, label: 'Protected access', tag: 'SECURITY', copy: 'Operational controls stay behind login.' },
  { icon: Database, label: 'Exportable history', tag: 'DATA', copy: 'Filtered evidence in CSV or TXT.' },
  { icon: Bell, label: 'Email alerts', tag: 'ALERTS', copy: 'Failures reach the people who can act.' },
  { icon: Radio, label: 'TCP · UDP probes', tag: 'SOON', copy: 'More sensors as your network evolves.' },
]

const faqs = [
  ['What can RustPing monitor?', 'Any reachable device or service using ICMP Ping, HTTP, and HTTPS checks, with more sensor types planned.'],
  ['Which systems can run it?', 'RustPing is self-hosted and runs on Linux, macOS, and Windows wherever the Rust toolchain is supported.'],
  ['Does it require a hosted account?', 'No. Your device data, credentials, and monitoring history stay in infrastructure you control.'],
  ['Can I export monitoring history?', 'Yes. Filter logs by device and date, then export TXT or CSV files for analysis.'],
]

const isAuthenticated = computed(() => Boolean(currentUser.value))
const isApp = computed(() => appRoutes.includes(route.value))
const onlineCount = computed(() => devices.value.filter(d => !d.paused && d.health_status === 'Up').length)
const offlineCount = computed(() => devices.value.filter(d => !d.paused && d.health_status === 'Down').length)
const health = computed(() => devices.value.length ? Math.round((onlineCount.value / devices.value.length) * 100) : null)
const filteredDevices = computed(() => {
  return devices.value.filter(d => {
    const s = search.value.toLowerCase()
    const matchesSearch = !s || d.name.toLowerCase().includes(s) || d.ip.toLowerCase().includes(s) || (d.category && d.category.toLowerCase().includes(s))
    const agg = deviceAggregateState(d)
    const matchesStatus = statusFilter.value === 'all'
      || (statusFilter.value === 'online' && agg === 'up')
      || (statusFilter.value === 'warning' && agg === 'warning')
      || (statusFilter.value === 'offline' && agg === 'down')
      || (statusFilter.value === 'paused' && agg === 'paused')
    const matchesCategory = selectedCategoryFilter.value === 'all' || d.category === selectedCategoryFilter.value
    const matchesTag = selectedTagFilter.value === 'all' || (Array.isArray(d.tags) && d.tags.includes(selectedTagFilter.value))
    return matchesSearch && matchesStatus && matchesCategory && matchesTag
  })
})

const groupedDeviceTree = computed(() => {
  const s = search.value.trim().toLowerCase()
  const matched = devices.value.filter(d => {
    const matchesSearch = !s || d.name.toLowerCase().includes(s) || d.ip.toLowerCase().includes(s) || (d.category && d.category.toLowerCase().includes(s))
    const agg = deviceAggregateState(d)
    const matchesStatus = statusFilter.value === 'all'
      || (statusFilter.value === 'online' && agg === 'up')
      || (statusFilter.value === 'warning' && agg === 'warning')
      || (statusFilter.value === 'offline' && agg === 'down')
      || (statusFilter.value === 'paused' && agg === 'paused')
    const matchesCategory = selectedCategoryFilter.value === 'all' || (d.category || 'Network') === selectedCategoryFilter.value
    return matchesSearch && matchesStatus && matchesCategory
  })

  const groupMap = Object.create(null)
  const groupRecords = Object.create(null)
  deviceGroups.value.forEach(g => {
    groupRecords[g.name] = g
  })
  matched.forEach(d => {
    const gName = d.category || 'Network'
    if (!groupMap[gName]) {
      groupMap[gName] = { name: gName, record: groupRecords[gName] || null, devices: [], up: 0, warn: 0, down: 0, paused: 0 }
    }
    const sensors = getDeviceAttachedSensors(d)
    const agg = deviceAggregateState(d)
    if (agg === 'paused') groupMap[gName].paused++
    else if (agg === 'down') groupMap[gName].down++
    else if (agg === 'warning') groupMap[gName].warn++
    else groupMap[gName].up++
    groupMap[gName].devices.push({
      device: d,
      agg,
      sensors,
      up: sensors.filter(x => x.state === 'up').length,
      warn: sensors.filter(x => x.state === 'warning').length,
      down: sensors.filter(x => x.state === 'down').length,
      paused: sensors.filter(x => x.state === 'paused').length
    })
  })
  // Also include empty user-created groups only when not filtering status away, excluding stale unpopulated defaults unless matching category filter
  deviceGroups.value.forEach(g => {
    if (!groupMap[g.name] && !s && statusFilter.value === 'all' && (selectedCategoryFilter.value === 'all' || selectedCategoryFilter.value === g.name)) {
      if (g.name === 'Network' || g.description !== 'Device Group') {
        groupMap[g.name] = { name: g.name, record: g, devices: [], up: 0, warn: 0, down: 0, paused: 0 }
      }
    }
  })

  return Object.values(groupMap).sort((a, b) => {
    if (a.name === 'Network') return -1
    if (b.name === 'Network') return 1
    if ((b.devices.length > 0) !== (a.devices.length > 0)) return b.devices.length - a.devices.length
    return a.name.localeCompare(b.name)
  })
})

const selectedDevice = computed(() => {
  if (selectedDeviceId.value) {
    const found = devices.value.find(d => d.id === selectedDeviceId.value)
    if (found) return found
  }
  return filteredDevices.value[0] || devices.value[0] || null
})

const selectedDeviceSensors = computed(() => getDeviceAttachedSensors(selectedDevice.value))
const selectedSensorObj = computed(() => {
  if (!selectedSensorKey.value || !selectedDevice.value) return null
  return selectedDeviceSensors.value.find(s => s.uid === selectedSensorKey.value) || null
})

const selectedSensorFieldKeys = computed(() => {
  const sensor = selectedSensorObj.value
  if (!sensor) return []
  if (sensor.kind === 'core') {
    if (sensor.adapter === 'tcp') return ['port']
    if (sensor.adapter === 'snmp') return ['community']
    return []
  }
  return sensor.fields.map(field => field.key)
})

const selectedSensorDefaultTarget = computed(() => {
  const device = selectedDevice.value
  const sensor = selectedSensorObj.value
  if (!device || !sensor) return ''
  const usesEndpoint = sensor.kind === 'core' ? ['http', 'ws'].includes(sensor.adapter)
    : sensor.key.startsWith('http') || sensor.key.includes('ssl')
  return (usesEndpoint && device.http_path) || device.ip
})

const selectedSensorTargetLabel = computed(() => {
  if (isCertificateSensor(selectedSensorObj.value)) return 'Website URL'
  return selectedSensorObj.value?.fields?.find(field => field.key === 'target')?.label || 'Target Host / IP / URL'
})

watch([selectedDeviceId, selectedSensorKey], () => {
  sensorEditOpen.value = false
  sensorEditForm.community = ''
  sensorEditForm.inheritCommunity = false
})

async function refreshSensorDevice(device, sensor) {
  if (Object.hasOwn(device, 'sensor_settings')) return device

  await loadDevices()
  const latest = devices.value.find(current => current.id === device.id)
  if (deviceReadError.value) {
    flash('Could not reach RustPing. Check that the server is running.')
  } else if (!latest || !getDeviceAttachedSensors(latest).some(current => current.uid === sensor.uid)) {
    flash('This sensor or device is no longer available.')
  } else if (!Object.hasOwn(latest, 'sensor_settings')) {
    flash('An older RustPing server is running. Stop it and launch the current build.')
  } else {
    return latest
  }
  return null
}

async function editSelectedSensor() {
  const sensor = selectedSensorObj.value
  const device = selectedDevice.value
  if (!sensor || !device || sensorSaving.value) return
  const latest = await refreshSensorDevice(device, sensor)
  if (!latest || selectedDevice.value?.id !== device.id || selectedSensorObj.value?.uid !== sensor.uid) return
  const settings = latest.sensor_settings[sensor.uid] || {}
  Object.assign(sensorEditForm, {
    label: settings.label || '',
    target: settings.target || '',
    port: settings.port ?? '',
    param: settings.param || '',
    community: '',
    inheritCommunity: false,
    paused: Boolean(settings.paused),
    snmp_version: settings.snmp_version || '',
    snmp_username: settings.snmp_username || '',
    snmp_security_level: settings.snmp_security_level || 'authPriv',
    snmp_auth_protocol: settings.snmp_auth_protocol || 'SHA256',
    snmp_auth_password: '',
    snmp_priv_protocol: settings.snmp_priv_protocol || 'AES128',
    snmp_priv_password: '',
    username: settings.username || '',
    password: '',
    region: settings.region || '',
    insecure_tls: Boolean(settings.insecure_tls)
  })
  sensorEditOpen.value = true
}

async function changeSelectedSensor(remove = false) {
  const device = selectedDevice.value
  const sensor = selectedSensorObj.value
  if (!device?.id || !sensor || sensorSaving.value) return
  const body = {
    label: sensorEditForm.label.trim() || null,
    target: sensorEditForm.target.trim() || null,
    port: sensorEditForm.port === '' ? null : Number(sensorEditForm.port),
    param: sensorEditForm.param.trim() || null,
    community: sensorEditForm.inheritCommunity ? '' : sensorEditForm.community.trim() || null,
    paused: sensorEditForm.paused,
    snmp_version: sensorEditForm.snmp_version.trim() || null,
    snmp_username: sensorEditForm.snmp_username.trim() || null,
    snmp_security_level: sensorEditForm.snmp_version === 'v3' ? sensorEditForm.snmp_security_level : null,
    snmp_auth_protocol: sensorEditForm.snmp_version === 'v3' ? sensorEditForm.snmp_auth_protocol : null,
    snmp_auth_password: sensorEditForm.snmp_auth_password || null,
    snmp_priv_protocol: sensorEditForm.snmp_version === 'v3' ? sensorEditForm.snmp_priv_protocol : null,
    snmp_priv_password: sensorEditForm.snmp_priv_password || null,
    username: sensorEditForm.username.trim() || null,
    password: sensorEditForm.password || null,
    region: sensorEditForm.region.trim() || null,
    insecure_tls: Boolean(sensorEditForm.insecure_tls)
  }
  sensorSaving.value = true
  try {
    const latest = await refreshSensorDevice(device, sensor)
    if (!latest || selectedDevice.value?.id !== device.id || selectedSensorObj.value?.uid !== sensor.uid) return
    if (remove && !window.confirm(`Remove the sensor “${sensor.name}” from ${latest.name}?`)) return
    const response = await fetch(`/devices/${encodeURIComponent(device.id)}/sensors/${encodeURIComponent(sensor.uid)}`, remove
      ? { method: 'DELETE' }
      : { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
    if (response.status === 404) {
      await loadDevices()
      const latestDevice = devices.value.find(current => current.id === device.id)
      if (latestDevice && !Object.hasOwn(latestDevice, 'sensor_settings')) {
        flash('An older RustPing server is running. Stop it and launch the current build.')
      } else {
        flash('This sensor or device could not be found. Check the refreshed device list.')
      }
      return
    }
    if (!response.ok) throw new Error()
    const previousScan = deviceProbeResults.value[device.id]
    if (previousScan) previousScan.results = previousScan.results.filter(result => result.attachment_key !== sensor.uid)
    if (selectedDeviceId.value === device.id && selectedSensorKey.value === sensor.uid) {
      sensorEditOpen.value = false
      sensorEditForm.community = ''
      if (remove) selectedSensorKey.value = null
    }
    await loadDevices()
    flash(remove ? `Removed ${sensor.name} from ${device.name}.` : 'Sensor settings saved.')
  } catch {
    flash(remove ? 'Could not remove this sensor.' : 'Could not save this sensor.')
  } finally {
    sensorSaving.value = false
  }
}

const selectedDeviceChannels = computed(() => {
  const dev = selectedDevice.value
  if (!dev) return []
  const channels = []
  const probeRes = deviceProbeResults.value[dev.id]
  if (probeRes && Array.isArray(probeRes.results)) {
    probeRes.results.forEach(r => {
      if (selectedSensorObj.value && r.attachment_key !== selectedSensorObj.value.uid) return
      ;(r.channels || []).forEach(ch => {
        const valStr = String(ch.value ?? '').trim()
        const unitStr = String(ch.unit || '').trim()
        const display = !unitStr || valStr.toLowerCase().includes(unitStr.toLowerCase()) ? valStr : `${valStr} ${unitStr}`
        channels.push({
          name: ch.name,
          sensor: r.sensor_name || r.sensor_id,
          value: ch.value,
          unit: unitStr,
          display,
          status: r.status || 'Up',
          pct: unitStr === '%' ? Math.min(100, Math.max(0, parseFloat(valStr) || 0)) : Math.min(100, Math.max(12, Math.round((parseFloat(valStr) || 18) % 100))),
          min: ch.min ?? '—',
          max: ch.max ?? '—'
        })
      })
    })
  }
  const devLogs = logs.value.filter(l => l.device && (l.device === dev.name || l.device.startsWith(dev.name + ' (')))
  const baselineMatches = channelBaselines.value.filter(b => b.device_name === dev.name)
  baselineMatches.forEach(b => {
    if (!channels.some(c => c.name === b.channel_name)) {
      const latestVal = b.latest ?? b.latest_value ?? 0
      const unitStr = String(b.unit || '').trim()
      channels.push({
        name: b.channel_name,
        sensor: 'Baseline Monitor',
        value: latestVal,
        unit: unitStr,
        display: `${latestVal}${unitStr ? ' ' + unitStr : ''}`,
        status: b.anomaly ? 'Warning' : 'Up',
        pct: Math.min(100, Math.max(10, Math.round(Number(latestVal) || 20))),
        min: b.mean != null ? `mean ${b.mean}` : (b.mean_value != null ? `mean ${b.mean_value}` : '—'),
        max: `z=${b.z_score ?? 0}`
      })
    }
  })
  if (dev.bandwidth_usage != null && !channels.some(c => c.name === 'Bandwidth Throughput')) {
    channels.push({ name: 'Bandwidth Throughput', sensor: 'SNMP / Interface', value: dev.bandwidth_usage, unit: 'Mbps', display: `${Number(dev.bandwidth_usage).toFixed(1)} Mbps`, status: dev.paused ? 'Paused' : 'Up', pct: Math.min(100, Math.round((Number(dev.bandwidth_usage) || 0) / 10)), min: '0 Mbps', max: '1000 Mbps' })
  }
  if (dev.sensors?.includes('Ping') && dev.ping_status && !channels.some(c => c.name === 'ICMP Reachability')) {
    channels.push({ name: 'ICMP Reachability', sensor: 'Ping', value: dev.ping_status === 'Up' ? 100 : 0, unit: '%', display: dev.ping_status, status: dev.ping_status, pct: dev.ping_status === 'Up' ? 100 : 0, min: '0%', max: '100%' })
  }
  if (dev.http_status && !channels.some(c => c.name === 'HTTP Availability')) {
    channels.push({ name: 'HTTP Availability', sensor: 'HTTP/HTTPS', value: dev.http_status, unit: '', display: dev.http_status, status: String(dev.http_status).includes('Up') ? 'Up' : 'Down', pct: String(dev.http_status).includes('Up') ? 100 : 0, min: '—', max: '—' })
  }
  if (dev.http_latency && !channels.some(c => c.name === 'HTTP Response TTFB')) {
    const ms = parseFloat(String(dev.http_latency)) || 0
    channels.push({ name: 'HTTP Response TTFB', sensor: 'HttpLatency', value: ms, unit: 'ms', display: String(dev.http_latency), status: 'Up', pct: Math.min(100, Math.round(ms / 5)), min: '1 ms', max: '500 ms' })
  }
  if (dev.cpu_load && !channels.some(c => c.name === 'CPU Load')) {
    const pct = parseFloat(String(dev.cpu_load)) || 0
    channels.push({ name: 'CPU Load', sensor: 'CpuLoad', value: pct, unit: '%', display: String(dev.cpu_load), status: pct > 85 ? 'Warning' : 'Up', pct: Math.min(100, Math.round(pct)), min: '0%', max: '100%' })
  }
  if (dev.disk_space && !channels.some(c => c.name === 'Disk Usage')) {
    const pct = parseFloat(String(dev.disk_space)) || 0
    channels.push({ name: 'Disk Usage', sensor: 'DiskSpace', value: pct, unit: '%', display: String(dev.disk_space), status: pct > 90 ? 'Warning' : 'Up', pct: Math.min(100, Math.round(pct)), min: '0%', max: '100%' })
  }
  if (devLogs.length && !channels.some(c => c.name === 'Logged Checks')) {
    channels.push({ name: 'Logged Checks', sensor: 'History', value: devLogs.length, unit: 'events', display: `${devLogs.length} events`, status: 'Up', pct: 100, min: '—', max: '—' })
  }
  return channels
})

const selectedDeviceLogs = computed(() => {
  const dev = selectedDevice.value
  if (!dev) return []
  return logs.value
    .filter(l => l.device && (l.device === dev.name || l.device.startsWith(dev.name + ' (') || l.device.includes(dev.ip)))
    .slice()
    .reverse()
    .slice(0, 60)
})

const selectedDeviceUptimePct = computed(() => {
  const devLogs = selectedDeviceLogs.value
  if (!devLogs.length) return selectedDevice.value?.health_status === 'Up' ? '100.0%' : '—'
  const ok = devLogs.filter(l => !l.down).length
  return `${((ok / devLogs.length) * 100).toFixed(1)}%`
})

const selectedDeviceGraphPoints = computed(() => {
  const dev = selectedDevice.value
  if (!dev) return { bw: [0], up: [100] }
  const devLogs = logs.value.filter(l => l.device && (l.device === dev.name || l.device.startsWith(dev.name + ' (')))
  const sliceSize = deviceGraphRange.value === 'live' ? 16 : deviceGraphRange.value === '2d' ? 28 : deviceGraphRange.value === '30d' ? 40 : 50
  const recent = devLogs.slice(-sliceSize)
  if (!recent.length) {
    const baseBw = Number(dev.bandwidth_usage) || 12
    return {
      bw: Array.from({ length: 12 }, (_, i) => Math.max(1, Math.round((baseBw + (i % 3) * 2) * 10) / 10)),
      up: Array.from({ length: 12 }, () => deviceAggregateState(dev) === 'down' ? 0 : 100)
    }
  }
  return {
    bw: recent.map(l => parseFloat(String(l.bandwidth || '0')) || 0),
    up: recent.map(l => l.down ? 0 : 100)
  }
})

function buildMiniPolyline(vals, maxVal) {
  if (!vals.length) return '0,130'
  const max = Math.max(1, maxVal || Math.max(...vals))
  const w = 480
  const h = 110
  return vals.map((v, i) => {
    const x = vals.length === 1 ? 0 : Math.round((i / (vals.length - 1)) * w) + 32
    const y = Math.round(126 - (Math.min(max, Math.max(0, v)) / max) * h)
    return `${x},${y}`
  }).join(' ')
}

function selectTreeDevice(device, sensorUid = null) {
  selectedDeviceId.value = device.id
  selectedSensorKey.value = sensorUid
  expandedGroups.value[device.category || 'Network'] = true
  if (sensorUid) expandedDevices.value[device.id] = true
}

function toggleGroupExpand(name) {
  expandedGroups.value[name] = !isGroupExpanded(name)
}

function isGroupExpanded(name) {
  if (expandedGroups.value[name] !== undefined) return expandedGroups.value[name] === true
  return name === 'Network'
}

function toggleDeviceExpand(ip) {
  expandedDevices.value[ip] = !isDeviceExpanded(ip)
}

function isDeviceExpanded(ip) {
  return expandedDevices.value[ip] === true
}

async function loadSelectedDeviceHistory(devName) {
  if (!devName) {
    deviceChannelHistory.value = []
    return
  }
  try {
    const res = await fetch(`/api/analytics/device-history/${encodeURIComponent(devName)}`)
    if (res.ok) deviceChannelHistory.value = await res.json()
  } catch { /* ignore */ }
}

const selectedDeviceChannelSeries = computed(() => {
  const rows = deviceChannelHistory.value || []
  const byChan = Object.create(null)
  for (const r of rows) {
    const k = r.channel_name || 'Default'
    if (!byChan[k]) byChan[k] = { name: k, unit: r.unit || '', values: [] }
    byChan[k].values.unshift(Number(r.value) || 0)
  }
  return Object.values(byChan).slice(0, 6).map(ch => {
    const rawVals = ch.values.slice(-24)
    const vals = rawVals.length === 1 ? [rawVals[0], rawVals[0]] : rawVals
    const min = Math.min(...vals)
    const max = Math.max(...vals, min + 1)
    return {
      ...ch,
      vals,
      latest: vals[vals.length - 1] ?? 0,
      min: Number(min.toFixed(2)),
      max: Number(Math.max(...vals).toFixed(2)),
      polyline: buildMiniPolyline(vals.map(v => v - min), Math.max(0.01, max - min))
    }
  })
})

watch(selectedDevice, (dev) => {
  if (!dev) return
  Object.assign(inlineSettingsForm, {
    name: dev.name || '',
    ip: dev.ip || '',
    category: dev.category || 'Network',
    port: dev.port || null,
    http_path: dev.http_path || '',
    snmp_community: dev.snmp_community || '',
    snmp_version: dev.snmp_version || 'v2c',
    snmp_username: dev.snmp_username || '',
    snmp_security_level: dev.snmp_security_level || 'authPriv',
    snmp_auth_protocol: dev.snmp_auth_protocol || 'SHA256',
    snmp_auth_password: '',
    snmp_priv_protocol: dev.snmp_priv_protocol || 'AES128',
    snmp_priv_password: '',
    credential_username: dev.credential_username || '',
    credential_password: '',
    cloud_region: dev.cloud_region || 'us-east-1',
    insecure_tls: Boolean(dev.insecure_tls),
    probe_id: dev.probe_id || '',
    probe_policy: dev.probe_policy || 'pinned',
    parent_device: dev.parent_device || '',
    paused: Boolean(dev.paused)
  })
  loadSelectedDeviceHistory(dev.name)
}, { immediate: true })

async function togglePauseDevice(device) {
  if (!device.id) return
  try {
    const nextPaused = !device.paused
    const payload = {
      name: device.name,
      ip: device.ip,
      category: device.category || 'Network',
      sensors: [...(device.sensors || [])],
      prtg_sensors: [...(device.prtg_sensors || [])],
      paused: nextPaused,
      port: device.port || null,
      http_path: device.http_path || null,
      snmp_community: device.snmp_community || null,
      snmp_version: device.snmp_version || null,
      snmp_username: device.snmp_username || null,
      snmp_security_level: device.snmp_security_level || null,
      snmp_auth_protocol: device.snmp_auth_protocol || null,
      snmp_priv_protocol: device.snmp_priv_protocol || null,
      credential_username: device.credential_username || null,
      cloud_region: device.cloud_region || null,
      insecure_tls: Boolean(device.insecure_tls),
      probe_id: device.probe_id || null,
      probe_policy: device.probe_policy || null,
      parent_device: device.parent_device || null
    }
    const res = await fetch(`/devices/${encodeURIComponent(device.id)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    })
    if (!res.ok) throw new Error()
    await loadDevices()
    flash(nextPaused ? `${device.name} paused.` : `${device.name} resumed.`)
  } catch {
    flash('Could not update device pause state.')
  }
}

async function scanDeviceNow(device) {
  if (!device.id) return
  deviceScanLoading.value = true
  try {
    const res = await fetch(`/devices/${encodeURIComponent(device.id)}/probe`, { method: 'POST' })
    if (!res.ok) throw new Error()
    const body = await res.json()
    deviceProbeResults.value = {
      ...deviceProbeResults.value,
      [device.id]: { results: body.results || [], scannedAt: new Date().toLocaleTimeString() }
    }
    await loadDevices()
    await loadLogs()
    await loadChannelBaselines()
    await loadSelectedDeviceHistory(device.name)
    flash(`Scanned ${device.name}: ${body.count} sensors evaluated.`)
  } catch {
    flash(`Live scan failed for ${device.name}.`)
  } finally {
    deviceScanLoading.value = false
  }
}

async function saveInlineDeviceSettings() {
  const dev = selectedDevice.value
  if (!dev) return
  if (!dev.id) return
  try {
    const payload = {
      name: inlineSettingsForm.name.trim() || dev.name,
      ip: inlineSettingsForm.ip.trim() || dev.ip,
      category: inlineSettingsForm.category.trim() || 'Network',
      sensors: [...(dev.sensors || [])],
      prtg_sensors: [...(dev.prtg_sensors || [])],
      paused: Boolean(inlineSettingsForm.paused),
      port: inlineSettingsForm.port ? Number(inlineSettingsForm.port) : null,
      http_path: inlineSettingsForm.http_path.trim() || null,
      snmp_community: inlineSettingsForm.snmp_community.trim() || null,
      snmp_version: inlineSettingsForm.snmp_version || 'v2c',
      snmp_username: inlineSettingsForm.snmp_username.trim() || null,
      snmp_security_level: inlineSettingsForm.snmp_security_level || null,
      snmp_auth_protocol: inlineSettingsForm.snmp_auth_protocol || null,
      snmp_auth_password: inlineSettingsForm.snmp_auth_password || null,
      snmp_priv_protocol: inlineSettingsForm.snmp_priv_protocol || null,
      snmp_priv_password: inlineSettingsForm.snmp_priv_password || null,
      credential_username: inlineSettingsForm.credential_username.trim() || null,
      credential_password: inlineSettingsForm.credential_password || null,
      cloud_region: inlineSettingsForm.cloud_region.trim() || null,
      insecure_tls: Boolean(inlineSettingsForm.insecure_tls),
      probe_id: inlineSettingsForm.probe_id || null,
      probe_policy: inlineSettingsForm.probe_policy || 'pinned',
      parent_device: inlineSettingsForm.parent_device.trim() || null
    }
    const res = await fetch(`/devices/${encodeURIComponent(dev.id)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    })
    if (!res.ok) throw new Error()
    inlineSettingsForm.snmp_auth_password = ''
    inlineSettingsForm.snmp_priv_password = ''
    inlineSettingsForm.credential_password = ''
    await loadDevices()
    await loadDeviceGroups()
    flash(`Saved settings for ${payload.name}.`)
  } catch {
    flash('Could not save device settings.')
  }
}


const logSelectedDevice = ref('all')

const advancedFilteredLogs = computed(() => {
  let result = logs.value;
  if (logStatusFilter.value === 'success') {
    result = result.filter(l => !l.down);
  } else if (logStatusFilter.value === 'fail') {
    result = result.filter(l => l.down);
  }

  if (logSelectedDevice.value !== 'all') {
    const sel = logSelectedDevice.value.toLowerCase();
    result = result.filter(l => {
      const dev = (l.device || '').toLowerCase();
      return dev === sel || dev.startsWith(sel + ' (') || dev.includes(sel);
    });
  }
  
  if (logSearch.value) {
    const term = logSearch.value.toLowerCase();
    result = result.filter(l => 
      (l.device && l.device.toLowerCase().includes(term)) || 
      (l.timestamp && l.timestamp.toLowerCase().includes(term)) ||
      (l.ping && l.ping.toLowerCase().includes(term)) ||
      (l.http && l.http.toLowerCase().includes(term))
    );
  }
  return result.slice().reverse();
})

const filteredLogs = computed(() => advancedFilteredLogs.value)
const _oldFilteredLogs = computed(() => {
  let result = logs.value;
  if (logStatusFilter.value === 'success') {
    result = result.filter(l => !l.down);
  } else if (logStatusFilter.value === 'fail') {
    result = result.filter(l => l.down);
  }
  
  if (logSearch.value) {
    const term = logSearch.value.toLowerCase();
    result = result.filter(l => 
      l.device.toLowerCase().includes(term) || 
      l.timestamp.toLowerCase().includes(term)
    );
  }
  return result.slice().reverse();
})

const deviceTree = computed(() => {
  const nodes = devices.value.map(d => ({ ...d, children: [] }));
  const roots = [];
  nodes.forEach(node => {
    if (node.parent_device) {
      const parent = nodes.find(n => n.name === node.parent_device);
      if (parent) parent.children.push(node);
      else roots.push(node);
    } else {
      roots.push(node);
    }
  });
  return roots;
});

const mapView = ref('star')
const topoZoom = ref(1)
const selectedTopoNode = ref(null)
const topoSearch = ref('')

function topoNodeIcon(cat) {
  if (cat === 'Storage') return HardDrive
  if (cat === 'Services' || cat === 'External') return CloudCog
  if (cat === 'Database') return Database
  if (cat === 'Network' || cat === 'DNS Server') return Router
  return Server
}

const mappedTopologyNodes = computed(() =>
  computeLogicalTopologyLayout(devices.value, mapView.value, topoSearch.value, deviceAggregateState, topoNodeIcon)
)

async function printReport() {
  const oldTheme = theme.value;
  theme.value = 'light';
  localStorage.setItem('rustping-theme', 'light');
  await nextTick();
  // Small delay to ensure CSS variables transition
  setTimeout(() => {
    window.print();
    theme.value = oldTheme;
    localStorage.setItem('rustping-theme', oldTheme);
  }, 100);
}

function go(next) {
  if (next === 'home') next = isAuthenticated.value ? 'dashboard' : 'login'
  if (appRoutes.includes(next) && !isAuthenticated.value) next = 'login'
  window.location.hash = `/${next}`
  route.value = next
  mobileMenu.value = false
  window.scrollTo({ top: 0, behavior: 'smooth' })
}

function toggleTheme() {
  theme.value = theme.value === 'dark' ? 'light' : 'dark'
  userSettings.theme = theme.value === 'dark' ? 'Dark' : 'Light'
  draftSettings.theme = userSettings.theme
  localStorage.setItem('rustping-theme', theme.value)
  localStorage.setItem('rustping-settings', JSON.stringify(userSettings))
}

function flash(message) {
  notice.value = message
  window.setTimeout(() => { notice.value = '' }, 3200)
}

async function loadDevices() {
  if (!isAuthenticated.value) return
  const request = ++deviceReadRequest
  const user = currentUser.value
  const isCurrent = () => request === deviceReadRequest && currentUser.value === user
  loading.value = true
  try {
    const response = await fetch('/devices', { cache: 'no-store', headers: { Accept: 'application/json' } })
    if (!response.ok) throw new Error()
    const data = await response.json()
    if (!isCurrent()) return
    devices.value = data
    deviceReadError.value = false
    lastDeviceRead.value = new Date()
    updateChartMetrics()
  } catch {
    if (isCurrent()) deviceReadError.value = true
  } finally {
    if (isCurrent()) loading.value = false
  }
}

async function loadLogs() {
  try {
    const response = await fetch('/logs_json', { headers: { Accept: 'application/json' } })
    if (!response.ok) throw new Error()
    logs.value = await response.json()
    updateChartMetrics()
  } catch {
    logs.value = []
    flash('Event history is unavailable.')
  }
}

async function clearLogs() {
  if (!window.confirm("Are you sure you want to clear the entire event stream?")) return;
  try {
    const response = await fetch('/logs', { method: 'DELETE' });
    if (response.ok) {
      logs.value = [];
      flash('Event stream cleared.');
    } else {
      flash('Failed to clear logs.');
    }
  } catch {
    flash('Could not clear the event stream.');
  }
}

async function loadSystemLogs() {
  try {
    const res = await fetch('/api/system-logs', { headers: { Accept: 'application/json' } })
    if (res.ok) systemLogs.value = await res.json()
  } catch { /* ignore */ }
}

async function clearSystemLogs() {
  try {
    const res = await fetch('/api/system-logs', { method: 'DELETE' })
    if (res.ok) {
      systemLogs.value = []
      flash('System & error logs cleared.')
    } else {
      flash('Failed to clear system logs.')
    }
  } catch {
    flash('Could not clear system logs.')
  }
}

async function loadUsers() {
  if (!currentUser.value?.permissions?.manage_users) return
  const res = await fetch('/api/users')
  appUsers.value = res.ok ? await res.json() : []
}

async function login() {
  loginForm.error = ''
  try {
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: loginForm.username,
        password: loginForm.password
      })
    })
    if (res.ok) {
      const user = await res.json()
      const defaultPermissions = { manage_devices: false, view_logs: false, manage_settings: false, manage_users: false }
      currentUser.value = {
        username: user.username,
        role: user.role,
        lastLogin: new Date().toISOString(),
        permissions: user.permissions || defaultPermissions
      }
      loginForm.password = ''
      await loadDevices()
      await loadUsers()
      go('dashboard')
      return
    } else {
      loginForm.error = 'Invalid username or password.'
      return
    }
  } catch {
    loginForm.error = 'Could not reach RustPing. Please try again.'
  }
}

async function logout() {
  try {
    const response = await fetch('/api/logout', {method: 'POST'})
    if (!response.ok) throw new Error()
  } catch {
    flash('Sign-out failed. Please try again.')
    return
  }
  currentUser.value = null
  selectedDeviceId.value = null
  deviceProbeResults.value = Object.create(null)
  lastDeviceRead.value = null
  deviceReadError.value = false
  loading.value = false
  webhookUrl.value = ''
  webhookConfigured.value = null
  statusPages.value = []
  editStatusPage()
  appUsers.value = []
  devices.value = []
  logs.value = []
  systemLogs.value = []
  go('home')
}

function toggleSensor(sensor) {
  deviceForm.sensors = deviceForm.sensors.includes(sensor)
    ? deviceForm.sensors.filter(item => item !== sensor)
    : [...deviceForm.sensors, sensor]
}

function extractHostname(input) {
  if (!input) return ''
  let s = input.trim()
  s = s.replace(/^(https?:\/\/|wss?:\/\/)/i, '')
  return s.split('/')[0].split(':')[0]
}

async function addDevice() {
  // Smart auto-resolution of target IP/Hostname & default fields
  if (!deviceForm.ip && deviceForm.http_path) {
    deviceForm.ip = extractHostname(deviceForm.http_path)
  }
  if (!deviceForm.ip && deviceForm.ws_url) {
    deviceForm.ip = extractHostname(deviceForm.ws_url)
  }
  if (!deviceForm.name) {
    deviceForm.name = deviceForm.ip || (deviceForm.http_path ? extractHostname(deviceForm.http_path) : 'Monitored Target')
  }
  if (!deviceForm.category) {
    deviceForm.category = 'Network'
  }
  if (!isEditingDevice.value && (!deviceForm.sensors || !deviceForm.sensors.length) && (!deviceForm.prtg_sensors || !deviceForm.prtg_sensors.length)) {
    deviceForm.sensors = deviceForm.http_path ? ['Http', 'Https'] : ['Ping']
  }

  if (!deviceForm.name || !deviceForm.ip) {
    flash('Please complete the target IP, Hostname, or URL field.')
    return
  }
  const payload = { 
    ...deviceForm, 
    sensors: [...deviceForm.sensors],
    prtg_sensors: [...(deviceForm.prtg_sensors || [])],
    paused: Boolean(devices.value.find(device => device.id === editingDeviceId.value)?.paused),
    port: deviceForm.port ? Number(deviceForm.port) : null,
    snmp_community: deviceForm.snmp_community?.trim() || null,
    snmp_version: deviceForm.snmp_version || 'v2c',
    snmp_username: deviceForm.snmp_username?.trim() || null,
    snmp_security_level: deviceForm.snmp_security_level || null,
    snmp_auth_protocol: deviceForm.snmp_auth_protocol || null,
    snmp_auth_password: deviceForm.snmp_auth_password || null,
    snmp_priv_protocol: deviceForm.snmp_priv_protocol || null,
    snmp_priv_password: deviceForm.snmp_priv_password || null,
    credential_username: deviceForm.credential_username?.trim() || null,
    credential_password: deviceForm.credential_password || null,
    cloud_region: deviceForm.cloud_region?.trim() || null,
    insecure_tls: Boolean(deviceForm.insecure_tls),
    probe_id: deviceForm.probe_id || null,
    probe_policy: deviceForm.probe_policy || 'pinned',
    parent_device: deviceForm.parent_device || null,
    http_path: deviceForm.http_path?.trim() || null,
    ws_url: deviceForm.ws_url?.trim() || null,
    disk_path: deviceForm.disk_path?.trim() || null
  }
  
  try {
    if (isEditingDevice.value && editingDeviceId.value) {
      const response = await fetch(`/devices/${encodeURIComponent(editingDeviceId.value)}`, {
        method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
      })
      if (!response.ok) throw new Error()
      flash(`${payload.name} has been updated.`)
    } else {
      const response = await fetch('/devices', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
      })
      if (!response.ok) throw new Error()
      flash(`${payload.name} is now being monitored.`)
    }
    await loadDevices()
    if (!isEditingDevice.value) {
      selectedDeviceId.value = devices.value.find(device => device.name === payload.name)?.id ?? null
    }
    await loadDeviceGroups()
  } catch {
    flash('Could not save this device.')
    return
  }
  closeDeviceModal()
}

async function openAddDeviceModal() {
  isEditingDevice.value = false
  editingDeviceId.value = null
  deviceSensorPickerView.value = 'recommended'
  deviceSensorSearch.value = ''
  deviceSensorCategoryFilter.value = []
  Object.assign(deviceForm, {
    name: '', ip: '', category: 'Network', sensors: ['Ping'], prtg_sensors: [], http_path: '', ws_url: '', disk_path: '/', port: null,
    snmp_community: '', snmp_version: 'v2c', snmp_username: '', snmp_security_level: 'authPriv',
    snmp_auth_protocol: 'SHA256', snmp_auth_password: '', snmp_priv_protocol: 'AES128', snmp_priv_password: '',
    credential_username: '', credential_password: '', cloud_region: 'us-east-1', insecure_tls: false, probe_id: '', probe_policy: 'pinned', parent_device: ''
  })
  showDeviceModal.value = true
  await loadRemoteProbes()
  if (!sensorCatalog.value.length) await loadSensorCatalog()
}

async function editDevice(device) {
  if (!device?.id) return
  isEditingDevice.value = true
  editingDeviceId.value = device.id
  deviceSensorPickerView.value = 'recommended'
  deviceSensorSearch.value = ''
  deviceSensorCategoryFilter.value = []
  Object.assign(deviceForm, {
    name: device.name,
    ip: device.ip,
    category: device.category,
    sensors: [...(device.sensors || [])],
    prtg_sensors: [...(device.prtg_sensors || [])],
    http_path: device.http_path || '',
    ws_url: device.ws_url || '',
    disk_path: device.disk_path || '/',
    port: device.port || null,
    snmp_community: device.snmp_community || '',
    snmp_version: device.snmp_version || 'v2c',
    snmp_username: device.snmp_username || '',
    snmp_security_level: device.snmp_security_level || 'authPriv',
    snmp_auth_protocol: device.snmp_auth_protocol || 'SHA256',
    snmp_auth_password: '',
    snmp_priv_protocol: device.snmp_priv_protocol || 'AES128',
    snmp_priv_password: '',
    credential_username: device.credential_username || '',
    credential_password: '',
    cloud_region: device.cloud_region || 'us-east-1',
    insecure_tls: Boolean(device.insecure_tls),
    probe_id: device.probe_id || '',
    probe_policy: device.probe_policy || 'pinned',
    parent_device: device.parent_device || ''
  })
  showDeviceModal.value = true
  await loadRemoteProbes()
  if (!sensorCatalog.value.length) await loadSensorCatalog()
}

function closeDeviceModal() {
  showDeviceModal.value = false
  deviceSensorPickerView.value = 'recommended'
  deviceSensorSearch.value = ''
  deviceSensorCategoryFilter.value = []
  Object.assign(deviceForm, { name: '', ip: '', category: 'Network', sensors: ['Ping'], prtg_sensors: [], http_path: '', ws_url: '', disk_path: '/', port: null, snmp_community: '', parent_device: '' })
}

async function deleteDevice(device) {
  if (selectedSensorObj.value || !device.id || !window.confirm(`Delete the device profile for ${device.name} and remove all its attached sensors?`)) return
  try {
    const response = await fetch(`/devices/${encodeURIComponent(device.id)}`, { method: 'DELETE' })
    if (!response.ok) throw new Error()
  } catch { flash('Device removal failed.'); return }
  devices.value = devices.value.filter(current => current.id !== device.id)
  await loadDevices()
  flash(`${device.name} removed from monitoring.`)
}

function applyUserTemplate() {
  if (userForm.role === 'Admin') {
    userForm.permissions = { manage_devices: true, view_logs: true, manage_settings: true, manage_users: true }
  } else if (userForm.role === 'Read-Only') {
    userForm.permissions = { manage_devices: false, view_logs: false, manage_settings: false, manage_users: false }
  } else {
    userForm.permissions = { manage_devices: false, view_logs: true, manage_settings: false, manage_users: false }
  }
}

async function saveUser() {
  if (!userForm.username || !userForm.password) {
    flash('Username and password are required.')
    return
  }

  try {
    const res = await fetch('/api/users', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: userForm.username,
        email: `${userForm.username}@rustping.local`,
        password: userForm.password,
        role: userForm.role,
        permissions: { ...userForm.permissions }
      })
    })
    if (!res.ok) throw new Error()
    appUsers.value.push(await res.json())
  } catch {
    flash('Could not create the operator.')
    return
  }
  Object.assign(userForm, { username: '', password: '', role: 'Operator', permissions: { manage_devices: false, view_logs: true, manage_settings: false, manage_users: false } })
  showUserModal.value = false
  flash('Operator created successfully in database.')
}

async function deleteUser(index) {
  const user = appUsers.value[index]
  if (!user) return
  if (user.username === 'admin' && appUsers.value.length === 1) {
    flash('Cannot delete the primary admin user.')
    return
  }
  if (!window.confirm(`Delete operator ${user.username}?`)) return

  try {
    const response = await fetch(`/api/users/${encodeURIComponent(user.username)}`, { method: 'DELETE' })
    if (!response.ok) throw new Error()
  } catch { flash('Could not delete the operator.'); return }

  appUsers.value.splice(index, 1)
  flash(`Operator ${user.username} deleted from database.`)
}

async function changeUserPassword() {
  if (!changePasswordForm.old_password || !changePasswordForm.new_password) {
    flash('Please fill in both current and new password fields.')
    return
  }
  if (changePasswordForm.new_password !== changePasswordForm.confirm_password) {
    flash('New password and confirmation do not match.')
    return
  }

  try {
    const res = await fetch('/api/user/change-password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: currentUser.value?.username || 'admin',
        old_password: changePasswordForm.old_password,
        new_password: changePasswordForm.new_password
      })
    })
    if (res.ok) {
      await logout()
      flash('Password updated. Sign in with your new password.')
      changePasswordForm.old_password = ''
      changePasswordForm.new_password = ''
      changePasswordForm.confirm_password = ''
    } else {
      flash('Current password is incorrect.')
    }
  } catch {
    flash('Password change failed. Please try again.')
  }
}

async function loadEmailConfig() {
  try {
    const response = await fetch('/api/email/config')
    if (response.ok) Object.assign(emailForm, await response.json())
  } catch { /* disconnected state */ }
}

async function saveEmailConfig(test = false) {
  const endpoint = test ? '/api/email/config/test' : '/api/email/config'
  const payload = test ? { test_email: emailForm.test_email || emailForm.to_email } : emailForm
  try {
    const response = await fetch(endpoint, {
      method: test ? 'POST' : 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    })
    const data = await response.json().catch(() => ({}))
    if (!response.ok) {
      flash(data.error || 'Failed to update alert settings.')
      return
    }
    flash(test ? (data.message || 'Test alert email sent.') : 'SMTP alert configuration saved.')
  } catch {
    flash('Start the Rust service to update alert settings.')
  }
}

async function loadWebhookConfig() {
  try {
    const response = await fetch('/api/settings/integrations')
    if (!response.ok) throw new Error()
    webhookConfigured.value = (await response.json()).webhook_configured
  } catch {
    webhookConfigured.value = null
  }
}

async function saveWebhookConfig(clear = false) {
  const url = webhookUrl.value.trim()
  if (!clear && !url) return
  try {
    await saveSettingsUpdate({ webhook_url: clear ? null : url })
    webhookConfigured.value = !clear
    webhookUrl.value = ''
    flash(clear ? 'Webhook URL cleared.' : 'Webhook URL saved.')
  } catch {
    flash('Could not save webhook settings.')
  }
}

async function loadStatusPages() {
  try {
    const response = await fetch('/api/status-pages')
    if (!response.ok) throw new Error()
    statusPages.value = await response.json()
    statusPagesError.value = ''
  } catch {
    statusPagesError.value = 'Could not load status pages.'
  }
}

function editStatusPage(page) {
  Object.assign(statusPageForm, page ? {
    id: page.id, title: page.title, slug: page.slug, description: page.description,
    is_public: page.is_public, device_ids: page.device_ids.filter(id => devices.value.some(device => device.id === id))
  } : { id: null, title: '', slug: '', description: '', is_public: false, device_ids: [] })
}

async function saveStatusPage() {
  const { id, ...fields } = statusPageForm
  statusPageBusy.value = true
  try {
    const response = await fetch(id ? `/api/status-pages/${encodeURIComponent(id)}` : '/api/status-pages', {
      method: id ? 'PUT' : 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...fields, title: fields.title.trim(), slug: fields.slug.trim() })
    })
    if (response.status === 409) {
      flash('That status page URL is already in use.')
      return
    }
    if (!response.ok) throw new Error()
    editStatusPage(await response.json())
    await loadStatusPages()
    flash('Status page saved.')
  } catch {
    flash('Could not save the status page.')
  } finally {
    statusPageBusy.value = false
  }
}

function formatStatus(device) {
  if (device.paused) return 'Paused'
  if (!device.sensors?.length && !device.prtg_sensors?.length) return 'No sensors attached'
  return { Up: 'Operational', Down: 'Offline', Warning: 'Degraded', Paused: 'Paused',
    'Paused (Dependency)': 'Paused (Dep)' }[device.health_status] || 'Checking'
}

function exportLogs() {
  window.location.href = '/export_log?format=csv'
}

function handleHash() {
  let next = readPageRoute()
  if (!next || next === 'home' || (next === 'login' && isAuthenticated.value)) {
    next = isAuthenticated.value ? 'dashboard' : 'login'
    if (isAuthenticated.value && window.location.hash !== '#/dashboard') {
      window.history?.replaceState?.(null, '', '#/dashboard')
    }
  }
  route.value = appRoutes.includes(next) && !isAuthenticated.value ? 'login' : next
}

async function refreshData() {
  await loadDevices()
  await loadNotifications()
  if (route.value === 'dashboard') { await loadHostTraffic(); await loadLogs(); await loadTickets(); await loadChannelBaselines(); await loadDashboardExtras(); await loadRemoteProbes(); updateChartMetrics() }
  if (route.value === 'logs') { await loadLogs(); await loadTickets(); await loadSystemLogs() }
  if (route.value === 'system_health') await loadSystemInfo()
  if (route.value === 'reports' && currentUser.value?.permissions?.view_logs) { await loadReportData(); await loadChannelBaselines() }
  if (route.value === 'sensors' && !sensorCatalog.value.length && !sensorCatalogError.value) await loadSensorCatalog()
  if (route.value === 'devices') { await loadDeviceGroups(); await loadRemoteProbes(); await loadDashboardExtras(); if (!sensorCatalog.value.length) await loadSensorCatalog(); if (!deviceTemplates.value.length) await loadDeviceTemplates() }
  if (route.value === 'integrations' || route.value === 'ha_cluster') await loadRemoteProbes()
}

watch(route, async next => {
  if (!appRoutes.includes(next)) return
  await loadDevices()
  await loadNotifications()
  if (next === 'dashboard') { await loadHostTraffic(); await loadLogs(); await loadTickets(); await loadChannelBaselines(); await loadDashboardExtras(); await loadRemoteProbes(); updateChartMetrics() }
  if (next === 'logs') { await loadLogs(); await loadTickets(); await loadSystemLogs() }
  if (next === 'system_health') await loadSystemInfo()
  if (next === 'reports' && currentUser.value?.permissions?.view_logs) { await loadReportData(); await loadChannelBaselines(); await loadDeviceGroups() }
  if (next === 'sensors') await loadSensorCatalog()
  if (next === 'devices') { await loadDeviceGroups(); await loadRemoteProbes(); await loadDashboardExtras(); await loadSensorCatalog(); await loadDeviceTemplates(); await loadLogs(); await loadChannelBaselines() }
  if (next === 'integrations') await Promise.all([loadRemoteProbes(), loadWebhookConfig()])
  if (next === 'boards' || next === 'alerts') { await loadDeviceGroups(); await loadRemoteProbes() }
  if (next === 'ha_cluster') { await loadDeviceGroups(); await loadRemoteProbes() }
  if (next === 'settings') { await Promise.all([loadEmailConfig(), loadStatusPages()]); syncDraftFromActive() }
  if (['discovery', 'settings'].includes(next)) await loadFlowToplists()
  if (next === 'discovery') { await detectLocalSubnet(); await loadRemoteProbes(); await loadDeviceGroups() }
})

watch(userSettings, (val) => {
  localStorage.setItem('rustping-settings', JSON.stringify(val))
  if (refreshTimer) {
    window.clearInterval(refreshTimer)
    refreshTimer = window.setInterval(() => isApp.value && isAuthenticated.value && refreshData(), val.refreshRate)
  }
}, { deep: true })

onMounted(async () => {
  try {
    const session = await fetch('/api/session')
    if (session.ok) { currentUser.value = await session.json(); await loadUsers() }
  } catch { currentUser.value = null }
  window.addEventListener('keydown', handleGlobalKeydown)
  document.addEventListener('click', handleNotifOutsideClick)

  window.addEventListener('hashchange', handleHash)
  handleHash()
  verifyingSession.value = false
  if (isAuthenticated.value) {
    loadDevices()
    loadDeviceGroups()
    loadRemoteProbes()
    loadNotifications()
    loadSystemInfo()
    loadDashboardExtras()
    if (route.value === 'dashboard') loadHostTraffic()
    if (route.value === 'sensors') loadSensorCatalog()
    if (['discovery', 'settings'].includes(route.value)) loadFlowToplists()
  }
  refreshTimer = window.setInterval(() => isApp.value && isAuthenticated.value && refreshData(), userSettings.refreshRate)
})

onBeforeUnmount(() => {
  window.removeEventListener('hashchange', handleHash)
  window.removeEventListener('keydown', handleGlobalKeydown)
  document.removeEventListener('click', handleNotifOutsideClick)
  window.clearInterval(refreshTimer)
  
})
</script>

<template>
  <div class="site" :class="[(isApp || informationRoutes.includes(route) || route === 'login') ? `theme-${theme.toLowerCase()}` : 'theme-dark', `density-${(userSettings.density || 'Comfortable').toLowerCase()}`]">
    <!-- Dynamic Interactive Floating Tooltip -->
    <div v-if="hoverTooltip.visible" class="floating-tooltip" :style="{ left: `${hoverTooltip.x}px`, top: `${hoverTooltip.y}px` }">
      <small>{{ hoverTooltip.title }}</small>
      <strong>{{ hoverTooltip.val }}</strong>
      <span>{{ hoverTooltip.sub }}</span>
    </div>
    <Transition name="toast"><div v-if="notice" class="toast" role="status"><Signal :size="15" />{{ notice }}</div></Transition>

    <template v-if="route === 'home'">
      <header class="site-nav shell">
        <button class="brand brand-lockup" aria-label="RustPing home" @click="go('home')">
          <img class="brand-mark" :src="brandIcon" alt="" />
          <span class="brand-wordmark"><b>RUST</b><em>PING</em></span>
        </button>
        <nav class="desktop-nav" aria-label="Primary navigation">
          <a href="#system">System</a><a href="#interface">Interface</a><a href="#features">Features</a><a href="#faq">Questions</a>
        </nav>
        <button class="signal-button compact" @click="go(isAuthenticated ? 'dashboard' : 'login')">{{ isAuthenticated ? 'Open console' : 'Deploy' }} <ArrowRight :size="14" /></button>
      </header>

      <main>
        <section class="hero shell">
          <div class="eyebrow"><span></span> Network observability / self-hosted</div>
          <div class="hero-grid">
            <div>
              <h1>Know your<br />network.<br /><em>Before it<br />knows you.</em></h1>
              <p>RustPing turns high-speed infrastructure telemetry into a calm, precise view of what is alive, what is slow, and what needs you now.</p>
              <div class="hero-actions">
                <button class="signal-button" @click="go(isAuthenticated ? 'dashboard' : 'login')">Start monitoring <ArrowRight :size="16" /></button>
                <a href="#system" class="text-link">See how it works <ChevronRight :size="14" /></a>
              </div>
              <div class="build-meta">
                <div><small>ENGINE</small><strong>Rust + Tokio</strong></div>
                <div><small>CHECKS</small><strong>Ping · HTTP · HTTPS</strong></div>
                <div><small>DEPLOYMENT</small><strong>Self-hosted</strong></div>
              </div>
            </div>
            <div class="hero-console">
              <div class="orbit orbit-one"></div><div class="orbit orbit-two"></div>
              <div class="console-card">
                <div class="console-bar"><span class="live-dot"></span><small>LIVE / NETWORK</small><span class="console-actions">•••</span></div>
                <div class="console-heading"><div><small>ACTIVE DEVICES</small><strong>12 devices online</strong></div><div class="health-ring">99<sup>%</sup></div></div>
                <div class="bars" aria-label="Network throughput chart"><span v-for="height in [22,34,29,48,42,61,53,68,59,72,64,81]" :key="height" :style="{height: `${height}%`}"></span></div>
                <div class="axis"><span>00:00</span><span>08:00</span><span>16:00</span><span>NOW</span></div>
              </div>
              <div class="mini-panel panel-top"><small>UPTIME</small><strong>99.99%</strong></div>
              <div class="mini-panel panel-bottom"><span class="live-dot"></span><strong>Zero incidents</strong></div>
            </div>
          </div>
        </section>

        <div class="trust-strip"><div class="shell"><span><Zap :size="13" /> Async-native core</span><span><ShieldCheck :size="13" /> Runs on your network</span><span><Gauge :size="13" /> 5-second refresh</span></div></div>

        <section id="system" class="section shell">
          <div class="section-kicker">01 / The system</div>
          <div class="section-head"><h2>Speed where it matters.<br /><span>Clarity everywhere else.</span></h2><p>From a single gateway to a multi-subnet estate, every signal arrives in one decisive operational view.</p></div>
          <div class="value-grid">
            <article><Zap :size="18" /><div><h3>Fast by design</h3><p>Async monitoring keeps every probe moving without unnecessary overhead.</p></div><div class="metric-line"><strong>00.2</strong><span></span></div></article>
            <article><Activity :size="18" /><div><h3>Live state, no noise</h3><p>At-a-glance status turns raw checks into a calm, scannable signal.</p></div><div class="micro-bars"><i v-for="n in [26,38,32,55,49,68,61,83]" :key="n" :style="{height:`${n}%`}"></i></div></article>
            <article><Network :size="18" /><div><h3>One view, every target</h3><p>Keep local devices, public endpoints, and HTTP services together.</p></div><div class="node-map"><i></i><i></i><i></i><i></i><span></span></div></article>
            <article><CloudCog :size="18" /><div><h3>Evidence on demand</h3><p>Filter and export event history for incident reviews and reporting.</p></div><div class="toggle-demo"><b>LIVE</b><span>24H</span><span>7D</span></div></article>
          </div>
        </section>

        <section id="interface" class="section interface-section shell">
          <div class="section-kicker">02 / One view</div>
          <div class="section-head"><h2>Your entire network.<br /><span>One decisive glance.</span></h2><p>A real operational interface—not a wall of charts. The most important states stay closest to your attention.</p></div>
          <div class="product-frame">
            <div class="mock-sidebar"><img :src="brandIcon" alt="" /><i class="active"></i><i></i><i></i><i></i><i></i></div>
            <div class="mock-main">
              <div class="mock-top"><strong>Network overview</strong><span>Last update · now</span></div>
              <div class="mock-stats"><span><small>DEVICES</small><b>12</b></span><span><small>ONLINE</small><b>11</b></span><span><small>UPTIME</small><b>99.9%</b></span><span><small>ALERTS</small><b class="lime">01</b></span></div>
              <div class="mock-table">
                <div class="mock-row head"><span>DEVICE</span><span>ADDRESS</span><span>SENSORS</span><span>STATE</span></div>
                <div class="mock-row" v-for="device in sampleDevices.slice(0,4)" :key="device.name"><span><i :class="{bad: device.ping_status === 'Down'}"></i>{{ device.name }}</span><span>{{ device.ip }}</span><span>{{ device.sensors.join(' · ') }}</span><span :class="{danger: device.ping_status === 'Down'}">{{ device.ping_status === 'Up' ? 'Operational' : 'Offline' }}</span></div>
              </div>
              <div class="mock-bottom"><div><small>THROUGHPUT</small><div class="soft-bars"><i v-for="n in [40,70,52,85,62,44,76,58]" :style="{height:`${n}%`}" :key="n"></i></div></div><div><small>SENSOR MIX</small><div class="donut"></div></div></div>
            </div>
          </div>
          <div class="interface-notes"><span><b>ICMP + HTTP</b>Multiple probe types in one table.</span><span><b>Live event stream</b>Status changes without refresh.</span><span><b>Exportable history</b>Operational evidence when needed.</span></div>
        </section>

        <section id="features" class="feature-section">
          <div class="shell">
            <div class="section-kicker dark-kicker">03 / Product surface</div>
            <div class="section-head dark-copy"><h2>Built in public.<br /><span>Driven by operations.</span></h2><p>Every release makes RustPing faster, easier to deploy, and more useful when something goes wrong.</p></div>
            <div class="feature-list"><article v-for="(feature, index) in features" :key="feature.label"><small>0{{ index + 1 }}</small><component :is="feature.icon" :size="17" /><strong>{{ feature.label }}</strong><span>{{ feature.copy }}</span><b>{{ feature.tag }}</b><Plus :size="15" /></article></div>
          </div>
        </section>

        <section class="section steps-section shell">
          <div><div class="section-kicker">04 / Deployment</div><h2>From zero to<br />signal<br />in three steps.</h2><ol><li><b>Build</b><span>Compile the optimized service.</span></li><li><b>Launch</b><span>Run it inside your network.</span></li><li><b>Observe</b><span>Open the console and act.</span></li></ol></div>
          <div class="terminal-card"><div class="terminal-top"><span></span><span></span><span></span><small>rustping / deploy</small></div><code><i>$</i> git clone https://github.com/karthik558/Rust-Ping<br /><i>$</i> npm install && npm run build<br /><i>$</i> cargo run</code><div class="terminal-status"><span class="live-dot"></span> NETWORK MONITOR READY <b>127.0.0.1:8000</b></div></div>
        </section>

        <section id="faq" class="section faq-section shell">
          <div class="section-kicker">05 / Common ground</div><h2>Common questions.</h2>
          <div class="faq-list"><article v-for="(item, index) in faqs" :key="item[0]" :class="{open: faqOpen === index}"><button @click="faqOpen = faqOpen === index ? -1 : index"><small>0{{ index + 1 }}</small><span>{{ item[0] }}</span><ChevronDown :size="15" /></button><p>{{ item[1] }}</p></article></div>
        </section>

        <section class="cta-section"><div class="shell"><div><small>READY TO GO LIVE?</small><h2>Put your network<br />on speaking terms.</h2></div><button class="dark-button" @click="go(isAuthenticated ? 'dashboard' : 'login')">Deploy RustPing <ArrowRight :size="15" /></button></div></section>
      </main>
      <footer class="site-footer shell">
        <span class="brand-lockup">
          <img class="brand-mark" :src="brandIcon" alt="" />
          <span class="brand-wordmark"><b>RUST</b><em>PING</em></span>
        </span>
        <div><a href="#system">System</a><a href="#interface">Interface</a><a href="#features">Features</a><a href="#faq">Questions</a></div>
        <nav class="footer-links" aria-label="RustPing information">
            <a href="/#/terms">Terms &amp; conditions</a>
            <a href="/#/privacy">Privacy</a>
            <a href="/#/help">Help &amp; license</a>
          </nav>
        <small>© 2026 RustPing. All rights reserved.</small>
      </footer>
    </template>

    <InfoPage v-else-if="informationRoutes.includes(route)" :page="route" :signed-in="isAuthenticated" @navigate="go" />

    <template v-else-if="route === 'login'">
      <main v-if="verifyingSession" class="auth-page" aria-busy="true"></main>
      <main v-else class="auth-page">
        <div class="auth-center">
          <section class="login-card">
            <div class="login-card-brand">
              <img class="brand-mark" :src="brandIcon" alt="" />
              <span class="brand-wordmark login-wordmark"><b>RUST</b><em>PING</em></span>
            </div>
            <h2>Sign in</h2>
            <form @submit.prevent="login">
              <label>Username
                <input v-model="loginForm.username" autocomplete="username" placeholder="Username" />
              </label>
              <label>Password
                <div class="password-input-wrap">
                  <input v-model="loginForm.password" :type="showLoginPassword ? 'text' : 'password'" autocomplete="current-password" placeholder="••••••••" />
                  <button type="button" class="password-eye-btn" :aria-label="showLoginPassword ? 'Hide password' : 'Show password'" @click="showLoginPassword = !showLoginPassword">
                    <EyeOff v-if="showLoginPassword" :size="16" />
                    <Eye v-else :size="16" />
                  </button>
                </div>
              </label>
              <p v-if="loginForm.error" class="form-error" role="alert">{{ loginForm.error }}</p>
              <button class="signal-button" type="submit">Sign in</button>
            </form>
          </section>
        </div>
        <footer class="login-footer">
          <nav class="footer-links" aria-label="RustPing information">
            <a href="/#/terms">Terms &amp; conditions</a>
            <a href="/#/privacy">Privacy</a>
            <a href="/#/help">Help &amp; license</a>
            <button type="button" class="login-theme-toggle" @click="toggleTheme">{{ theme === 'dark' ? 'Light mode' : 'Dark mode' }}</button>
          </nav>
          <span>© 2026 RustPing. All rights reserved.</span>
        </footer>
      </main>
    </template>

    <template v-else>
      <div :class="['app-shell', {collapsed: sidebarCollapsed}]">
        <div v-if="mobileMenu" class="sidebar-backdrop" @click="mobileMenu = false"></div>
        <aside id="console-sidebar" :class="['app-sidebar', {open: mobileMenu, collapsed: sidebarCollapsed}]">
          <div class="side-brand-wrap">
            <button ref="sidebarLogo" type="button" class="side-brand brand-lockup" :aria-label="sidebarCollapsed ? 'Expand RustPing sidebar' : 'RustPing overview'" :title="sidebarCollapsed ? 'Expand sidebar' : 'Overview'" @click="openSidebarFromLogo">
              <img class="brand-mark" :src="brandIcon" alt="" />
              <span v-if="!sidebarCollapsed" class="brand-wordmark"><b>RUST</b><em>PING</em></span>
            </button>
            <button
              v-if="!sidebarCollapsed"
              type="button"
              class="sidebar-collapse-btn"
              aria-label="Collapse sidebar"
              title="Collapse sidebar"
              aria-expanded="true"
              aria-controls="console-sidebar"
              @click="collapseSidebar"
            >
              <ChevronsLeft :size="17" aria-hidden="true" />
            </button>
          </div>
          
          <nav aria-label="Console">
            <div class="nav-primary" role="group" aria-label="Monitoring">
              <button :class="{active: route === 'dashboard'}" title="Overview" @click="go('dashboard')"><LayoutDashboard :size="18" /><span v-if="!sidebarCollapsed">Overview</span></button>
              <button :class="{active: route === 'devices'}" title="Devices" @click="go('devices')"><Server :size="18" /><span v-if="!sidebarCollapsed">Devices</span> <b v-if="!sidebarCollapsed" class="nav-count">{{ devices.length }}</b></button>
              <button :class="{active: route === 'interfaces'}" title="Interfaces & Links" @click="go('interfaces')"><Network :size="18" /><span v-if="!sidebarCollapsed">Interfaces &amp; Links</span></button>
              <button :class="{active: route === 'flows_events'}" title="Flows & Events" @click="go('flows_events')"><Activity :size="18" /><span v-if="!sidebarCollapsed">Flows &amp; Events</span></button>
              <button :class="{active: route === 'assurance'}" title="Service Assurance" @click="go('assurance')"><ShieldCheck :size="18" /><span v-if="!sidebarCollapsed">Service Assurance</span></button>
              <button :class="{active: route === 'wireless'}" title="Wireless Controllers" @click="go('wireless')"><Wifi :size="18" /><span v-if="!sidebarCollapsed">Wireless</span></button>
              <button :class="{active: route === 'inventory_ext'}" title="IPAM &amp; Configs" @click="go('inventory_ext')"><Database :size="18" /><span v-if="!sidebarCollapsed">IPAM &amp; Configs</span></button>
              <button :class="{active: route === 'enterprise_admin'}" title="Enterprise Auth &amp; Ops" @click="go('enterprise_admin')"><Users :size="18" /><span v-if="!sidebarCollapsed">Enterprise Auth</span></button>
              <button :class="{active: route === 'map'}" title="Topology Map" @click="go('map')"><MapIcon :size="18" /><span v-if="!sidebarCollapsed">Topology Map</span></button>
              <button v-if="currentUser?.permissions?.view_logs" :class="{active: route === 'logs'}" title="Event Stream" @click="go('logs')"><TerminalSquare :size="18" /><span v-if="!sidebarCollapsed">Event Stream</span></button>
              <button v-if="currentUser?.permissions?.view_logs" :class="{active: route === 'reports'}" title="Reports" @click="go('reports')"><BarChart2 :size="18" /><span v-if="!sidebarCollapsed">Reports</span></button>
              <button :class="{active: route === 'boards'}" title="Custom Boards & Maps" @click="go('boards')"><LayoutGrid :size="18" /><span v-if="!sidebarCollapsed">Custom Boards</span></button>
              <button :class="{active: route === 'sensors'}" title="Sensors" @click="go('sensors')"><CircleGauge :size="18" /><span v-if="!sidebarCollapsed">Sensors</span> <b v-if="!sidebarCollapsed" class="nav-count">{{ monitoredSensorCounts.all }}</b></button>
              <button :class="{active: route === 'discovery'}" title="Auto Discovery" @click="go('discovery')"><Search :size="18" /><span v-if="!sidebarCollapsed">Auto Discovery</span></button>
              <button :class="{active: route === 'alerts'}" title="Alert Rules & Volume" @click="go('alerts')"><Bell :size="18" /><span v-if="!sidebarCollapsed">Alert Rules</span></button>
            </div>
            <div class="nav-secondary" role="group" aria-label="System and administration">
              <button :class="{active: route === 'ha_cluster'}" title="HA Cluster & Probes" @click="go('ha_cluster')"><ShieldCheck :size="18" /><span v-if="!sidebarCollapsed">HA &amp; Probes</span></button>
              <button :class="{active: route === 'system_health'}" title="Host System" @click="go('system_health')"><Cpu :size="18" /><span v-if="!sidebarCollapsed">Host System</span></button>
              <button v-if="currentUser?.permissions?.manage_settings" :class="{active: route === 'settings' && settingsSection === 'smtp'}" title="SMTP Alerts" @click="settingsSection = 'smtp'; go('settings')"><Mail :size="18" /><span v-if="!sidebarCollapsed">SMTP Alerts</span></button>
              <button v-if="currentUser?.permissions?.manage_settings" :class="{active: route === 'integrations'}" title="Integrations" @click="go('integrations')"><Webhook :size="18" /><span v-if="!sidebarCollapsed">Integrations</span></button>
              <button v-if="currentUser?.permissions?.manage_users" :class="{active: route === 'users'}" title="Operators" @click="go('users')"><Users :size="18" /><span v-if="!sidebarCollapsed">Operators</span></button>
              <button v-if="currentUser?.permissions?.manage_settings" :class="{active: route === 'settings' && settingsSection !== 'smtp'}" title="Settings" @click="settingsSection = 'all'; go('settings')"><Settings :size="18" /><span v-if="!sidebarCollapsed">Settings</span></button>
            </div>
          </nav>
          <div class="side-bottom"><button :title="theme === 'dark' ? 'Light mode' : 'Dark mode'" @click="toggleTheme"><Sun v-if="theme === 'dark'" :size="17" /><Moon v-else :size="17" /><span v-if="!sidebarCollapsed">{{ theme === 'dark' ? 'Light' : 'Dark' }} mode</span></button><button title="Sign out" @click="logout"><LogOut :size="17" /><span v-if="!sidebarCollapsed">Sign out</span></button><div class="operator" :title="currentUser?.username"><span>{{ currentUser?.username?.slice(0,1).toUpperCase() }}</span><div v-if="!sidebarCollapsed"><strong>{{ currentUser?.username }}</strong><small v-if="currentUser?.role">{{ currentUser.role === 'Admin' ? 'Administrator' : currentUser.role }}</small></div></div></div>
        </aside>
        <div class="app-body">
          <svg width="0" height="0" style="position:absolute">
            <defs>
              <linearGradient id="chartGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#38bdf8" stop-opacity="0.8"/><stop offset="100%" stop-color="#38bdf8" stop-opacity="0.0"/></linearGradient>
              <linearGradient id="latencyGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#cfff33" stop-opacity="0.8"/><stop offset="100%" stop-color="#cfff33" stop-opacity="0.0"/></linearGradient>
            </defs>
          </svg>
          <header class="app-topbar">
            <button type="button" class="mobile-toggle" aria-label="Toggle navigation" :aria-expanded="mobileMenu" aria-controls="console-sidebar" @click="toggleMobileMenu"><Menu :size="20" /></button>
            <div class="app-breadcrumb"><span>RUSTPING</span><ChevronRight :size="13" /><b>{{ route }}</b></div>
            <span v-if="deviceReadError" class="status-pill offline" role="status">
              {{ lastDeviceRead ? `Stale device readings · ${lastDeviceRead.toLocaleTimeString()}` : 'Device readings unavailable' }}
            </span>
            <div ref="notifArea" class="top-actions">
              <button aria-label="Refresh data" @click="refreshData"><RefreshCw :class="{spin: loading}" :size="17" /></button>
              <button type="button" aria-label="Notifications" :aria-expanded="showNotificationWindow" aria-controls="notification-popover" @click="showNotificationWindow = !showNotificationWindow; if (showNotificationWindow) loadNotifications()">
                <Bell :size="17" /><i v-if="notifications.length > 0"></i>
              </button>

              <!-- Notification Window Dropdown (Synced with SQLite) -->
              <div v-if="showNotificationWindow" id="notification-popover" class="notification-popover">
                <div class="notification-card">
                  <div class="notification-head">
                    <div>
                      <small>SYSTEM ALERTS · {{ notifications.length }}</small>
                      <h2>Notifications</h2>
                    </div>
                    <div class="notification-head-actions">
                      <button v-if="notifications.length > 0" type="button" class="notif-clear-btn" @click="clearAllNotifications">
                        <Eraser :size="13" /> Clear all
                      </button>
                      <button type="button" class="notif-dismiss-btn" aria-label="Close notifications" title="Close" @click="showNotificationWindow = false">
                        <X :size="14" />
                      </button>
                    </div>
                  </div>
                  
                  <div class="notification-body">
                    <div v-if="notifications.length > 0" class="notification-list">
                      <div v-for="n in notifications" :key="n.id" class="notification-item" @click="showNotificationWindow = false; go('logs'); logSelectedDevice = n.device_name">
                        <span class="alert-icon"><Bell :size="14" /></span>
                        <div class="notif-content">
                          <strong>{{ n.title }}</strong>
                          <p>{{ n.message }}</p>
                          <span class="notif-time">{{ n.created_at }}</span>
                        </div>
                        <button type="button" class="notif-dismiss-btn" title="Dismiss" @click.stop="dismissNotification(n.id)">
                          <X :size="13" />
                        </button>
                      </div>
                    </div>
                    <div v-else class="notification-empty">
                      <Check :size="24" style="color:var(--lime)" />
                      <p>No unread alerts. All notifications cleared.</p>
                    </div>
                  </div>

                  <div class="notification-footer">
                    <button class="signal-button compact" @click="showNotificationWindow = false; go('logs')">
                      <Activity :size="13" /> Event Logs
                    </button>
                    <button class="outline-button compact" @click="showNotificationWindow = false; go('devices'); statusFilter = 'offline'">
                      <Server :size="13" /> Offline Devices
                    </button>
                  </div>
                </div>
              </div>
            </div>
          </header>
          <main class="app-content">
            <template v-if="route === 'dashboard'">
              <div class="page-title">
                <div><h1>Network overview</h1><p>Every monitored signal, ordered for action.</p></div>
                <button v-if="currentUser?.permissions?.manage_devices" type="button" class="signal-button compact" @click="openAddDeviceModal"><Plus :size="15" /> Add Device</button>
              </div>
              <section class="metric-grid">
                <article :title="`Total monitored targets: ${devices.length}`" @click="go('devices')"><div><small>TOTAL DEVICES</small><strong>{{ devices.length }}</strong></div><span><Server :size="18" /></span><p><b>{{ devices.length }}</b> active monitors</p></article>
                <article :title="`Operational devices: ${onlineCount} (${health == null ? 'no data' : health + '% healthy'})`" @click="go('devices'); statusFilter = 'online'"><div><small>OPERATIONAL</small><strong>{{ onlineCount }}</strong></div><span><Signal :size="18" /></span><p><b>{{ health == null ? '—' : health + '%' }}</b> network health</p></article>
                <article :title="`Active incidents: ${offlineCount} offline`" @click="go('devices'); statusFilter = 'offline'"><div><small>INCIDENTS</small><strong>{{ offlineCount.toString().padStart(2,'0') }}</strong></div><span class="warn"><Bell :size="18" /></span><p :class="{danger: offlineCount}">{{ offlineCount ? 'Requires attention' : 'No active incidents' }}</p></article>
                <article :title="`Rolling uptime: ${uptimePercent}%`"><div><small>UPTIME</small><strong>{{ uptimePercent }}<sup>%</sup></strong></div><span><CircleGauge :size="18" /></span><p><b>{{ lastDeviceRead ? monitoredSensorCounts.all.toLocaleString() : '—' }}</b> sensor instances</p></article>
              </section>
              <section class="dashboard-grid">
                <!-- Row 1: Balanced 6 + 6 Time-Series Charts -->
                <article class="panel span-6">
                  <div class="panel-title">
                    <div><small>RUSTPING HOST<span v-if="hostTraffic.available && !hostTrafficError"> · {{ hostTraffic.interface }}</span></small><h2>Throughput</h2></div>
                    <span>{{ readableRate(latestThroughput) }}</span>
                  </div>
                  <div v-if="!hostTraffic.available || hostTrafficError" class="traffic-empty">{{ trafficStatus }}</div>
                  <div v-else class="chart-box host-traffic-chart" :class="(userSettings.graphStyle || 'Area').toLowerCase()" @mousemove="handleGraphMouseMove($event, throughputData, 'THROUGHPUT', 'Mbps', 'Received + sent on the default interface', trafficTimes)" @mouseleave="hideGraphHover">
                    <template v-if="userSettings.graphStyle === 'Bar'">
                      <div class="y-scale"><span>{{ throughputMax }}</span><span>{{ Number((throughputMax / 2).toPrecision(3)) }}</span><span>0</span></div>
                      <div class="bar-plot">
                        <i v-for="(n,index) in throughputData" :key="index" :style="{height:`${Math.min(100, Math.round((n / throughputMax) * 100))}%`}"></i>
                      </div>
                    </template>
                    <template v-else>
                      <svg viewBox="0 0 560 164" class="svg-chart">
                        <line x1="44" y1="16" x2="548" y2="16" class="chart-grid-line" />
                        <line x1="44" y1="82" x2="548" y2="82" class="chart-grid-line" />
                        <line x1="44" y1="148" x2="548" y2="148" class="chart-axis-line" />
                        <text x="36" y="20" class="chart-y-label">{{ throughputMax }}</text>
                        <text x="36" y="86" class="chart-y-label">{{ Number((throughputMax / 2).toPrecision(3)) }}</text>
                        <text x="36" y="151" class="chart-y-label">0</text>
                        <polygon v-if="userSettings.graphStyle === 'Area'" :points="polygonPoints" class="chart-area-primary" />
                        <polyline :points="polylinePoints" fill="none" stroke="var(--accent)" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round" />
                      </svg>
                    </template>
                  </div>
                  <div class="axis"><span v-for="(lbl, idx) in trafficAxis" :key="idx">{{ lbl }}</span></div>
                </article>

                <article class="panel span-6">
                  <div class="panel-title">
                    <div><small>PERFORMANCE</small><h2>Global Latency</h2></div>
                    <span>{{ latestLatency }} ms avg</span>
                  </div>
                  <div class="chart-box" :class="(userSettings.graphStyle || 'Area').toLowerCase()" @mousemove="handleGraphMouseMove($event, latencyData, 'LATENCY', 'ms', 'Probe Response Time')" @mouseleave="hideGraphHover">
                    <template v-if="userSettings.graphStyle === 'Bar'">
                      <div class="y-scale"><span>{{ latencyMax }}ms</span><span>{{ Math.round(latencyMax / 2) }}ms</span><span>0</span></div>
                      <div class="bar-plot">
                        <i v-for="(n,index) in latencyData" :key="index" class="bar-blue" :style="{height:`${Math.min(100, Math.round((n / latencyMax) * 100))}%`}"></i>
                      </div>
                    </template>
                    <template v-else>
                      <svg viewBox="0 0 560 164" class="svg-chart">
                        <line x1="44" y1="16" x2="548" y2="16" class="chart-grid-line" />
                        <line x1="44" y1="82" x2="548" y2="82" class="chart-grid-line" />
                        <line x1="44" y1="148" x2="548" y2="148" class="chart-axis-line" />
                        <text x="36" y="20" class="chart-y-label">{{ latencyMax }}</text>
                        <text x="36" y="86" class="chart-y-label">{{ Math.round(latencyMax / 2) }}</text>
                        <text x="36" y="151" class="chart-y-label">0</text>
                        <polygon v-if="userSettings.graphStyle === 'Area'" :points="latencyPolygon" class="chart-area-blue" />
                        <polyline :points="latencyPolyline" fill="none" stroke="var(--blue)" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round" />
                      </svg>
                    </template>
                  </div>
                  <div class="axis"><span v-for="(lbl, idx) in chartAxisLabels" :key="idx">{{ lbl }}</span></div>
                </article>

                <!-- Row 2: 4 + 4 + 4 Operational Breakdown -->
                <article class="panel span-4">
                  <div class="panel-title"><div><small>FLEET STATE</small><h2>Overall Health</h2></div><span>LIVE</span></div>
                  <div class="health-donut" :style="{'--health': `${health * 3.6}deg`}" @mouseenter="showGraphHover($event, 'FLEET HEALTH', health == null ? 'No devices' : `${health}% OPERATIONAL`, `${onlineCount} Online · ${offlineCount} Offline`)" @mouseleave="hideGraphHover">
                    <div><strong>{{ health ?? '—' }}<sup v-if="health != null">%</sup></strong><small>{{ health == null ? 'NO DATA' : 'ONLINE' }}</small></div>
                  </div>
                  <div class="health-legend">
                    <span><i></i>Online <b>{{ onlineCount }}</b></span>
                    <span><i></i>Offline <b>{{ offlineCount }}</b></span>
                  </div>
                </article>

                <article class="panel span-4">
                  <div class="panel-title"><div><small>RUSTPING HOST</small><h2>Receive &amp; Send</h2></div><span>{{ hostTraffic.available && !hostTrafficError ? hostTraffic.interface : '—' }}</span></div>
                  <div v-if="hostTraffic.available && !hostTrafficError" class="chart-box compact host-traffic-chart" :class="(userSettings.graphStyle || 'Area').toLowerCase()" @mousemove="handleGraphMouseMove($event, trafficIngress, 'INGRESS TRAFFIC', 'Mbps', `Current egress: ${readableRate(latestEgress)}`, trafficTimes)" @mouseleave="hideGraphHover">
                    <template v-if="userSettings.graphStyle === 'Bar'">
                      <div class="y-scale"><span>{{ trafficMax }}</span><span>{{ Number((trafficMax / 2).toPrecision(3)) }}</span><span>0</span></div>
                      <div class="bar-plot">
                        <div v-for="(n,index) in trafficIngress" :key="index" class="traffic-bar-pair">
                          <i :style="{height: `${n / trafficMax * 100}%`}"></i>
                          <i class="bar-blue" :style="{height: `${trafficEgress[index] / trafficMax * 100}%`}"></i>
                        </div>
                      </div>
                    </template>
                    <template v-else>
                      <svg viewBox="0 0 364 152" class="svg-chart">
                        <line x1="36" y1="16" x2="352" y2="16" class="chart-grid-line" />
                        <line x1="36" y1="77" x2="352" y2="77" class="chart-grid-line" />
                        <line x1="36" y1="138" x2="352" y2="138" class="chart-axis-line" />
                        <text x="30" y="20" class="chart-y-label">{{ trafficMax }}</text>
                        <text x="30" y="81" class="chart-y-label">{{ Number((trafficMax / 2).toPrecision(3)) }}</text>
                        <text x="30" y="141" class="chart-y-label">0</text>
                        <polygon v-if="userSettings.graphStyle === 'Area'" :points="ingressPolygon" class="chart-area-primary" />
                        <polyline :points="ingressPolyline" fill="none" stroke="var(--accent)" stroke-width="2.2" stroke-linejoin="round" />
                        <polygon v-if="userSettings.graphStyle === 'Area'" :points="egressPolygon" class="chart-area-blue" />
                        <polyline :points="egressPolyline" fill="none" stroke="var(--blue)" stroke-width="2" stroke-dasharray="4 3" stroke-linejoin="round" />
                      </svg>
                    </template>
                  </div>
                  <div class="health-legend">
                    <span><i></i>Ingress <b>{{ readableRate(latestIngress) }}</b></span>
                    <span><i style="background:var(--blue)"></i>Egress <b>{{ readableRate(latestEgress) }}</b></span>
                  </div>
                </article>

                <article class="panel span-4" aria-labelledby="overview-sensors-title">
                  <div class="panel-title">
                    <div><h2 id="overview-sensors-title">Sensor inventory</h2></div>
                    <button type="button" class="outline-button compact" @click="showSensorPage('monitored'); go('sensors')">View sensors</button>
                  </div>
                  <template v-if="lastDeviceRead">
                    <div class="sensor-overview-total">
                      <strong>{{ monitoredSensorCounts.all.toLocaleString() }}</strong>
                      <span>Sensor instances</span>
                      <small>{{ sensorInventory.types.toLocaleString() }} sensor types across {{ sensorInventory.devices.toLocaleString() }} {{ sensorInventory.devices === 1 ? 'device' : 'devices' }}</small>
                    </div>
                    <div class="sensor-bars-wrap" aria-label="Sensor instances by status">
                      <div v-for="filter in monitoredSensorFilters.slice(1)" :key="filter.value" class="cat-row">
                        <div class="cat-label"><strong>{{ filter.label }}</strong><span>{{ monitoredSensorCounts[filter.value].toLocaleString() }}</span></div>
                        <div class="cat-bar" aria-hidden="true">
                          <i :class="'sensor-overview-bar-' + filter.value" :style="{ width: (monitoredSensorCounts.all ? monitoredSensorCounts[filter.value] / monitoredSensorCounts.all * 100 : 0) + '%' }"></i>
                        </div>
                      </div>
                    </div>
                  </template>
                  <div v-else class="empty-inline" role="status">{{ deviceReadError ? 'Sensor counts unavailable' : 'Loading sensor counts…' }}</div>
                </article>

                <!-- Row 3: Added Overview Graphs (6 + 6) -->
                <article class="panel span-6">
                  <div class="panel-title"><div><small>HEALTH BY TIER</small><h2>Category Availability</h2></div><span>{{ categoryStats.length }} GROUPS</span></div>
                  <div class="category-health-bars">
                    <div v-for="cat in categoryStats.slice(0, 5)" :key="cat.name" class="cat-health-item">
                      <div class="cat-label">
                        <strong>{{ cat.name }}</strong>
                        <span>{{ cat.online }}/{{ cat.count }} online ({{ cat.healthPct }}%)</span>
                      </div>
                      <div class="cat-bar">
                        <i :style="{ width: `${cat.healthPct}%`, background: cat.healthPct === 100 ? 'var(--accent)' : cat.healthPct >= 50 ? '#f59e0b' : 'var(--danger)' }"></i>
                      </div>
                    </div>
                    <div v-if="!categoryStats.length" class="empty-inline">No categories configured yet.</div>
                  </div>
                </article>

                <article class="panel span-6">
                  <div class="panel-title"><div><small>RELIABILITY</small><h2>Check Availability Timeline</h2></div><span>{{ uptimePercent }}%</span></div>
                  <div class="uptime-summary-strip">
                    <div><small>PASSING CHECKS</small><strong>{{ uptimeHistory.filter(Boolean).length }}/{{ uptimeHistory.length }}</strong></div>
                    <div><small>INCIDENTS</small><strong :class="{danger: uptimeHistory.filter(x => !x).length > 0}">{{ uptimeHistory.filter(x => !x).length }}</strong></div>
                    <div><small>POLL RATE</small><strong>{{ Math.round(userSettings.refreshRate / 1000) }}s</strong></div>
                  </div>
                  <div class="uptime-heatmap" @mousemove="handleGraphMouseMove($event, uptimeHistory, 'AVAILABILITY', 'check', 'Rolling Check Status')" @mouseleave="hideGraphHover">
                    <div v-for="(up, index) in uptimeHistory" :key="index" :class="['uptime-block', { down: !up }]"></div>
                  </div>
                  <div class="axis"><span>Earlier checks</span><span>Latest check</span></div>
                </article>

                <!-- Row 4: 4 + 4 + 4 Inventory & Events -->
                <article class="panel span-4">
                  <div class="panel-title"><div><small>INVENTORY</small><h2>Categories</h2></div><span>{{ devices.length }} HOSTS</span></div>
                  <div class="category-list">
                    <div v-for="cat in categoryStats" :key="cat.name" @click="selectedCategoryFilter = cat.name; go('devices')">
                      <div class="cat-label"><strong>{{ cat.name }}</strong><span>{{ cat.count }}</span></div>
                      <div class="cat-bar"><i :style="{ width: `${cat.percent}%` }"></i></div>
                    </div>
                  </div>
                </article>

                <article class="panel span-4">
                  <div class="panel-title"><div><small>PRIORITY VIEW</small><h2>Device Status</h2></div><button @click="go('devices')">View all <ArrowRight :size="13" /></button></div>
                  <div class="device-list">
                    <div v-for="device in devices.slice(0,5)" :key="device.name" @click="editDevice(device)">
                      <span class="device-icon"><Router :size="16" /></span>
                      <div><strong>{{ device.name }}</strong><small>{{ device.ip }} · {{ device.category }}</small></div>
                      <span :class="['status-pill', {offline: deviceAggregateState(device) === 'down', unreachable: device.ping_status === 'Unreachable'}]"><i></i>{{ formatStatus(device) }}</span>
                    </div>
                  </div>
                </article>

                <article class="panel span-4">
                  <div class="panel-title"><div><small>ACTIVITY</small><h2>Recent Events</h2></div><button @click="go('logs')">Open stream <ArrowRight :size="13" /></button></div>
                  <div class="event-list">
                    <div v-for="(ev, idx) in logs.slice(0, 4)" :key="idx" @click="go('logs')">
                      <span :class="{error: ev.down}"><X v-if="ev.down" :size="14" /><Check v-else :size="14" /></span>
                      <p><b>{{ ev.device }} — {{ ev.down ? 'Failed' : 'Operational' }}</b><small>PING: {{ ev.ping || 'N/A' }} · {{ ev.timestamp }}</small></p>
                    </div>
                    <p v-if="!logs.length">No monitoring events recorded.</p>
                  </div>
                </article>

                <!-- Row 5: Device Latency Leaderboard + Enterprise Alerts, Volume & Custom Boards -->
                <article class="panel span-6">
                  <div class="panel-title">
                    <div><small>PER-HOST PERFORMANCE</small><h2>Device Response Latency</h2></div>
                    <button @click="go('devices')">Inspect Devices <ArrowRight :size="13" /></button>
                  </div>
                  <div class="overview-latency-list">
                    <div v-for="item in deviceLatencyStats" :key="item.id || item.name" class="latency-bar-row">
                      <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap"><b>{{ item.name }}</b></span>
                      <div class="latency-bar-track">
                        <i class="latency-bar-fill" :style="{ width: `${Math.max(4, Math.min(100, Math.round((item.ms / maxDeviceLatencyMs) * 100)))}%`, background: item.down ? 'var(--danger)' : item.warn ? '#f59e0b' : 'var(--accent)' }"></i>
                      </div>
                      <span class="mono" style="text-align:right">{{ item.down ? 'DOWN' : `${item.ms} ms` }}</span>
                    </div>
                    <div v-if="!deviceLatencyStats.length" class="empty-inline">Add devices to compare probe latencies.</div>
                  </div>
                </article>

                <article class="panel span-6">
                  <div class="panel-title">
                    <div><small>ENTERPRISE OPERATIONS</small><h2>Alert Rules, Volume &amp; Boards</h2></div>
                    <button @click="go('alerts')">Manage Rules <ArrowRight :size="13" /></button>
                  </div>
                  <div class="uptime-summary-strip">
                    <div><small>ACTIVE BREACHES</small><strong :class="{ danger: dashboardExtras.alertStates.filter(s => s.active_alert).length > 0 }">{{ dashboardExtras.alertStates.filter(s => s.active_alert).length }}</strong></div>
                    <div><small>24H TRANSFERRED</small><strong>{{ dashboardExtras.volumeRows.reduce((a, r) => a + Number(r.transferred_mb || 0), 0).toFixed(1) }} MB</strong></div>
                    <div><small>REMOTE PROBES</small><strong>{{ remoteProbes.filter(p => p.status === 'online').length }}/{{ remoteProbes.length }}</strong></div>
                  </div>
                  <div v-if="dashboardExtras.volumeRows.length" style="font-size:12px">
                    <div v-for="v in dashboardExtras.volumeRows.slice(0, 3)" :key="v.device_name + v.sensor_key" style="display:flex;justify-content:space-between;padding:5px 0;border-bottom:1px solid var(--line)">
                      <span><b>{{ v.device_name }}</b> <small class="mono">({{ v.sensor_key }})</small></span>
                      <span class="mono">{{ v.transferred_mb }} MB · Peak {{ v.peak_mbps }} Mbps</span>
                    </div>
                  </div>
                  <div class="overview-boards-strip">
                    <button v-for="b in dashboardExtras.boards.slice(0, 3)" :key="b.id" type="button" class="outline-button compact" @click="go('boards')">
                      <LayoutGrid :size="12" /> {{ b.title }}
                    </button>
                    <button type="button" class="outline-button compact" @click="go('boards')">Open Custom Boards</button>
                  </div>
                </article>
              </section>
            </template>

            <template v-else-if="route === 'devices'">
              <div class="page-title">
                <div>
                  <h1>Device &amp; Group Tree</h1>
                  <p>Organize infrastructure into multi-level groups, inspect attached sensors, and manage live channels.</p>
                </div>
                <div class="panel-actions">
                  <button v-if="currentUser?.permissions?.manage_devices" class="outline-button compact" @click="showGroupForm = !showGroupForm">
                    <FolderPlus :size="15" /> New Group
                  </button>
                  <button v-if="currentUser?.permissions?.manage_devices" type="button" class="signal-button compact" @click="openAddDeviceModal">
                    <Plus :size="15" /> Add Device
                  </button>
                </div>
              </div>

              <!-- Global Filter & PRTG Status Strip -->
              <div class="prtg-top-toolbar">
                <label class="prtg-search-box">
                  <Search :size="15" />
                  <input v-model="search" aria-label="Filter devices" placeholder="Filter by keyword, device name, IP, or group..." />
                </label>
                <div class="prtg-status-pills">
                  <button :class="['prtg-status-chip', {active: statusFilter === 'all'}]" @click="statusFilter = 'all'">
                    All <b>{{ deviceStatusCounts.all }}</b>
                  </button>
                  <button :class="['prtg-status-chip up', {active: statusFilter === 'online'}]" @click="statusFilter = 'online'">
                    <i class="dot"></i> Up <b>{{ deviceStatusCounts.up }}</b>
                  </button>
                  <button :class="['prtg-status-chip warn', {active: statusFilter === 'warning'}]" @click="statusFilter = 'warning'">
                    <i class="dot"></i> Warning <b>{{ deviceStatusCounts.warn }}</b>
                  </button>
                  <button :class="['prtg-status-chip down', {active: statusFilter === 'offline'}]" @click="statusFilter = 'offline'">
                    <i class="dot"></i> Down <b>{{ deviceStatusCounts.down }}</b>
                  </button>
                  <button :class="['prtg-status-chip paused', {active: statusFilter === 'paused'}]" @click="statusFilter = 'paused'">
                    <i class="dot"></i> Paused <b>{{ deviceStatusCounts.paused }}</b>
                  </button>
                </div>
                <CustomSelect
                  v-model="selectedCategoryFilter"
                  compact
                  min-width="180px"
                  :options="[{ label: `All Groups (${devices.length})`, value: 'all' }, ...availableCategories.map(c => ({ label: c, value: c }))]"
                />
              </div>

              <!-- Split Pane: Left Group Tree | Right 7-Tab Inspector -->
              <div class="prtg-split">
                <!-- Left Pane: Multi-Group Hierarchy + Device & Sensor Tiles -->
                <aside class="prtg-tree-pane">
                  <div class="prtg-tree-head">
                    <strong>ROOT / MONITORING TREE</strong>
                    <span class="mono" style="font-size:10px;color:var(--muted)">{{ groupedDeviceTree.length }} groups · {{ devices.length }} devices</span>
                  </div>

                  <div v-if="showGroupForm" class="prtg-group-inline">
                    <input v-model="groupForm.name" placeholder="Group name (e.g. Core Routers, DMZ)..." />
                    <input v-model="groupForm.description" placeholder="Description (optional)" />
                    <button class="signal-button compact" style="min-height:32px;padding:0 12px" @click="createDeviceGroup">Create</button>
                    <button type="button" class="outline-button compact" aria-label="Cancel new group" style="min-height:32px;padding:0 10px" @click="showGroupForm = false"><X :size="14" /></button>
                  </div>

                  <div class="prtg-tree-body">
                    <div v-for="grp in groupedDeviceTree" :key="grp.name" class="prtg-group-node">
                      <div :class="['prtg-group-row', {open: isGroupExpanded(grp.name)}]">
                        <button
                          type="button"
                          class="prtg-row-select"
                          :aria-expanded="isGroupExpanded(grp.name)"
                          @click="toggleGroupExpand(grp.name)"
                        >
                          <ChevronDown v-if="isGroupExpanded(grp.name)" :size="14" aria-hidden="true" />
                          <ChevronRight v-else :size="14" aria-hidden="true" />
                          <Folder :size="15" class="prtg-group-icon" aria-hidden="true" />
                          <span class="prtg-group-title">{{ grp.name }}</span>
                          <span class="prtg-count-strip">
                            <span v-if="grp.down" class="prtg-badge-down" :aria-label="`${grp.down} down devices`" :title="`${grp.down} down devices`">{{ grp.down }}</span>
                            <span v-if="grp.warn" class="prtg-badge-warn" :aria-label="`${grp.warn} warning devices`" :title="`${grp.warn} warning devices`">{{ grp.warn }}</span>
                            <span v-if="grp.paused" class="prtg-badge-paused" :aria-label="`${grp.paused} paused devices`" :title="`${grp.paused} paused devices`">{{ grp.paused }}</span>
                            <span class="prtg-badge-up" :aria-label="`${grp.up} up devices`" :title="`${grp.up} up devices`">{{ grp.up }}</span>
                          </span>
                        </button>
                        <span v-if="currentUser?.permissions?.manage_devices" class="prtg-tree-action-slot">
                          <button
                            v-if="grp.record"
                            type="button"
                            class="icon-button prtg-tree-action danger-button"
                            :aria-label="`Delete group ${grp.name}`"
                            :title="`Delete group ${grp.name}`"
                            @click="deleteDeviceGroup(grp.record)"
                          >
                            <Trash2 :size="14" aria-hidden="true" />
                          </button>
                        </span>
                      </div>

                      <div v-if="isGroupExpanded(grp.name)" class="prtg-device-list">
                        <div v-if="!grp.devices.length" style="font-size:11px;color:var(--muted);padding:6px 4px">
                          Empty group — assign or add a device here.
                        </div>
                        <div
                          v-for="entry in grp.devices"
                          :key="entry.device.id"
                          :class="['prtg-device-node', {selected: selectedDevice?.id === entry.device.id}]"
                        >
                          <div class="prtg-device-head">
                            <button
                              type="button"
                              class="icon-button prtg-tree-action"
                              :aria-label="`Toggle ${entry.device.name} sensors`"
                              :aria-expanded="isDeviceExpanded(entry.device.id)"
                              @click="toggleDeviceExpand(entry.device.id)"
                            >
                              <ChevronDown v-if="isDeviceExpanded(entry.device.id)" :size="14" aria-hidden="true" />
                              <ChevronRight v-else :size="14" aria-hidden="true" />
                            </button>
                            <button type="button" class="prtg-row-select" @click="selectTreeDevice(entry.device)">
                              <Server :size="14" class="prtg-device-icon" aria-hidden="true" />
                              <span class="prtg-device-meta">
                                <strong>{{ entry.device.name }}</strong>
                                <small>{{ entry.device.ip }} · {{ entry.sensors.length }} {{ entry.sensors.length === 1 ? 'sensor' : 'sensors' }}</small>
                              </span>
                              <span class="prtg-count-strip">
                                <span v-if="entry.down" class="prtg-badge-down" :aria-label="`${entry.down} down sensors`" :title="`${entry.down} down sensors`">{{ entry.down }}</span>
                                <span v-if="entry.warn" class="prtg-badge-warn" :aria-label="`${entry.warn} warning sensors`" :title="`${entry.warn} warning sensors`">{{ entry.warn }}</span>
                                <span v-if="entry.paused" class="prtg-badge-paused" :aria-label="`${entry.paused} paused sensors`" :title="`${entry.paused} paused sensors`">{{ entry.paused }}</span>
                                <span v-if="entry.up" class="prtg-badge-up" :aria-label="`${entry.up} up sensors`" :title="`${entry.up} up sensors`">{{ entry.up }}</span>
                              </span>
                            </button>
                          </div>

                          <div v-if="isDeviceExpanded(entry.device.id)" class="prtg-sensor-tiles">
                            <small v-if="!entry.sensors.length">No sensors attached</small>
                            <button
                              v-for="s in entry.sensors"
                              :key="s.uid"
                              type="button"
                              :class="['prtg-sensor-tile', s.state, {selected: selectedDevice?.id === entry.device.id && selectedSensorKey === s.uid}]"
                              @click="selectTreeDevice(entry.device, s.uid)"
                            >
                              <b>{{ s.name }}</b>
                              <small>{{ s.reading }}</small>
                            </button>
                          </div>
                        </div>
                      </div>
                    </div>

                    <div v-if="!groupedDeviceTree.length" class="empty-state">
                      <Search :size="24" />
                      <strong>No groups or devices match</strong>
                      <span>Clear your filter or create a new group and device.</span>
                    </div>
                  </div>
                </aside>

                <!-- Right Pane: PRTG-Style 7-Tab Device & Sensor Inspector -->
                <section v-if="selectedDevice" class="prtg-detail-pane">
                  <header class="prtg-detail-header">
                    <div>
                      <div class="prtg-crumb">
                        Root / {{ selectedDevice.category || 'Network' }} / {{ selectedDevice.name }}
                        <span v-if="selectedSensorObj"> / {{ selectedSensorObj.name }}</span>
                      </div>
                      <div class="prtg-detail-title">
                        <Activity v-if="selectedSensorObj" :size="19" style="color:var(--lime)" />
                        <Server v-else :size="19" style="color:var(--lime)" />
                        <h2>{{ selectedSensorObj ? selectedSensorObj.name : selectedDevice.name }}</h2>
                        <span :class="['status-pill', {offline: selectedSensorObj ? selectedSensorObj.state === 'down' : deviceAggregateState(selectedDevice) === 'down'}]">
                          <i></i>{{ selectedSensorObj?.label || formatStatus(selectedDevice) }}
                        </span>
                      </div>
                    </div>
                    <div class="prtg-detail-actions">
                      <template v-if="selectedSensorObj">
                        <button type="button" class="outline-button compact" @click="selectedSensorKey = null">Back to Device</button>
                        <template v-if="currentUser?.permissions?.manage_devices">
                          <button type="button" class="outline-button compact" :disabled="sensorSaving" @click="editSelectedSensor">
                            <Pencil :size="13" /> Edit Sensor
                          </button>
                          <button type="button" class="outline-button compact danger-button" :disabled="sensorSaving" @click="changeSelectedSensor(true)">
                            <Trash2 :size="14" /> Remove Sensor
                          </button>
                        </template>
                      </template>
                      <template v-else-if="currentUser?.permissions?.manage_devices">
                        <button class="outline-button compact" @click="openDeviceDeepDiscovery(selectedDevice)">
                          <Search :size="13" /> Deep Discover
                        </button>
                        <button class="outline-button compact" :disabled="deviceScanLoading" @click="scanDeviceNow(selectedDevice)">
                          <RefreshCw :class="{spin: deviceScanLoading}" :size="13" /> Scan Device
                        </button>
                        <button class="outline-button compact" @click="togglePauseDevice(selectedDevice)">
                          <Play v-if="selectedDevice.paused" :size="13" />
                          <Pause v-else :size="13" />
                          {{ selectedDevice.paused ? 'Resume Device' : 'Pause Device' }}
                        </button>
                        <button class="outline-button compact" @click="editDevice(selectedDevice)">
                          <Pencil :size="13" /> Edit Device
                        </button>
                        <button class="outline-button compact danger-button" @click="deleteDevice(selectedDevice)">
                          <Trash2 :size="14" /> Delete Device
                        </button>
                      </template>
                    </div>
                  </header>

                  <!-- Last Status Message Strip -->
                  <div :class="['prtg-status-banner', {down: deviceAggregateState(selectedDevice) === 'down', paused: selectedDevice.paused}]">
                    <span>
                      <b>Last Message:</b>
                      <template v-if="selectedDevice.paused">Monitoring paused manually by operator.</template>
                      <template v-else-if="selectedSensorObj">{{ selectedSensorObj.label }} · Reading: {{ selectedSensorObj.reading }}</template>
                      <template v-else>
                        {{ formatStatus(selectedDevice) }}
                        <template v-if="selectedDevice.http_status"> · HTTP: {{ selectedDevice.http_status }}</template>
                        <template v-if="selectedDevice.ssl_status"> · SSL: {{ selectedDevice.ssl_status }}</template>
                      </template>
                    </span>
                    <span>
                      {{ deviceProbeResults[selectedDevice.id]?.scannedAt ? `Scanned ${deviceProbeResults[selectedDevice.id].scannedAt}` : 'Scheduled monitoring' }}
                    </span>
                  </div>

                  <div v-if="selectedSensorObj" class="prtg-tab-body">
                    <form v-if="sensorEditOpen && currentUser?.permissions?.manage_devices" @submit.prevent="changeSelectedSensor()">
                      <div class="prtg-settings-form">
                        <label>Display Name <input v-model="sensorEditForm.label" :placeholder="selectedSensorObj.defaultName" /></label>
                        <label>{{ selectedSensorTargetLabel }} <input v-model="sensorEditForm.target"  :placeholder="selectedSensorDefaultTarget" /></label>
                        <label v-if="selectedSensorFieldKeys.includes('port')">Target Port
                          <input v-model="sensorEditForm.port" type="number" min="1" max="65535" placeholder="Use device or sensor default" />
                        </label>
                        <label v-if="selectedSensorFieldKeys.includes('param')">
                          {{ selectedSensorObj.fields.find(field => field.key === 'param')?.label }}
                          <input v-model="sensorEditForm.param" :placeholder="selectedSensorObj.fields.find(field => field.key === 'param')?.placeholder" />
                        </label>
                        <template v-if="selectedSensorFieldKeys.includes('community')">
                          <label>SNMP Mode
                            <CustomSelect
                              v-model="sensorEditForm.snmp_version"
                              min-width="100%"
                              :options="[
                                { label: `Inherit Device (${selectedDevice.snmp_version || 'v2c'})`, value: '' },
                                { label: 'SNMPv2c', value: 'v2c' },
                                { label: 'SNMPv3 USM', value: 'v3' }
                              ]"
                            />
                          </label>
                          <label v-if="sensorEditForm.snmp_version !== 'v3'">SNMP Community
                            <input v-model="sensorEditForm.community" type="password" placeholder="Enter a replacement" autocomplete="new-password" :disabled="sensorEditForm.inheritCommunity" />
                          </label>
                          <template v-else>
                            <label>SNMPv3 Username <input v-model="sensorEditForm.snmp_username" placeholder="snmpv3-user" /></label>
                            <label>Security Level
                              <CustomSelect v-model="sensorEditForm.snmp_security_level" min-width="100%" :options="snmpSecLevelOptions" />
                            </label>
                            <label v-if="sensorEditForm.snmp_security_level !== 'noAuthNoPriv'">Auth Protocol
                              <CustomSelect v-model="sensorEditForm.snmp_auth_protocol" min-width="100%" :options="snmpAuthProtoOptions" />
                            </label>
                            <label v-if="sensorEditForm.snmp_security_level !== 'noAuthNoPriv'">Auth Password
                              <input v-model="sensorEditForm.snmp_auth_password" type="password" autocomplete="new-password" placeholder="Blank keeps existing" />
                            </label>
                            <label v-if="sensorEditForm.snmp_security_level === 'authPriv'">Priv Protocol
                              <CustomSelect v-model="sensorEditForm.snmp_priv_protocol" min-width="100%" :options="snmpPrivProtoOptions" />
                            </label>
                            <label v-if="sensorEditForm.snmp_security_level === 'authPriv'">Priv Password
                              <input v-model="sensorEditForm.snmp_priv_password" type="password" autocomplete="new-password" placeholder="Blank keeps existing" />
                            </label>
                          </template>
                          <label class="rp-toggle-box"><input v-model="sensorEditForm.inheritCommunity" type="checkbox" /><span>Use device community</span></label>
                        </template>
                        <label v-if="selectedSensorFieldKeys.includes('username')">Enterprise Username / Key ID
                          <input v-model="sensorEditForm.username" placeholder="Inherit device if blank" />
                        </label>
                        <label v-if="selectedSensorFieldKeys.includes('password')">Enterprise Secret (blank keeps existing)
                          <input v-model="sensorEditForm.password" type="password" autocomplete="new-password" placeholder="••••••••" />
                        </label>
                        <label class="rp-toggle-box"><input v-model="sensorEditForm.paused" type="checkbox" /><span>Pause this sensor</span></label>
                      </div>
                      <div class="prtg-detail-actions" style="margin-top: 16px">
                        <button class="signal-button compact" :disabled="sensorSaving">Save Sensor</button>
                        <button type="button" class="outline-button compact" :disabled="sensorSaving" @click="sensorEditOpen = false; sensorEditForm.community = ''">Cancel</button>
                      </div>
                    </form>
                    <div v-else class="prtg-meta-strip">
                      <div><small>SENSOR TYPE</small><strong>{{ selectedSensorObj.defaultName }}</strong></div>
                      <div><small>TARGET</small><strong>{{ selectedDevice.sensor_settings?.[selectedSensorObj.uid]?.target || selectedSensorDefaultTarget }}</strong></div>
                      <div><small>READING</small><strong>{{ selectedSensorObj.reading }}</strong></div>
                    </div>
                  </div>
                  <template v-else>
                  <!-- 7 Requested Tabs -->
                  <nav class="prtg-tabs" aria-label="Device inspector tabs">
                    <button
                      v-for="tab in deviceInspectorTabs"
                      :key="tab.id"
                      :class="{active: activeDeviceTab === tab.id}"
                      @click="activeDeviceTab = tab.id"
                    >
                      {{ tab.label }}
                    </button>
                  </nav>

                  <!-- Tab Body -->
                  <div class="prtg-tab-body">
                    <!-- 1. OVERVIEW TAB -->
                    <template v-if="activeDeviceTab === 'overview'">
                      <div class="prtg-meta-strip">
                        <div><small>TARGET HOST</small><strong class="mono">{{ selectedDevice.ip }}</strong></div>
                        <div><small>GROUP</small><strong>{{ selectedDevice.category || 'Network' }}</strong></div>
                        <div><small>UPTIME SLA</small><strong>{{ selectedDeviceUptimePct }}</strong></div>
                        <div><small>ATTACHED SENSORS</small><strong>{{ selectedDeviceSensors.length }}</strong></div>
                        <div><small>INTERVAL</small><strong>30s</strong></div>
                        <div><small>PARENT DEPENDENCY</small><strong>{{ selectedDevice.parent_device || 'None' }}</strong></div>
                      </div>

                      <div class="device-enterprise-strip">
                        <div class="device-enterprise-cell"><small>EXECUTION PROBE / VANTAGE</small><strong class="mono">{{ selectedDevice.observing_site || selectedDevice.probe_id || 'Central Primary' }} ({{ selectedDevice.probe_policy || 'allow_central_fallback' }})</strong></div>
                        <div class="device-enterprise-cell"><small>SNMP MODE</small><strong class="mono">{{ (selectedDevice.snmp_version || 'v2c').toUpperCase() }}{{ selectedDevice.snmp_username ? ` (${selectedDevice.snmp_username})` : '' }}</strong></div>
                        <div class="device-enterprise-cell"><small>24H TRANSFERRED VOLUME</small><strong class="mono">{{ selectedDeviceVolumeMb }} MB</strong></div>
                        <div class="device-enterprise-cell"><small>ALERT RULE BREACHES</small><strong :style="selectedDeviceActiveAlerts ? 'color:var(--danger)' : ''">{{ selectedDeviceActiveAlerts ? `${selectedDeviceActiveAlerts} Firing` : 'Nominal' }}</strong></div>
                      </div>

                      <div class="panel-title" style="margin-bottom:10px">
                        <div><small>CHANNEL GAUGES</small><h2>Primary Readings</h2></div>
                        <button @click="activeDeviceTab = 'channels'">View Channel List <ArrowRight :size="12" /></button>
                      </div>
                      <div class="prtg-channel-cards">
                        <div v-for="ch in selectedDeviceChannels" :key="ch.name" class="prtg-channel-card">
                          <small>{{ ch.name }}</small>
                          <strong>{{ ch.display }}</strong>
                          <div class="prtg-gauge-track">
                            <div :class="['prtg-gauge-fill', {warn: ch.status === 'Warning', down: ch.status === 'Down'}]" :style="{width: `${ch.pct}%`}"></div>
                          </div>
                        </div>
                      </div>

                      <div class="panel-title" style="margin-bottom:10px">
                        <div><small>MAPPED PROBES</small><h2>All Attached Sensors ({{ selectedDeviceSensors.length }})</h2></div>
                        <button v-if="currentUser?.permissions?.manage_devices" @click="editDevice(selectedDevice)">+ Add / Remove Sensors</button>
                      </div>
                      <div class="prtg-sensor-tiles" style="padding:0;border:0;background:transparent">
                        <button
                          v-for="s in selectedDeviceSensors"
                          :key="s.uid"
                          type="button"
                          :class="['prtg-sensor-tile', s.state, {selected: selectedSensorKey === s.uid}]"
                          @click="selectTreeDevice(selectedDevice, s.uid)"
                        >
                          <b>{{ s.name }}</b>
                          <small>{{ s.adapter.toUpperCase() }} · {{ s.reading }}</small>
                        </button>
                      </div>
                    </template>

                    <!-- 2. CHANNEL LIST TAB -->
                    <template v-else-if="activeDeviceTab === 'channels'">
                      <div class="panel-title">
                        <div><small>LIVE TELEMETRY &amp; BASELINES</small><h2>Channel List ({{ selectedDeviceChannels.length }})</h2></div>
                        <button class="outline-button compact" style="min-height:30px;padding:0 10px" @click="scanDeviceNow(selectedDevice)">Refresh Channels</button>
                      </div>
                      <div class="data-table">
                        <div class="table-row table-head" style="grid-template-columns:1.4fr 1.2fr 1fr .8fr .8fr .8fr">
                          <span>Channel</span><span>Sensor Source</span><span>Last Value</span><span>Minimum</span><span>Maximum</span><span>Status</span>
                        </div>
                        <div v-for="ch in selectedDeviceChannels" :key="ch.name" class="table-row" style="grid-template-columns:1.4fr 1.2fr 1fr .8fr .8fr .8fr">
                          <b>{{ ch.name }}</b>
                          <span class="mono">{{ ch.sensor }}</span>
                          <strong class="mono">{{ ch.display }}</strong>
                          <span class="mono">{{ ch.min }}</span>
                          <span class="mono">{{ ch.max }}</span>
                          <span><em :class="['status-pill', {offline: ch.status === 'Down'}]"><i></i>{{ ch.status }}</em></span>
                        </div>
                      </div>
                    </template>

                    <!-- 3. GRAPH TAB -->
                    <template v-else-if="activeDeviceTab === 'graph'">
                      <div class="panel-title">
                        <div><small>HISTORICAL &amp; LIVE GRAPHS</small><h2>Device Performance</h2></div>
                        <div class="view-switch-bar">
                          <button :class="{active: deviceGraphRange === 'live'}" @click="deviceGraphRange = 'live'">Live</button>
                          <button :class="{active: deviceGraphRange === '2d'}" @click="deviceGraphRange = '2d'">2 Days</button>
                          <button :class="{active: deviceGraphRange === '30d'}" @click="deviceGraphRange = '30d'">30 Days</button>
                          <button :class="{active: deviceGraphRange === '365d'}" @click="deviceGraphRange = '365d'">365 Days</button>
                        </div>
                      </div>
                      <div class="dashboard-grid">
                        <article class="panel span-6">
                          <div class="panel-title"><div><small>BANDWIDTH CHANNEL</small><h2>Throughput (Mbps)</h2></div><span>{{ selectedDevice.bandwidth_usage != null ? `${Number(selectedDevice.bandwidth_usage).toFixed(1)} Mbps` : '0.0 Mbps' }}</span></div>
                          <div class="chart-box compact" :class="(userSettings.graphStyle || 'Area').toLowerCase()">
                            <template v-if="userSettings.graphStyle === 'Bar'">
                              <div class="y-scale"><span>{{ Math.max(20, ...selectedDeviceGraphPoints.bw) }}</span><span>{{ Math.round(Math.max(20, ...selectedDeviceGraphPoints.bw) / 2) }}</span><span>0</span></div>
                              <div class="bar-plot">
                                <i v-for="(n,idx) in selectedDeviceGraphPoints.bw" :key="idx" :style="{height:`${Math.max(4, Math.min(100, Math.round((n / Math.max(20, ...selectedDeviceGraphPoints.bw)) * 100)))}%`}"></i>
                              </div>
                            </template>
                            <template v-else>
                              <svg viewBox="0 0 540 150" class="svg-chart">
                                <line x1="32" y1="16" x2="512" y2="16" class="chart-grid-line" />
                                <line x1="32" y1="71" x2="512" y2="71" class="chart-grid-line" />
                                <line x1="32" y1="126" x2="512" y2="126" class="chart-axis-line" />
                                <polygon v-if="userSettings.graphStyle === 'Area'" :points="`32,126 ${buildMiniPolyline(selectedDeviceGraphPoints.bw, Math.max(20, ...selectedDeviceGraphPoints.bw))} 512,126`" class="chart-area-primary" />
                                <polyline :points="buildMiniPolyline(selectedDeviceGraphPoints.bw, Math.max(20, ...selectedDeviceGraphPoints.bw))" fill="none" stroke="var(--lime)" stroke-width="2.2" stroke-linejoin="round" />
                              </svg>
                            </template>
                          </div>
                        </article>
                        <article class="panel span-6">
                          <div class="panel-title"><div><small>AVAILABILITY CHANNEL</small><h2>Reachability (%)</h2></div><span>{{ selectedDeviceUptimePct }}</span></div>
                          <div class="chart-box compact" :class="(userSettings.graphStyle || 'Area').toLowerCase()">
                            <template v-if="userSettings.graphStyle === 'Bar'">
                              <div class="y-scale"><span>100%</span><span>50%</span><span>0%</span></div>
                              <div class="bar-plot">
                                <i v-for="(n,idx) in selectedDeviceGraphPoints.up" :key="idx" class="bar-blue" :style="{height:`${Math.max(4, Math.min(100, Math.round(n)))}%`}"></i>
                              </div>
                            </template>
                            <template v-else>
                              <svg viewBox="0 0 540 150" class="svg-chart">
                                <line x1="32" y1="16" x2="512" y2="16" class="chart-grid-line" />
                                <line x1="32" y1="71" x2="512" y2="71" class="chart-grid-line" />
                                <line x1="32" y1="126" x2="512" y2="126" class="chart-axis-line" />
                                <polygon v-if="userSettings.graphStyle === 'Area'" :points="`32,126 ${buildMiniPolyline(selectedDeviceGraphPoints.up, 100)} 512,126`" class="chart-area-blue" />
                                <polyline :points="buildMiniPolyline(selectedDeviceGraphPoints.up, 100)" fill="none" stroke="var(--blue)" stroke-width="2.2" stroke-linejoin="round" />
                              </svg>
                            </template>
                          </div>
                        </article>
                        <article v-for="ch in selectedDeviceChannelSeries" :key="ch.name" class="panel span-6">
                          <div class="panel-title">
                            <div><small>MIN {{ ch.min }} · MAX {{ ch.max }}</small><h2>{{ ch.name }}</h2></div>
                            <span>{{ ch.latest }} {{ ch.unit }}</span>
                          </div>
                          <div class="chart-box compact" :class="(userSettings.graphStyle || 'Area').toLowerCase()" @mousemove="handleGraphMouseMove($event, ch.vals, ch.name.toUpperCase(), ch.unit, 'Persisted SQLite telemetry')" @mouseleave="hideGraphHover">
                            <template v-if="userSettings.graphStyle === 'Bar'">
                              <div class="y-scale"><span>{{ ch.max }}</span><span>{{ ch.min }}</span></div>
                              <div class="bar-plot">
                                <i v-for="(v, idx) in ch.vals" :key="idx" :style="{ height: `${Math.max(8, Math.round(((v - ch.min) / Math.max(0.01, ch.max - ch.min)) * 100))}%` }"></i>
                              </div>
                            </template>
                            <template v-else>
                              <svg viewBox="0 0 540 150" class="svg-chart">
                                <line x1="32" y1="16" x2="512" y2="16" class="chart-grid-line" />
                                <line x1="32" y1="71" x2="512" y2="71" class="chart-grid-line" />
                                <line x1="32" y1="126" x2="512" y2="126" class="chart-axis-line" />
                                <polygon v-if="userSettings.graphStyle === 'Area'" :points="`32,126 ${ch.polyline} 512,126`" class="chart-area-primary" />
                                <polyline :points="ch.polyline" fill="none" stroke="var(--lime)" stroke-width="2.2" stroke-linejoin="round" />
                              </svg>
                            </template>
                          </div>
                        </article>
                      </div>
                    </template>

                    <!-- 4. INFO TAB -->
                    <template v-else-if="activeDeviceTab === 'info'">
                      <div class="prtg-info-grid">
                        <div class="prtg-info-card"><small>DEVICE NAME</small><strong>{{ selectedDevice.name }}</strong></div>
                        <div class="prtg-info-card"><small>TARGET ADDRESS</small><strong class="mono">{{ selectedDevice.ip }}</strong></div>
                        <div class="prtg-info-card"><small>GROUP / CATEGORY</small><strong>{{ selectedDevice.category || 'Network' }}</strong></div>
                        <div class="prtg-info-card"><small>DEPENDENCY PARENT</small><strong class="mono">{{ selectedDevice.parent_device || 'Root Probe (Direct)' }}</strong></div>
                        <div class="prtg-info-card"><small>TARGET PORT</small><strong class="mono">{{ selectedDevice.port || 'Auto / Protocol Default' }}</strong></div>
                        <div class="prtg-info-card"><small>HTTP MONITOR URL</small><strong class="mono">{{ selectedDevice.http_path || 'Not configured' }}</strong></div>
                        <div class="prtg-info-card"><small>SNMP PROTOCOL</small><strong class="mono">{{ (selectedDevice.snmp_version || 'v2c').toUpperCase() }} {{ selectedDevice.snmp_username ? `(${selectedDevice.snmp_username})` : '' }}</strong></div>
                        <div class="prtg-info-card"><small>EXECUTION PROBE &amp; POLICY</small><strong class="mono">{{ selectedDevice.observing_site || selectedDevice.probe_id || 'Central Primary Server' }} · {{ selectedDevice.probe_policy || 'allow_central_fallback' }}</strong></div>
                        <div class="prtg-info-card"><small>ENTERPRISE AUTH / REGION</small><strong class="mono">{{ selectedDevice.credential_username || 'None' }} {{ selectedDevice.cloud_region ? `· ${selectedDevice.cloud_region}` : '' }}</strong></div>
                        <div class="prtg-info-card"><small>MONITORING STATE</small><strong>{{ selectedDevice.paused ? 'Paused' : 'Active (30s poll)' }}</strong></div>
                        <div class="prtg-info-card"><small>HISTORICAL CHECKS</small><strong>{{ selectedDeviceLogs.length }} logged events shown</strong></div>
                      </div>
                    </template>

                    <!-- 5. LOG TAB -->
                    <template v-else-if="activeDeviceTab === 'log'">
                      <div class="panel-title">
                        <div><small>DEVICE EVENT LOG</small><h2>History for {{ selectedDevice.name }}</h2></div>
                        <a class="outline-button compact" style="min-height:30px;padding:0 10px" :href="`/export_log?devices=${encodeURIComponent(selectedDevice.name)}&format=csv`"><Download :size="13" /> Export CSV</a>
                      </div>
                      <section class="terminal-log">
                        <div class="log-head"><b>DEVICE LOG STREAM</b><small>{{ selectedDeviceLogs.length }} ENTRIES</small></div>
                        <div v-for="entry in selectedDeviceLogs" :key="entry.timestamp + entry.device" class="log-line">
                          <span class="mono">{{ entry.timestamp }}</span>
                          <b :class="{down: entry.down}">{{ entry.down ? 'DOWN' : 'OK' }}</b>
                          <strong>{{ entry.device }}</strong>
                          <em>{{ entry.ping }}</em>
                          <em>{{ entry.http }}</em>
                          <small>{{ entry.bandwidth }}</small>
                        </div>
                        <div v-if="!selectedDeviceLogs.length" class="empty-state" style="min-height:140px">
                          <History :size="20" />
                          <strong>No log events recorded yet for {{ selectedDevice.name }}</strong>
                          <span>Click "Scan Now" or wait for the next 30-second monitoring cycle.</span>
                        </div>
                      </section>
                    </template>

                    <!-- 6. ABOUT DEVICE TAB -->
                    <template v-else-if="activeDeviceTab === 'about'">
                      <div class="panel-title">
                        <div><small>SENSOR ADAPTER &amp; CAPABILITY INVENTORY</small><h2>About {{ selectedDevice.name }}</h2></div>
                        <span>{{ selectedDeviceSensors.length }} PROBES CONFIGURED</span>
                      </div>
                      <div class="data-table">
                        <div class="table-row table-head" style="grid-template-columns:1.6fr 1fr .9fr .9fr 1fr">
                          <span>Sensor Name</span><span>Catalog Group</span><span>Adapter</span><span>Classification</span><span>Current Reading</span>
                        </div>
                        <div v-for="s in selectedDeviceSensors" :key="s.uid" class="table-row" style="grid-template-columns:1.6fr 1fr .9fr .9fr 1fr">
                          <b>{{ s.name }}</b>
                          <span>{{ s.group }}</span>
                          <span class="mono">{{ s.adapter }}</span>
                          <span class="mono">{{ s.support_tier }}</span>
                          <span class="mono">{{ s.reading }}</span>
                        </div>
                      </div>
                    </template>

                    <!-- 7. SETTINGS TAB -->
                    <template v-else-if="activeDeviceTab === 'settings'">
                      <div class="panel-title">
                        <div><small>DEVICE CONFIGURATION</small><h2>Settings for {{ selectedDevice.name }}</h2></div>
                        <button v-if="currentUser?.permissions?.manage_devices" class="outline-button compact" @click="editDevice(selectedDevice)">
                          <Sliders :size="14" /> Configure Attached Sensors ({{ selectedDeviceSensors.length }})
                        </button>
                      </div>
                      <div class="prtg-settings-form">
                        <label>Device Name
                          <input v-model="inlineSettingsForm.name" placeholder="e.g. Core Router" />
                        </label>
                        <label>IP Address or Hostname
                          <input v-model="inlineSettingsForm.ip" placeholder="e.g. 192.168.1.1" />
                        </label>
                        <label>Assigned Group
                          <CustomSelect
                            v-model="inlineSettingsForm.category"
                            min-width="100%"
                            :options="availableCategories.map(c => ({ label: c, value: c }))"
                          />
                        </label>
                        <label>Parent Dependency IP
                          <input v-model="inlineSettingsForm.parent_device" placeholder="Upstream gateway IP" />
                        </label>
                        <label>Target Port
                          <input v-model.number="inlineSettingsForm.port" type="number" placeholder="Default (auto)" />
                        </label>
                        <label>HTTP/HTTPS Monitor URL
                          <input v-model="inlineSettingsForm.http_path" placeholder="https://host/health" />
                        </label>
                        <div class="prtg-settings-group-head">SNMP Credentials (v2c / SNMPv3 USM)</div>
                        <label>SNMP Version
                          <CustomSelect v-model="inlineSettingsForm.snmp_version" min-width="100%" :options="snmpVersionOptions" />
                        </label>
                        <label v-if="inlineSettingsForm.snmp_version !== 'v3'">SNMP Community
                          <input v-model="inlineSettingsForm.snmp_community" placeholder="Leave blank to keep existing" />
                        </label>
                        <template v-else>
                          <label>SNMPv3 Username <input v-model="inlineSettingsForm.snmp_username" placeholder="snmpv3-monitor" /></label>
                          <label>SNMPv3 Security Level
                            <CustomSelect v-model="inlineSettingsForm.snmp_security_level" min-width="100%" :options="snmpSecLevelOptions" />
                          </label>
                          <label v-if="inlineSettingsForm.snmp_security_level !== 'noAuthNoPriv'">SNMPv3 Auth Protocol
                            <CustomSelect v-model="inlineSettingsForm.snmp_auth_protocol" min-width="100%" :options="snmpAuthProtoOptions" />
                          </label>
                          <label v-if="inlineSettingsForm.snmp_security_level !== 'noAuthNoPriv'">SNMPv3 Auth Passphrase (blank keeps existing)
                            <input v-model="inlineSettingsForm.snmp_auth_password" type="password" autocomplete="new-password" placeholder="••••••••" />
                          </label>
                          <label v-if="inlineSettingsForm.snmp_security_level === 'authPriv'">SNMPv3 Priv Protocol
                            <CustomSelect v-model="inlineSettingsForm.snmp_priv_protocol" min-width="100%" :options="snmpPrivProtoOptions" />
                          </label>
                          <label v-if="inlineSettingsForm.snmp_security_level === 'authPriv'">SNMPv3 Priv Passphrase (blank keeps existing)
                            <input v-model="inlineSettingsForm.snmp_priv_password" type="password" autocomplete="new-password" placeholder="••••••••" />
                          </label>
                        </template>
                        <div class="prtg-settings-group-head">Enterprise Credentials &amp; Remote Probe Routing</div>
                        <label>WMI / VMware / AWS Access Key ID
                          <input v-model="inlineSettingsForm.credential_username" placeholder="Optional WinRM user / AKIA..." />
                        </label>
                        <label>WMI / VMware / AWS Secret (blank keeps existing)
                          <input v-model="inlineSettingsForm.credential_password" type="password" autocomplete="new-password" placeholder="••••••••" />
                        </label>
                        <label>Cloud Region / Datacenter
                          <input v-model="inlineSettingsForm.cloud_region" placeholder="us-east-1" />
                        </label>
                        <label>Execution Remote Probe
                          <CustomSelect v-model="inlineSettingsForm.probe_id" min-width="100%" :options="remoteProbeSelectOptions" />
                        </label>
                        <label>Vantage Failover Policy
                          <CustomSelect v-model="inlineSettingsForm.probe_policy" min-width="100%" :options="probePolicyOptions" />
                        </label>
                        <label>TLS Verification
                          <div class="prtg-toggle-box">
                            <input type="checkbox" v-model="inlineSettingsForm.insecure_tls" />
                            <span>Allow self-signed vCenter / Proxmox TLS</span>
                          </div>
                        </label>
                        <label>Monitoring State
                          <div class="prtg-toggle-box">
                            <input type="checkbox" v-model="inlineSettingsForm.paused" />
                            <span>Pause probes for this device</span>
                          </div>
                        </label>
                      </div>
                      <div style="display:flex;gap:10px;margin-top:20px">
                        <button v-if="currentUser?.permissions?.manage_devices" class="signal-button compact" @click="saveInlineDeviceSettings">Save Device Settings</button>
                        <button v-if="currentUser?.permissions?.manage_devices" class="outline-button compact" @click="scanDeviceNow(selectedDevice)">Run Verification Scan</button>
                      </div>
                    </template>
                  </div>
                  </template>
                </section>

                <section v-else class="prtg-detail-pane">
                  <div class="empty-state" style="min-height:360px">
                    <Server :size="28" />
                    <strong>No device selected</strong>
                    <span>Add a device or select an entry from the monitoring tree on the left.</span>
                  </div>
                </section>
              </div>
            </template>

            <template v-else-if="route === 'sensors'">
              <div class="page-title">
                <div><h1>Sensors</h1><p>Monitor device readings, add sensor types, and run diagnostics.</p></div>
              </div>

              <div class="view-switch-bar sensor-page-switch" role="group" aria-label="Sensor views">
                <button type="button" :class="{active: sensorPage === 'monitored'}" :aria-pressed="sensorPage === 'monitored'" @click="showSensorPage('monitored')">Monitored</button>
                <button type="button" :class="{active: sensorPage === 'catalog'}" :aria-pressed="sensorPage === 'catalog'" @click="showSensorPage('catalog')">Sensor catalog</button>
                <button v-if="currentUser?.permissions?.manage_devices" type="button" :class="{active: sensorPage === 'diagnostics'}" :aria-pressed="sensorPage === 'diagnostics'" @click="showSensorPage('diagnostics')">Diagnostics</button>
              </div>

              <template v-if="sensorPage === 'monitored'">
                <div class="metric-grid sensor-status-filters" role="group" aria-label="Filter by sensor status">
                  <article v-for="filter in monitoredSensorFilters" :key="filter.value" :class="{selected: monitoredSensorStatus === filter.value}">
                    <div aria-hidden="true">
                      <small>{{ filter.label }}</small>
                      <strong>{{ monitoredSensorCounts[filter.value].toLocaleString() }}</strong>
                    </div>
                    <span :class="{warn: filter.value === 'down'}" aria-hidden="true"><component :is="filter.icon" :size="17" /></span>
                    <button
                      type="button"
                      :aria-label="`${filter.label} ${monitoredSensorCounts[filter.value].toLocaleString()}`"
                      :aria-pressed="monitoredSensorStatus === filter.value"
                      @click="monitoredSensorStatus = filter.value"
                    ></button>
                  </article>
                </div>

                <div class="panel sensor-directory-tools">
                  <label class="sensor-directory-field">
                    <span>Find a sensor</span>
                    <span class="sensor-search-control"><Search :size="15" aria-hidden="true" /><input v-model="monitoredSensorSearch" type="search" placeholder="Sensor name, device name, or IP address" /></span>
                  </label>
                  <span class="sensor-result-count">{{ filteredMonitoredSensors.length }} of {{ monitoredSensorCounts.all }} sensors</span>
                </div>

                <section v-if="filteredMonitoredSensors.length" class="sensor-card-grid" aria-label="Monitored sensors">
                  <article v-for="{ device, sensor } in filteredMonitoredSensors" :key="device.id + ':' + sensor.uid" class="panel sensor-card">
                    <div class="panel-title sensor-card-header">
                      <div>
                        <h2>{{ sensor.name }}</h2>
                        <p><Server :size="13" aria-hidden="true" /> {{ device.name }}</p>
                      </div>
                      <div class="sensor-card-status"><span :class="['sensor-badge', sensorStatusBadge[sensor.state]]">{{ sensor.label }}</span></div>
                    </div>
                    <dl class="sensor-card-reading">
                      <dt>Latest reading</dt>
                      <dd>{{ sensor.reading }}</dd>
                    </dl>
                    <div class="sensor-card-actions">
                      <button type="button" class="outline-button compact" :aria-label="`${sensor.name} on ${device.name}`" @click="showSensorDetails(device, sensor)">
                        View details <ArrowRight :size="14" />
                      </button>
                    </div>
                  </article>
                </section>
                <div v-else class="panel empty-state" role="status">
                  <template v-if="deviceReadError && !lastDeviceRead">
                    <strong>Sensor readings unavailable</strong>
                    <button type="button" class="outline-button compact" @click="loadDevices">Retry</button>
                  </template>
                  <strong v-else-if="!lastDeviceRead">Loading sensors…</strong>
                  <template v-else-if="monitoredSensorCounts.all">
                    <strong>No sensors match your filters</strong>
                    <button type="button" class="outline-button compact" @click="monitoredSensorSearch = ''; monitoredSensorStatus = 'all'">Clear filters</button>
                  </template>
                  <template v-else>
                    <strong>No monitored sensors yet</strong>
                    <button type="button" class="outline-button compact" @click="showSensorPage('catalog')">Browse sensor catalog</button>
                  </template>
                </div>
              </template>

              <template v-else-if="sensorPage === 'catalog'">
                <div class="panel sensor-directory-tools">
                  <label class="sensor-directory-field">
                    <span>Find a sensor type</span>
                    <span class="sensor-search-control"><Search :size="15" aria-hidden="true" /><input v-model="sensorSearch" type="search" placeholder="Search for Ping, DNS, SNMP, HTTP…" /></span>
                  </label>
                  <div class="sensor-directory-field">
                    <span>Category</span>
                    <CustomSelect v-model="sensorCategoryFilter" label="Category" min-width="0" :options="[{ label: 'All categories', value: 'all' }, ...deviceSensorCategoryOptions]" />
                  </div>
                  <div class="sensor-directory-field">
                    <span>Support level</span>
                    <CustomSelect v-model="sensorLifecycleFilter" label="Support level" min-width="0" :options="sensorLifecycleOptions" />
                  </div>
                </div>
                <div v-if="sensorCatalogError || !sensorCatalog.length" class="panel sensor-catalog-notice" role="status">
                  <span>{{ sensorCatalogError ? 'Essential sensors are available. The extended catalog could not be loaded.' : 'Loading the extended sensor catalog…' }}</span>
                  <button v-if="sensorCatalogError" type="button" class="outline-button compact" @click="loadSensorCatalog">Retry</button>
                </div>
                <section v-if="filteredCatalogSensors.length" class="sensor-card-grid" aria-label="Sensor types">
                  <article v-for="item in filteredCatalogSensors.slice(0, catalogLimit)" :key="item.uid" class="panel sensor-card">
                    <div class="panel-title sensor-card-header">
                      <div>
                        <h2>{{ item.name.replace(' (Continuous)', '') }}</h2>
                        <p>{{ item.categories.map(category => category.replace('Core · ', '')).join(' · ') }}</p>
                      </div>
                    </div>
                    <div class="sensor-card-status">
                      <span :class="['sensor-badge', { 'prtg-badge-up': item.kind === 'core' || item.spec?.lifecycle === 'live_verified' }]">
                        {{ sensorLifecycleLabels[item.spec?.lifecycle || 'essential'] || item.spec?.lifecycle }}
                      </span>
                      <span v-if="item.spec?.capability_contract" class="mono" style="font-size:10px;color:var(--muted);margin-left:6px">
                        {{ item.spec.capability_contract.vantage_point }} · {{ item.spec.capability_contract.evidence_type }}
                      </span>
                    </div>
                    <p v-if="item.spec?.capability_contract?.missing_prerequisite" class="sensor-result-count" style="color:var(--warn);font-size:11px;margin-top:4px">
                      Prerequisite: {{ item.spec.capability_contract.missing_prerequisite }}
                    </p>
                    <p v-if="sensorDeviceCount(item)" class="sensor-result-count sensor-catalog-usage">Used on {{ sensorDeviceCount(item) }} {{ sensorDeviceCount(item) === 1 ? 'device' : 'devices' }}</p>
                    <div v-if="currentUser?.permissions?.manage_devices" class="sensor-card-actions">
                      <button type="button" class="signal-button compact" :aria-label="`Add ${item.name} to device`" @click="chooseSensorDevice(item)"><Plus :size="14" /> Add to device</button>
                      <button v-if="item.spec" type="button" class="outline-button compact" :aria-label="`Test ${item.name}`" @click="openSensorProbeModal(item.spec)">Test</button>
                    </div>
                  </article>
                </section>
                <div v-else class="panel empty-state" role="status">
                  <strong>No sensor types match your filters</strong>
                  <button type="button" class="outline-button compact" @click="sensorSearch = ''; sensorCategoryFilter = 'all'; sensorLifecycleFilter = 'all'">Clear filters</button>
                </div>
                <div class="sensor-catalog-footer">
                  <span class="sensor-result-count">{{ Math.min(catalogLimit, filteredCatalogSensors.length) }} of {{ filteredCatalogSensors.length }} matching sensor types · {{ unifiedDeviceSensors.length }} total</span>
                  <button v-if="catalogLimit < filteredCatalogSensors.length" type="button" class="outline-button compact" @click="catalogLimit += 30">Show more</button>
                </div>
              </template>

              <template v-else-if="currentUser?.permissions?.manage_devices">
                <section class="sensor-diagnostics" aria-label="Diagnostic presets">
                  <div class="panel sensor-directory-tools sensor-diagnostics-header">
                    <div><h2>Diagnostic presets</h2><p>Run preconfigured checks against the targets shown on the cards.</p></div>
                    <button type="button" class="outline-button compact" :disabled="runningAllPresets || !!runningPresetId || !sensorPresets.length" @click="runAllSensorPresets">
                      <RefreshCw :class="{spin: runningAllPresets}" :size="14" /> {{ runningAllPresets ? 'Running presets…' : 'Run all presets' }}
                    </button>
                  </div>
                  <p v-if="presetRunError" class="form-error" role="alert">{{ presetRunError }}</p>
                  <div v-if="presetLoadError" class="panel empty-state" role="status">
                    <strong>Diagnostic presets unavailable</strong>
                    <button type="button" class="outline-button compact" @click="loadSensorPresets">Retry</button>
                  </div>
                  <div v-else-if="!sensorPresets.length" class="panel empty-state" role="status">{{ presetLoading ? 'Loading diagnostic presets…' : 'No diagnostic presets available' }}</div>
                  <div v-else class="sensor-card-grid">
                    <article v-for="preset in sensorPresets" :key="preset.id" class="panel sensor-card">
                      <div class="panel-title sensor-card-header">
                        <div><h2>{{ preset.label }}</h2><p>{{ preset.description }}</p></div>
                        <div v-if="presetResults[preset.id]" class="sensor-card-status">
                          <span :class="['sensor-badge', sensorStatusBadge[presetResults[preset.id].status]]">{{ presetResults[preset.id].status }}</span>
                        </div>
                      </div>
                      <dl class="sensor-card-reading"><dt>Target</dt><dd>{{ preset.target }}{{ preset.port ? ':' + preset.port : '' }}</dd></dl>
                      <div v-if="presetResults[preset.id]" class="preset-result" role="status">
                        <div class="preset-summary">{{ presetResults[preset.id].summary }}</div>
                        <div class="sensor-result-count">{{ presetResults[preset.id].latency_ms }} ms</div>
                        <div v-if="presetResults[preset.id].channels?.length" class="preset-channels">
                          <span v-for="ch in presetResults[preset.id].channels" :key="ch.name">{{ ch.name }} {{ ch.value }} {{ ch.unit }}</span>
                        </div>
                      </div>
                      <p v-if="presetErrors[preset.id]" class="form-error" role="alert">{{ presetErrors[preset.id] }}</p>
                      <div class="sensor-card-actions">
                        <button type="button" class="outline-button compact" :disabled="!!runningPresetId || runningAllPresets" @click="runSensorPreset(preset)">
                          {{ runningPresetId === preset.id ? 'Testing…' : 'Run test' }}
                        </button>
                      </div>
                    </article>
                  </div>
                </section>
              </template>
            </template>

            <template v-else-if="route === 'discovery'">
              <div class="page-title">
                <div><h1>Auto Discovery &amp; Network Scanner</h1><p>Inspect interfaces, VMs/containers, disks, and open services, or sweep an entire subnet CIDR.</p></div>
                <div class="panel-actions">
                  <button class="outline-button compact" :disabled="scanningNetwork" @click="runNetworkScan">
                    <RefreshCw :class="{spin: scanningNetwork}" :size="15" /> {{ scanningNetwork ? 'Scanning Subnet...' : 'Scan Subnet CIDR' }}
                  </button>
                </div>
              </div>

              <div style="margin-bottom:20px">
                <DeepDiscoveryPanel
                  :device-groups="deviceGroups"
                  :remote-probes="remoteProbes"
                  :initial-target="discoveryInitial.target"
                  :initial-name="discoveryInitial.name"
                  :initial-category="discoveryInitial.category"
                  :initial-snmp-version="discoveryInitial.snmpVersion"
                  :initial-snmp-username="discoveryInitial.snmpUsername"
                  :can-manage="Boolean(currentUser?.permissions?.manage_devices)"
                  @flash="flash"
                  @provisioned="async () => { await loadDevices(); await loadDeviceGroups() }"
                />
              </div>

              <section class="table-tools">
                <label><Search :size="15" /><input v-model="scanSubnet" placeholder="Target Subnet CIDR (e.g. 192.0.2.8/30 — leave blank to auto-detect)" /></label>
                <div style="display:flex;gap:8px">
                  <button class="active" :disabled="scanningNetwork" @click="runNetworkScan">{{ scanningNetwork ? 'Scanning...' : 'Run Scan' }}</button>
                  <button v-if="scanningNetwork" class="outline-button" @click="cancelNetworkScan">Cancel Scan</button>
                </div>
              </section>
              <div v-if="scanScopeInfo || scanError" style="margin:6px 0 10px;padding:8px 12px;border:1px solid var(--line);font-size:12px">
                <span v-if="scanError" style="color:var(--red)">{{ scanError }}</span>
                <span v-else-if="scanScopeInfo" class="mono">
                  Normalized Scope: <strong>{{ scanScopeInfo.normalized_cidr }}</strong> · Hosts in scope: {{ scanScopeInfo.total_hosts }} · {{ scanScopeInfo.autodetected ? 'Auto-detected' : 'Explicit CIDR' }}
                </span>
              </div>

              <section class="data-table">
                <div class="table-row discovery-row table-head"><span>Discovered Host</span><span>IP Address</span><span>MAC Address</span><span>Detected Probes / Ports</span><span>Latency</span><span style="text-align:right">Action</span></div>
                <div v-for="dev in discoveredDevices" :key="dev.ip" class="table-row discovery-row">
                  <span class="device-cell"><i></i><b>{{ dev.hostname }}</b></span>
                  <span class="mono">{{ dev.ip }}</span>
                  <span class="mono" style="font-size:10px">{{ dev.mac }}</span>
                  <span class="sensor-list"><b v-for="p in dev.ports" :key="p">{{ p }}</b></span>
                  <span class="mono" style="color:var(--lime)">{{ dev.latency }}</span>
                  <span style="text-align:right">
                    <button v-if="!dev.added" class="signal-button compact" style="min-height:28px;padding:0 12px;font-size:10px" @click="importDiscoveredDevice(dev)">+ Import</button>
                    <span v-else class="status-pill"><Check :size="12" /> Added</span>
                  </span>
                </div>
                <div v-if="scanningNetwork" class="empty-state">
                  <RefreshCw :size="24" class="spin" />
                  <strong>Scanning subnet {{ scanSubnet || 'local network' }}...</strong>
                  <span>Probing 254 addresses and checking open service ports.</span>
                </div>
                <div v-else-if="!discoveredDevices.length" class="empty-state">
                  <Search :size="24" />
                  <strong>{{ hasScannedNetwork ? 'No active hosts found' : 'Ready to scan your network' }}</strong>
                  <span>{{ hasScannedNetwork ? 'Verify the CIDR subnet (e.g. 192.168.1.0/24) and try again.' : 'Click "Scan Subnet" above to discover devices and open ports.' }}</span>
                </div>
              </section>

              <!-- Live UDP Flow & Syslog Toplist Panel -->
              <section class="panel" style="margin-top:20px">
                <div class="panel-title">
                  <div>
                    <small>UDP TELEMETRY ANALYZER · NETFLOW / SFLOW / SYSLOG / TRAP</small>
                    <h2>Flow Toplists &amp; Packet Listeners</h2>
                  </div>
                  <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
                    <span class="mono" style="font-size:11px;color:var(--muted)">
                      Ports: Syslog :{{ flowToplists.listener_ports?.syslog || 5514 }} · NetFlow :{{ flowToplists.listener_ports?.netflow || 2055 }} · sFlow :{{ flowToplists.listener_ports?.sflow || 6343 }} · Trap :{{ flowToplists.listener_ports?.trap || 5162 }}
                    </span>
                    <button class="outline-button compact" style="min-height:28px;padding:0 10px;font-size:11px" @click="loadFlowToplists">Refresh Toplists</button>
                  </div>
                </div>
                <div class="dashboard-grid" style="margin-top:12px">
                  <article class="span-4" style="border:1px solid var(--line);padding:12px">
                    <small class="mono" style="color:var(--muted)">TOP TALKERS ({{ flowToplists.total_packets }} PKTS)</small>
                    <div v-if="!flowToplists.top_talkers?.length" style="font-size:12px;color:var(--muted);padding:12px 0">No traffic records received yet.</div>
                    <div v-for="t in flowToplists.top_talkers" :key="t.key" style="display:flex;justify-content:space-between;font-size:12px;padding:5px 0;border-bottom:1px solid var(--line)">
                      <span class="mono">{{ t.key }}</span>
                      <b>{{ t.bytes }} B ({{ t.packets }} pkts)</b>
                    </div>
                  </article>
                  <article class="span-4" style="border:1px solid var(--line);padding:12px">
                    <small class="mono" style="color:var(--muted)">TOP PROTOCOLS &amp; PORTS</small>
                    <div v-if="!flowToplists.top_protocols?.length" style="font-size:12px;color:var(--muted);padding:12px 0">No protocol flows recorded yet.</div>
                    <div v-for="p in flowToplists.top_protocols" :key="p.key" style="display:flex;justify-content:space-between;font-size:12px;padding:5px 0;border-bottom:1px solid var(--line)">
                      <span class="mono">{{ p.key }}</span>
                      <b>{{ p.packets }} pkts</b>
                    </div>
                  </article>
                  <article class="span-4" style="border:1px solid var(--line);padding:12px">
                    <small class="mono" style="color:var(--muted)">RECENT FLOW / SYSLOG EVENTS</small>
                    <div v-if="!flowToplists.recent_records?.length" style="font-size:12px;color:var(--muted);padding:12px 0">Awaiting datagrams...</div>
                    <div v-for="(rec, idx) in (flowToplists.recent_records || []).slice(0, 5)" :key="idx" style="font-size:11px;padding:5px 0;border-bottom:1px solid var(--line)">
                      <b>{{ rec.protocol }}</b> · <span class="mono">{{ rec.summary }}</span>
                    </div>
                  </article>
                </div>
              </section>
            </template>

            <template v-else-if="route === 'system_health'">
              <div class="page-title">
                <div><h1>Host System & Telemetry</h1><p>Real-time CPU thermal state, memory utilization, and disk filesystem partitions.</p></div>
                <button class="outline-button compact" @click="refreshData"><RefreshCw :size="14" /> Refresh Host</button>
              </div>
              <!-- OS Identity Row -->
              <section class="dashboard-grid" style="margin-top:0;margin-bottom:16px">
                <article class="panel span-12" style="padding: 20px 24px">
                  <div class="host-identity-grid">
                    <div><small style="color:var(--lime);font:8px 'DM Mono',monospace;display:block;margin-bottom:6px">HOSTNAME</small><strong style="font-size:16px">{{ systemTelemetry.hostname }}</strong></div>
                    <div><small style="color:var(--lime);font:8px 'DM Mono',monospace;display:block;margin-bottom:6px">OPERATING SYSTEM</small><strong style="font-size:14px">{{ systemTelemetry.os_name }}</strong><div style="font-size:11px;color:var(--muted);margin-top:3px">{{ systemTelemetry.os_type }} · {{ systemTelemetry.os_version }}</div></div>
                    <div><small style="color:var(--lime);font:8px 'DM Mono',monospace;display:block;margin-bottom:6px">PROCESSOR</small><strong style="font-size:12px;word-break:break-word">{{ systemTelemetry.cpu_brand }}</strong></div>
                    <div><small style="color:var(--lime);font:8px 'DM Mono',monospace;display:block;margin-bottom:6px">SYSTEM UPTIME</small><strong style="font-size:12px">{{ systemTelemetry.uptime || '—' }}</strong></div>
                  </div>
                </article>
              </section>

              <section class="metric-grid">
                <article><div><small>CPU LOAD</small><strong>{{ systemTelemetry.cpu_percent }}<sup>%</sup></strong></div><span><Cpu :size="19" /></span><p><b>{{ systemTelemetry.cpu_cores }} Cores</b> · Active Load</p></article>
                <article><div><small>THERMAL STATE</small><strong>{{ systemTelemetry.thermal_celsius > 0 ? systemTelemetry.thermal_celsius : '—' }}<sup v-if="systemTelemetry.thermal_celsius > 0">°C</sup></strong></div><span><Thermometer :size="19" /></span><p>Status: <b>{{ systemTelemetry.thermal_status }}</b></p></article>
                <article><div><small>MEMORY (RAM)</small><strong>{{ systemTelemetry.ram_used_gb.toFixed(1) }} <sup>GB used</sup></strong></div><span><Activity :size="19" /></span><p>Of <b>{{ systemTelemetry.ram_total_gb.toFixed(1) }} GB</b> ({{ systemTelemetry.ram_percent }}% used)</p></article>
                <article v-if="systemTelemetry.disks && systemTelemetry.disks[0]"><div><small>PRIMARY DISK</small><strong>{{ systemTelemetry.disks[0].used }}<sup> used</sup></strong></div><span><HardDrive :size="19" /></span><p>of <b>{{ systemTelemetry.disks[0].total }}</b> on <b>{{ systemTelemetry.disks[0].mount }}</b></p></article>
                <article v-else><div><small>PRIMARY DISK</small><strong>—</strong></div><span><HardDrive :size="19" /></span><p>Checking volumes...</p></article>
              </section>

              <section class="dashboard-grid" style="margin-top:16px">
                <article class="panel span-6">
                  <div class="panel-title"><div><small>STORAGE PARTITIONS</small><h2>Filesystems &amp; Disk Volumes</h2></div><span>LOCAL AGENT</span></div>
                  <div class="category-list" style="margin-top:12px">
                    <div v-if="!systemTelemetry.disks || !systemTelemetry.disks.length" style="padding:20px;color:var(--muted);text-align:center">Loading disk data...</div>
                    <div v-for="disk in systemTelemetry.disks" :key="disk.mount" style="padding: 8px 0">
                      <div class="cat-label"><strong>{{ disk.mount }}</strong><b>{{ disk.used }} / {{ disk.total }} ({{ disk.percent }}%)</b></div>
                      <div class="cat-bar"><i :style="{width: `${disk.percent}%`, background: disk.percent > 90 ? 'var(--danger)' : disk.percent > 70 ? '#f5a623' : 'var(--lime)'}"></i></div>
                    </div>
                  </div>
                </article>

                <article class="panel span-6">
                  <div class="panel-title"><div><small>INTERFACES</small><h2>Network Adapters</h2></div><span>HW STATE</span></div>
                  <div class="device-list" style="margin-top:8px">
                    <div v-if="!systemTelemetry.network_interfaces || !systemTelemetry.network_interfaces.length" style="padding:20px;color:var(--muted);text-align:center">Loading interface data...</div>
                    <div v-for="iface in systemTelemetry.network_interfaces" :key="iface.name">
                      <div class="device-icon"><Network :size="16" /></div>
                      <div><strong>{{ iface.name }} · {{ iface.ip }}</strong><small>MAC: {{ iface.mac || '—' }}</small></div>
                      <span class="status-pill"><Check :size="12" /> Active</span>
                    </div>
                  </div>
                </article>
              </section>
            </template>

            <template v-else-if="route === 'map'">
              <div class="page-title">
                <div>
                  <h1>Network Map</h1>
                  <p>{{ mappedTopologyNodes.logicalViewLabel || 'Logical Inventory Views derived from inventory tags — not physical cabling.' }}</p>
                </div>
                <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
                  <div class="topo-search-box">
                    <Search :size="14" />
                    <input v-model="topoSearch" placeholder="Highlight host or IP..." />
                  </div>
                  <div class="view-switch-bar">
                    <button :class="{active: mapView === 'star'}" @click="mapView = 'star'">Star Hub</button>
                    <button :class="{active: mapView === 'ring'}" @click="mapView = 'ring'">Ring</button>
                    <button :class="{active: mapView === 'tree'}" @click="mapView = 'tree'">Hierarchy</button>
                    <button :class="{active: mapView === 'grid'}" @click="mapView = 'grid'">Grid Mesh</button>
                  </div>
                </div>
              </div>
              <section class="topo-workspace">
                <article class="panel topology-canvas-panel" style="height: 640px; position: relative; overflow: hidden; padding: 0;">
                  <div class="topo-grid-overlay"></div>

                  <!-- Scaled Interactive Canvas -->
                  <div class="topo-stage" :style="{ transform: `scale(${topoZoom})` }">
                    <svg viewBox="0 0 1200 640" class="topo-svg-layer">
                      <!-- Radar Rings for Star / Ring Views -->
                      <g v-if="mapView === 'star' || mapView === 'ring'">
                        <circle cx="600" cy="320" r="145" class="topo-radar-ring" />
                        <circle cx="600" cy="320" r="265" class="topo-radar-ring" />
                      </g>

                      <!-- Curved Status-Aware Links -->
                      <g v-for="link in mappedTopologyNodes.links" :key="link.id">
                        <path
                          :d="link.d"
                          fill="none"
                          :class="[
                            'topo-edge-base',
                            { 'edge-selected': selectedTopoNode && (link.fromIp === selectedTopoNode.ip || link.toIp === selectedTopoNode.ip) }
                          ]"
                        />
                        <path
                          :d="link.d"
                          fill="none"
                          :stroke-dasharray="link.edgeKind === 'logical_layout' ? '5 5' : null"
                          :class="[
                            link.down ? 'topo-edge-down' : 'topo-edge-pulse',
                            { 'edge-selected': selectedTopoNode && (link.fromIp === selectedTopoNode.ip || link.toIp === selectedTopoNode.ip) }
                          ]"
                        />
                      </g>
                    </svg>

                    <!-- Center Hub Node -->
                    <div
                      v-if="mappedTopologyNodes.center"
                      class="topo-center-node"
                      :style="{ left: (mappedTopologyNodes.center.x / 12) + '%', top: (mappedTopologyNodes.center.y / 6.4) + '%' }"
                    >
                      <div class="topo-hub-card">
                        <div class="hub-icon-wrap"><Network :size="20" /></div>
                        <div>
                          <strong>{{ mappedTopologyNodes.center.label }}</strong>
                          <small>{{ mappedTopologyNodes.center.sub }}</small>
                        </div>
                      </div>
                    </div>

                    <!-- Rich Device Nodes -->
                    <div
                      v-for="node in mappedTopologyNodes.nodes"
                      :key="node.ip"
                      class="topo-node-wrap"
                      :style="{ left: (node.x / 12) + '%', top: (node.y / 6.4) + '%' }"
                      @mouseenter="showNodeTooltip($event, node)"
                      @mouseleave="hideTooltip"
                      @click="hideTooltip(); selectedTopoNode = selectedTopoNode?.ip === node.ip ? null : node"
                    >
                      <div
                        :class="[
                          'topo-rich-card',
                          {
                            down: deviceAggregateState(node) === 'down' || node.ping_status === false,
                            selected: selectedTopoNode?.ip === node.ip,
                            dimmed: !node.highlighted
                          }
                        ]"
                      >
                        <div class="topo-rich-head">
                          <span class="topo-rich-icon"><component :is="node.icon || Server" :size="14" /></span>
                          <div class="topo-rich-title">
                            <strong>{{ node.name }}</strong>
                            <small>{{ node.ip }}</small>
                          </div>
                          <span :class="['topo-dot', { down: deviceAggregateState(node) === 'down', unreachable: node.ping_status === 'Unreachable' }]"></span>
                        </div>
                        <div class="topo-rich-meta">
                          <span>{{ node.unresolvedParent ? `Missing parent: ${node.parent_device}` : node.category }}</span>
                          <b>{{ Array.isArray(node.sensors) ? node.sensors.length : 1 }} {{ (Array.isArray(node.sensors) ? node.sensors.length : 1) === 1 ? 'probe' : 'probes' }}</b>
                        </div>
                      </div>
                    </div>
                  </div>

                  <!-- Bottom Left Legend -->
                  <div class="topo-legend">
                    <span><i class="dot-ok"></i>Operational</span>
                    <span><i class="dot-down"></i>Offline</span>
                    <span><i class="line-ok"></i>Active Flow</span>
                    <span><i class="line-down"></i>Fault Link</span>
                  </div>

                  <!-- Bottom Right Zoom Controls -->
                  <div class="topo-zoom-controls">
                    <button type="button" title="Zoom out" @click="topoZoom = Math.max(0.6, +(topoZoom - 0.1).toFixed(1))"><ZoomOut :size="14" /></button>
                    <span>{{ Math.round(topoZoom * 100) }}%</span>
                    <button type="button" title="Zoom in" @click="topoZoom = Math.min(1.4, +(topoZoom + 0.1).toFixed(1))"><ZoomIn :size="14" /></button>
                    <button type="button" title="Reset view" @click="topoZoom = 1; selectedTopoNode = null"><Maximize2 :size="14" /></button>
                  </div>

                  <!-- Node Inspector Overlay -->
                  <div v-if="selectedTopoNode" class="topo-inspector">
                    <div class="topo-inspector-head">
                      <div>
                        <small>{{ selectedTopoNode.category }}</small>
                        <h3>{{ selectedTopoNode.name }}</h3>
                      </div>
                      <button type="button" @click="selectedTopoNode = null"><X :size="14" /></button>
                    </div>
                    <div class="topo-inspector-rows">
                      <div><span>IP / Host</span><b class="mono">{{ selectedTopoNode.ip }}</b></div>
                      <div><span>Observing Vantage</span><b class="mono">{{ selectedTopoNode.observing_site || selectedTopoNode.last_observing_probe || 'Central' }}</b></div>
                      <div><span>Ping Status</span><b :class="{ danger: selectedTopoNode.ping_status === 'Down' }">{{ formatStatus(selectedTopoNode) }}</b></div>
                      <div v-if="selectedTopoNode.http_status"><span>HTTP Probe</span><b>{{ selectedTopoNode.http_status }}</b></div>
                      <div v-if="selectedTopoNode.bandwidth_usage"><span>Bandwidth</span><b>{{ Number(selectedTopoNode.bandwidth_usage).toFixed(1) }} Mbps</b></div>
                      <div v-if="selectedTopoNode.ssl_status"><span>SSL Cert</span><b>{{ selectedTopoNode.ssl_status }}</b></div>
                      <div v-if="selectedTopoNode.dns_status"><span>DNS</span><b>{{ selectedTopoNode.dns_status }}</b></div>
                      <div v-if="selectedTopoNode.db_status"><span>Database</span><b>{{ selectedTopoNode.db_status }}</b></div>
                      <div><span>Sensors</span><b>{{ (selectedTopoNode.sensors || []).join(', ') }}</b></div>
                    </div>
                    <div class="topo-inspector-actions">
                      <button type="button" class="signal-button compact" @click="openDeviceDetails(selectedTopoNode)"><Pencil :size="13" /> Edit Device</button>
                      <button type="button" class="outline-button compact" @click="logSelectedDevice = selectedTopoNode.name; go('logs')"><TerminalSquare :size="13" /> Logs</button>
                    </div>
                  </div>

                  <div v-if="!mappedTopologyNodes.nodes.length" class="empty-state" style="padding-top: 200px;">
                    <MapIcon :size="36" style="margin-bottom: 15px; opacity: 0.5" />
                    <strong>No topology nodes found</strong>
                    <span>Add inventory devices to link them in the graph.</span>
                  </div>
                </article>
              </section>
            </template>

            <template v-else-if="route === 'reports'">
              <div class="page-title">
                <div><h1>SLA &amp; Data Reports</h1><p>Query historical uptime, check logs, and per-device availability by custom date range.</p></div>
                <div style="display: flex; gap: 10px; align-items: center; flex-wrap: wrap;">
                  <button class="outline-button compact" @click="exportReportCsv"><Download :size="14" /> Export CSV</button>
                  <button class="outline-button compact" @click="printReport"><Download :size="14" /> Export PDF</button>
                  <button class="signal-button compact" :disabled="reportLoading" @click="generateCustomReport">
                    <RefreshCw :class="{spin: reportLoading}" :size="14" /> {{ reportLoading ? 'Loading...' : 'Run Report' }}
                  </button>
                </div>
              </div>

              <!-- Reports Filter Bar with Custom Date Picker & Website Dropdowns -->
              <div v-if="reportView !== 'schedules'" class="report-filter-bar">
                <div class="view-switch-bar">
                  <button :class="{active: reportPreset === 'today'}" @click="applyReportPreset('today')">Today</button>
                  <button :class="{active: reportPreset === '7d'}" @click="applyReportPreset('7d')">7 Days</button>
                  <button :class="{active: reportPreset === '30d'}" @click="applyReportPreset('30d')">30 Days</button>
                  <button :class="{active: reportPreset === 'all'}" @click="applyReportPreset('all')">All Time</button>
                </div>

                <div class="report-filter-controls">
                  <div class="filter-field">
                    <span>From</span>
                    <CustomDatePicker v-model="reportStartDate" allow-clear placeholder="Start date" @change="() => onCustomDateChange('start')" />
                  </div>
                  <div class="filter-field">
                    <span>To</span>
                    <CustomDatePicker v-model="reportEndDate" allow-clear align-right placeholder="End date" @change="() => onCustomDateChange('end')" />
                  </div>
                  <div class="filter-field">
                    <span>Category</span>
                    <CustomSelect
                      v-model="selectedReportCategory"
                      compact
                      min-width="155px"
                      :options="[{ label: 'All Categories', value: 'all' }, ...availableCategories.map(c => ({ label: c, value: c }))]"
                      @change="loadReportData"
                    />
                  </div>
                  <div class="filter-field">
                    <span>Device</span>
                    <CustomSelect
                      v-model="selectedReportDevice"
                      compact
                      min-width="175px"
                      :options="[{ label: `All Devices (${devices.length})`, value: 'all' }, ...devices.map(d => ({ label: d.name, value: d.id }))]"
                      @change="loadReportData"
                    />
                  </div>
                </div>
              </div>

              <div id="print-area">
                <div class="print-header" style="display: none; padding: 20px; align-items: center; gap: 15px; border-bottom: 1px solid var(--line); margin-bottom: 20px;">
                   <img :src="brandIcon" style="height: 34px" />
                   <div><h2 style="margin: 0; font-size: 24px; color: #0f172a">RustPing SLA &amp; Data Report</h2><p style="margin: 0; color: var(--muted); font-size: 12px;">Period: {{ reportData.summary.start_date }} to {{ reportData.summary.end_date }} · Generated: {{ new Date().toLocaleString() }}</p></div>
                </div>

                <!-- Report KPI Summary Cards -->
                <section v-if="reportView !== 'schedules'" class="metric-grid" style="margin-bottom: 16px;">
                  <article><div><small>REPORT PERIOD</small><strong class="report-period-val">{{ reportData.summary.start_date || 'All' }} &rarr; {{ reportData.summary.end_date || 'Now' }}</strong></div><span><Calendar :size="18" /></span><p><b>{{ reportData.summary.device_count }}</b> monitored hosts in scope</p></article>
                  <article><div><small>CHECK SUCCESS RATE</small><strong>{{ reportData.summary.uptime_pct == null ? 'Insufficient data' : reportData.summary.uptime_pct }}<sup v-if="reportData.summary.uptime_pct != null">%</sup></strong></div><span><ShieldCheck :size="18" /></span><p v-if="reportData.summary.total_checks > 0"><b>{{ reportData.summary.passed_checks }}</b> of {{ reportData.summary.total_checks }} checks passed</p><p v-else>0 checks recorded in requested period</p></article>
                  <article><div><small>FAILED CHECKS</small><strong>{{ reportData.summary.failed_checks }}</strong></div><span class="warn"><Bell :size="18" /></span><p :class="{danger: reportData.summary.failed_checks > 0}">{{ reportData.summary.failed_checks > 0 ? 'Incidents recorded in period' : 'Zero failures in period' }}</p></article>
                  <article><div><small>AVG DEVICE BANDWIDTH</small><strong>{{ reportData.summary.avg_bandwidth_mbps ?? 'No readings' }} <sup v-if="reportData.summary.avg_bandwidth_mbps != null">Mbps</sup></strong></div><span><Activity :size="18" /></span><p><b>{{ reportData.summary.online_count }}</b> online · {{ reportData.summary.offline_count }} offline</p></article>
                </section>

                <div class="view-switch-bar report-view-switch" aria-label="Report type">
                  <button :class="{active: reportView === 'availability'}" @click="reportView = 'availability'">Device Availability</button>
                  <button :class="{active: reportView === 'daily'}" @click="reportView = 'daily'">Daily Trends</button>
                  <button :class="{active: reportView === 'bandwidth'}" @click="reportView = 'bandwidth'">Device Bandwidth</button>
                  <button :class="{active: reportView === 'schedules'}" @click="reportView = 'schedules'">Templates &amp; Scheduled Reports</button>
                </div>
                <ScheduledReportsPanel
                  v-if="reportView === 'schedules'"
                  :device-groups="deviceGroups"
                  :can-view="Boolean(currentUser?.permissions?.view_logs)"
                  :can-manage="Boolean(currentUser?.permissions?.manage_settings)"
                  @flash="flash"
                />
                <!-- Per-Device SLA Data Report Table -->
                <article v-else-if="reportView === 'availability'" class="panel span-12" style="margin-bottom: 16px;">
                  <div class="panel-title">
                    <div><small>DEVICE AVAILABILITY BREAKDOWN</small><h2>Per-Device SLA Report</h2></div>
                    <button class="outline-button compact" @click="reportSort = reportSort === 'name' ? 'failures' : 'name'">
                      {{ reportSort === 'failures' ? 'Sort by name' : 'Sort by failures' }}
                    </button>
                  </div>
                  <div class="data-table" style="border: 0;">
                    <div class="table-row report-device-row table-head">
                      <span>Device</span><span>IP Address</span><span>Category</span><span>Status</span><span>Checks</span><span>Passed / Failed</span><span>Check success</span><span>Avg BW</span><span>Last Checked</span>
                    </div>
                    <div v-for="dev in reportDeviceRows" :key="dev.name + dev.ip" class="table-row report-device-row">
                      <span class="device-cell"><i :class="{offline: dev.current_status === 'Down' || dev.current_status === 'Unreachable'}"></i><b>{{ dev.name }}</b></span>
                      <span class="mono">{{ dev.ip }}</span>
                      <span>{{ dev.category }}</span>
                      <span><em :class="['status-pill', {offline: dev.current_status === 'Down', unreachable: dev.current_status === 'Unreachable'}]"><i></i>{{ dev.current_status }}</em></span>
                      <span class="mono">{{ dev.total_checks }}</span>
                      <span class="mono"><b style="color:var(--lime)">{{ dev.passed_checks }}</b> / <b :style="{color: dev.failed_checks > 0 ? 'var(--danger)' : 'var(--muted)'}">{{ dev.failed_checks }}</b></span>
                      <span style="display:flex;align-items:center;gap:8px;">
                        <div class="cat-bar" style="flex:1;min-width:52px;"><i :style="{ width: `${dev.uptime_pct ?? 0}%`, background: dev.uptime_pct == null ? 'var(--muted)' : dev.uptime_pct >= 99 ? 'var(--lime)' : dev.uptime_pct >= 80 ? '#f59e0b' : 'var(--danger)' }"></i></div>
                        <b class="mono">{{ dev.uptime_pct == null ? 'Insufficient data' : dev.uptime_pct + '%' }}</b>
                      </span>
                      <span class="mono">{{ dev.avg_bandwidth_mbps != null ? `${dev.avg_bandwidth_mbps} Mbps` : 'No readings' }}</span>
                      <span class="mono">{{ dev.last_checked }}</span>
                    </div>
                    <div v-if="!reportData.devices.length" class="empty-state" style="min-height: 140px;">
                      <strong>No devices match the selected filters</strong>
                      <span>Adjust Category or Device filter above.</span>
                    </div>
                  </div>
                </article>

                <article v-else class="panel span-12 report-trend-panel">
                  <div class="panel-title">
                    <div><h2>{{ reportView === 'daily' ? 'Daily trends' : 'Device bandwidth' }}</h2></div>
                  </div>
                  <div class="report-table-scroll">
                    <table class="report-trend-table" v-if="reportView === 'daily'">
                      <thead><tr><th>Date</th><th>Checks</th><th>Failed</th><th>Check success</th><th>Bandwidth samples</th><th>Average</th><th>Peak</th></tr></thead>
                      <tbody><tr v-for="day in reportData.daily" :key="day.date">
                        <th scope="row">{{ day.date }}</th><td>{{ day.total_checks }}</td><td>{{ day.failed_checks }}</td><td>{{ day.uptime_pct == null ? 'Insufficient data' : `${day.uptime_pct}%` }}</td>
                        <td>{{ day.bandwidth_samples }}</td><td>{{ readableRate(day.avg_bandwidth_mbps) }}</td><td>{{ readableRate(day.peak_bandwidth_mbps) }}</td>
                      </tr></tbody>
                    </table>
                    <table class="report-trend-table" v-else>
                      <thead><tr><th>Device</th><th>Category</th><th>Bandwidth samples</th><th>Average</th><th>Peak</th></tr></thead>
                      <tbody><tr v-for="device in reportBandwidthRows" :key="device.name">
                        <th scope="row">{{ device.name }}</th><td>{{ device.category }}</td>
                        <td>{{ device.bandwidth_samples }}</td><td>{{ readableRate(device.avg_bandwidth_mbps) }}</td><td>{{ readableRate(device.peak_bandwidth_mbps) }}</td>
                      </tr></tbody>
                    </table>
                  </div>
                  <p v-if="reportView === 'daily' && !reportData.daily.length" class="report-empty">No checks in this period.</p>
                  <p v-if="reportView === 'bandwidth' && !reportBandwidthRows.length" class="report-empty">No monitored-device bandwidth samples in this period.</p>
                </article>

                <article v-if="reportView === 'availability'" class="panel report-trend-panel">
                  <div class="panel-title"><div><small>CURRENT INVENTORY</small><h2>Category Distribution</h2></div><span>{{ reportFilteredDevices.length }} HOSTS</span></div>
                  <div class="stat-list">
                    <div v-for="cat in categoryStats" :key="cat.name" class="stat-row">
                      <span>{{ cat.name }}</span>
                      <div class="stat-bar"><i :style="{ width: cat.percent + '%' }"></i></div>
                      <b>{{ cat.count }}</b>
                    </div>
                  </div>
                </article>

                <!-- Historical Check & Incident Data Log -->
                <article class="panel span-12">
                  <div class="panel-title">
                    <div><small>HISTORICAL AUDIT TRAIL</small><h2>Check &amp; Incident Records</h2></div>
                    <div class="view-switch-bar">
                      <button :class="{active: reportLogFilter === 'all'}" @click="reportLogFilter = 'all'">All Checks ({{ reportData.logs.length }})</button>
                      <button :class="{active: reportLogFilter === 'fail'}" @click="reportLogFilter = 'fail'">Failures Only ({{ reportData.logs.filter(l => l.down).length }})</button>
                    </div>
                  </div>
                  <div class="terminal-log" style="border: 0; max-height: 360px; overflow-y: auto;">
                    <div class="log-line" v-for="(log, index) in reportDisplayedLogs" :key="index">
                      <span>{{ log.timestamp }}</span>
                      <b :class="{down: log.down}">{{ log.down ? 'FAIL' : 'OK' }}</b>
                      <strong>{{ log.device }}</strong>
                      <em>PING {{ log.ping || 'N/A' }}</em>
                      <em>HTTP {{ log.http || 'N/A' }}</em>
                      <small>{{ log.bandwidth || '—' }}</small>
                    </div>
                    <div v-if="!reportDisplayedLogs.length" class="empty-state" style="min-height: 150px;">
                      <strong>No check records in selected date range</strong>
                      <span>Try expanding your date range or selecting "All Time".</span>
                    </div>
                  </div>
                </article>

                <!-- Channel Baseline & Anomaly Detection -->
                <article class="panel span-12" style="margin-top: 16px;">
                  <div class="panel-title">
                    <div><small>ADAPTIVE BASELINE ANALYTICS</small><h2>Multi-Channel Telemetry &amp; Anomaly Detection (|Z| &gt; 2.0)</h2></div>
                    <span>{{ channelBaselines.length }} CHANNELS TRACKED</span>
                  </div>
                  <div class="data-table" style="border: 0;">
                    <div class="table-row report-device-row table-head">
                      <span>Device</span><span>Channel</span><span>Samples</span><span>Mean</span><span>StdDev</span><span>Min / Max</span><span>Latest</span><span>Z-Score</span><span>State</span>
                    </div>
                    <div v-for="b in channelBaselines" :key="b.device_name + b.channel_name" class="table-row report-device-row">
                      <span><b>{{ b.device_name }}</b></span>
                      <span class="mono">{{ b.channel_name }}</span>
                      <span class="mono">{{ b.samples }}</span>
                      <span class="mono">{{ b.mean }} {{ b.unit }}</span>
                      <span class="mono">{{ b.stddev }}</span>
                      <span class="mono">{{ b.min }} / {{ b.max }}</span>
                      <span class="mono"><b>{{ b.latest }} {{ b.unit }}</b></span>
                      <span class="mono">{{ b.z_score }}</span>
                      <span><em :class="['status-pill', {offline: b.anomaly}]"><i></i>{{ b.anomaly ? 'ANOMALY' : 'NORMAL' }}</em></span>
                    </div>
                    <div v-if="!channelBaselines.length" class="empty-state" style="min-height: 110px;">
                      <strong>Collecting baseline samples</strong>
                      <span>Background polling automatically records Bandwidth, HTTP TTFB, and Ping Jitter samples into SQLite.</span>
                    </div>
                  </div>
                </article>
              </div>
            </template>

            <template v-else-if="route === 'integrations'">
              <div class="page-title"><div><h1>Integrations</h1><p>Manage email alerting, webhooks, and external alert dispatching.</p></div></div>
              <section class="settings-grid" style="margin-top: 20px">
                <article class="panel settings-card full-width">
                  <div class="settings-title"><span><Bell :size="19" /></span><div><h2>SMTP Email Alerts</h2><p>Receive RustPing-styled HTML down alerts directly in your inbox when any monitored host goes offline.</p></div></div>
                  <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;">
                    <span class="mono" style="font-size:12px;">{{ emailForm.smtp_server ? `Gateway: ${emailForm.smtp_server}:${emailForm.smtp_port}` : 'Configure your SMTP server in Settings to enable instant email alerts.' }}</span>
                    <button class="signal-button compact" @click="go('settings'); settingsSection = 'smtp'">Open SMTP Configuration <ArrowRight :size="14" /></button>
                  </div>
                </article>
                <article class="panel settings-card full-width">
                  <div class="settings-title"><span><Webhook :size="19" /></span><div><h2>Alert Webhooks</h2><p>Send JSON payloads to external services (Slack, Teams, PagerDuty).</p></div></div>
                  <div class="field-grid">
                    <label style="grid-column: span 2">Webhook URL<input v-model="webhookUrl" type="password" autocomplete="new-password" :placeholder="webhookConfigured ? 'Enter a replacement URL' : 'https://example.com/api/webhook'" /></label>
                  </div>
                  <div style="margin-top: 20px">
                    <button class="signal-button compact" :disabled="!webhookUrl.trim()" @click="saveWebhookConfig()">Save webhook</button>
                    <button v-if="webhookConfigured" class="outline-button compact" @click="saveWebhookConfig(true)">Clear webhook</button>
                  </div>
                </article>
                <article class="panel settings-card full-width">
                  <div class="settings-title"><span><Server :size="19" /></span><div><h2>Distributed &amp; Edge Probes</h2><p>Monitor remote collector heartbeats across branch offices, VPCs, or DMZ segments.</p></div></div>
                  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:14px">
                    <span class="mono" style="font-size:12px">{{ remoteProbes.length }} registered remote probes</span>
                    <div style="display:flex;gap:8px;flex-wrap:wrap">
                      <button class="signal-button compact" @click="go('ha_cluster')">Manage HA Cluster &amp; Probe Tokens <ArrowRight :size="14" /></button>
                      <button class="outline-button compact" @click="registerLocalEdgeProbe">Send Probe Heartbeat</button>
                    </div>
                  </div>
                  <div v-if="remoteProbes.length" class="data-table">
                    <div class="table-row table-head"><span>Probe Name</span><span>Location</span><span>Status</span><span>Latency</span><span>Queue</span><span>Last Seen UTC</span></div>
                    <div v-for="pr in remoteProbes" :key="pr.id" class="table-row">
                      <span><b>{{ pr.name }}</b></span>
                      <span class="mono">{{ pr.location }}</span>
                      <span><em class="status-pill"><i></i>{{ pr.status }}</em></span>
                      <span class="mono">{{ pr.latency_ms }} ms</span>
                      <span class="mono">{{ pr.queue_depth }}</span>
                      <span class="mono" style="font-size:10px">{{ pr.last_seen_utc }}</span>
                    </div>
                  </div>
                </article>
              </section>
            </template>

            <template v-else-if="route === 'boards'">
              <CustomBoardsView
                :devices="devices"
                :can-manage="Boolean(currentUser?.permissions?.manage_settings)"
                @flash="flash"
              />
            </template>

            <template v-else-if="route === 'alerts'">
              <AlertRulesView
                :devices="devices"
                :device-groups="deviceGroups"
                :can-manage="Boolean(currentUser?.permissions?.manage_settings)"
                @flash="flash"
              />
            </template>

            <template v-else-if="route === 'ha_cluster'">
              <ClusterProbesView
                :device-groups="deviceGroups"
                :can-manage-settings="Boolean(currentUser?.permissions?.manage_settings)"
                :can-manage-devices="Boolean(currentUser?.permissions?.manage_devices)"
                @flash="flash"
                @probes-updated="loadRemoteProbes"
              />
            </template>

            <template v-else-if="route === 'interfaces'">
              <InterfacesLinksView
                :devices="devices"
                :can-manage-devices="Boolean(currentUser?.permissions?.manage_devices)"
                @flash="flash"
              />
            </template>

            <template v-else-if="route === 'flows_events'">
              <FlowsEventsView
                :can-view-logs="Boolean(currentUser?.permissions?.view_logs)"
                :can-manage-devices="Boolean(currentUser?.permissions?.manage_devices)"
                @flash="flash"
              />
            </template>

            <template v-else-if="route === 'assurance'">
              <ServiceAssuranceView
                :devices="devices"
                :can-manage-devices="Boolean(currentUser?.permissions?.manage_devices)"
                :can-manage-settings="Boolean(currentUser?.permissions?.manage_settings)"
                @flash="flash"
              />
            </template>

            <template v-else-if="route === 'wireless'">
              <WirelessView
                :can-manage-devices="Boolean(currentUser?.permissions?.manage_devices)"
                :can-manage-settings="Boolean(currentUser?.permissions?.manage_settings)"
                @flash="flash"
              />
            </template>

            <template v-else-if="route === 'inventory_ext'">
              <InventoryExtView
                :devices="devices"
                :can-manage-devices="Boolean(currentUser?.permissions?.manage_devices)"
                :can-manage-settings="Boolean(currentUser?.permissions?.manage_settings)"
                :can-view-logs="Boolean(currentUser?.permissions?.view_logs)"
                @flash="flash"
              />
            </template>

            <template v-else-if="route === 'enterprise_admin'">
              <EnterpriseAdminView
                :can-manage-users="Boolean(currentUser?.permissions?.manage_users)"
                :can-manage-settings="Boolean(currentUser?.permissions?.manage_settings)"
                :can-view-logs="Boolean(currentUser?.permissions?.view_logs)"
                @flash="flash"
              />
            </template>

            <template v-else-if="route === 'logs'">
              <div class="page-title">
                <div><h1>Live event stream &amp; Incidents</h1><p>Raw evidence from active network checks plus automated operator incident tickets.</p></div>
                <div style="display:flex;gap:10px;flex-wrap:wrap">
                  <div class="view-switch-bar">
                    <button :class="{active: logsTab === 'events'}" @click="logsTab = 'events'">Event Stream</button>
                    <button :class="{active: logsTab === 'tickets'}" @click="logsTab = 'tickets'; loadTickets()">Incident Tickets ({{ openTicketsCount }})</button>
                    <button :class="{active: logsTab === 'system'}" @click="logsTab = 'system'; loadSystemLogs()">System &amp; Errors ({{ systemLogsErrorCount }})</button>
                  </div>
                  <button v-if="currentUser?.permissions?.manage_settings" class="outline-button danger-button" style="color:var(--red);border-color:var(--red);" @click="clearLogs"><Eraser :size="15" /> Clear Logs</button>
                  <button class="outline-button" @click="exportLogs"><Download :size="15" /> Export CSV</button>
                </div>
              </div>
              <section class="metric-grid" style="margin-bottom:16px">
                <article><div><small>TOTAL LOGGED EVENTS</small><strong>{{ logs.length }}</strong></div><span><TerminalSquare :size="18" /></span><p>Matching current filter: <b>{{ advancedFilteredLogs.length }}</b></p></article>
                <article><div><small>HEALTHY CHECKS</small><strong>{{ logs.filter(l => !l.down).length }}</strong></div><span><Check :size="18" /></span><p>Probes passed cleanly</p></article>
                <article><div><small>FAILED CHECKS</small><strong>{{ logs.filter(l => l.down).length }}</strong></div><span class="warn"><Bell :size="18" /></span><p>Incidents or host timeouts</p></article>
                <article><div><small>OPEN TICKETS</small><strong>{{ openTicketsCount }}</strong></div><span><ShieldCheck :size="18" /></span><p>Automated incident queue</p></article>
              </section>
              <template v-if="logsTab === 'system'">
                <div class="table-tools" style="display: flex; gap: 12px; align-items: center; flex-wrap: wrap;">
                  <label style="flex: 1; min-width: 240px;"><Search :size="16" /><input v-model="systemLogSearch" placeholder="Filter system &amp; error messages..." /></label>
                  <div style="display: flex;">
                    <button type="button" :class="{active: systemLogLevel === 'ALL'}" @click="systemLogLevel = 'ALL'">All</button>
                    <button type="button" :class="{active: systemLogLevel === 'ERROR'}" @click="systemLogLevel = 'ERROR'">Errors ({{ systemLogsErrorCount }})</button>
                    <button type="button" :class="{active: systemLogLevel === 'WARN'}" @click="systemLogLevel = 'WARN'">Warnings</button>
                    <button type="button" :class="{active: systemLogLevel === 'INFO'}" @click="systemLogLevel = 'INFO'">Info</button>
                  </div>
                  <button type="button" class="outline-button compact" @click="loadSystemLogs"><RefreshCw :size="14" /> Refresh</button>
                  <button v-if="currentUser?.permissions?.manage_settings" type="button" class="outline-button compact danger-button" style="color:var(--red);border-color:var(--red);" @click="clearSystemLogs"><Eraser :size="14" /> Clear</button>
                </div>
                <section class="terminal-log">
                  <div class="log-head"><span class="live-dot"></span><b>SYSTEM &amp; ENGINE LOGS</b><small>{{ filteredSystemLogs.length }} entries</small></div>
                  <div class="log-line" v-for="entry in filteredSystemLogs" :key="entry.id" style="grid-template-columns: 155px 64px 190px 1fr;">
                    <span>{{ entry.timestamp }}</span>
                    <b :class="{down: entry.level === 'ERROR'}" :style="entry.level === 'WARN' ? 'color:#f5a623' : ''">{{ entry.level }}</b>
                    <em style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" :title="entry.target">{{ entry.target }}</em>
                    <strong style="word-break:break-word">{{ entry.message }}</strong>
                  </div>
                  <div v-if="!filteredSystemLogs.length" class="empty-state">
                    <ShieldCheck :size="24" />
                    <strong>No system errors or log entries</strong>
                    <span>Runtime engine logs and errors appear here instead of the terminal.</span>
                  </div>
                </section>
              </template>
              <template v-else-if="logsTab === 'tickets'">
                <section class="data-table">
                  <div class="table-row table-head"><span>Incident</span><span>Device / IP</span><span>Severity</span><span>Status</span><span>Assignee</span><span style="text-align:right">Actions</span></div>
                  <div v-for="t in incidentTickets" :key="t.id" class="table-row">
                    <span><b>{{ t.title }}</b><div style="font-size:10px;color:var(--muted)">{{ t.notes || t.description }}</div></span>
                    <span class="mono">{{ t.device_name }} ({{ t.device_ip }})</span>
                    <span class="mono">{{ t.severity }}</span>
                    <span><em :class="['status-pill', {offline: t.status === 'open', unreachable: t.status === 'acknowledged'}]"><i></i>{{ t.status }}</em></span>
                    <span class="mono">{{ t.assignee || 'Unassigned' }}</span>
                    <span style="display:flex;justify-content:flex-end;gap:6px">
                      <button v-if="t.status === 'open'" class="outline-button compact" style="min-height:28px;padding:0 10px;font-size:10px" @click="updateTicketStatus(t, 'acknowledged')">Ack</button>
                      <button v-if="t.status !== 'resolved'" class="signal-button compact" style="min-height:28px;padding:0 10px;font-size:10px" @click="updateTicketStatus(t, 'resolved')">Resolve</button>
                    </span>
                  </div>
                  <div v-if="!incidentTickets.length" class="empty-state">
                    <ShieldCheck :size="24" />
                    <strong>No active incident tickets</strong>
                    <span>Tickets are automatically opened when monitored devices go down.</span>
                  </div>
                </section>
              </template>
              <template v-else>
              <div class="table-tools" style="display: flex; gap: 12px; align-items: center;">
                <label style="flex: 1;"><Search :size="16" /><input v-model="logSearch" placeholder="Search logs by IP, device, timestamp, or protocol..." /></label>
                <CustomSelect
                  v-model="logSelectedDevice"
                  compact
                  min-width="190px"
                  :options="[{ label: `All Devices (${devices.length})`, value: 'all' }, ...devices.map(d => ({ label: d.name, value: d.name }))]"
                />
                <div style="display: flex;">
                  <button type="button" :aria-pressed="logStatusFilter === 'all'" :class="{active: logStatusFilter === 'all'}" @click="logStatusFilter = 'all'">All Logs</button>
                  <button type="button" :aria-pressed="logStatusFilter === 'success'" :class="{active: logStatusFilter === 'success'}" @click="logStatusFilter = 'success'">Success (OK)</button>
                  <button type="button" :aria-pressed="logStatusFilter === 'fail'" :class="{active: logStatusFilter === 'fail'}" @click="logStatusFilter = 'fail'">Failures (FAIL)</button>
                </div>
              </div>
              <section class="terminal-log"><div class="log-head"><span class="live-dot"></span><b>STREAM ACTIVE</b><small>{{ advancedFilteredLogs.length }} entries</small></div><div class="log-line" v-for="(log,index) in advancedFilteredLogs" :key="index"><span>{{ userSettings.timeFormat === '12h' ? new Date(log.timestamp).toLocaleString('en-US',{hour:'numeric',minute:'numeric',second:'numeric',hour12:true}).split(' ')[0] : log.timestamp.split(' ')[1] }}</span><b :class="{down: log.down}">{{ log.down ? 'FAIL' : 'OK' }}</b><strong>{{ log.device }}</strong><em>PING {{ log.ping || 'N/A' }}</em><em>HTTP {{ log.http || 'N/A' }}</em><small>{{ log.bandwidth || '—' }}</small></div><div v-if="!advancedFilteredLogs.length" class="empty-state"><TerminalSquare :size="24" /><strong>No logs match filter</strong><span>Try adjusting your search criteria.</span></div></section>
              </template>
            </template>

            <template v-else-if="route === 'settings'">
              <div class="page-title">
                <div><h1>Settings &amp; SMTP</h1><p>Configure interface options, SMTP email alerts, and operator security.</p></div>
              </div>
              <div class="view-switch-bar" style="margin-bottom: 18px;">
                <button :class="{active: settingsSection === 'all'}" @click="settingsSection = 'all'">All Settings</button>
                <button :class="{active: settingsSection === 'smtp'}" @click="settingsSection = 'smtp'">SMTP &amp; Email Alerts</button>
                <button :class="{active: settingsSection === 'appearance'}" @click="settingsSection = 'appearance'">Appearance &amp; Polling</button>
                <button v-if="currentUser?.permissions?.manage_settings" :class="{active: settingsSection === 'status-pages'}" @click="settingsSection = 'status-pages'">Status Pages</button>
                <button :class="{active: settingsSection === 'security'}" @click="settingsSection = 'security'">Security</button>
              </div>
              <section class="settings-grid">
                <article v-if="settingsSection === 'status-pages' && currentUser?.permissions?.manage_settings" class="panel settings-card full-width">
                  <div class="settings-title"><div><h2>Status Pages</h2><p>Publish the names and current status of selected devices.</p></div></div>
                  <p v-if="statusPagesError" role="alert">{{ statusPagesError }}</p>
                  <ul v-if="statusPages.length">
                    <li v-for="page in statusPages" :key="page.id">
                      <button class="outline-button compact" @click="editStatusPage(page)">{{ page.title }}</button>
                      <a :href="`/status/${encodeURIComponent(page.slug)}`" target="_blank" rel="noopener">{{ page.is_public ? 'Open public page' : 'Preview draft' }}</a>
                    </li>
                  </ul>
                  <button v-if="statusPageForm.id" class="outline-button compact" @click="editStatusPage()">New status page</button>
                  <form @submit.prevent="saveStatusPage">
                    <div class="field-grid">
                      <label>Title<input v-model="statusPageForm.title" required /></label>
                      <label>URL slug<input v-model="statusPageForm.slug" pattern="[A-Za-z0-9_\-]+" required /></label>
                      <label>Description<input v-model="statusPageForm.description" /></label>
                    </div>
                    <fieldset>
                      <legend>Devices to display</legend>
                      <label v-for="device in devices" :key="device.id">
                        <input type="checkbox" v-model="statusPageForm.device_ids" :value="device.id" /> {{ device.name }}
                      </label>
                    </fieldset>
                    <label><input type="checkbox" v-model="statusPageForm.is_public" /> Publish to anyone with the link</label>
                    <div><button class="signal-button compact" :disabled="statusPageBusy">Save status page</button></div>
                  </form>
                </article>
                <!-- Email Alerts (SMTP) -->
                <article v-if="settingsSection === 'all' || settingsSection === 'smtp'" class="panel settings-card">
                  <div class="settings-title"><span><CloudCog :size="19" /></span><div><h2>SMTP Gateway</h2><p>Mail server credentials used to send RustPing HTML down-host alerts.</p></div></div>
                  <div class="field-grid">
                    <label>SMTP server<input v-model="emailForm.smtp_server" placeholder="smtp.gmail.com" /></label>
                    <label>Port<input v-model="emailForm.smtp_port" inputmode="numeric" placeholder="587" /></label>
                    <label>Username<input v-model="emailForm.smtp_username" autocomplete="username" placeholder="alerts@gmail.com" /></label>
                    <label>App Password<input v-model="emailForm.smtp_password" type="password" autocomplete="new-password" placeholder="••••••••" /></label>
                  </div>
                  <div style="margin-top: 16px; display:flex; justify-content:flex-end;">
                    <button class="signal-button compact" @click="saveEmailConfig(false)">Save SMTP Settings <Check :size="14" /></button>
                  </div>
                </article>
                <article v-if="settingsSection === 'all' || settingsSection === 'smtp'" class="panel settings-card">
                  <div class="settings-title"><span><Bell :size="19" /></span><div><h2>Alert Delivery Route</h2><p>Receive a RustPing-styled alert email whenever a host goes down.</p></div></div>
                  <div class="field-grid one">
                    <label>From address<input v-model="emailForm.from_email" type="email" placeholder="alerts@gmail.com" /></label>
                    <label>Alert recipient(s)<input v-model="emailForm.to_email" type="email" placeholder="you@example.com, team@example.com" /></label>
                    <label>Test recipient<input v-model="emailForm.test_email" type="email" placeholder="you@example.com" /></label>
                    <button class="outline-button" @click="saveEmailConfig(true)">Send test alert email <ArrowRight :size="14" /></button>
                  </div>
                </article>

                <!-- Appearance & Monitoring Preferences (Staged with Save Button) -->
                <article v-if="settingsSection === 'all' || settingsSection === 'appearance'" class="panel settings-card full-width">
                  <div class="settings-title">
                    <span><Sliders :size="19" /></span>
                    <div style="flex:1">
                      <h2>Interface, Graph Style &amp; Density</h2>
                      <p>Applies across Overview, Device Inspector graphs, Reports, Event Stream, and Density layout after saving.</p>
                    </div>
                    <b v-if="hasUnsavedSettings" style="font:10px 'DM Mono',monospace;padding:4px 10px;border:1px solid #f59e0b;color:#d97706;white-space:nowrap;align-self:center">UNSAVED CHANGES</b>
                  </div>
                  <div class="settings-row">
                    <div class="setting-item">
                      <label>Graph Style</label>
                      <div class="view-switch-bar">
                        <button :class="{active: draftSettings.graphStyle === 'Bar'}" @click="draftSettings.graphStyle = 'Bar'">Bar Chart</button>
                        <button :class="{active: draftSettings.graphStyle === 'Line'}" @click="draftSettings.graphStyle = 'Line'">Line Chart</button>
                        <button :class="{active: draftSettings.graphStyle === 'Area'}" @click="draftSettings.graphStyle = 'Area'">Area Chart</button>
                      </div>
                    </div>
                    <div class="setting-item">
                      <label>Data Density</label>
                      <div class="view-switch-bar">
                        <button :class="{active: draftSettings.density === 'Comfortable'}" @click="draftSettings.density = 'Comfortable'">Comfortable</button>
                        <button :class="{active: draftSettings.density === 'Compact'}" @click="draftSettings.density = 'Compact'">Compact</button>
                      </div>
                    </div>
                    <div class="setting-item">
                      <label>Color Theme</label>
                      <div class="view-switch-bar">
                        <button :class="{active: draftSettings.theme === 'Light'}" @click="draftSettings.theme = 'Light'">Light Mode</button>
                        <button :class="{active: draftSettings.theme === 'Dark'}" @click="draftSettings.theme = 'Dark'">Dark Mode</button>
                      </div>
                    </div>
                  </div>
                  <div class="settings-row" style="margin-top:18px">
                    <div class="setting-item">
                      <label>Poll Interval</label>
                      <div class="view-switch-bar">
                        <button :class="{active: draftSettings.refreshRate === 5000}" @click="draftSettings.refreshRate = 5000">5s (Default)</button>
                        <button :class="{active: draftSettings.refreshRate === 10000}" @click="draftSettings.refreshRate = 10000">10s</button>
                        <button :class="{active: draftSettings.refreshRate === 30000}" @click="draftSettings.refreshRate = 30000">30s</button>
                        <button :class="{active: draftSettings.refreshRate === 60000}" @click="draftSettings.refreshRate = 60000">1m</button>
                      </div>
                    </div>
                    <div class="setting-item">
                      <label>Time Format</label>
                      <div class="view-switch-bar">
                        <button :class="{active: draftSettings.timeFormat === '24h'}" @click="draftSettings.timeFormat = '24h'">24-Hour Clock</button>
                        <button :class="{active: draftSettings.timeFormat === '12h'}" @click="draftSettings.timeFormat = '12h'">12-Hour (AM/PM)</button>
                      </div>
                    </div>
                  </div>
                  <div style="margin-top:20px;padding-top:16px;border-top:1px solid var(--line);display:flex;justify-content:flex-end;gap:10px">
                    <button v-if="hasUnsavedSettings" class="outline-button compact" @click="syncDraftFromActive">Reset</button>
                    <button class="signal-button compact" @click="saveInterfaceSettings">Save Preferences <Check :size="14" /></button>
                  </div>
                </article>

                <!-- Change Password -->
                <article v-if="settingsSection === 'all' || settingsSection === 'security'" class="panel settings-card full-width">
                  <div class="settings-title"><span><ShieldCheck :size="19" /></span><div><h2>Account &amp; Password Security</h2><p>Change your operator password stored securely in SQLite database.</p></div></div>
                  <div class="field-grid">
                    <label>Current Password<input v-model="changePasswordForm.old_password" type="password" placeholder="••••••••" /></label>
                    <label>New Password<input v-model="changePasswordForm.new_password" type="password" placeholder="••••••••" /></label>
                    <label style="grid-column: span 2">Confirm New Password<input v-model="changePasswordForm.confirm_password" type="password" placeholder="••••••••" /></label>
                  </div>
                  <div style="margin-top: 15px; display: flex; align-items: center; justify-content: flex-end;">
                    <button class="signal-button compact" @click="changeUserPassword">Update Password <ArrowRight :size="14" /></button>
                  </div>
                </article>
              </section>
            </template>

            <template v-else-if="route === 'users'">
              <div class="page-title"><div><h1>Operators</h1><p>Manage authentication and access rights for your team.</p></div><button v-if="currentUser?.permissions?.manage_users" class="signal-button compact" @click="showUserModal = true"><Plus :size="15" /> Add operator</button></div>
              <section class="data-table">
                <div class="table-row table-head"><span>Operator</span><span>Role</span><span style="grid-column: span 2">Permissions</span><span></span></div>
                <div v-for="(user, index) in appUsers" :key="user.username" class="table-row">
                  <span class="device-cell"><i></i><b>{{ user.username }}</b></span>
                  <span>{{ user.role }}</span>
                  <span class="sensor-list" style="grid-column: span 2">
                    <b v-if="user.permissions?.manage_devices">Manage Devices</b>
                    <b v-if="user.permissions?.view_logs">View Logs</b>
                    <b v-if="user.permissions?.manage_settings">Modify Settings</b>
                    <b v-if="user.permissions?.manage_users">Manage Users</b>
                  </span>
                  <span><button v-if="currentUser?.permissions?.manage_users && user.username !== 'admin'" class="icon-button danger-button" @click="deleteUser(index)"><Trash2 :size="15" /></button></span>
                </div>
              </section>

              <!-- Live UDP Flow & Syslog Toplist Panel -->
              <section class="panel" style="margin-top:20px">
                <div class="panel-title">
                  <div>
                    <small>UDP TELEMETRY ANALYZER · NETFLOW / SFLOW / SYSLOG / TRAP</small>
                    <h2>Flow Toplists &amp; Packet Listeners</h2>
                  </div>
                  <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
                    <span class="mono" style="font-size:11px;color:var(--muted)">
                      Ports: Syslog :{{ flowToplists.listener_ports?.syslog || 5514 }} · NetFlow :{{ flowToplists.listener_ports?.netflow || 2055 }} · sFlow :{{ flowToplists.listener_ports?.sflow || 6343 }} · Trap :{{ flowToplists.listener_ports?.trap || 5162 }}
                    </span>
                    <button class="outline-button compact" style="min-height:28px;padding:0 10px;font-size:11px" @click="loadFlowToplists">Refresh Toplists</button>
                  </div>
                </div>
                <div class="dashboard-grid" style="margin-top:12px">
                  <article class="span-4" style="border:1px solid var(--line);padding:12px">
                    <small class="mono" style="color:var(--muted)">TOP TALKERS ({{ flowToplists.total_packets }} PKTS)</small>
                    <div v-if="!flowToplists.top_talkers?.length" style="font-size:12px;color:var(--muted);padding:12px 0">No traffic records received yet.</div>
                    <div v-for="t in flowToplists.top_talkers" :key="t.key" style="display:flex;justify-content:space-between;font-size:12px;padding:5px 0;border-bottom:1px solid var(--line)">
                      <span class="mono">{{ t.key }}</span>
                      <b>{{ t.bytes }} B ({{ t.packets }} pkts)</b>
                    </div>
                  </article>
                  <article class="span-4" style="border:1px solid var(--line);padding:12px">
                    <small class="mono" style="color:var(--muted)">TOP PROTOCOLS &amp; PORTS</small>
                    <div v-if="!flowToplists.top_protocols?.length" style="font-size:12px;color:var(--muted);padding:12px 0">No protocol flows recorded yet.</div>
                    <div v-for="p in flowToplists.top_protocols" :key="p.key" style="display:flex;justify-content:space-between;font-size:12px;padding:5px 0;border-bottom:1px solid var(--line)">
                      <span class="mono">{{ p.key }}</span>
                      <b>{{ p.packets }} pkts</b>
                    </div>
                  </article>
                  <article class="span-4" style="border:1px solid var(--line);padding:12px">
                    <small class="mono" style="color:var(--muted)">RECENT FLOW / SYSLOG EVENTS</small>
                    <div v-if="!flowToplists.recent_records?.length" style="font-size:12px;color:var(--muted);padding:12px 0">Awaiting datagrams...</div>
                    <div v-for="(rec, idx) in (flowToplists.recent_records || []).slice(0, 5)" :key="idx" style="font-size:11px;padding:5px 0;border-bottom:1px solid var(--line)">
                      <b>{{ rec.protocol }}</b> · <span class="mono">{{ rec.summary }}</span>
                    </div>
                  </article>
                </div>
              </section>
            </template>

          </main>
          <footer class="app-footer">
            <div class="app-footer-left">
              <img class="brand-mark" style="width:18px;height:18px" :src="brandIcon" alt="" />
              <span>© 2026 RustPing. All rights reserved.</span>
            </div>
            <nav class="footer-links" aria-label="RustPing information">
            <a href="/#/terms">Terms &amp; conditions</a>
            <a href="/#/privacy">Privacy</a>
            <a href="/#/help">Help &amp; license</a>
          </nav>
          </footer>
        </div>
      </div>

      <div v-if="showDeviceModal" class="modal-backdrop" @click.self="closeDeviceModal">
        <section class="modal-card modal-wide" role="dialog" aria-modal="true" aria-labelledby="device-modal-title">
          <div class="modal-head"><div><small>{{ isEditingDevice ? 'EDIT MONITOR' : 'NEW MONITOR' }}</small><h2 id="device-modal-title">{{ isEditingDevice ? 'Edit device' : 'Add a device' }}</h2></div><button aria-label="Close" @click="closeDeviceModal"><X :size="19" /></button></div>
          
          <div class="field-grid" style="margin-top:12px">
            <label>Device name<input v-model="deviceForm.name" placeholder="Core gateway" /></label>
            <label>IP or hostname<input v-model="deviceForm.ip" placeholder="10.0.0.1" /></label>
            <label>Category
              <div style="display:flex;gap:6px;align-items:center;margin-top:8px">
                <CustomSelect
                  v-if="!deviceForm.custom_category_active"
                  v-model="deviceForm.category"
                  min-width="100%"
                  :options="[...availableCategories.map(c => ({ label: c, value: c })), { label: '+ Add New Category...', value: '__NEW__' }]"
                  @change="val => val === '__NEW__' && (deviceForm.custom_category_active = true, deviceForm.category = '')"
                />
                <input v-else v-model="deviceForm.category" placeholder="Enter custom category..." style="flex:1;height:42px;margin-top:0" />
                <button v-if="deviceForm.custom_category_active" type="button" class="outline-button" style="min-height:42px;padding:0 10px;font-size:10px" @click="deviceForm.custom_category_active = false">Existing List</button>
              </div>
            </label>
            <label>Parent Device (IP)<input v-model="deviceForm.parent_device" placeholder="Dependency IP (optional)" /></label>
          </div>

          <details class="device-modal-options">
            <summary>Device templates</summary>
            <div class="field-grid">
            <label>Apply Device Template
              <div style="margin-top:8px">
                <CustomSelect
                  v-model="selectedTemplateId"
                  min-width="100%"
                  placeholder="Select template (optional)..."
                  :options="deviceTemplates.map(t => ({ label: `${t.name} (${(t.sensors?.length || 0) + (t.prtg_sensors?.length || 0)} probes)`, value: t.id }))"
                  @change="applyDeviceTemplate"
                />
              </div>
            </label>
            <label>Save Current Selection as Reusable Template
              <div style="margin-top:8px">
                <button type="button" class="outline-button" style="width:100%;min-height:42px" @click="saveCurrentAsTemplate">Save as Template</button>
              </div>
            </label>
          </div>
          </details>

          <div class="device-sensor-picker">
            <div class="device-modal-section-title">
              <div><h3>Sensors</h3><p>{{ selectedModalSensorBadges.length }} selected</p></div>
              <div class="view-switch-bar" role="group" aria-label="Device sensor picker">
                <button type="button" :class="{active: deviceSensorPickerView === 'recommended'}" :aria-pressed="deviceSensorPickerView === 'recommended'" @click="deviceSensorPickerView = 'recommended'; deviceSensorSearch = ''; deviceSensorCategoryFilter = []">{{ sensorUsage.size ? 'Most used' : 'Suggested' }}</button>
                <button type="button" :class="{active: deviceSensorPickerView === 'all'}" :aria-pressed="deviceSensorPickerView === 'all'" @click="deviceSensorPickerView = 'all'">Browse all</button>
              </div>
            </div>

            <div v-if="selectedModalSensorBadges.length" class="dsp-selected-strip">
              <button
                v-for="badge in selectedModalSensorBadges"
                :key="badge.kind + ':' + badge.key"
                type="button"
                class="dsp-selected-chip"
                @click="toggleUnifiedSensor(badge)"
              >
                <span>{{ badge.label }}</span>
                <X :size="11" />
              </button>
            </div>

            <div v-if="deviceSensorPickerView === 'all'" class="dsp-toolbar">
              <div class="dsp-search">
                <Search :size="15" />
                <input v-model="deviceSensorSearch" type="search" aria-label="Search device sensors" placeholder="Search sensors…" />
              </div>
              <CustomMultiSelect
                v-model="deviceSensorCategoryFilter"
                :options="deviceSensorCategoryOptions"
                placeholder="Filter Categories (Multi-select)"
                min-width="240px"
              />
              <button type="button" class="outline-button compact" style="min-height:38px;padding:0 12px;font-size:11px" @click="selectVisibleModalSensors">
                Select Visible ({{ visibleDeviceModalSensors.length }})
              </button>
              <button type="button" class="outline-button compact" style="min-height:38px;padding:0 12px;font-size:11px" @click="clearVisibleModalSensors">
                Deselect Visible
              </button>
            </div>

            <div :class="['dsp-grid', {recommended: deviceSensorPickerView === 'recommended'}]">
              <button
                v-for="item in visibleDeviceModalSensors"
                :key="item.uid"
                type="button"
                class="dsp-item"
                :class="{ active: isUnifiedSensorSelected(item) }"
                :aria-pressed="isUnifiedSensorSelected(item)"
                @click="toggleUnifiedSensor(item)"
              >
                <span class="dsp-check">
                  <Check v-if="isUnifiedSensorSelected(item)" :size="12" />
                </span>
                <span class="dsp-item-body">
                  <strong>{{ item.name.replace(' (Continuous)', '') }}</strong>
                  <small v-if="sensorDeviceCount(item)">{{ sensorDeviceCount(item) }} {{ sensorDeviceCount(item) === 1 ? 'device' : 'devices' }}</small>
                  <small v-else>{{ item.categories[0].replace('Core · ', '') }}</small>
                </span>
                <span class="dsp-badge" :class="item.kind">{{ item.kind === 'core' ? 'CORE' : 'PRTG' }}</span>
              </button>
              <div v-if="!visibleDeviceModalSensors.length" class="empty-state" style="grid-column:1/-1;min-height:110px">
                <strong>No sensors match your filter</strong>
                <span>Clear search or category filters above to view all sensors.</span>
              </div>
            </div>

            <details class="device-modal-options">
              <summary>Sensor packs and bulk selection</summary>
              <div class="panel-actions">
                <button type="button" class="outline-button compact" @click="applySensorPack('network')">Add network pack</button>
                <button type="button" class="outline-button compact" @click="applySensorPack('web')">Add web pack</button>
                <button type="button" class="outline-button compact" @click="applySensorPack('infra')">Add infrastructure pack</button>
                <button v-if="selectedModalSensorBadges.length" type="button" class="outline-button compact" @click="clearAllModalSensors">Clear selection</button>
              </div>
            </details>
            <details v-if="deviceHasSensorDefaults" class="device-modal-options">
              <summary>Sensor defaults</summary>
              <div class="field-grid">
                <label v-if="deviceForm.sensors.includes('Database')">Database Engine
                  <div style="margin-top:8px">
                    <CustomSelect
                      v-model="deviceForm.db_type"
                      min-width="100%"
                      :options="[
                        { label: 'PostgreSQL (Default Port: 5432)', value: 'PostgreSQL' },
                        { label: 'MySQL / MariaDB (Default Port: 3306)', value: 'MySQL' },
                        { label: 'Redis (Default Port: 6379)', value: 'Redis' },
                        { label: 'MongoDB (Default Port: 27017)', value: 'MongoDB' }
                      ]"
                    />
                  </div>
                </label>
                <label v-if="deviceForm.sensors.includes('WebSocket')">WebSocket Endpoint URL
                  <input v-model="deviceForm.ws_url" placeholder="wss://stream.example.com/socket" />
                </label>
                <label v-if="deviceForm.sensors.includes('DiskSpace')">Target Partition / Mount Path
                  <input v-model="deviceForm.disk_path" placeholder="/ or /mnt/storage or C:" />
                </label>
                <label v-if="deviceForm.sensors.includes('Snmp')">SNMP Community String
                  <input v-model="deviceForm.snmp_community" placeholder="public" />
                </label>
                <label v-if="deviceForm.sensors.includes('Port') || deviceForm.sensors.includes('Ssh') || deviceForm.sensors.includes('Smtp') || deviceForm.sensors.includes('Ftp')">Specific Target Port
                  <input type="number" v-model.number="deviceForm.port" placeholder="e.g. 22, 25, 21" />
                </label>
                <label v-if="deviceForm.sensors.includes('Http') || deviceForm.sensors.includes('Https') || deviceForm.sensors.includes('HttpLatency') || deviceForm.sensors.includes('SslCert')">Target HTTP/S URL Path
                  <input v-model="deviceForm.http_path" placeholder="https://status.example.com" />
                </label>
              </div>
            </details>
          </div>

          <details class="device-modal-options">
            <summary>Advanced connection settings</summary>
            <div class="field-grid">
              <label>SNMP Version
                <CustomSelect v-model="deviceForm.snmp_version" min-width="100%" :options="snmpVersionOptions" />
              </label>
              <label>Assigned Execution Probe
                <CustomSelect v-model="deviceForm.probe_id" min-width="100%" :options="remoteProbeSelectOptions" />
              </label>
              <label>Vantage Failover Policy
                <CustomSelect v-model="deviceForm.probe_policy" min-width="100%" :options="probePolicyOptions" />
              </label>
              <template v-if="deviceForm.snmp_version === 'v3'">
                <label>SNMPv3 Username <input v-model="deviceForm.snmp_username" placeholder="snmpv3-monitor" /></label>
                <label>SNMPv3 Security Level
                  <CustomSelect v-model="deviceForm.snmp_security_level" min-width="100%" :options="snmpSecLevelOptions" />
                </label>
                <label v-if="deviceForm.snmp_security_level !== 'noAuthNoPriv'">SNMPv3 Auth Protocol
                  <CustomSelect v-model="deviceForm.snmp_auth_protocol" min-width="100%" :options="snmpAuthProtoOptions" />
                </label>
                <label v-if="deviceForm.snmp_security_level !== 'noAuthNoPriv'">SNMPv3 Auth Passphrase <input v-model="deviceForm.snmp_auth_password" type="password" autocomplete="new-password" :placeholder="isEditingDevice ? 'Leave blank to keep existing' : '••••••••'" /></label>
                <label v-if="deviceForm.snmp_security_level === 'authPriv'">SNMPv3 Priv Protocol
                  <CustomSelect v-model="deviceForm.snmp_priv_protocol" min-width="100%" :options="snmpPrivProtoOptions" />
                </label>
                <label v-if="deviceForm.snmp_security_level === 'authPriv'">SNMPv3 Priv Passphrase <input v-model="deviceForm.snmp_priv_password" type="password" autocomplete="new-password" :placeholder="isEditingDevice ? 'Leave blank to keep existing' : '••••••••'" /></label>
              </template>
              <label>WMI / VMware / AWS Access Key ID <input v-model="deviceForm.credential_username" placeholder="Optional WinRM user / AKIA..." /></label>
              <label>WMI / VMware / AWS Secret <input v-model="deviceForm.credential_password" type="password" autocomplete="new-password" :placeholder="isEditingDevice ? 'Leave blank to keep existing' : '••••••••'" /></label>
              <label>AWS / Cloud Region <input v-model="deviceForm.cloud_region" placeholder="us-east-1" /></label>
              <label class="rp-toggle-box device-tls-option">
                <input type="checkbox" v-model="deviceForm.insecure_tls" />
                <span>Allow self-signed TLS</span>
              </label>
            </div>
          </details>

          <button class="signal-button modal-action" @click="addDevice">{{ isEditingDevice ? 'Save changes' : 'Begin monitoring' }} <ArrowRight :size="15" /></button>
        </section>
      </div>
      <div v-if="showUserModal" class="modal-backdrop" @click.self="showUserModal = false"><section class="modal-card" role="dialog" aria-modal="true" aria-labelledby="user-modal-title"><div class="modal-head"><div><small>AUTHENTICATION</small><h2 id="user-modal-title">Create operator</h2></div><button aria-label="Close" @click="showUserModal = false"><X :size="19" /></button></div><div class="field-grid"><label>Username<input v-model="userForm.username" placeholder="Operator ID" autocomplete="new-password" /></label><label>Password<input type="password" v-model="userForm.password" placeholder="••••••••" autocomplete="new-password" /></label></div><div class="field-grid" style="margin-top:20px"><label>Role Template<div style="margin-top:8px"><CustomSelect v-model="userForm.role" min-width="100%" :options="[{ label: 'Admin (Full Access)', value: 'Admin' }, { label: 'Operator (Standard)', value: 'Operator' }, { label: 'Read-Only', value: 'Read-Only' }]" @change="applyUserTemplate" /></div></label></div><div class="sensor-pick"><small>ADVANCED PERMISSIONS</small><div style="flex-direction:column;align-items:flex-start;margin-top:15px"><label style="display:flex;align-items:center;gap:10px;margin-bottom:12px;font-size:12px;text-transform:none"><input type="checkbox" v-model="userForm.permissions.manage_devices" style="width:16px;height:16px;margin:0"> Manage network devices</label><label style="display:flex;align-items:center;gap:10px;margin-bottom:12px;font-size:12px;text-transform:none"><input type="checkbox" v-model="userForm.permissions.view_logs" style="width:16px;height:16px;margin:0"> View and export live event stream</label><label style="display:flex;align-items:center;gap:10px;margin-bottom:12px;font-size:12px;text-transform:none"><input type="checkbox" v-model="userForm.permissions.manage_settings" style="width:16px;height:16px;margin:0"> Modify interface and alert settings</label><label style="display:flex;align-items:center;gap:10px;margin-bottom:12px;font-size:12px;text-transform:none"><input type="checkbox" v-model="userForm.permissions.manage_users" style="width:16px;height:16px;margin:0"> Manage operators and access</label></div></div><button class="signal-button modal-action" @click="saveUser">Create operator <ArrowRight :size="15" /></button></section></div>

      <div v-if="sensorToAttach" class="modal-backdrop" @click.self="!sensorAttachSaving && (sensorToAttach = null)">
        <section class="modal-card sensor-attach-modal" role="dialog" aria-modal="true" aria-labelledby="attach-sensor-title">
          <div class="modal-head">
            <div><small>{{ sensorToAttach.name }}</small><h2 id="attach-sensor-title">Add sensor to device</h2></div>
            <button type="button" aria-label="Close" :disabled="sensorAttachSaving" @click="sensorToAttach = null"><X :size="19" /></button>
          </div>
          <form v-if="sensorAttachDevices.length" class="sensor-attach-form" @submit.prevent="saveCatalogSensor">
            <fieldset class="sensor-attach-picker" :disabled="sensorAttachSaving">
              <legend>Choose a device · {{ sensorAttachDevices.length }} {{ sensorAttachDevices.length === 1 ? 'device' : 'devices' }}</legend>
              <div v-for="[category, options] in sensorAttachGroups" :key="category" class="sensor-attach-group">
                <h3>{{ category }}</h3>
                <label v-for="option in options" :key="option.value" class="sensor-attach-option">
                  <input v-model="sensorAttachDeviceId" type="radio" class="sensor-attach-radio" name="sensor-attach-device" :value="option.value" />
                  <span class="sensor-attach-device"><strong>{{ option.device.name }}</strong><small>{{ option.device.ip }}</small></span>
                  <span v-if="option.existing" class="sensor-badge">Already attached</span>
                </label>
              </div>
            </fieldset>
            <fieldset v-if="selectedSensorAttachDevice" class="sensor-attach-settings" :disabled="sensorAttachSaving">
              <legend>Sensor settings</legend>
              <p v-if="selectedSensorAttachDevice.existing">Save changes to the existing sensor on this device.</p>
              <div class="field-grid">
                <label>Display name
                  <input v-model="sensorAttachForm.label" :placeholder="sensorToAttach.name" />
                </label>
                <label v-for="field in sensorAttachFields" :key="field.key">
                  {{ field.label }}
                  <input v-if="field.type === 'number'" v-model.number="sensorAttachForm[field.key]" type="number" min="1" max="65535" :required="field.required" :placeholder="field.placeholder || 'Use device default'" />
                  <input v-else v-model="sensorAttachForm[field.key]" :type="field.type || 'text'" :required="field.required" :placeholder="field.placeholder || (field.key === 'target' ? selectedSensorAttachDevice.device.ip : undefined)" :autocomplete="field.type === 'password' ? 'new-password' : undefined" />
                </label>
              </div>
            </fieldset>
            <p v-if="sensorAttachError" class="form-error" role="alert">{{ sensorAttachError }}</p>
            <div class="sensor-card-actions sensor-attach-actions">
              <button type="button" class="outline-button compact" :disabled="sensorAttachSaving" @click="sensorToAttach = null">Cancel</button>
              <button type="submit" class="signal-button compact" :disabled="!selectedSensorAttachDevice || sensorAttachSaving">
                {{ sensorAttachSaving ? 'Saving…' : selectedSensorAttachDevice?.existing ? 'Save sensor' : 'Add sensor' }}
              </button>
            </div>
          </form>
          <div v-else class="empty-state">
            <strong>No devices available</strong>
            <button type="button" class="outline-button compact" @click="sensorToAttach = null; go('devices')">Open Devices</button>
          </div>
        </section>
      </div>

      <!-- Sensor Custom Probe Modal -->
      <div v-if="showSensorProbeModal && activeSensorSpec" class="modal-backdrop" @click.self="!runningCustomProbe && (showSensorProbeModal = false)">
        <section class="modal-card modal-wide" role="dialog" aria-modal="true" aria-labelledby="sensor-probe-title">
          <div class="modal-head">
            <div>
              <small>SENSOR TEST</small>
              <h2 id="sensor-probe-title">{{ activeSensorSpec.name }}</h2>
            </div>
            <button type="button" aria-label="Close" :disabled="runningCustomProbe" @click="showSensorProbeModal = false"><X :size="19" /></button>
          </div>
          <form @submit.prevent="executeCustomSensorProbe">
            <div class="field-grid">
              <template v-for="field in probeFields" :key="field.key">
                <label v-if="field.key !== 'community' || sensorProbeForm.snmp_version !== 'v3'">
                  {{ field.label }}
                  <input v-if="field.key === 'port'" v-model.number="sensorProbeForm.port" type="number" min="1" max="65535" :required="field.required" :placeholder="field.placeholder" />
                  <input v-else v-model="sensorProbeForm[field.key]" :type="field.key === 'password' ? 'password' : 'text'" :required="field.required" :placeholder="field.placeholder" :autocomplete="field.key === 'password' ? 'new-password' : undefined" />
                </label>
              </template>
              <template v-if="isSnmpProbe">
                <div class="sensor-directory-field">
                  <span>SNMP version</span>
                  <CustomSelect v-model="sensorProbeForm.snmp_version" label="SNMP version" min-width="0" :options="snmpVersionOptions" />
                </div>
                <template v-if="sensorProbeForm.snmp_version === 'v3'">
                  <label>SNMPv3 username <input v-model="sensorProbeForm.snmp_username" required /></label>
                  <div class="sensor-directory-field">
                    <span>Security level</span>
                    <CustomSelect v-model="sensorProbeForm.snmp_security_level" label="Security level" min-width="0" :options="snmpSecLevelOptions" />
                  </div>
                  <template v-if="sensorProbeForm.snmp_security_level !== 'noAuthNoPriv'">
                    <div class="sensor-directory-field"><span>Authentication protocol</span><CustomSelect v-model="sensorProbeForm.snmp_auth_protocol" label="Authentication protocol" min-width="0" :options="snmpAuthProtoOptions" /></div>
                    <label>Authentication password <input v-model="sensorProbeForm.snmp_auth_password" type="password" autocomplete="new-password" required /></label>
                  </template>
                  <template v-if="sensorProbeForm.snmp_security_level === 'authPriv'">
                    <div class="sensor-directory-field"><span>Privacy protocol</span><CustomSelect v-model="sensorProbeForm.snmp_priv_protocol" label="Privacy protocol" min-width="0" :options="snmpPrivProtoOptions" /></div>
                    <label>Privacy password <input v-model="sensorProbeForm.snmp_priv_password" type="password" autocomplete="new-password" required /></label>
                  </template>
                </template>
              </template>
            </div>
            <label v-if="activeSensorSpec.opt_in_required" class="rp-toggle-box sensor-probe-option">
              <input v-model="sensorProbeForm.allow_opt_in" type="checkbox" required />
              <span>Enable opt-in execution for this test</span>
            </label>
            <details class="sensor-probe-advanced">
              <summary>Advanced options</summary>
              <div class="field-grid">
                <label v-for="field in extraProbeFields" :key="field.key">
                  {{ field.label }}
                  <input v-if="field.key === 'port' || field.key.endsWith('_ms')" v-model.number="sensorProbeForm[field.key]" type="number" :min="field.key === 'port' ? 1 : 0" :max="field.key === 'port' ? 65535 : undefined" :placeholder="field.placeholder" />
                  <input v-else v-model="sensorProbeForm[field.key]" :type="field.key === 'password' ? 'password' : 'text'" :placeholder="field.placeholder" :autocomplete="field.key === 'password' ? 'new-password' : undefined" />
                </label>
              </div>
              <label v-if="activeSensorSpec.id !== 'ssl_tls_certificate'" class="rp-toggle-box sensor-probe-option">
                <input v-model="sensorProbeForm.insecure_tls" type="checkbox" />
                <span>Allow self-signed TLS certificates for this test</span>
              </label>
            </details>
            <p v-if="customProbeError" class="form-error" role="alert">{{ customProbeError }}</p>
            <div v-if="customProbeResult" class="preset-result" style="margin-top:16px">
              <div class="preset-result-head">
                <em :class="['status-pill', {offline: customProbeResult.status === 'down', unreachable: customProbeResult.status === 'unreachable' || customProbeResult.status === 'blocked' || customProbeResult.status === 'warning'}]">
                  <i></i>{{ customProbeResult.status.toUpperCase() }}
                </em>
                <span class="mono">{{ customProbeResult.latency_ms }} ms · {{ customProbeResult.timestamp_utc }}</span>
              </div>
              <div class="preset-summary">{{ customProbeResult.summary }}</div>
              <div v-if="customProbeResult.channels?.length" class="preset-channels">
                <span v-for="ch in customProbeResult.channels" :key="ch.name">
                  <b>{{ ch.name }}:</b> {{ ch.value }} ({{ ch.unit }})
                </span>
              </div>
            </div>
            <button type="submit" class="signal-button modal-action" :disabled="runningCustomProbe">
              <RefreshCw v-if="runningCustomProbe" class="spin" :size="15" />
              <span>{{ runningCustomProbe ? 'Running test…' : 'Run test' }}</span>
              <ArrowRight v-if="!runningCustomProbe" :size="15" />
            </button>
          </form>
        </section>
      </div>
    </template>
  
      <!-- Global Command Palette Modal (Cmd + K) -->
      <div v-if="showCmdPalette" class="cmd-palette-backdrop" @click.self="showCmdPalette = false">
        <div class="cmd-palette">
          <div class="cmd-input-wrap">
            <Search :size="18" style="color: var(--lime);" />
            <input v-model="cmdQuery" placeholder="Type a command or device name... (Esc to close)" autofocus />
            <span style="font-size: 10px; font-family: 'DM Mono', monospace; color: var(--muted); border: 1px solid var(--line); padding: 2px 6px;">ESC</span>
          </div>
          <div class="cmd-results">
            <div v-for="(item, idx) in commandPaletteItems" :key="idx" class="cmd-item" :class="{selected: idx === cmdSelectedIndex}" @click="executeCmdItem(item)">
              <div class="cmd-item-left">
                <component :is="item.icon" :size="16" />
                <span>{{ item.label }}</span>
              </div>
              <ArrowRight :size="14" style="opacity: 0.6;" />
            </div>
            <div v-if="!commandPaletteItems.length" style="padding: 20px; text-align: center; color: var(--muted); font-size: 12px;">
              No matching commands or devices found.
            </div>
          </div>
        </div>
      </div>
</div>
</template>
