<script setup>
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch, nextTick } from 'vue'
import CustomSelect from './CustomSelect.vue'
import CustomMultiSelect from './CustomMultiSelect.vue'
import CustomDatePicker from './CustomDatePicker.vue'
import {
  Activity, ArrowRight, PanelLeftClose, PanelLeftOpen, Bell, Check, ChevronDown, ChevronRight, CircleGauge,
  CloudCog, Database, Download, FileClock, Gauge, LayoutDashboard, LogOut,
  Menu, Mail, Moon, Network, Plus, Radio, RefreshCw, Router, Search, Server, ShieldCheck,
  Signal, Sun, TerminalSquare, Trash2, X, Zap, Settings, Sliders, Layout, Clock,
  PieChart, Wifi, Users, Pencil, Map, BarChart2, Webhook, Eraser, Cpu, HardDrive, Thermometer, Folder,
  ZoomIn, ZoomOut, Maximize2, Calendar
} from 'lucide-vue-next'

const appRoutes = ['dashboard', 'devices', 'sensors', 'map', 'reports', 'integrations', 'logs', 'statuspages', 'settings', 'users', 'discovery', 'system_health']
const brandLogo = '/static/app/rustping-logo.png'
const brandIcon = '/static/app/favicon.png'
const route = ref(window.location.hash.replace('#/', '') || 'login')
const sidebarCollapsed = ref(localStorage.getItem('rustping-sidebar-collapsed') === 'true')
const theme = ref(localStorage.getItem('rustping-theme') || 'light')
const settingsSection = ref('all')
const webhookUrl = ref(localStorage.getItem('rustping-webhook-url') || '')
function toggleSidebar() {
  sidebarCollapsed.value = !sidebarCollapsed.value
  localStorage.setItem('rustping-sidebar-collapsed', sidebarCollapsed.value)
}
const currentUser = ref(null)
const devices = ref([])
const logs = ref([])
const loading = ref(false)
const notice = ref('')
const search = ref('')
const statusFilter = ref('all')
const selectedCategoryFilter = ref('all')

// SLA & Reports Filter State (Real Data + Custom Date Range)
function isoDateOffset(daysAgo) {
  const d = new Date(Date.now() - daysAgo * 86400000)
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
}

const reportPreset = ref('7d')
const reportStartDate = ref(isoDateOffset(7))
const reportEndDate = ref(isoDateOffset(0))
const selectedReportCategory = ref('all')
const selectedReportDevice = ref('all')
const reportLogFilter = ref('all')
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
  logs: []
})

function applyReportPreset(preset) {
  reportPreset.value = preset
  const today = isoDateOffset(0)
  if (preset === 'today') {
    reportStartDate.value = today
    reportEndDate.value = today
  } else if (preset === '7d') {
    reportStartDate.value = isoDateOffset(7)
    reportEndDate.value = today
  } else if (preset === '30d') {
    reportStartDate.value = isoDateOffset(30)
    reportEndDate.value = today
  } else if (preset === 'all') {
    reportStartDate.value = ''
    reportEndDate.value = ''
  }
  loadReportData()
}

function onCustomDateChange() {
  reportPreset.value = 'custom'
  loadReportData()
}

const reportFilteredDevices = computed(() => {
  return devices.value.filter(d => {
    const matchesCat = selectedReportCategory.value === 'all' || d.category === selectedReportCategory.value
    const matchesDev = selectedReportDevice.value === 'all' || d.name === selectedReportDevice.value
    return matchesCat && matchesDev
  })
})

async function loadReportData() {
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
    Object.assign(reportData.summary, data.summary || {})
    reportData.devices = data.devices || []
    reportData.logs = data.logs || []
  } catch {
    reportData.devices = []
    reportData.logs = []
    reportData.summary = { uptime_pct: null, avg_bandwidth_mbps: null, total_checks: 0, passed_checks: 0, failed_checks: 0, online_count: 0, offline_count: 0 }
    flash('Report data is unavailable.')
  } finally {
    reportLoading.value = false
  }
}

const reportDisplayedLogs = computed(() => {
  if (reportLogFilter.value === 'fail') {
    return reportData.logs.filter(l => l.down)
  }
  return reportData.logs
})

function exportReportCsv() {
  const rows = [
    ['Device Name', 'IP Address', 'Category', 'Current Status', 'Total Checks', 'Passed', 'Failed', 'Uptime SLA %', 'Avg Bandwidth (Mbps)', 'Last Checked']
  ]
  reportData.devices.forEach(d => {
    rows.push([
      `"${(d.name || '').replace(/"/g, '""')}"`,
      d.ip,
      `"${(d.category || '').replace(/"/g, '""')}"`,
      d.current_status,
      d.total_checks,
      d.passed_checks,
      d.failed_checks,
      `${d.uptime_pct}%`,
      d.avg_bandwidth_mbps != null ? d.avg_bandwidth_mbps : 'N/A',
      d.last_checked || '—'
    ])
  })
  const csv = rows.map(r => r.join(',')).join('\n')
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `rustping-sla-report-${reportStartDate.value || 'all'}-to-${reportEndDate.value || 'now'}.csv`
  a.click()
  URL.revokeObjectURL(url)
  flash('SLA data report exported as CSV.')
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
  const items = [
    { type: 'nav', label: 'Go to Dashboard', icon: LayoutDashboard, action: () => go('dashboard') },
    { type: 'nav', label: 'Go to Device Inventory', icon: Server, action: () => go('devices') },
    { type: 'nav', label: 'Go to Sensor Lab', icon: CircleGauge, action: () => go('sensors') },
    { type: 'nav', label: 'Go to Network Map', icon: Network, action: () => go('map') },
    { type: 'nav', label: 'Go to SLA Reports', icon: BarChart2, action: () => go('reports') },
    { type: 'nav', label: 'Go to System Telemetry', icon: Cpu, action: () => go('system_health') },
    { type: 'nav', label: 'Go to Auto Discovery', icon: Search, action: () => go('discovery') },
    { type: 'action', label: 'Toggle Light/Dark Theme', icon: Sun, action: () => toggleTheme() },
    { type: 'action', label: 'Add New Device', icon: Plus, action: () => { openAddDeviceModal(); go('devices'); } }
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
const statusPages = ref([])
const appUsers = ref([])
localStorage.removeItem('users')

const loginForm = reactive({ username: 'admin', password: '', error: '' })
const deviceForm = reactive({ name: '', ip: '', category: 'Network', tags: [], tagInput: '', sensors: ['Ping'], prtg_sensors: [], http_path: '', port: null, snmp_community: 'public', parent_device: '', db_type: 'PostgreSQL', ws_url: '', disk_path: '/', custom_category_active: false })
const deviceSensorSearch = ref('')
const deviceSensorCategoryFilter = ref([])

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
  }))
  return [...coreItems, ...prtgItems]
})

const visibleDeviceModalSensors = computed(() => {
  const q = deviceSensorSearch.value.trim().toLowerCase()
  const selectedCats = deviceSensorCategoryFilter.value || []
  return unifiedDeviceSensors.value.filter(item => {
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
const editingDeviceIndex = ref(-1)

const availableCategories = computed(() => {
  const defaults = ['Network', 'Services', 'Storage', 'External', 'Database', 'Security', 'Telemetry']
  const existing = devices.value.map(d => d.category).filter(Boolean)
  return Array.from(new Set([...defaults, ...existing]))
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

async function runNetworkScan() {
  scanningNetwork.value = true
  hasScannedNetwork.value = true
  discoveredDevices.value = []
  const target = (scanSubnet.value || '').trim()
  flash(target ? `Scanning subnet ${target} (1–254)...` : 'Detecting local subnet and scanning (1–254)...')
  try {
    const subnet = encodeURIComponent(target)
    const res = await fetch(`/scan_network?subnet=${subnet}`)
    if (res.ok) {
      const data = await res.json()
      if (data.subnet && !scanSubnet.value) {
        scanSubnet.value = data.subnet
      }
      discoveredDevices.value = (data.hosts || []).map(h => ({...h, added: false}))
      flash(`Network scan complete. ${discoveredDevices.value.length} active device${discoveredDevices.value.length !== 1 ? 's' : ''} discovered.`)
    } else {
      flash('Scan failed. Check subnet format and network access.')
    }
  } catch (e) {
    flash('Scan error: ' + e.message)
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
// SENSOR LAB
// ==========================================
const sensorCatalog = ref([])
const sensorCatalogMeta = reactive({ source: '', retrieved_utc: '', count: 0 })
const sensorPresets = ref([])
const presetResults = reactive({})
const labDemoResults = reactive({})
const runningPresetId = ref('')
const runningAllPresets = ref(false)
const sensorSearch = ref('')
const sensorCategoryFilter = ref('all')
const sensorLifecycleFilter = ref('all')
const showSensorProbeModal = ref(false)
const activeSensorSpec = ref(null)
const runningCustomProbe = ref(false)
const customProbeResult = ref(null)
const sensorProbeForm = reactive({
  sensor_id: '',
  target: '',
  port: null,
  param: '',
  community: 'public',
  username: '',
  password: '',
  warning_ms: null,
  critical_ms: null,
  allow_opt_in: false,
})

const sensorCategoryOptions = computed(() => {
  const cats = new Set()
  sensorCatalog.value.forEach(s => (s.categories || []).forEach(c => cats.add(c)))
  return [
    { label: 'All Categories', value: 'all' },
    ...[...cats].sort().map(c => ({ label: c, value: c }))
  ]
})

const sensorLifecycleOptions = [
  { label: 'All Lifecycles', value: 'all' },
  { label: 'Implemented & Live', value: 'live_verified' },
  { label: 'Integration / Emulator Tested', value: 'integration_tested' },
  { label: 'Fixture / Implemented', value: 'implemented' },
  { label: 'Opt-In Required (Script)', value: 'opt_in' },
  { label: 'Host / External Blocked', value: 'blocked' },
]

const sensorLabStats = computed(() => {
  const all = sensorCatalog.value
  const total = all.length || sensorCatalogMeta.count || 364
  let liveCount = 0
  let emuCount = 0
  let blockedCount = 0
  all.forEach(s => {
    if (s.lifecycle === 'live_verified') liveCount++
    else if (s.lifecycle === 'blocked' || s.lifecycle === 'not_applicable') blockedCount++
    else emuCount++
  })
  const presetValues = Object.values(presetResults)
  const presetsUp = presetValues.filter(r => r.status === 'up' || r.status === 'warning').length
  return { total, liveCount, emuCount, blockedCount, presetsTested: presetValues.length, presetsUp }
})

const filteredCatalogSensors = computed(() => {
  const q = sensorSearch.value.trim().toLowerCase()
  return sensorCatalog.value.filter(s => {
    if (sensorCategoryFilter.value !== 'all' && !(s.categories || []).includes(sensorCategoryFilter.value)) {
      return false
    }
    if (sensorLifecycleFilter.value === 'opt_in' && !s.opt_in_required) return false
    if (sensorLifecycleFilter.value !== 'all' && sensorLifecycleFilter.value !== 'opt_in' && s.lifecycle !== sensorLifecycleFilter.value) {
      return false
    }
    if (!q) return true
    return (
      s.name.toLowerCase().includes(q) ||
      s.id.toLowerCase().includes(q) ||
      (s.adapter || '').toLowerCase().includes(q) ||
      (s.categories || []).some(c => c.toLowerCase().includes(q))
    )
  })
})

async function loadSensorLab() {
  try {
    const [catRes, preRes] = await Promise.all([
      fetch('/api/sensors/catalog'),
      fetch('/api/sensors/test-presets')
    ])
    if (catRes.ok) {
      const data = await catRes.json()
      sensorCatalog.value = Array.isArray(data.sensors) ? data.sensors : []
      sensorCatalogMeta.source = data.source || ''
      sensorCatalogMeta.retrieved_utc = data.retrieved_utc || ''
      sensorCatalogMeta.count = data.count || sensorCatalog.value.length
    }
    if (preRes.ok) {
      sensorPresets.value = await preRes.json()
    }
  } catch (e) {
    console.warn('Failed to load Sensor Lab:', e)
  }
}

async function runSensorPreset(preset) {
  runningPresetId.value = preset.id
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
    if (res.ok) {
      presetResults[preset.id] = await res.json()
    }
  } catch (e) {
    flash('Sensor probe failed: ' + (e?.message || 'network error'))
  } finally {
    runningPresetId.value = ''
  }
}

async function runAllSensorPresets() {
  runningAllPresets.value = true
  try {
    const res = await fetch('/api/sensors/test-all', { method: 'POST' })
    if (res.ok) {
      const results = await res.json()
      sensorPresets.value.forEach((p, idx) => {
        if (results[idx]) presetResults[p.id] = results[idx]
      })
      flash(`Executed ${results.length} pre-configured sensor test items.`)
    }
  } catch {
    flash('Failed to execute test suite.')
  } finally {
    runningAllPresets.value = false
  }
}

async function triggerSamplePushAndPacketTest() {
  try {
    await fetch('/api/sensors/push/sensor-lab-demo', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cpu_pct: 24.5, queue_depth: 3, throughput_rps: 410 })
    })
    await fetch('/api/sensors/packet/syslog_receiver', { method: 'POST' })
    const pushRes = await fetch('/api/sensors/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sensor_id: 'http_push_data', target: 'sensor-lab-demo' })
    })
    const sysRes = await fetch('/api/sensors/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sensor_id: 'syslog_receiver', target: '' })
    })
  if (pushRes.ok) labDemoResults['lab_push_demo'] = await pushRes.json()
    if (sysRes.ok) labDemoResults['lab_syslog_demo'] = await sysRes.json()
    await loadFlowToplists()
    flash('Push ingest + Syslog packet receiver test items verified!')
  } catch {
    flash('Failed to run Push & Packet verification.')
  }
}

// ==========================================
// ENTERPRISE TEMPLATES, TICKETS, PROBES, TOPLISTS & BASELINES
// ==========================================
const deviceTemplates = ref([])
const selectedTemplateId = ref('')
const incidentTickets = ref([])
const logsTab = ref('events')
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

function smartDefaultTarget(spec) {
  const id = (spec?.id || '').toLowerCase()
  const a = (spec?.adapter || '').toLowerCase()
  if (a.includes('http') || a.includes('ssl')) return id.includes('rest') || id.includes('json') ? 'https://api.github.com' : 'https://example.com'
  if (a.includes('dns')) return 'github.com'
  if (a.includes('sntp')) return 'time.google.com'
  if (a.includes('storage_file')) return id.includes('folder') ? 'src' : 'Cargo.toml'
  if (a.includes('os_ssh') || a.includes('internal')) return '127.0.0.1'
  return '8.8.8.8'
}

function openSensorProbeModal(spec) {
  activeSensorSpec.value = spec
  customProbeResult.value = null
  Object.assign(sensorProbeForm, {
    sensor_id: spec.id,
    target: smartDefaultTarget(spec),
    port: spec.default_port || null,
    param: spec.id.includes('content') ? 'Example Domain' : spec.id.includes('file') ? 'RustPing' : '',
    community: 'public',
    username: '',
    password: '',
    warning_ms: null,
    critical_ms: null,
    allow_opt_in: false,
  })
  showSensorProbeModal.value = true
}

async function executeCustomSensorProbe() {
  runningCustomProbe.value = true
  try {
    const res = await fetch('/api/sensors/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(sensorProbeForm)
    })
    if (res.ok) {
      customProbeResult.value = await res.json()
    } else {
      flash('Probe request returned HTTP ' + res.status)
    }
  } catch {
    flash('Failed to execute sensor probe.')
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

function handleGraphMouseMove(e, dataset, titlePrefix, unit, subInfo) {
  const container = e.currentTarget
  const rect = container.getBoundingClientRect()
  const mouseX = Math.min(Math.max(0, e.clientX - rect.left), rect.width)
  const percent = mouseX / rect.width
  const index = Math.min(Math.max(0, Math.floor(percent * dataset.length)), dataset.length - 1)
  const val = dataset[index]

  const timestamp = chartTimestamps.value[index] || new Date().toLocaleTimeString('en-US', { hour12: false })

  let displayVal = val
  if (typeof val === 'number' && unit === 'Mbps') displayVal = `${val.toFixed(1)} Mbps`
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

const chartTimestamps = ref(
  Array.from({ length: 24 }, (_, i) => {
    const d = new Date(Date.now() - (23 - i) * 5 * 1000)
    return d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false })
  })
)

const chartAxisLabels = computed(() => {
  const ts = chartTimestamps.value
  if (!ts.length) return ['--:--', '--:--', '--:--', 'NOW']
  return [ts[0], ts[Math.floor(ts.length * 0.33)], ts[Math.floor(ts.length * 0.66)], ts[ts.length - 1]]
})

const throughputData = ref([])
const throughputMax = computed(() => {
  const max = Math.max(...throughputData.value, 10)
  return Math.ceil(max / 20) * 20
})
const polylinePoints = computed(() => {
  const max = throughputMax.value
  return throughputData.value.map((n, i) => {
    const x = 44 + (i / Math.max(1, throughputData.value.length - 1)) * 504
    const y = 148 - (Math.min(n, max) / max) * 132
    return `${x.toFixed(1)},${y.toFixed(1)}`
  }).join(' ')
})
const polygonPoints = computed(() => `44,148 ${polylinePoints.value} 548,148`)

const latencyData = ref([])
const latencyMax = computed(() => {
  const max = Math.max(...latencyData.value, 20)
  return Math.ceil(max / 20) * 20
})
const latencyPolyline = computed(() => {
  const max = latencyMax.value
  return latencyData.value.map((n, i) => {
    const x = 44 + (i / Math.max(1, latencyData.value.length - 1)) * 504
    const y = 148 - (Math.min(n, max) / max) * 132
    return `${x.toFixed(1)},${y.toFixed(1)}`
  }).join(' ')
})
const latencyPolygon = computed(() => `44,148 ${latencyPolyline.value} 548,148`)

const uptimeHistory = ref([])

const trafficIngress = ref([])
const trafficEgress = ref([])
const trafficMax = computed(() => {
  const max = Math.max(...trafficIngress.value, ...trafficEgress.value, 20)
  return Math.ceil(max / 20) * 20
})
const ingressPolyline = computed(() => {
  const max = trafficMax.value
  return trafficIngress.value.map((n, i) => {
    const x = 36 + (i / Math.max(1, trafficIngress.value.length - 1)) * 316
    const y = 138 - (Math.min(n, max) / max) * 122
    return `${x.toFixed(1)},${y.toFixed(1)}`
  }).join(' ')
})
const ingressPolygon = computed(() => `36,138 ${ingressPolyline.value} 352,138`)
const egressPolyline = computed(() => {
  const max = trafficMax.value
  return trafficEgress.value.map((n, i) => {
    const x = 36 + (i / (trafficEgress.value.length - 1)) * 316
    const y = 138 - (Math.min(n, max) / max) * 122
    return `${x.toFixed(1)},${y.toFixed(1)}`
  }).join(' ')
})
const egressPolygon = computed(() => `36,138 ${egressPolyline.value} 352,138`)

const latestThroughput = computed(() => throughputData.value[throughputData.value.length - 1] ?? '—')
const latestLatency = computed(() => latencyData.value[latencyData.value.length - 1] ?? '—')
const latestIngress = computed(() => trafficIngress.value[trafficIngress.value.length - 1] ?? '—')
const latestEgress = computed(() => trafficEgress.value[trafficEgress.value.length - 1] ?? '—')
const uptimePercent = computed(() => {
  if (!uptimeHistory.value.length) return '—'
  const ok = uptimeHistory.value.filter(Boolean).length
  return ((ok / uptimeHistory.value.length) * 100).toFixed(1)
})

function updateChartMetrics() {
  if (!devices.value.length) return

  const nowTime = new Date().toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false })
  chartTimestamps.value.shift()
  chartTimestamps.value.push(nowTime)

  let totalBw = 0, bwCount = 0, totalLatency = 0, latencyCount = 0

  devices.value.forEach(d => {
    const bwVal = parseFloat(d.bandwidth ?? d.bandwidth_usage ?? d.throughput)
    if (!isNaN(bwVal) && bwVal >= 0) {
      totalBw += bwVal
      bwCount++
    }
    const rawLat = d.response_time || d.last_ping_ms || d.latency
      || (d.http_latency && (d.http_latency.match(/(\d+)\s*ms/i) || [])[1])
      || (d.dns_status && (d.dns_status.match(/(\d+)\s*ms/i) || [])[1])
      || (d.db_status && (d.db_status.match(/(\d+)\s*ms/i) || [])[1])
      || 0
    const latVal = parseFloat(rawLat)
    if (!isNaN(latVal) && latVal > 0) {
      totalLatency += latVal
      latencyCount++
    }
  })

  const append = (series, value) => {
    if (series.value.length >= 24) series.value.shift()
    series.value.push(value)
  }
  if (bwCount) {
    append(throughputData, Number((totalBw / bwCount).toFixed(2)))
    append(trafficIngress, Number(totalBw.toFixed(2)))
  } else {
    throughputData.value = []
    trafficIngress.value = []
  }
  if (latencyCount) append(latencyData, Math.round(totalLatency / latencyCount))
  else latencyData.value = []

  const allUp = devices.value.every(d => d.ping_status === 'Up' || d.ping_status === true)
  append(uptimeHistory, allUp)
}

const categoryStats = computed(() => {
  const source = route.value === 'reports' ? reportFilteredDevices.value : devices.value
  if (!source.length) return []
  const counts = source.reduce((acc, d) => {
    const cat = d.category || 'Uncategorized'
    if (!acc[cat]) acc[cat] = { count: 0, online: 0 }
    acc[cat].count += 1
    if (d.ping_status === 'Up' || d.ping_status === true) acc[cat].online += 1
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

const sensorStats = computed(() => {
  let ping = 0, http = 0, infra = 0, telemetry = 0
  devices.value.forEach(d => {
    const s = Array.isArray(d.sensors) ? d.sensors : []
    if (s.includes('Ping') || s.includes('Jitter') || s.includes('PacketLoss') || s.includes('Dns')) ping++
    if (s.includes('Http') || s.includes('Https') || s.includes('HttpLatency') || s.includes('SslCert') || s.includes('WebSocket')) http++
    if (s.includes('Port') || s.includes('Database') || s.includes('Ssh') || s.includes('Smtp') || s.includes('Ftp') || s.includes('Ntp') || s.includes('Snmp')) infra++
    if (s.includes('CpuLoad') || s.includes('DiskSpace') || s.includes('Bandwidth')) telemetry++
  })
  const total = ping + http + infra + telemetry
  return { ping, http, infra, telemetry, total }
})

let refreshTimer
let inactivityTimer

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
const onlineCount = computed(() => devices.value.filter(d => d.ping_status === 'Up').length)
const offlineCount = computed(() => devices.value.filter(d => d.ping_status === 'Down' || d.ping_status === 'Unreachable').length)
const health = computed(() => devices.value.length ? Math.round((onlineCount.value / devices.value.length) * 100) : null)
const filteredDevices = computed(() => {
  return devices.value.filter(d => {
    const s = search.value.toLowerCase()
    const matchesSearch = !s || d.name.toLowerCase().includes(s) || d.ip.toLowerCase().includes(s) || (d.category && d.category.toLowerCase().includes(s))
    const matchesStatus = statusFilter.value === 'all'
      || (statusFilter.value === 'online' && (d.ping_status === 'Up' || d.ping_status === true))
      || (statusFilter.value === 'offline' && (d.ping_status === 'Down' || d.ping_status === false || d.ping_status === 'Unreachable'))
    const matchesCategory = selectedCategoryFilter.value === 'all' || d.category === selectedCategoryFilter.value
    const matchesTag = selectedTagFilter.value === 'all' || (Array.isArray(d.tags) && d.tags.includes(selectedTagFilter.value))
    return matchesSearch && matchesStatus && matchesCategory && matchesTag
  })
})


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

function makeCurvedPath(x1, y1, x2, y2, curveOffset = 0) {
  const mx = (x1 + x2) / 2
  const my = (y1 + y2) / 2
  const dx = x2 - x1
  const dy = y2 - y1
  const len = Math.hypot(dx, dy) || 1
  const nx = -dy / len
  const ny = dx / len
  const cx = mx + nx * curveOffset
  const cy = my + ny * curveOffset
  return `M ${x1.toFixed(1)} ${y1.toFixed(1)} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}`
}

const mappedTopologyNodes = computed(() => {
  const list = devices.value
  const total = list.length
  if (!total) return { nodes: [], links: [], center: null }

  const width = 1200
  const height = 640
  const cx = width / 2
  const cy = height / 2
  const q = topoSearch.value.trim().toLowerCase()

  const decorate = (d, x, y, extra = {}) => ({
    ...d,
    x,
    y,
    icon: topoNodeIcon(d.category),
    highlighted: !q || d.name.toLowerCase().includes(q) || d.ip.toLowerCase().includes(q) || (d.category || '').toLowerCase().includes(q),
    ...extra
  })

  if (mapView.value === 'ring') {
    const rx = total > 8 ? 440 : 390
    const ry = total > 8 ? 235 : 215
    const nodes = list.map((d, i) => {
      const angle = (i / total) * 2 * Math.PI - Math.PI / 2
      return decorate(d, cx + rx * Math.cos(angle), cy + ry * Math.sin(angle))
    })
    const links = nodes.map((n, i) => {
      const next = nodes[(i + 1) % total]
      const isUp = n.ping_status === 'Up' && next.ping_status === 'Up'
      return {
        id: `ring-${i}`,
        fromIp: n.ip,
        toIp: next.ip,
        d: makeCurvedPath(n.x, n.y, next.x, next.y, 18),
        active: isUp,
        down: n.ping_status === 'Down' || next.ping_status === 'Down'
      }
    })
    return {
      nodes,
      links,
      center: { x: cx, y: cy, label: 'CORE BACKBONE RING', sub: `${onlineCount.value}/${total} Operational` }
    }
  } else if (mapView.value === 'star') {
    const rx = total > 8 ? 445 : 405
    const ry = total > 8 ? 235 : 215
    const nodes = list.map((d, i) => {
      const angle = (i / total) * 2 * Math.PI - Math.PI / 2
      return decorate(d, cx + rx * Math.cos(angle), cy + ry * Math.sin(angle))
    })
    const links = nodes.map((n, i) => ({
      id: `star-${i}`,
      fromIp: 'HUB',
      toIp: n.ip,
      d: makeCurvedPath(cx, cy, n.x, n.y, (i % 2 === 0 ? 1 : -1) * 16),
      active: n.ping_status === 'Up',
      down: n.ping_status === 'Down'
    }))
    return {
      nodes,
      links,
      center: { x: cx, y: cy, label: 'CENTRAL GATEWAY HUB', sub: `${onlineCount.value} Online · ${offlineCount.value} Incidents` }
    }
  } else if (mapView.value === 'grid') {
    const cols = Math.min(total, 4)
    const rows = Math.ceil(total / cols)
    const paddingX = 270
    const paddingY = rows > 2 ? 155 : 195
    const startX = cx - ((cols - 1) * paddingX) / 2
    const startY = cy - ((rows - 1) * paddingY) / 2

    const nodes = list.map((d, i) => {
      const col = i % cols
      const row = Math.floor(i / cols)
      return decorate(d, startX + col * paddingX, startY + row * paddingY)
    })
    const links = []
    nodes.forEach((n, i) => {
      if ((i + 1) % cols !== 0 && i + 1 < total) {
        const next = nodes[i + 1]
        links.push({
          id: `gh-${i}`,
          fromIp: n.ip,
          toIp: next.ip,
          d: makeCurvedPath(n.x, n.y, next.x, next.y, 0),
          active: n.ping_status === 'Up' && next.ping_status === 'Up',
          down: n.ping_status === 'Down' || next.ping_status === 'Down'
        })
      }
      if (i + cols < total) {
        const below = nodes[i + cols]
        links.push({
          id: `gv-${i}`,
          fromIp: n.ip,
          toIp: below.ip,
          d: makeCurvedPath(n.x, n.y, below.x, below.y, 0),
          active: n.ping_status === 'Up' && below.ping_status === 'Up',
          down: n.ping_status === 'Down' || below.ping_status === 'Down'
        })
      }
    })
    return { nodes, links, center: null }
  } else {
    // Hierarchy Tree: Group by explicit parent_device or by Category Tier under Root Hub
    const nodes = []
    const links = []
    const hub = { x: cx, y: 84, label: 'ROOT INFRASTRUCTURE', sub: `${total} Monitored Endpoints` }
    const categories = Array.from(new Set(list.map(d => d.category || 'Network')))

    // Place devices in balanced rows under category headers or parent devices
    const hasParents = list.some(d => d.parent_device && list.some(p => p.name === d.parent_device || p.ip === d.parent_device))
    if (hasParents) {
      const roots = list.filter(d => !d.parent_device || !list.some(p => p.name === d.parent_device || p.ip === d.parent_device))
      const children = list.filter(d => !roots.includes(d))
      const rStep = Math.min(280, (width - 180) / Math.max(roots.length, 1))
      const rStart = cx - ((roots.length - 1) * rStep) / 2
      roots.forEach((d, i) => {
        const rx = rStart + i * rStep
        const ry = 235
        nodes.push(decorate(d, rx, ry, { isRoot: true }))
        links.push({
          id: `th-${i}`,
          fromIp: 'HUB',
          toIp: d.ip,
          d: `M ${hub.x} ${hub.y + 24} C ${hub.x} 160, ${rx} 150, ${rx} ${ry - 24}`,
          active: d.ping_status === 'Up',
          down: d.ping_status === 'Down'
        })
      })
      const cStep = Math.min(240, (width - 140) / Math.max(children.length, 1))
      const cStart = cx - ((children.length - 1) * cStep) / 2
      children.forEach((child, j) => {
        const x = cStart + j * cStep
        const y = 475
        const parentNode = nodes.find(p => p.name === child.parent_device || p.ip === child.parent_device) || nodes[0]
        nodes.push(decorate(child, x, y))
        if (parentNode) {
          links.push({
            id: `tc-${j}`,
            fromIp: parentNode.ip,
            toIp: child.ip,
            d: `M ${parentNode.x} ${parentNode.y + 28} C ${parentNode.x} 355, ${x} 355, ${x} ${y - 28}`,
            active: child.ping_status === 'Up' && parentNode.ping_status === 'Up',
            down: child.ping_status === 'Down'
          })
        }
      })
    } else {
      const catStep = Math.min(310, (width - 160) / Math.max(categories.length, 1))
      const catStart = cx - ((categories.length - 1) * catStep) / 2
      categories.forEach((cat, ci) => {
        const catX = catStart + ci * catStep
        const catY = 230
        const groupDevs = list.filter(d => (d.category || 'Network') === cat)
        // Virtual category gateway pill
        links.push({
          id: `tcat-${ci}`,
          fromIp: 'HUB',
          toIp: `CAT-${cat}`,
          d: `M ${hub.x} ${hub.y + 24} C ${hub.x} 155, ${catX} 145, ${catX} ${catY}`,
          active: groupDevs.some(d => d.ping_status === 'Up'),
          down: groupDevs.every(d => d.ping_status === 'Down')
        })
        groupDevs.forEach((dev, di) => {
          const offsetX = groupDevs.length === 1 ? 0 : (di - (groupDevs.length - 1) / 2) * Math.min(200, catStep / Math.max(groupDevs.length * 0.85, 1))
          const dx = Math.max(120, Math.min(width - 120, catX + offsetX))
          const dy = 415 + (di % 2) * 95
          nodes.push(decorate(dev, dx, dy))
          links.push({
            id: `tdev-${ci}-${di}`,
            fromIp: `CAT-${cat}`,
            toIp: dev.ip,
            d: `M ${catX} ${catY + 14} C ${catX} 310, ${dx} 310, ${dx} ${dy - 26}`,
            active: dev.ping_status === 'Up',
            down: dev.ping_status === 'Down'
          })
        })
      })
    }
    return { nodes, links, center: hub }
  }
})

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
  localStorage.setItem('rustping-theme', theme.value)
  localStorage.setItem('rustping-settings', JSON.stringify(userSettings))
}

function flash(message) {
  notice.value = message
  window.setTimeout(() => { notice.value = '' }, 3200)
}

async function loadDevices() {
  if (!isAuthenticated.value) return
  loading.value = true
  try {
    const response = await fetch('/devices', { headers: { Accept: 'application/json' } })
    if (!response.ok) throw new Error()
    const data = await response.json()
    devices.value = data
    updateChartMetrics()
  } catch {
    devices.value = []
    flash('Device readings are unavailable.')
    updateChartMetrics()
  } finally {
    loading.value = false
  }
}

async function loadLogs() {
  try {
    const response = await fetch('/logs_json', { headers: { Accept: 'application/json' } })
    if (!response.ok) throw new Error()
    logs.value = await response.json()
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

async function loadUsers() {
  if (!currentUser.value?.permissions?.manage_users) return
  const res = await fetch('/api/users')
  appUsers.value = res.ok ? await res.json() : []
}

async function login() {
  loginForm.error = ''
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(loginForm.password))
  const hash = [...new Uint8Array(digest)].map(value => value.toString(16).padStart(2, '0')).join('')

  try {
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: loginForm.username,
        password_hash: hash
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
      resetInactivityTimer()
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
  appUsers.value = []
  devices.value = []
  logs.value = []
  if (inactivityTimer) window.clearTimeout(inactivityTimer)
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
  if ((!deviceForm.sensors || !deviceForm.sensors.length) && (!deviceForm.prtg_sensors || !deviceForm.prtg_sensors.length)) {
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
    port: deviceForm.port ? Number(deviceForm.port) : null,
    snmp_community: deviceForm.snmp_community || null,
    parent_device: deviceForm.parent_device || null,
    http_path: deviceForm.http_path || null
  }
  
  try {
    if (isEditingDevice.value && editingDeviceIndex.value >= 0) {
      const response = await fetch(`/devices/${editingDeviceIndex.value}`, {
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
  } catch {
    flash('Could not save this device.')
    return
  }
  closeDeviceModal()
}

async function openAddDeviceModal() {
  isEditingDevice.value = false
  editingDeviceIndex.value = -1
  deviceSensorSearch.value = ''
  deviceSensorCategoryFilter.value = []
  Object.assign(deviceForm, { name: '', ip: '', category: 'Network', sensors: ['Ping'], prtg_sensors: [], http_path: '', port: null, snmp_community: '', parent_device: '' })
  showDeviceModal.value = true
  if (!sensorCatalog.value.length) await loadSensorLab()
}

async function editDevice(device) {
  isEditingDevice.value = true
  editingDeviceIndex.value = devices.value.indexOf(device)
  deviceSensorSearch.value = ''
  deviceSensorCategoryFilter.value = []
  Object.assign(deviceForm, {
    name: device.name,
    ip: device.ip,
    category: device.category,
    sensors: [...(device.sensors || [])],
    prtg_sensors: [...(device.prtg_sensors || [])],
    http_path: device.http_path || '',
    port: device.port || null,
    snmp_community: device.snmp_community || '',
    parent_device: device.parent_device || ''
  })
  showDeviceModal.value = true
  if (!sensorCatalog.value.length) await loadSensorLab()
}

function closeDeviceModal() {
  showDeviceModal.value = false
  deviceSensorSearch.value = ''
  deviceSensorCategoryFilter.value = []
  Object.assign(deviceForm, { name: '', ip: '', category: 'Network', sensors: ['Ping'], prtg_sensors: [], http_path: '', port: null, snmp_community: '', parent_device: '' })
}

async function deleteDevice(device) {
  const sourceIndex = devices.value.indexOf(device)
  if (sourceIndex < 0 || !window.confirm(`Stop monitoring ${device.name}?`)) return
  try {
    const response = await fetch(`/devices/${sourceIndex}`, { method: 'DELETE' })
    if (!response.ok) throw new Error()
  } catch { flash('Device removal failed.'); return }
  devices.value.splice(sourceIndex, 1)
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
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(userForm.password))
  const hash = [...new Uint8Array(digest)].map(value => value.toString(16).padStart(2, '0')).join('')

  try {
    const res = await fetch('/api/users', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: userForm.username,
        email: `${userForm.username}@rustping.local`,
        password_hash: hash,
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
  const oldDigest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(changePasswordForm.old_password))
  const oldHash = [...new Uint8Array(oldDigest)].map(v => v.toString(16).padStart(2, '0')).join('')
  
  const newDigest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(changePasswordForm.new_password))
  const newHash = [...new Uint8Array(newDigest)].map(v => v.toString(16).padStart(2, '0')).join('')

  try {
    const res = await fetch('/api/user/change-password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: currentUser.value?.username || 'admin',
        old_password_hash: oldHash,
        new_password_hash: newHash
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

async function saveWebhookConfig() {
  const cleanUrl = webhookUrl.value.trim()
  localStorage.setItem('rustping-webhook-url', cleanUrl)
  try {
    await fetch('/api/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        graph_style: userSettings.graphStyle || 'Area',
        density: userSettings.density || 'Comfortable',
        refresh_rate: Number(userSettings.refreshRate || 5000),
        time_format: userSettings.timeFormat || '24h',
        site_name: 'RustPing Console',
        alert_emails_enabled: true,
        webhook_url: cleanUrl || null,
        escalation_minutes: 0
      })
    })
  } catch { /* fallback localStorage */ }
  flash(cleanUrl ? 'Webhook URL persisted to database & active alerts.' : 'Webhook URL cleared.')
}

function formatStatus(device) {
  if (device.ping_status === 'Paused (Dependency)') return 'Paused (Dep)'
  return device.ping_status === 'Down' ? 'Offline' : device.ping_status === 'Unreachable' ? 'Unreachable' : device.ping_status === 'Up' ? 'Operational' : 'Checking'
}

function exportLogs() {
  window.location.href = '/export_log?format=csv'
}

function handleHash() {
  let next = window.location.hash.replace('#/', '')
  if (!next || next === 'home') next = isAuthenticated.value ? 'dashboard' : 'login'
  route.value = appRoutes.includes(next) && !isAuthenticated.value ? 'login' : next
}

async function refreshData() {
  await loadDevices()
  await loadNotifications()
  if (route.value === 'logs' || route.value === 'dashboard') { await loadLogs(); await loadTickets() }
  if (route.value === 'system_health') await loadSystemInfo()
  if (route.value === 'reports') { await loadReportData(); await loadChannelBaselines() }
  if (route.value === 'sensors') { await loadSensorLab(); await loadFlowToplists() }
  if (route.value === 'devices') { await loadSensorLab(); await loadDeviceTemplates() }
  if (route.value === 'integrations') await loadRemoteProbes()
}

watch(route, async next => {
  if (!appRoutes.includes(next)) return
  await loadDevices()
  await loadNotifications()
  if (next === 'logs' || next === 'dashboard') { await loadLogs(); await loadTickets() }
  if (next === 'system_health') await loadSystemInfo()
  if (next === 'reports') { await loadReportData(); await loadChannelBaselines() }
  if (next === 'sensors') { await loadSensorLab(); await loadFlowToplists() }
  if (next === 'devices') { await loadSensorLab(); await loadDeviceTemplates() }
  if (next === 'integrations') await loadRemoteProbes()
  if (next === 'statuspages') {
    try {
      const res = await fetch('/api/status-pages')
      if (!res.ok) throw new Error()
      statusPages.value = await res.json()
    } catch { statusPages.value = []; flash('Status pages are unavailable.') }
  }
  if (next === 'settings') await loadEmailConfig()
  if (next === 'discovery') await detectLocalSubnet()
})

watch(userSettings, (val) => {
  localStorage.setItem('rustping-settings', JSON.stringify(val))
  if (refreshTimer) {
    window.clearInterval(refreshTimer)
    refreshTimer = window.setInterval(() => isApp.value && isAuthenticated.value && refreshData(), val.refreshRate)
  }
}, { deep: true })

function resetInactivityTimer() {
  if (inactivityTimer) window.clearTimeout(inactivityTimer)
  if (isAuthenticated.value) {
    inactivityTimer = window.setTimeout(() => {
      logout()
      flash('Session expired due to inactivity.')
    }, 2 * 60 * 1000)
  }
}

function handleActivity() {
  if (isAuthenticated.value) {
    resetInactivityTimer()
  }
}

onMounted(async () => {
  try {
    const session = await fetch('/api/session')
    if (session.ok) { currentUser.value = await session.json(); await loadUsers() }
  } catch { currentUser.value = null }
  window.addEventListener('keydown', handleGlobalKeydown)
  document.addEventListener('click', handleNotifOutsideClick)

  window.addEventListener('hashchange', handleHash)
  handleHash()
  if (isAuthenticated.value) {
    loadDevices()
    loadNotifications()
    loadSystemInfo()
    resetInactivityTimer()
  }
  refreshTimer = window.setInterval(() => isApp.value && isAuthenticated.value && refreshData(), userSettings.refreshRate)
  
  window.addEventListener('mousemove', handleActivity)
  window.addEventListener('keydown', handleActivity)
  window.addEventListener('click', handleActivity)
})

onBeforeUnmount(() => {
  window.removeEventListener('hashchange', handleHash)
  window.removeEventListener('keydown', handleGlobalKeydown)
  document.removeEventListener('click', handleNotifOutsideClick)
  window.clearInterval(refreshTimer)
  
  window.removeEventListener('mousemove', handleActivity)
  window.removeEventListener('keydown', handleActivity)
  window.removeEventListener('click', handleActivity)
  if (inactivityTimer) window.clearTimeout(inactivityTimer)
})
</script>

<template>
  <div class="site" :class="[isApp ? `theme-${theme.toLowerCase()}` : 'theme-dark', `density-${(userSettings.density || 'Comfortable').toLowerCase()}`]">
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
          <svg class="brand-mark" viewBox="0 0 32 32" aria-hidden="true"><polygon class="brand-mark-bg" points="9,2 23,2 30,9 30,23 23,30 9,30 2,23 2,9" /><circle class="brand-mark-wave" cx="16" cy="16" r="2.3" /><path class="brand-mark-wave-stroke" d="M11.8 11.8a6 6 0 0 0 0 8.4M20.2 11.8a6 6 0 0 1 0 8.4M8.6 8.6a10.5 10.5 0 0 0 0 14.8M23.4 8.6a10.5 10.5 0 0 1 0 14.8" fill="none" stroke-width="2" stroke-linecap="round" /></svg>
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
          <svg class="brand-mark" viewBox="0 0 32 32" aria-hidden="true"><polygon class="brand-mark-bg" points="9,2 23,2 30,9 30,23 23,30 9,30 2,23 2,9" /><circle class="brand-mark-wave" cx="16" cy="16" r="2.3" /><path class="brand-mark-wave-stroke" d="M11.8 11.8a6 6 0 0 0 0 8.4M20.2 11.8a6 6 0 0 1 0 8.4M8.6 8.6a10.5 10.5 0 0 0 0 14.8M23.4 8.6a10.5 10.5 0 0 1 0 14.8" fill="none" stroke-width="2" stroke-linecap="round" /></svg>
          <span class="brand-wordmark"><b>RUST</b><em>PING</em></span>
        </span>
        <div><a href="#system">System</a><a href="#interface">Interface</a><a href="#features">Features</a><a href="#faq">Questions</a></div>
        <small>© 2026 RustPing. Open source under MIT.</small>
      </footer>
    </template>

    <template v-else-if="route === 'login'">
      <main class="auth-page">
        <button class="auth-brand brand-lockup" @click="go('home')">
          <svg class="brand-mark" viewBox="0 0 32 32" aria-hidden="true"><polygon class="brand-mark-bg" points="9,2 23,2 30,9 30,23 23,30 9,30 2,23 2,9" /><circle class="brand-mark-wave" cx="16" cy="16" r="2.3" /><path class="brand-mark-wave-stroke" d="M11.8 11.8a6 6 0 0 0 0 8.4M20.2 11.8a6 6 0 0 1 0 8.4M8.6 8.6a10.5 10.5 0 0 0 0 14.8M23.4 8.6a10.5 10.5 0 0 1 0 14.8" fill="none" stroke-width="2" stroke-linecap="round" /></svg>
          <span class="brand-wordmark auth-wordmark"><b>RUST</b><em>PING</em></span>
        </button>
        <section class="auth-copy"><div class="eyebrow"><span></span> Secure network console</div><h1>Signal is waiting.<br /><em>Step inside.</em></h1><p>One protected surface for the health, history, and control of your network.</p><div class="auth-metric"><span><Signal :size="18" /></span><div><small>SERVICE STATUS</small><strong>Monitoring engine ready</strong></div><i class="live-dot"></i></div></section>
        <section class="login-panel"><div><small>AUTHENTICATION / 01</small><h2>Welcome back.</h2><p>Use your RustPing operator credentials.</p></div><form @submit.prevent="login"><label>Username<input v-model="loginForm.username" autocomplete="username" placeholder="Operator ID" /></label><label>Password<input v-model="loginForm.password" type="password" autocomplete="current-password" placeholder="••••••••" /></label><p v-if="loginForm.error" class="form-error" role="alert">{{ loginForm.error }}</p><button class="signal-button" type="submit">Enter console <ArrowRight :size="16" /></button></form></section>
      </main>
    </template>

    <template v-else>
      <div :class="['app-shell', {collapsed: sidebarCollapsed}]">
        <div v-if="mobileMenu" class="sidebar-backdrop" @click="mobileMenu = false"></div>
        <aside :class="['app-sidebar', {open: mobileMenu, collapsed: sidebarCollapsed}]">
          <div class="side-brand-wrap">
            <button class="side-brand brand-lockup" aria-label="RustPing console" @click="go('dashboard')">
              <svg class="brand-mark" viewBox="0 0 32 32" aria-hidden="true"><polygon class="brand-mark-bg" points="9,2 23,2 30,9 30,23 23,30 9,30 2,23 2,9" /><circle class="brand-mark-wave" cx="16" cy="16" r="2.3" /><path class="brand-mark-wave-stroke" d="M11.8 11.8a6 6 0 0 0 0 8.4M20.2 11.8a6 6 0 0 1 0 8.4M8.6 8.6a10.5 10.5 0 0 0 0 14.8M23.4 8.6a10.5 10.5 0 0 1 0 14.8" fill="none" stroke-width="2" stroke-linecap="round" /></svg>
              <span v-if="!sidebarCollapsed" class="brand-wordmark"><b>RUST</b><em>PING</em></span>
            </button>
            <button class="sidebar-collapse-btn" title="Toggle Compact Sidebar" @click="toggleSidebar">
              <PanelLeftClose v-if="!sidebarCollapsed" :size="16" />
              <PanelLeftOpen v-else :size="16" />
            </button>
          </div>
          
          <nav>
            <button :class="{active: route === 'dashboard'}" title="Overview" @click="go('dashboard')"><LayoutDashboard :size="18" /><span v-if="!sidebarCollapsed">Overview</span></button>
            <button :class="{active: route === 'devices'}" title="Devices" @click="go('devices')"><Server :size="18" /><span v-if="!sidebarCollapsed">Devices</span> <b v-if="!sidebarCollapsed">{{ devices.length }}</b></button>
            <button :class="{active: route === 'sensors'}" title="Sensor Lab" @click="go('sensors')"><CircleGauge :size="18" /><span v-if="!sidebarCollapsed">Sensor Lab</span> <b v-if="!sidebarCollapsed">{{ sensorLabStats.total }}</b></button>
            <button :class="{active: route === 'discovery'}" title="Auto Discovery" @click="go('discovery')"><Search :size="18" /><span v-if="!sidebarCollapsed">Auto Discovery</span></button>
            <button :class="{active: route === 'system_health'}" title="Host System" @click="go('system_health')"><Cpu :size="18" /><span v-if="!sidebarCollapsed">Host System</span></button>
            <button :class="{active: route === 'map'}" title="Topology Map" @click="go('map')"><Map :size="18" /><span v-if="!sidebarCollapsed">Topology Map</span></button>
            <button :class="{active: route === 'reports'}" title="Reports" @click="go('reports')"><BarChart2 :size="18" /><span v-if="!sidebarCollapsed">Reports</span></button>
            <button :class="{active: route === 'statuspages'}" title="Status pages" @click="go('statuspages')"><Radio :size="18" /><span v-if="!sidebarCollapsed">Status pages</span></button>
            <button v-if="currentUser?.permissions?.view_logs" :class="{active: route === 'logs'}" title="Event Stream" @click="go('logs')"><TerminalSquare :size="18" /><span v-if="!sidebarCollapsed">Event stream</span></button>
            <button v-if="currentUser?.permissions?.manage_settings" :class="{active: route === 'settings' && settingsSection === 'smtp'}" title="SMTP Alerts" @click="settingsSection = 'smtp'; go('settings')"><Mail :size="18" /><span v-if="!sidebarCollapsed">SMTP Alerts</span></button>
            <button v-if="currentUser?.permissions?.manage_settings" :class="{active: route === 'settings' && settingsSection !== 'smtp'}" title="Settings" @click="settingsSection = 'all'; go('settings')"><Settings :size="18" /><span v-if="!sidebarCollapsed">Settings</span></button>
            <button v-if="currentUser?.permissions?.manage_settings" :class="{active: route === 'integrations'}" title="Integrations" @click="go('integrations')"><Webhook :size="18" /><span v-if="!sidebarCollapsed">Integrations</span></button>
            <button v-if="currentUser?.permissions?.manage_users" :class="{active: route === 'users'}" title="Operators" @click="go('users')"><Users :size="18" /><span v-if="!sidebarCollapsed">Operators</span></button>
          </nav>
          <div class="side-bottom"><button :title="theme === 'dark' ? 'Light mode' : 'Dark mode'" @click="toggleTheme"><Sun v-if="theme === 'dark'" :size="17" /><Moon v-else :size="17" /><span v-if="!sidebarCollapsed">{{ theme === 'dark' ? 'Light' : 'Dark' }} mode</span></button><button title="Sign out" @click="logout"><LogOut :size="17" /><span v-if="!sidebarCollapsed">Sign out</span></button><div class="operator" :title="currentUser?.username"><span>{{ currentUser?.username?.slice(0,1).toUpperCase() }}</span><div v-if="!sidebarCollapsed"><strong>{{ currentUser?.username }}</strong><small>{{ currentUser?.role }} operator</small></div></div></div>
        </aside>
        <div class="app-body">
          <svg width="0" height="0" style="position:absolute">
            <defs>
              <linearGradient id="chartGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#38bdf8" stop-opacity="0.8"/><stop offset="100%" stop-color="#38bdf8" stop-opacity="0.0"/></linearGradient>
              <linearGradient id="latencyGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#cfff33" stop-opacity="0.8"/><stop offset="100%" stop-color="#cfff33" stop-opacity="0.0"/></linearGradient>
            </defs>
          </svg>
          <header class="app-topbar">
            <button class="mobile-toggle" aria-label="Toggle navigation" @click="mobileMenu = !mobileMenu"><Menu :size="20" /></button>
            <div class="app-breadcrumb"><span>RUSTPING</span><ChevronRight :size="13" /><b>{{ route }}</b></div>
            <div ref="notifArea" class="top-actions">
              <button aria-label="Refresh data" @click="refreshData"><RefreshCw :class="{spin: loading}" :size="17" /></button>
              <button aria-label="Notifications" @click="showNotificationWindow = !showNotificationWindow; if (showNotificationWindow) loadNotifications()">
                <Bell :size="17" /><i v-if="notifications.length > 0"></i>
              </button>

              <!-- Notification Window Dropdown (Synced with SQLite) -->
              <div v-if="showNotificationWindow" class="notification-popover">
                <div class="notification-card">
                  <div class="notification-head">
                    <div>
                      <small>SYSTEM ALERTS · {{ notifications.length }}</small>
                      <h2>Notifications</h2>
                    </div>
                    <div style="display:flex;align-items:center;gap:6px">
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
                <button v-if="currentUser?.permissions?.manage_devices" class="signal-button compact" @click="openAddDeviceModal"><Plus :size="15" /> Add device</button>
              </div>
              <section class="metric-grid">
                <article :title="`Total monitored targets: ${devices.length}`" @click="go('devices')"><div><small>TOTAL DEVICES</small><strong>{{ devices.length }}</strong></div><span><Server :size="18" /></span><p><b>{{ devices.length }}</b> active monitors</p></article>
                <article :title="`Operational devices: ${onlineCount} (${health == null ? 'no data' : health + '% healthy'})`" @click="go('devices'); statusFilter = 'online'"><div><small>OPERATIONAL</small><strong>{{ onlineCount }}</strong></div><span><Signal :size="18" /></span><p><b>{{ health == null ? '—' : health + '%' }}</b> network health</p></article>
                <article :title="`Active incidents: ${offlineCount} offline`" @click="go('devices'); statusFilter = 'offline'"><div><small>INCIDENTS</small><strong>{{ offlineCount.toString().padStart(2,'0') }}</strong></div><span class="warn"><Bell :size="18" /></span><p :class="{danger: offlineCount}">{{ offlineCount ? 'Requires attention' : 'No active incidents' }}</p></article>
                <article :title="`Rolling uptime: ${uptimePercent}%`"><div><small>UPTIME</small><strong>{{ uptimePercent }}<sup>%</sup></strong></div><span><CircleGauge :size="18" /></span><p><b>{{ sensorStats.total }}</b> active probes</p></article>
              </section>
              <section class="dashboard-grid">
                <!-- Row 1: Balanced 6 + 6 Time-Series Charts -->
                <article class="panel span-6">
                  <div class="panel-title">
                    <div><small>NETWORK LOAD</small><h2>Throughput</h2></div>
                    <span>{{ latestThroughput }} Mbps</span>
                  </div>
                  <div class="chart-box" :class="(userSettings.graphStyle || 'Area').toLowerCase()" @mousemove="handleGraphMouseMove($event, throughputData, 'THROUGHPUT', 'Mbps', 'Network Load | Optimal')" @mouseleave="hideGraphHover">
                    <template v-if="userSettings.graphStyle === 'Bar'">
                      <div class="y-scale"><span>{{ throughputMax }}</span><span>{{ Math.round(throughputMax / 2) }}</span><span>0</span></div>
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
                        <text x="36" y="86" class="chart-y-label">{{ Math.round(throughputMax / 2) }}</text>
                        <text x="36" y="151" class="chart-y-label">0</text>
                        <polygon v-if="userSettings.graphStyle === 'Area'" :points="polygonPoints" class="chart-area-primary" />
                        <polyline :points="polylinePoints" fill="none" stroke="var(--accent)" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round" />
                      </svg>
                    </template>
                  </div>
                  <div class="axis"><span v-for="(lbl, idx) in chartAxisLabels" :key="idx">{{ lbl }}</span></div>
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
                  <div class="panel-title"><div><small>BANDWIDTH</small><h2>Network Traffic</h2></div><span>LIVE</span></div>
                  <div class="chart-box compact" @mousemove="handleGraphMouseMove($event, trafficIngress, 'INGRESS TRAFFIC', 'Mbps', `Egress: ${latestEgress} Mbps`)" @mouseleave="hideGraphHover">
                    <svg viewBox="0 0 364 152" class="svg-chart">
                      <line x1="36" y1="16" x2="352" y2="16" class="chart-grid-line" />
                      <line x1="36" y1="77" x2="352" y2="77" class="chart-grid-line" />
                      <line x1="36" y1="138" x2="352" y2="138" class="chart-axis-line" />
                      <text x="30" y="20" class="chart-y-label">{{ trafficMax }}</text>
                      <text x="30" y="81" class="chart-y-label">{{ Math.round(trafficMax / 2) }}</text>
                      <text x="30" y="141" class="chart-y-label">0</text>
                      <polygon :points="ingressPolygon" class="chart-area-primary" />
                      <polyline :points="ingressPolyline" fill="none" stroke="var(--accent)" stroke-width="2.2" stroke-linejoin="round" />
                      <polygon :points="egressPolygon" class="chart-area-blue" />
                      <polyline :points="egressPolyline" fill="none" stroke="var(--blue)" stroke-width="2" stroke-dasharray="4 3" stroke-linejoin="round" />
                    </svg>
                  </div>
                  <div class="health-legend">
                    <span><i></i>Ingress <b>{{ latestIngress }} Mbps</b></span>
                    <span><i style="background:var(--blue)"></i>Egress <b>{{ latestEgress }} Mbps</b></span>
                  </div>
                </article>

                <article class="panel span-4">
                  <div class="panel-title"><div><small>CAPABILITIES</small><h2>Sensors Active</h2></div><span>{{ sensorStats.total }} TOTAL</span></div>
                  <div class="sensor-bars-wrap">
                    <div class="cat-row">
                      <div class="cat-label"><strong>Network (Ping / DNS / Jitter)</strong><span>{{ sensorStats.ping }}</span></div>
                      <div class="cat-bar"><i :style="{ width: `${sensorStats.total ? Math.round((sensorStats.ping / sensorStats.total) * 100) : 0}%` }"></i></div>
                    </div>
                    <div class="cat-row">
                      <div class="cat-label"><strong>Web &amp; SSL (HTTP / HTTPS / WS)</strong><span>{{ sensorStats.http }}</span></div>
                      <div class="cat-bar"><i class="bar-blue" :style="{ width: `${sensorStats.total ? Math.round((sensorStats.http / sensorStats.total) * 100) : 0}%` }"></i></div>
                    </div>
                    <div class="cat-row">
                      <div class="cat-label"><strong>Ports &amp; Infra (DB / SSH / SMTP)</strong><span>{{ sensorStats.infra }}</span></div>
                      <div class="cat-bar"><i class="bar-amber" :style="{ width: `${sensorStats.total ? Math.round((sensorStats.infra / sensorStats.total) * 100) : 0}%` }"></i></div>
                    </div>
                    <div class="cat-row">
                      <div class="cat-label"><strong>Host Telemetry (CPU / Disk / BW)</strong><span>{{ sensorStats.telemetry }}</span></div>
                      <div class="cat-bar"><i :style="{ width: `${sensorStats.total ? Math.round((sensorStats.telemetry / sensorStats.total) * 100) : 0}%` }"></i></div>
                    </div>
                  </div>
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
                      <span :class="['status-pill', {offline: device.ping_status === 'Down', unreachable: device.ping_status === 'Unreachable'}]"><i></i>{{ formatStatus(device) }}</span>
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
              </section>
            </template>

            <template v-else-if="route === 'devices'">
              <div class="page-title"><div><h1>Monitored devices</h1><p>Manage every target and the checks assigned to it.</p></div><button v-if="currentUser?.permissions?.manage_devices" class="signal-button compact" @click="openAddDeviceModal"><Plus :size="15" /> Add device</button></div>

              <!-- Integrated Category Filter Bar -->
              <div class="view-switch-bar" style="margin-bottom: 12px; width: 100%;">
                <button :class="{active: selectedCategoryFilter === 'all'}" @click="selectedCategoryFilter = 'all'">All Categories ({{ devices.length }})</button>
                <button v-for="cat in categoryStats" :key="cat.name" :class="{active: selectedCategoryFilter === cat.name}" @click="selectedCategoryFilter = cat.name">
                  {{ cat.name }} ({{ cat.count }})
                </button>
              </div>

              <div class="table-tools"><label><Search :size="16" /><input v-model="search" placeholder="Search name, IP, or category" /></label><div><button :class="{active: statusFilter === 'all'}" @click="statusFilter = 'all'">All Status</button><button :class="{active: statusFilter === 'online'}" @click="statusFilter = 'online'">Online</button><button :class="{active: statusFilter === 'offline'}" @click="statusFilter = 'offline'">Offline</button></div></div>
              <section class="data-table"><div class="table-row table-head"><span>Device</span><span>Address</span><span>Category</span><span>Sensors</span><span>Status</span><span style="display:flex;justify-content:flex-end;"></span></div><div v-for="device in filteredDevices" :key="device.ip" class="table-row"><span class="device-cell"><i :class="{offline: device.ping_status === 'Down', unreachable: device.ping_status === 'Unreachable'}"></i><b>{{ device.name }}</b></span><span class="mono">{{ device.ip }}</span><span>{{ device.category }}</span><span class="sensor-list" :title="deviceSensorSummaryBadges(device).join(', ')"><b v-for="sensor in deviceSensorSummaryBadges(device).slice(0, 4)" :key="sensor">{{ sensor }}</b><b v-if="deviceSensorSummaryBadges(device).length > 4">+{{ deviceSensorSummaryBadges(device).length - 4 }} more</b></span><span><em :class="['status-pill', {offline: device.ping_status === 'Down', unreachable: device.ping_status === 'Unreachable'}]"><i></i>{{ formatStatus(device) }}</em></span><span style="display:flex;justify-content:flex-end;gap:5px;"><button v-if="currentUser?.permissions?.manage_devices" class="icon-button" :aria-label="`Edit ${device.name}`" @click="editDevice(device)"><Pencil :size="15" /></button><button v-if="currentUser?.permissions?.manage_devices" class="icon-button danger-button" :aria-label="`Delete ${device.name}`" @click="deleteDevice(device)"><Trash2 :size="15" /></button></span></div><div v-if="!filteredDevices.length" class="empty-state"><Search :size="24" /><strong>No devices found</strong><span>Try another search or filter.</span></div></section>
            </template>

            <template v-else-if="route === 'sensors'">
              <div class="page-title">
                <div>
                  <h1>Sensor Lab</h1>
                  <p>Live protocol collectors, pre-configured test items, and searchable sensor catalog.</p>
                </div>
                <div style="display:flex;gap:10px;flex-wrap:wrap">
                  <button class="outline-button compact" @click="triggerSamplePushAndPacketTest">
                    <Zap :size="14" /> Test Push &amp; Syslog
                  </button>
                  <button class="signal-button compact" :disabled="runningAllPresets" @click="runAllSensorPresets">
                    <RefreshCw :class="{spin: runningAllPresets}" :size="14" /> {{ runningAllPresets ? 'Running Suite...' : 'Run All Test Items' }}
                  </button>
                </div>
              </div>

              <!-- Sensor Coverage KPI Strip -->
              <section class="metric-grid" style="margin-bottom:20px">
                <article><div><small>SENSOR CATALOG</small><strong>{{ sensorLabStats.total }}</strong></div><span><CircleGauge :size="19" /></span></article>
                <article><div><small>LIVE NETWORK COLLECTORS</small><strong>{{ sensorLabStats.liveCount }}</strong></div><span><Signal :size="19" /></span><p>ICMP, HTTP, TLS, DNS, SNTP, TCP &amp; Local</p></article>
                <article><div><small>EMULATOR / WIRE PROBES</small><strong>{{ sensorLabStats.emuCount }}</strong></div><span><Server :size="19" /></span><p>MQTT, Modbus, OPC UA, LDAP, DB, HL7</p></article>
                <article><div><small>PRE-BUILT TEST SUITE</small><strong>{{ sensorLabStats.presetsUp }}<sup>/{{ sensorPresets.length || 12 }}</sup></strong></div><span><ShieldCheck :size="19" /></span><p><b>{{ sensorLabStats.presetsTested }}</b> executed in session</p></article>
              </section>

              <!-- Dedicated Pre-Configured Test Items Area -->
              <section class="panel" style="margin-bottom:20px">
                <div class="panel-title">
                  <div>
                    <small>DEDICATED TEST BENCH</small>
                    <h2>Pre-Configured Sensor Test Items ({{ sensorPresets.length }})</h2>
                  </div>
                  <div style="display:flex;gap:8px;align-items:center">
                    <span v-if="labDemoResults['lab_push_demo']" class="status-pill"><Check :size="11" /> Push: {{ labDemoResults['lab_push_demo'].summary }}</span>
                    <span v-if="labDemoResults['lab_syslog_demo']" class="status-pill"><Check :size="11" /> Syslog: {{ labDemoResults['lab_syslog_demo'].summary }}</span>
                  </div>
                </div>
                <div class="sensor-preset-grid">
                  <article v-for="preset in sensorPresets" :key="preset.id" class="sensor-preset-card">
                    <div class="preset-top">
                      <div>
                        <span class="preset-kind">{{ preset.kind.toUpperCase() }}</span>
                        <h3>{{ preset.label }}</h3>
                      </div>
                      <button class="signal-button compact" style="min-height:30px;padding:0 12px;font-size:11px" :disabled="runningPresetId === preset.id || runningAllPresets" @click="runSensorPreset(preset)">
                        <RefreshCw v-if="runningPresetId === preset.id" class="spin" :size="12" />
                        <span>{{ runningPresetId === preset.id ? 'Testing' : 'Run Test' }}</span>
                      </button>
                    </div>
                    <p class="preset-desc">{{ preset.description }}</p>
                    <div class="preset-meta">
                      <span class="mono">{{ preset.sensor_id }}</span>
                      <span class="mono">{{ preset.target }}{{ preset.port ? ':' + preset.port : '' }}</span>
                    </div>
                    <div v-if="presetResults[preset.id]" class="preset-result">
                      <div class="preset-result-head">
                        <em :class="['status-pill', {offline: presetResults[preset.id].status === 'down', unreachable: presetResults[preset.id].status === 'unreachable' || presetResults[preset.id].status === 'blocked' || presetResults[preset.id].status === 'warning'}]">
                          <i></i>{{ presetResults[preset.id].status.toUpperCase() }}
                        </em>
                        <span class="mono">{{ presetResults[preset.id].latency_ms }} ms</span>
                      </div>
                      <div class="preset-summary">{{ presetResults[preset.id].summary }}</div>
                      <div v-if="presetResults[preset.id].channels?.length" class="preset-channels">
                        <span v-for="ch in presetResults[preset.id].channels.slice(0, 4)" :key="ch.name">
                          <b>{{ ch.name }}:</b> {{ ch.value }}
                        </span>
                      </div>
                    </div>
                  </article>
                </div>
              </section>

              <!-- 364-Sensor Complete Registry Table -->
              <section class="panel">
                <div class="panel-title">
                  <div>
                    <small>SENSOR CATALOG</small>
                    <h2>All {{ sensorLabStats.total }} Sensors ({{ filteredCatalogSensors.length }} shown)</h2>
                  </div>
                  <span>REAL PROTOCOLS ONLY</span>
                </div>
                <div class="table-tools" style="margin-top:14px;flex-wrap:wrap;gap:12px">
                  <label style="flex:1;min-width:240px">
                    <Search :size="16" />
                    <input v-model="sensorSearch" placeholder="Search sensor name, ID, category, or adapter (e.g. ping, mqtt, ssl, snmp, modbus)" />
                  </label>
                  <div style="display:flex;gap:10px;flex-wrap:wrap">
                    <CustomSelect v-model="sensorCategoryFilter" min-width="210px" :options="sensorCategoryOptions" />
                    <CustomSelect v-model="sensorLifecycleFilter" min-width="210px" :options="sensorLifecycleOptions" />
                  </div>
                </div>
                <div class="data-table" style="max-height:560px;overflow-y:auto">
                  <div class="table-row sensor-catalog-row table-head">
                    <span>Sensor Name</span>
                    <span>Categories</span>
                    <span>Collector Adapter</span>
                    <span>Lifecycle</span>
                    <span>Defaults</span>
                    <span style="text-align:right">Probe Test</span>
                  </div>
                  <div v-for="spec in filteredCatalogSensors" :key="spec.id" class="table-row sensor-catalog-row">
                    <span class="sensor-name-cell">
                      <b>{{ spec.name }}</b>
                      <small class="mono">{{ spec.id }}<em v-if="spec.beta" class="beta-tag">BETA</em></small>
                    </span>
                    <span class="sensor-list"><b v-for="cat in spec.categories" :key="cat">{{ cat }}</b></span>
                    <span class="mono" style="font-size:11px">{{ spec.adapter }}</span>
                    <span>
                      <em :class="['status-pill', {unreachable: spec.lifecycle === 'blocked', offline: spec.opt_in_required}]">
                        <i></i>{{ spec.lifecycle }}
                      </em>
                    </span>
                    <span class="mono" style="font-size:11px">
                      {{ spec.default_port ? ':' + spec.default_port : 'auto' }} · {{ spec.default_interval_secs }}s
                    </span>
                    <span style="text-align:right">
                      <button class="outline-button compact" style="min-height:28px;padding:0 12px;font-size:11px" @click="openSensorProbeModal(spec)">
                        Test Sensor
                      </button>
                    </span>
                  </div>
                  <div v-if="!filteredCatalogSensors.length" class="empty-state">
                    <Search :size="24" />
                    <strong>No matching sensors</strong>
                    <span>Clear your search or category filter to inspect all 364 sensors.</span>
                  </div>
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
                    <div v-if="!flowToplists.top_talkers?.length" style="font-size:12px;color:var(--muted);padding:12px 0">Send UDP NetFlow/Syslog packets or click "Test Push &amp; Syslog".</div>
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

            <template v-else-if="route === 'discovery'">
              <div class="page-title">
                <div><h1>Network Subnet Scanner</h1><p>Automatically discover active IP targets, hostnames, and open ports on your network.</p></div>
                <button class="signal-button compact" :disabled="scanningNetwork" @click="runNetworkScan">
                  <RefreshCw :class="{spin: scanningNetwork}" :size="15" /> {{ scanningNetwork ? 'Scanning...' : 'Scan Subnet' }}
                </button>
              </div>

              <section class="table-tools">
                <label><Search :size="15" /><input v-model="scanSubnet" placeholder="Target Subnet CIDR (e.g. 192.168.1.0/24 — leave blank to auto-detect)" /></label>
                <div><button class="active" :disabled="scanningNetwork" @click="runNetworkScan">{{ scanningNetwork ? 'Scanning...' : 'Run Scan' }}</button></div>
              </section>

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
                    <div v-if="!flowToplists.top_talkers?.length" style="font-size:12px;color:var(--muted);padding:12px 0">Send UDP NetFlow/Syslog packets or click "Test Push &amp; Syslog".</div>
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
                <div><h1>Network Map</h1><p>Interactive live topology, link health, and dependency mapping.</p></div>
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
                            down: node.ping_status === 'Down' || node.ping_status === false,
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
                          <span :class="['topo-dot', { down: node.ping_status === 'Down', unreachable: node.ping_status === 'Unreachable' }]"></span>
                        </div>
                        <div class="topo-rich-meta">
                          <span>{{ node.category }}</span>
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
                    <Map :size="36" style="margin-bottom: 15px; opacity: 0.5" />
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
              <div class="report-filter-bar">
                <div class="view-switch-bar">
                  <button :class="{active: reportPreset === 'today'}" @click="applyReportPreset('today')">Today</button>
                  <button :class="{active: reportPreset === '7d'}" @click="applyReportPreset('7d')">7 Days</button>
                  <button :class="{active: reportPreset === '30d'}" @click="applyReportPreset('30d')">30 Days</button>
                  <button :class="{active: reportPreset === 'all'}" @click="applyReportPreset('all')">All Time</button>
                </div>

                <div class="report-filter-controls">
                  <div class="filter-field">
                    <span>From</span>
                    <CustomDatePicker v-model="reportStartDate" placeholder="Start date" @change="onCustomDateChange" />
                  </div>
                  <div class="filter-field">
                    <span>To</span>
                    <CustomDatePicker v-model="reportEndDate" placeholder="End date" @change="onCustomDateChange" />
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
                      :options="[{ label: `All Devices (${devices.length})`, value: 'all' }, ...devices.map(d => ({ label: d.name, value: d.name }))]"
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
                <section class="metric-grid" style="margin-bottom: 16px;">
                  <article><div><small>REPORT PERIOD</small><strong class="report-period-val">{{ reportData.summary.start_date || 'All' }} &rarr; {{ reportData.summary.end_date || 'Now' }}</strong></div><span><Calendar :size="18" /></span><p><b>{{ reportData.summary.device_count }}</b> monitored hosts in scope</p></article>
                  <article><div><small>OVERALL SLA UPTIME</small><strong>{{ reportData.summary.uptime_pct ?? '—' }}<sup>%</sup></strong></div><span><ShieldCheck :size="18" /></span><p><b>{{ reportData.summary.passed_checks }}</b> of {{ reportData.summary.total_checks }} checks passed</p></article>
                  <article><div><small>FAILED CHECKS</small><strong>{{ reportData.summary.failed_checks }}</strong></div><span class="warn"><Bell :size="18" /></span><p :class="{danger: reportData.summary.failed_checks > 0}">{{ reportData.summary.failed_checks > 0 ? 'Incidents recorded in period' : 'Zero failures in period' }}</p></article>
                  <article><div><small>AVG THROUGHPUT</small><strong>{{ reportData.summary.avg_bandwidth_mbps ?? '—' }} <sup>Mbps</sup></strong></div><span><Activity :size="18" /></span><p><b>{{ reportData.summary.online_count }}</b> online · {{ reportData.summary.offline_count }} offline</p></article>
                </section>

                <!-- Per-Device SLA Data Report Table -->
                <article class="panel span-12" style="margin-bottom: 16px;">
                  <div class="panel-title">
                    <div><small>DEVICE AVAILABILITY BREAKDOWN</small><h2>Per-Device SLA Report</h2></div>
                    <span>{{ reportData.devices.length }} HOSTS</span>
                  </div>
                  <div class="data-table" style="border: 0;">
                    <div class="table-row report-device-row table-head">
                      <span>Device</span><span>IP Address</span><span>Category</span><span>Status</span><span>Checks</span><span>Passed / Failed</span><span>SLA Uptime</span><span>Avg BW</span><span>Last Checked</span>
                    </div>
                    <div v-for="dev in reportData.devices" :key="dev.name + dev.ip" class="table-row report-device-row">
                      <span class="device-cell"><i :class="{offline: dev.current_status === 'Down' || dev.current_status === 'Unreachable'}"></i><b>{{ dev.name }}</b></span>
                      <span class="mono">{{ dev.ip }}</span>
                      <span>{{ dev.category }}</span>
                      <span><em :class="['status-pill', {offline: dev.current_status === 'Down', unreachable: dev.current_status === 'Unreachable'}]"><i></i>{{ dev.current_status }}</em></span>
                      <span class="mono">{{ dev.total_checks }}</span>
                      <span class="mono"><b style="color:var(--lime)">{{ dev.passed_checks }}</b> / <b :style="{color: dev.failed_checks > 0 ? 'var(--danger)' : 'var(--muted)'}">{{ dev.failed_checks }}</b></span>
                      <span style="display:flex;align-items:center;gap:8px;">
                        <div class="cat-bar" style="flex:1;min-width:52px;"><i :style="{ width: `${dev.uptime_pct}%`, background: dev.uptime_pct >= 99 ? 'var(--lime)' : dev.uptime_pct >= 80 ? '#f59e0b' : 'var(--danger)' }"></i></div>
                        <b class="mono">{{ dev.uptime_pct == null ? '—' : dev.uptime_pct + '%' }}</b>
                      </span>
                      <span class="mono">{{ dev.avg_bandwidth_mbps != null ? `${dev.avg_bandwidth_mbps} Mbps` : '—' }}</span>
                      <span class="mono">{{ dev.last_checked }}</span>
                    </div>
                    <div v-if="!reportData.devices.length" class="empty-state" style="min-height: 140px;">
                      <strong>No devices match the selected filters</strong>
                      <span>Adjust Category or Device filter above.</span>
                    </div>
                  </div>
                </article>

                <!-- Visual Summary Charts -->
                <section class="dashboard-grid" style="margin-bottom: 16px;">
                  <article class="panel span-4 report-panel">
                    <div class="panel-title"><div><small>NETWORK LATENCY</small><h2>Global Ping Response</h2></div><span>{{ latestLatency }} ms</span></div>
                    <div class="chart-box compact" @mousemove="handleGraphMouseMove($event, latencyData, 'LATENCY', 'ms', 'Probe Response Time')" @mouseleave="hideGraphHover">
                      <svg viewBox="0 0 560 164" class="svg-chart">
                        <line x1="44" y1="16" x2="548" y2="16" class="chart-grid-line" />
                        <line x1="44" y1="82" x2="548" y2="82" class="chart-grid-line" />
                        <line x1="44" y1="148" x2="548" y2="148" class="chart-axis-line" />
                        <text x="36" y="20" class="chart-y-label">{{ latencyMax }}</text>
                        <text x="36" y="86" class="chart-y-label">{{ Math.round(latencyMax / 2) }}</text>
                        <text x="36" y="151" class="chart-y-label">0</text>
                        <polygon :points="latencyPolygon" class="chart-area-blue" />
                        <polyline :points="latencyPolyline" fill="none" stroke="var(--blue)" stroke-width="2.2" stroke-linejoin="round" />
                      </svg>
                    </div>
                  </article>
                  <article class="panel span-4 report-panel">
                    <div class="panel-title"><div><small>BANDWIDTH</small><h2>Aggregated Throughput</h2></div><span>{{ latestThroughput }} Mbps</span></div>
                    <div class="chart-box compact" @mousemove="handleGraphMouseMove($event, throughputData, 'THROUGHPUT', 'Mbps', 'Network Load')" @mouseleave="hideGraphHover">
                      <svg viewBox="0 0 560 164" class="svg-chart">
                        <line x1="44" y1="16" x2="548" y2="16" class="chart-grid-line" />
                        <line x1="44" y1="82" x2="548" y2="82" class="chart-grid-line" />
                        <line x1="44" y1="148" x2="548" y2="148" class="chart-axis-line" />
                        <text x="36" y="20" class="chart-y-label">{{ throughputMax }}</text>
                        <text x="36" y="86" class="chart-y-label">{{ Math.round(throughputMax / 2) }}</text>
                        <text x="36" y="151" class="chart-y-label">0</text>
                        <polygon :points="polygonPoints" class="chart-area-primary" />
                        <polyline :points="polylinePoints" fill="none" stroke="var(--accent)" stroke-width="2.2" stroke-linejoin="round" />
                      </svg>
                    </div>
                  </article>
                  <article class="panel span-4 report-panel">
                    <div class="panel-title"><div><small>INVENTORY</small><h2>Category Distribution</h2></div><span>{{ reportFilteredDevices.length }} HOSTS</span></div>
                    <div class="stat-list">
                      <div v-for="cat in categoryStats" :key="cat.name" class="stat-row">
                        <span>{{ cat.name }}</span>
                        <div class="stat-bar"><i :style="{ width: cat.percent + '%' }"></i></div>
                        <b>{{ cat.count }}</b>
                      </div>
                    </div>
                  </article>
                </section>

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
                    <label style="grid-column: span 2">Webhook URL<input v-model="webhookUrl" placeholder="https://example.com/api/webhook" /></label>
                  </div>
                  <div style="margin-top: 20px"><button class="signal-button compact" @click="saveWebhookConfig">Save webhook</button></div>
                </article>
                <article class="panel settings-card full-width">
                  <div class="settings-title"><span><Server :size="19" /></span><div><h2>Distributed &amp; Edge Probes</h2><p>Monitor remote collector heartbeats across branch offices, VPCs, or DMZ segments.</p></div></div>
                  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:14px">
                    <span class="mono" style="font-size:12px">{{ remoteProbes.length }} registered remote probes</span>
                    <button class="outline-button compact" @click="registerLocalEdgeProbe">Send Probe Heartbeat</button>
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

            <template v-else-if="route === 'logs'">
              <div class="page-title">
                <div><h1>Live event stream &amp; Incidents</h1><p>Raw evidence from active network checks plus automated operator incident tickets.</p></div>
                <div style="display:flex;gap:10px;flex-wrap:wrap">
                  <div class="view-switch-bar">
                    <button :class="{active: logsTab === 'events'}" @click="logsTab = 'events'">Event Stream</button>
                    <button :class="{active: logsTab === 'tickets'}" @click="logsTab = 'tickets'; loadTickets()">Incident Tickets ({{ openTicketsCount }})</button>
                  </div>
                  <button v-if="currentUser?.permissions?.manage_settings" class="outline-button danger-button" style="color:var(--red);border-color:var(--red);" @click="clearLogs"><Eraser :size="15" /> Clear Logs</button>
                  <button class="outline-button" @click="exportLogs"><Download :size="15" /> Export CSV</button>
                </div>
              </div>
              <template v-if="logsTab === 'tickets'">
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
                  <button :class="{active: logStatusFilter === 'all'}" @click="logStatusFilter = 'all'">All Logs</button>
                  <button :class="{active: logStatusFilter === 'success'}" @click="logStatusFilter = 'success'">Success (OK)</button>
                  <button :class="{active: logStatusFilter === 'fail'}" @click="logStatusFilter = 'fail'">Failures (FAIL)</button>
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
                <button :class="{active: settingsSection === 'security'}" @click="settingsSection = 'security'">Security</button>
              </div>
              <section class="settings-grid">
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

                <!-- Appearance Settings -->
                <article v-if="settingsSection === 'all' || settingsSection === 'appearance'" class="panel settings-card full-width">
                  <div class="settings-title"><span><Sliders :size="19" /></span><div><h2>Interface &amp; Appearance</h2><p>Customize visualization modes and spatial density.</p></div></div>
                  <div class="settings-row">
                    <div class="setting-item">
                      <label>Graph Style</label>
                      <div class="view-switch-bar">
                        <button :class="{active: userSettings.graphStyle === 'Bar'}" @click="userSettings.graphStyle = 'Bar'">Bar Chart</button>
                        <button :class="{active: userSettings.graphStyle === 'Line'}" @click="userSettings.graphStyle = 'Line'">Line Chart</button>
                        <button :class="{active: userSettings.graphStyle === 'Area'}" @click="userSettings.graphStyle = 'Area'">Area Chart</button>
                      </div>
                    </div>
                    <div class="setting-item">
                      <label>Data Density</label>
                      <div class="view-switch-bar">
                        <button :class="{active: userSettings.density === 'Comfortable'}" @click="userSettings.density = 'Comfortable'">Comfortable</button>
                        <button :class="{active: userSettings.density === 'Compact'}" @click="userSettings.density = 'Compact'">Compact</button>
                      </div>
                    </div>
                    <div class="setting-item">
                      <label>Color Theme</label>
                      <button class="outline-button" style="min-height:36px;padding:0 16px" @click="toggleTheme">{{ theme === 'dark' ? 'Dark Mode' : 'Light Mode' }}</button>
                    </div>
                  </div>
                </article>

                <!-- Behavior Settings -->
                <article v-if="settingsSection === 'all' || settingsSection === 'appearance'" class="panel settings-card full-width">
                  <div class="settings-title"><span><Sliders :size="19" /></span><div><h2>Monitoring Behavior</h2><p>Data polling and formatting preferences.</p></div></div>
                  <div class="settings-row">
                    <div class="setting-item">
                      <label>Poll Interval</label>
                      <div class="view-switch-bar">
                        <button :class="{active: userSettings.refreshRate === 5000}" @click="userSettings.refreshRate = 5000">5s (Default)</button>
                        <button :class="{active: userSettings.refreshRate === 10000}" @click="userSettings.refreshRate = 10000">10s</button>
                        <button :class="{active: userSettings.refreshRate === 30000}" @click="userSettings.refreshRate = 30000">30s</button>
                        <button :class="{active: userSettings.refreshRate === 60000}" @click="userSettings.refreshRate = 60000">1m</button>
                      </div>
                    </div>
                    <div class="setting-item">
                      <label>Time Format</label>
                      <div class="view-switch-bar">
                        <button :class="{active: userSettings.timeFormat === '24h'}" @click="userSettings.timeFormat = '24h'">24-Hour Clock</button>
                        <button :class="{active: userSettings.timeFormat === '12h'}" @click="userSettings.timeFormat = '12h'">12-Hour (AM/PM)</button>
                      </div>
                    </div>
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

            <template v-else-if="route === 'statuspages'">
              <div class="page-title"><h1>Status pages</h1></div>
              <p v-if="!statusPages.length">No status pages available.</p>
              <article v-for="page in statusPages" :key="page.id" class="panel">
                <h2><a :href="'/status/' + encodeURIComponent(page.slug)">{{ page.title }}</a></h2>
                <p>{{ page.description }}</p><small>{{ page.is_public ? 'Public' : 'Private' }}</small>
              </article>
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
                    <div v-if="!flowToplists.top_talkers?.length" style="font-size:12px;color:var(--muted);padding:12px 0">Send UDP NetFlow/Syslog packets or click "Test Push &amp; Syslog".</div>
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
        </div>
      </div>

      <div v-if="showDeviceModal" class="modal-backdrop" @click.self="closeDeviceModal">
        <section class="modal-card modal-wide" role="dialog" aria-modal="true" aria-labelledby="device-modal-title">
          <div class="modal-head"><div><small>{{ isEditingDevice ? 'EDIT MONITOR' : 'NEW MONITOR' }}</small><h2 id="device-modal-title">{{ isEditingDevice ? 'Edit device' : 'Add a device' }}</h2></div><button aria-label="Close" @click="closeDeviceModal"><X :size="19" /></button></div>
          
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

          <div class="device-sensor-picker">
            <div class="dsp-header">
              <div>
                <small>ATTACHED SENSORS ({{ selectedModalSensorBadges.length }} SELECTED · {{ unifiedDeviceSensors.length }} AVAILABLE)</small>
              </div>
              <div class="dsp-quick-packs">
                <span>Quick Packs:</span>
                <button type="button" @click="applySensorPack('network')">+ Network</button>
                <button type="button" @click="applySensorPack('web')">+ Web &amp; SSL</button>
                <button type="button" @click="applySensorPack('infra')">+ Infra &amp; DB</button>
                <button v-if="selectedModalSensorBadges.length" type="button" class="danger-link" @click="clearAllModalSensors">Clear All</button>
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

            <div class="dsp-toolbar">
              <div class="dsp-search">
                <Search :size="15" />
                <input v-model="deviceSensorSearch" placeholder="Search all sensors (e.g. Ping, SSL, SNMP, Modbus, PostgreSQL, HTTP)..." />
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

            <div class="dsp-grid">
              <button
                v-for="item in visibleDeviceModalSensors"
                :key="item.uid"
                type="button"
                class="dsp-item"
                :class="{ active: isUnifiedSensorSelected(item) }"
                @click="toggleUnifiedSensor(item)"
              >
                <span class="dsp-check">
                  <Check v-if="isUnifiedSensorSelected(item)" :size="12" />
                </span>
                <span class="dsp-item-body">
                  <strong>{{ item.name }}</strong>
                  <small>{{ item.categories[0] }} · {{ item.adapter }}</small>
                </span>
                <span class="dsp-badge" :class="item.kind">{{ item.kind === 'core' ? 'CORE' : 'PRTG' }}</span>
              </button>
              <div v-if="!visibleDeviceModalSensors.length" class="empty-state" style="grid-column:1/-1;min-height:110px">
                <strong>No sensors match your filter</strong>
                <span>Clear search or category filters above to view all sensors.</span>
              </div>
            </div>

            <!-- Dynamic Specific Options per Selected Sensor -->
            <div v-if="deviceForm.sensors.length > 0" style="margin-top:20px;padding-top:16px;border-top:1px solid var(--line)">
              <small style="color:var(--lime);display:block;margin-bottom:12px">SPECIFIC SENSOR CONFIGURATION</small>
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
            </div>
          </div>

          <button class="signal-button modal-action" @click="addDevice">{{ isEditingDevice ? 'Save changes' : 'Begin monitoring' }} <ArrowRight :size="15" /></button>
        </section>
      </div>
      <div v-if="showUserModal" class="modal-backdrop" @click.self="showUserModal = false"><section class="modal-card" role="dialog" aria-modal="true" aria-labelledby="user-modal-title"><div class="modal-head"><div><small>AUTHENTICATION</small><h2 id="user-modal-title">Create operator</h2></div><button aria-label="Close" @click="showUserModal = false"><X :size="19" /></button></div><div class="field-grid"><label>Username<input v-model="userForm.username" placeholder="Operator ID" autocomplete="new-password" /></label><label>Password<input type="password" v-model="userForm.password" placeholder="••••••••" autocomplete="new-password" /></label></div><div class="field-grid" style="margin-top:20px"><label>Role Template<div style="margin-top:8px"><CustomSelect v-model="userForm.role" min-width="100%" :options="[{ label: 'Admin (Full Access)', value: 'Admin' }, { label: 'Operator (Standard)', value: 'Operator' }, { label: 'Read-Only', value: 'Read-Only' }]" @change="applyUserTemplate" /></div></label></div><div class="sensor-pick"><small>ADVANCED PERMISSIONS</small><div style="flex-direction:column;align-items:flex-start;margin-top:15px"><label style="display:flex;align-items:center;gap:10px;margin-bottom:12px;font-size:12px;text-transform:none"><input type="checkbox" v-model="userForm.permissions.manage_devices" style="width:16px;height:16px;margin:0"> Manage network devices</label><label style="display:flex;align-items:center;gap:10px;margin-bottom:12px;font-size:12px;text-transform:none"><input type="checkbox" v-model="userForm.permissions.view_logs" style="width:16px;height:16px;margin:0"> View and export live event stream</label><label style="display:flex;align-items:center;gap:10px;margin-bottom:12px;font-size:12px;text-transform:none"><input type="checkbox" v-model="userForm.permissions.manage_settings" style="width:16px;height:16px;margin:0"> Modify interface and alert settings</label><label style="display:flex;align-items:center;gap:10px;margin-bottom:12px;font-size:12px;text-transform:none"><input type="checkbox" v-model="userForm.permissions.manage_users" style="width:16px;height:16px;margin:0"> Manage operators and access</label></div></div><button class="signal-button modal-action" @click="saveUser">Create operator <ArrowRight :size="15" /></button></section></div>

      <!-- Sensor Custom Probe Modal -->
      <div v-if="showSensorProbeModal && activeSensorSpec" class="modal-backdrop" @click.self="showSensorProbeModal = false">
        <section class="modal-card modal-wide" role="dialog" aria-modal="true" aria-labelledby="sensor-probe-title">
          <div class="modal-head">
            <div>
              <small>SENSOR PROBE RUNNER · {{ activeSensorSpec.adapter }}</small>
              <h2 id="sensor-probe-title">{{ activeSensorSpec.name }}</h2>
            </div>
            <button aria-label="Close" @click="showSensorProbeModal = false"><X :size="19" /></button>
          </div>
          <p style="font-size:12px;color:var(--muted);margin:0 0 14px">{{ activeSensorSpec.notes }}</p>
          <div class="field-grid">
            <label>Target Host / URL / File Path
              <input v-model="sensorProbeForm.target" placeholder="e.g. 8.8.8.8 or https://example.com" />
            </label>
            <label>Port (Optional)
              <input type="number" v-model.number="sensorProbeForm.port" placeholder="Default port" />
            </label>
            <label>Parameter (Keyword / JSON key / OID / Share / Cmd)
              <input v-model="sensorProbeForm.param" placeholder="Optional sensor parameter" />
            </label>
            <label>SNMP Community (if SNMP)
              <input v-model="sensorProbeForm.community" placeholder="public" />
            </label>
            <label>Warning Threshold (ms)
              <input type="number" v-model.number="sensorProbeForm.warning_ms" placeholder="e.g. 150" />
            </label>
            <label>Critical Threshold (ms)
              <input type="number" v-model.number="sensorProbeForm.critical_ms" placeholder="e.g. 500" />
            </label>
          </div>
          <label v-if="activeSensorSpec.opt_in_required || activeSensorSpec.beta" style="display:flex;align-items:center;gap:8px;margin-top:14px;font-size:12px">
            <input type="checkbox" v-model="sensorProbeForm.allow_opt_in" style="width:16px;height:16px;margin:0" />
            Explicitly authorize Beta / Opt-In execution for this probe
          </label>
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
          <button class="signal-button modal-action" :disabled="runningCustomProbe" @click="executeCustomSensorProbe">
            <RefreshCw v-if="runningCustomProbe" class="spin" :size="15" />
            <span>{{ runningCustomProbe ? 'Running Live Probe...' : 'Run Sensor Probe' }}</span>
            <ArrowRight v-if="!runningCustomProbe" :size="15" />
          </button>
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
