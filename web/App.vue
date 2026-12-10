<script setup>
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch, nextTick } from 'vue'
import CustomSelect from './CustomSelect.vue'
import InfoPage from './InfoPage.vue'
import CustomMultiSelect from './CustomMultiSelect.vue'
import CustomDatePicker from './CustomDatePicker.vue'
import {
  Activity, ArrowRight, BarChart2, Calendar, ChevronsLeft, Bell, Check, ChevronDown, ChevronRight, CircleGauge,
  CloudCog, Database, Eraser, Eye, EyeOff, FolderPlus, History, Info, LayoutDashboard, LayoutGrid, LogOut,
  Map as MapIcon, Menu, Moon, Network, Pause, Pencil, Plus, RefreshCw, Router, Search, Server, Settings, ShieldCheck,
  Signal, Sun, TerminalSquare, Trash2, Users, Webhook, Wifi, X,
  Cpu, HardDrive, Thermometer, Folder, GripVertical, ZoomIn, ZoomOut, Maximize2
} from 'lucide-vue-next'
import { confirmState, askConfirm, askPrompt, submitDialog, cancelDialog } from './confirmDialog.js'
import DeepDiscoveryPanel from './DeepDiscoveryPanel.vue'
import HostMetricChart from './HostMetricChart.vue'
import CustomBoardsView from './CustomBoardsView.vue'
import AlertRulesView from './AlertRulesView.vue'
import DeliveryHistoryView from './DeliveryHistoryView.vue'
import RestartPanel from './RestartPanel.vue'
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
const ACCENT_PRESETS = [
  { id: 'emerald', label: 'Emerald', solid: '#15803d', hover: '#166534', chartLight: '#16a34a', softLight: '#ecfdf5', borderLight: '#bbf7d0', tintLight: '#dcfce7', darkBright: '#4ade80', chartDark: '#22c55e', softDark: 'rgba(34, 197, 94, 0.12)', borderDark: 'rgba(34, 197, 94, 0.34)', tintDark: '#dcfce7', ring: 'rgba(21, 128, 61, 0.16)' },
  { id: 'cobalt', label: 'Cobalt Blue', solid: '#1d4ed8', hover: '#1e40af', chartLight: '#2563eb', softLight: '#eff6ff', borderLight: '#bfdbfe', tintLight: '#dbeafe', darkBright: '#60a5fa', chartDark: '#3b82f6', softDark: 'rgba(59, 130, 246, 0.14)', borderDark: 'rgba(59, 130, 246, 0.36)', tintDark: '#dbeafe', ring: 'rgba(29, 78, 216, 0.16)' },
  { id: 'indigo', label: 'Royal Indigo', solid: '#4338ca', hover: '#3730a3', chartLight: '#4f46e5', softLight: '#eef2ff', borderLight: '#c7d2fe', tintLight: '#e0e7ff', darkBright: '#818cf8', chartDark: '#6366f1', softDark: 'rgba(99, 102, 241, 0.14)', borderDark: 'rgba(99, 102, 241, 0.36)', tintDark: '#e0e7ff', ring: 'rgba(67, 56, 202, 0.16)' },
  { id: 'violet', label: 'Vivid Violet', solid: '#6d28d9', hover: '#5b21b6', chartLight: '#7c3aed', softLight: '#f5f3ff', borderLight: '#ddd6fe', tintLight: '#ede9fe', darkBright: '#a78bfa', chartDark: '#8b5cf6', softDark: 'rgba(139, 92, 246, 0.14)', borderDark: 'rgba(139, 92, 246, 0.36)', tintDark: '#ede9fe', ring: 'rgba(109, 40, 217, 0.16)' },
  { id: 'crimson', label: 'Crimson Signal', solid: '#b91c1c', hover: '#991b1b', chartLight: '#dc2626', softLight: '#fef2f2', borderLight: '#fecaca', tintLight: '#fee2e2', darkBright: '#f87171', chartDark: '#ef4444', softDark: 'rgba(239, 68, 68, 0.14)', borderDark: 'rgba(239, 68, 68, 0.36)', tintDark: '#fee2e2', ring: 'rgba(185, 28, 28, 0.16)' },
  { id: 'amber', label: 'Solar Gold', solid: '#b45309', hover: '#92400e', chartLight: '#d97706', softLight: '#fffbeb', borderLight: '#fde68a', tintLight: '#fef3c7', darkBright: '#fbbf24', chartDark: '#f59e0b', softDark: 'rgba(245, 158, 11, 0.14)', borderDark: 'rgba(245, 158, 11, 0.36)', tintDark: '#fef3c7', ring: 'rgba(180, 83, 9, 0.16)' },
  { id: 'teal', label: 'Ocean Teal', solid: '#0f766e', hover: '#115e59', chartLight: '#0d9488', softLight: '#f0fdfa', borderLight: '#99f6e4', tintLight: '#ccfbf1', darkBright: '#2dd4bf', chartDark: '#14b8a6', softDark: 'rgba(20, 184, 166, 0.14)', borderDark: 'rgba(20, 184, 166, 0.36)', tintDark: '#ccfbf1', ring: 'rgba(15, 118, 110, 0.16)' },
  { id: 'mono', label: 'Black & White', solid: '#18181b', solidDark: '#f4f4f5', hover: '#09090b', hoverDark: '#ffffff', fgLight: '#ffffff', fgDark: '#09090b', iconStrokeDark: '#09090b', chartLight: '#18181b', softLight: 'rgba(24, 24, 27, 0.08)', borderLight: 'rgba(24, 24, 27, 0.25)', tintLight: '#f4f4f5', navBadgeBgLight: '#f4f4f5', navBadgeFgLight: '#09090b', darkBright: '#f4f4f5', chartDark: '#e4e4e7', softDark: 'rgba(244, 244, 245, 0.14)', borderDark: 'rgba(244, 244, 245, 0.32)', tintDark: '#27272a', navBadgeBgDark: '#18181b', navBadgeFgDark: '#fafafa', ring: 'rgba(113, 113, 122, 0.25)' }
]
const SURFACE_PRESETS = [
  {
    id: 'midnight',
    label: 'Carbon Dark',
    dark: { ink: '#111215', surface: '#1b1d22', nav: '#15171b', elevated: '#23262d', hover: '#292d36', input: '#101114', topbar: 'rgba(21, 23, 27, 0.94)', track: '#272b33', line: '#2e333c', strong: '#424957' },
    light: { ink: '#f1f5f9', surface: '#ffffff', nav: '#f8fafc', elevated: '#e2e8f0', hover: '#f1f5f9', input: '#ffffff', topbar: 'rgba(248, 250, 252, 0.94)', track: '#cbd5e1', line: '#cbd5e1', strong: '#94a3b8' }
  },
  {
    id: 'slate',
    label: 'Slate Blue',
    dark: { ink: '#171922', surface: '#232633', nav: '#1d202b', elevated: '#283042', hover: '#2d374d', input: '#141720', topbar: 'rgba(29, 32, 43, 0.94)', track: '#2b3446', line: '#363b4d', strong: '#475569' },
    light: { ink: '#f5f7fa', surface: '#ffffff', nav: '#ffffff', elevated: '#f1f5f9', hover: '#f8fafc', input: '#ffffff', topbar: 'rgba(255, 255, 255, 0.94)', track: '#e2e8f0', line: '#e2e8f0', strong: '#94a3b8' }
  },
  {
    id: 'obsidian',
    label: 'True Black',
    dark: { ink: '#050507', surface: '#0e1014', nav: '#090a0d', elevated: '#171a20', hover: '#1d2129', input: '#07080a', topbar: 'rgba(9, 10, 13, 0.95)', track: '#1b1f27', line: '#232730', strong: '#323846' },
    light: { ink: '#ffffff', surface: '#ffffff', nav: '#fafafa', elevated: '#f4f4f5', hover: '#f4f4f5', input: '#ffffff', topbar: 'rgba(255, 255, 255, 0.96)', track: '#e4e4e7', line: '#e4e4e7', strong: '#a1a1aa' }
  },
  {
    id: 'steel',
    label: 'Lighter Charcoal',
    dark: { ink: '#222630', surface: '#2d323f', nav: '#272b36', elevated: '#363d4d', hover: '#3d4557', input: '#1e222b', topbar: 'rgba(39, 43, 54, 0.94)', track: '#3a4152', line: '#434b5c', strong: '#5a647a' },
    light: { ink: '#e9edf3', surface: '#f8fafc', nav: '#f1f5f9', elevated: '#e2e8f0', hover: '#eef2f6', input: '#ffffff', topbar: 'rgba(241, 245, 249, 0.94)', track: '#cbd5e1', line: '#cbd5e1', strong: '#94a3b8' }
  },
  {
    id: 'warm',
    label: 'Warm Stone',
    dark: { ink: '#161513', surface: '#22201d', nav: '#1b1a17', elevated: '#2b2925', hover: '#33302b', input: '#141311', topbar: 'rgba(27, 26, 23, 0.94)', track: '#302d28', line: '#36332d', strong: '#4b473f' },
    light: { ink: '#f7f5f0', surface: '#fffefb', nav: '#fcfaf5', elevated: '#efece4', hover: '#f5f2ea', input: '#ffffff', topbar: 'rgba(252, 250, 245, 0.94)', track: '#e6e2d8', line: '#e4dfd5', strong: '#a8a29e' }
  }
]
function buildAccentFaviconDataUri(fillHex, strokeHex = '#ffffff') {
  const safeHex = /^#[0-9a-fA-F]{6}$/.test(fillHex) ? fillHex : '#15803d'
  const safeStroke = /^#[0-9a-fA-F]{6}$/.test(strokeHex) ? strokeHex : '#ffffff'
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><polygon fill="${safeHex}" points="9,2 23,2 30,9 30,23 23,30 9,30 2,23 2,9"/><circle fill="${safeStroke}" cx="16" cy="16" r="2.3"/><path d="M11.8 11.8a6 6 0 0 0 0 8.4M20.2 11.8a6 6 0 0 1 0 8.4M8.6 8.6a10.5 10.5 0 0 0 0 14.8M23.4 8.6a10.5 10.5 0 0 1 0 14.8" fill="none" stroke="${safeStroke}" stroke-width="2" stroke-linecap="round"/></svg>`
  return `data:image/svg+xml,${encodeURIComponent(svg)}`
}
const openTopMenu = ref(null)
const topNavRef = ref(null)
const informationRoutes = ['terms', 'privacy', 'help', 'guide', 'how-to-use', '404']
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
  users: 'Users',
  discovery: 'Auto Discovery',
  system_health: 'Host System',
  terms: 'Terms & Conditions',
  privacy: 'Privacy',
  help: 'Help & License',
  guide: 'How to Use & Configure',
  'how-to-use': 'How to Use & Configure',
  404: 'Page Not Found',
}
function readPageRoute() {
  const { hash, pathname } = window.location
  const page = hash.startsWith('#/') ? hash.slice(2) || 'home'
    : pathname?.replace(/^\/|\/$/g, '') || 'home'
  return [...appRoutes, ...informationRoutes, 'home', 'login', 'no_access'].includes(page) ? page : '404'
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
const sidebarScrolling = ref(false)
let sidebarScrollTimer = null
function onSidebarScroll() {
  sidebarScrolling.value = true
  if (sidebarScrollTimer) window.clearTimeout(sidebarScrollTimer)
  sidebarScrollTimer = window.setTimeout(() => { sidebarScrolling.value = false }, 850)
}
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
const usersSection = ref('access')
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
  } else if (e.key === 'Escape') {
    if (confirmState.open) {
      cancelDialog()
    } else if (showCmdPalette.value) {
      showCmdPalette.value = false
    } else if (openTopMenu.value) {
      openTopMenu.value = null
    }
  }
}

const commandPaletteItems = computed(() => {
  const perms = currentUser.value?.permissions || {}
  const items = [
    { type: 'nav', page: 'dashboard', label: 'Go to Dashboard', icon: LayoutDashboard, action: () => go('dashboard') },
    { type: 'nav', page: 'devices', label: 'Go to Device Inventory', icon: Server, action: () => go('devices') },
    { type: 'nav', page: 'sensors', label: 'Go to Sensors', icon: CircleGauge, action: () => go('sensors') },
    { type: 'nav', page: 'map', label: 'Go to Network Map', icon: Network, action: () => go('map') },
    ...(perms.view_logs ? [{ type: 'nav', page: 'reports', label: 'Go to SLA Reports', icon: BarChart2, action: () => go('reports') }] : []),
    { type: 'nav', page: 'users', label: 'Go to Users & Access', icon: Users, action: () => { usersSection.value = 'access'; go('users'); } },
    { type: 'nav', page: 'users', label: 'Change Account Password', icon: ShieldCheck, action: () => { usersSection.value = 'security'; go('users'); } },
    { type: 'nav', page: 'system_health', label: 'Go to System Telemetry', icon: Cpu, action: () => go('system_health') },
    { type: 'nav', page: 'discovery', label: 'Go to Auto Discovery', icon: Search, action: () => go('discovery') },
    { type: 'action', label: 'Toggle Light/Dark Theme', icon: Sun, action: () => toggleTheme() },
    ...(perms.manage_devices ? [{ type: 'action', page: 'devices', label: 'Add New Device', icon: Plus, action: () => { openAddDeviceModal(); go('devices'); } }] : [])
  ].filter(item => !item.page || canOpenPage(item.page))

  if (cmdQuery.value) {
    const q = cmdQuery.value.toLowerCase()
    const searchableDevices = canOpenPage('devices') ? devices.value : []
    searchableDevices.forEach(d => {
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
const editingUsername = ref(null)
const showResetPasswordModal = ref(false)
const resetPasswordForm = reactive({ username: '', new_password: '', confirm_password: '', busy: false })
const appUsers = ref([])
localStorage.removeItem('users')

const loginForm = reactive({ username: 'admin', password: '', error: '' })
const showLoginPassword = ref(false)
const deviceForm = reactive({ name: '', ip: '', category: 'Network', groups: ['Network'], tags: [], tagInput: '', sensors: ['Ping'], prtg_sensors: [], http_path: '', port: null, snmp_community: 'public', snmp_version: 'v2c', snmp_username: '', snmp_security_level: 'authPriv', snmp_auth_protocol: 'SHA256', snmp_auth_password: '', snmp_priv_protocol: 'AES128', snmp_priv_password: '', credential_username: '', credential_password: '', cloud_region: 'us-east-1', insecure_tls: false, probe_id: '', probe_policy: 'pinned', parent_device: '', db_type: 'PostgreSQL', ws_url: '', disk_path: '/', custom_category_active: false })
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
  { key: 'HostCpu', name: 'Host CPU Utilization', group: 'Core · Host Telemetry', kind: 'core', adapter: 'native' },
  { key: 'HostMemory', name: 'Host RAM Usage', group: 'Core · Host Telemetry', kind: 'core', adapter: 'native' },
  { key: 'HostDisk', name: 'Host Disk Usage', group: 'Core · Host Telemetry', kind: 'core', adapter: 'native' },
  { key: 'HostThermal', name: 'Host Temperature', group: 'Core · Host Telemetry', kind: 'core', adapter: 'native' },
  { key: 'HostUptime', name: 'Host Uptime', group: 'Core · Host Telemetry', kind: 'core', adapter: 'native' },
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
const groupNameInput = ref(null)
const groupDragMode = ref('move')
const draggingDevicePayload = ref(null)
const dropTargetGroup = ref(null)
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
const activeMonitoringIncidents = ref(null)
const discoveryInitial = reactive({
  target: '', name: '', category: 'Network', snmpVersion: 'v2c', snmpUsername: '',
  probeId: '', hostHardware: false
})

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

async function loadActiveMonitoringIncidents() {
  try {
    const res = await fetch('/api/operations/incidents', { cache: 'no-store' })
    if (res.ok) activeMonitoringIncidents.value = (await res.json()).filter(item => !item.resolved_at_utc).length
  } catch { /* Keep the last confirmed count. */ }
}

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
  discoveryInitial.probeId = dev.probe_id === 'local' ? '' : dev.probe_id || ''
  discoveryInitial.hostHardware = getDeviceAttachedSensors(dev).some(s => isHostAttachment(s.uid))
  selectedHostInventory.value = null
  go('discovery')
}

const probePolicyOptions = [
  { label: 'Pinned to Site/Probe (never substitute central)', value: 'pinned' },
  { label: 'Alternate Online Site Probe Only', value: 'alternate_probe' },
  { label: 'Allow Central Fallback if Offline', value: 'allow_central_fallback' }
]

const inlineSettingsForm = reactive({
  name: '', ip: '', category: 'Network', groups: ['Network'], port: null, http_path: '', snmp_community: '',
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

function effectiveDeviceGroups(device) {
  if (!device) return ['Network']
  const list = []
  const seen = new Set()
  const add = (val) => {
    const clean = String(val || '').trim()
    if (!clean) return
    const key = clean.toLowerCase()
    if (!seen.has(key)) {
      seen.add(key)
      list.push(clean)
    }
  }
  add(device.category)
  if (Array.isArray(device.groups)) device.groups.forEach(add)
  if (!list.length) list.push('Network')
  return list
}

const availableCategories = computed(() => {
  const defaults = ['Network', 'Services', 'Storage', 'External', 'Database', 'Security', 'Telemetry', 'Cameras', 'Wireless']
  const groups = deviceGroups.value.map(g => g.name).filter(Boolean)
  const existing = devices.value.flatMap(d => effectiveDeviceGroups(d))
  return Array.from(new Set([...defaults, ...groups, ...existing]))
})

function openInlineGroupForm() {
  showGroupForm.value = true
  nextTick(() => groupNameInput.value?.focus())
}

async function loadDeviceGroups() {
  if (!isAuthenticated.value) return
  try {
    const res = await fetch('/api/groups', { headers: { Accept: 'application/json' } })
    if (res.ok) {
      deviceGroups.value = await res.json()
      deviceGroups.value.forEach(g => {
        if (expandedGroups.value[g.name] === undefined) expandedGroups.value[g.name] = true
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
    selectedCategoryFilter.value = 'all'
    statusFilter.value = 'all'
    expandedGroups.value[name] = true
    groupForm.name = ''
    groupForm.description = ''
    showGroupForm.value = false
    flash(`Group "${name}" created. Drag devices onto it to assign.`)
  } catch {
    flash('Could not create group.')
  }
}

async function updateDeviceGroups(device, nextCategory, nextGroups, message) {
  if (!device?.id) return
  try {
    const res = await fetch(`/devices/${encodeURIComponent(device.id)}/groups`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        category: nextCategory,
        groups: nextGroups
      })
    })
    if (!res.ok) throw new Error()
    const updated = await res.json()
    const idx = devices.value.findIndex(d => d.id === device.id)
    if (idx !== -1) devices.value[idx] = updated
    if (selectedDevice.value?.id === device.id) {
      inlineSettingsForm.category = updated.category
      inlineSettingsForm.groups = [...(updated.groups || [updated.category])]
    }
    expandedGroups.value[nextCategory] = true
    await loadDeviceGroups()
    if (message) flash(message)
  } catch {
    flash(`Could not update group assignment for ${device.name}.`)
  }
}

function toggleInlineGroup(groupName) {
  const current = [...(inlineSettingsForm.groups || [])]
  const idx = current.findIndex(g => g.toLowerCase() === groupName.toLowerCase())
  if (idx !== -1) {
    if (current.length <= 1) {
      flash('Each device must belong to at least one group.')
      return
    }
    current.splice(idx, 1)
  } else {
    current.push(groupName)
  }
  inlineSettingsForm.groups = current
  inlineSettingsForm.category = current[0] || 'Network'
}

function onDeviceDragStart(e, device, sourceGroup) {
  if (!currentUser.value?.permissions?.manage_devices || !device?.id) return
  draggingDevicePayload.value = { deviceId: device.id, sourceGroup }
  if (e?.dataTransfer) {
    e.dataTransfer.effectAllowed = 'copyMove'
    e.dataTransfer.setData('text/plain', device.id)
  }
}

function onDeviceDragEnd() {
  draggingDevicePayload.value = null
  dropTargetGroup.value = null
}

function onGroupDragOver(e, groupName) {
  if (!draggingDevicePayload.value) return
  dropTargetGroup.value = groupName
  if (e?.dataTransfer) {
    e.dataTransfer.dropEffect = (groupDragMode.value === 'add' || e.altKey) ? 'copy' : 'move'
  }
}

function onGroupDragLeave(groupName) {
  if (dropTargetGroup.value === groupName) {
    dropTargetGroup.value = null
  }
}

async function onGroupDrop(e, targetGroup) {
  const payload = draggingDevicePayload.value
  draggingDevicePayload.value = null
  dropTargetGroup.value = null
  if (!payload || !targetGroup) return
  const device = devices.value.find(d => d.id === payload.deviceId)
  if (!device) return

  const currentGroups = effectiveDeviceGroups(device)
  const addMode = groupDragMode.value === 'add' || Boolean(e?.altKey)
  if (addMode) {
    if (currentGroups.some(g => g.toLowerCase() === targetGroup.toLowerCase())) {
      expandedGroups.value[targetGroup] = true
      flash(`${device.name} is already in ${targetGroup}.`)
      return
    }
    const nextGroups = [...currentGroups, targetGroup]
    const nextCategory = nextGroups[0]
    await updateDeviceGroups(
      device,
      nextCategory,
      nextGroups,
      `Added ${device.name} to "${targetGroup}" (${nextGroups.length} groups).`
    )
    expandedGroups.value[targetGroup] = true
    return
  }

  if (payload.sourceGroup === targetGroup && currentGroups.length === 1) return
  const replaced = currentGroups
    .filter(g => g.toLowerCase() !== String(payload.sourceGroup || '').toLowerCase())
  const nextGroups = replaced.some(g => g.toLowerCase() === targetGroup.toLowerCase())
    ? [targetGroup, ...replaced.filter(g => g.toLowerCase() !== targetGroup.toLowerCase())]
    : [targetGroup, ...replaced]
  await updateDeviceGroups(
    device,
    targetGroup,
    nextGroups,
    `Moved ${device.name} to "${targetGroup}".`
  )
  expandedGroups.value[targetGroup] = true
}

async function removeDeviceFromGroup(device, groupName) {
  const current = effectiveDeviceGroups(device)
  if (current.length <= 1) return
  const nextGroups = current.filter(g => g.toLowerCase() !== groupName.toLowerCase())
  await updateDeviceGroups(
    device,
    nextGroups[0],
    nextGroups,
    `Removed ${device.name} from "${groupName}".`
  )
}

async function deleteDeviceGroup(group) {
  const inUse = devices.value.some(d => effectiveDeviceGroups(d).includes(group.name))
  const confirmed = await askConfirm({
    title: 'Remove Device Group',
    message: inUse
      ? `Group "${group.name}" still contains devices. Remove the group record anyway?`
      : `Delete group "${group.name}"?`,
    confirmText: 'Remove',
    danger: true
  })
  if (!confirmed) return
  try {
    const res = await fetch(`/api/groups/${encodeURIComponent(group.id)}`, { method: 'DELETE' })
    if (!res.ok) throw new Error()
    await loadDeviceGroups()
    flash(`Removed group "${group.name}".`)
  } catch {
    flash('Could not remove group.')
  }
}

function classifySensorReading(reading) {
  const text = String(reading).trim()
  if (/^(paused)\b/i.test(text)) return { state: 'paused', label: 'Paused', reading: text }
  if (!text || /^(unknown|checking|pending|n\/a|missing|no data)\b/i.test(text)) {
    return { state: 'warning', label: 'No reading', reading: text || '—' }
  }
  if (/^(down|fail|expired|offline|timeout|unreachable|100(?:\.0+)?% packet loss)\b/i.test(text)) {
    return { state: 'down', label: 'Down', reading: text }
  }
  if (/^(warn(?:ing)?|expiring|agent|blocked|stale)\b|unavailable/i.test(text)) {
    return { state: 'warning', label: 'Warning', reading: text }
  }
  return { state: 'up', label: 'Up', reading: text }
}

function getDeviceSensorStatus(device, sensorName, kind, attachmentId = null) {
  const attachmentKey = attachmentId || `${kind}:${sensorName}`
  if (device.sensor_settings?.[attachmentKey]?.paused || deviceAggregateState(device) === 'paused') return { state: 'paused', label: 'Paused', reading: 'Paused' }
  const directReading = device.sensor_readings?.[attachmentKey]
  if (directReading != null) return classifySensorReading(directReading)
  const cached = deviceProbeResults.value[device.id]?.results?.find(r => r.attachment_key === attachmentKey)
  if (cached && kind !== 'core') {
    const status = classifySensorReading(cached.status)
    const channel = cached.channels?.[0]
    return { ...status, reading: channel ? `${channel.value} ${channel.unit || ''}`.trim() : cached.summary || cached.status }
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
    return classifySensorReading(rawMap[sensorName] ?? '')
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
const userForm = reactive({ username: '', email: '', password: '', role: 'Operator', permissions: { manage_devices: false, view_logs: true, manage_settings: false, manage_users: false } })
const customUserPages = ref(false)
const userPages = ref([])
const delegablePages = computed(() => appRoutes.filter(page => {
  const pages = currentUser.value?.permissions?.pages
  return !Array.isArray(pages) || pages.includes(page)
}))
const currentUserHasCustomPages = computed(() => Array.isArray(currentUser.value?.permissions?.pages))
const editingOwnAccess = computed(() => editingUsername.value === 'admin' || editingUsername.value === currentUser.value?.username)
const canSubmitUserAccess = computed(() => !customUserPages.value || !editingOwnAccess.value || userPages.value.includes('users'))

function useCustomPageAccess(event) {
  customUserPages.value = event.target.checked
  if (customUserPages.value) userPages.value = editingOwnAccess.value ? ['users'] : []
}

function userPermissionsPayload() {
  return {
    ...userForm.permissions,
    pages: customUserPages.value ? userPages.value : null
  }
}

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
  if (openTopMenu.value && topNavRef.value && !topNavRef.value.contains(e.target)) {
    openTopMenu.value = null
  }
}

// Auto Network Discovery State
const scanningNetwork = ref(false)
const scanSubnet = ref('')
const scanScopeInfo = ref(null)
const scanError = ref('')
const discoveredDevices = ref([])
const hasScannedNetwork = ref(false)
const localHostSummary = ref(null)
const localHostSensors = ref([])
const selectedHostInventory = ref(null)
const probeHostInventory = ref([])

async function loadProbeHostInventory() {
  try {
    const res = await fetch('/api/discovery/probe-hosts')
    if (res.ok) probeHostInventory.value = await res.json()
  } catch { /* remote probes can still be inspected individually */ }
}
const localInventory = computed(() => {
  const host = localHostSummary.value
  if (!host) return null
  return {
    target: host.ip,
    hostname: host.hostname,
    os_info: host.os,
    protocols_detected: ['Native host telemetry'],
    objects: localHostSensors.value,
  }
})

async function selectLocalHostSensors() {
  if (!localHostSensors.value.length) await detectLocalSubnet()
  if (localInventory.value) await selectHostInventory(localInventory.value, '')
}

async function selectHostInventory(host, probeId) {
  selectedHostInventory.value = { host, probeId }
  await nextTick()
  document.getElementById('host-hardware-selection')?.scrollIntoView({ block: 'start' })
}

function isHostInDevices(ip) {
  if (!ip) return false
  return devices.value.some(d => d.ip === ip)
}

async function detectLocalSubnet() {
  try {
    const res = await fetch('/detect_subnet')
    if (res.ok) {
      const data = await res.json()
      if (data.subnet && !scanSubnet.value) {
        scanSubnet.value = data.subnet
      }
      if (data.local_host) {
        localHostSummary.value = data.local_host
        localHostSensors.value = data.host_sensors || []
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
  loadProbeHostInventory()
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
      if (data.local_host) {
        localHostSummary.value = data.local_host
        localHostSensors.value = data.host_sensors || []
      }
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
  cpu_percent: null,
  cpu_cores: 0,
  host_temperature_celsius: null,
  host_temperature_status: '',
  ram_used_gb: null,
  ram_total_gb: null,
  ram_percent: null,
  uptime: '—',
  disks: [],
  network_interfaces: []
})

const visibleSystemDisks = computed(() => {
  const list = Array.isArray(systemTelemetry.disks) ? systemTelemetry.disks : []
  return list.filter(d => d.mount !== '/dev').sort((a, b) => Number(Boolean(b.primary)) - Number(Boolean(a.primary)))
})

const configuredPollSeconds = computed(() => Math.max(5, Math.round((userSettings.refreshRate || 5000) / 1000)))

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
const sensorNeedsAttention = sensor =>
  sensor.state === 'down' || (sensor.state === 'warning' && sensor.label !== 'No reading' && sensor.label !== 'Awaiting manual probe')
const attentionSensors = computed(() => monitoredSensorRows.value
  .filter(({ sensor }) => sensorNeedsAttention(sensor))
  .sort((a, b) => Number(b.sensor.state === 'down') - Number(a.sensor.state === 'down')))

const alertsTab = ref('rules')
const alertSensorDraft = ref(null)
function openSensorAlert(device, sensor) {
  alertsTab.value = 'rules'
  alertSensorDraft.value = {
    deviceId: device.id, deviceName: device.name, sensorKey: sensor.uid, sensorName: sensor.name
  }
  go('alerts')
}

function openSensorDetails(device, sensor) {
  selectTreeDevice(device, sensor.uid)
  go('devices')
}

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
  deviceForm.port = tpl.port ?? null
  if (tpl.http_path) deviceForm.http_path = tpl.http_path
  if (tpl.id.startsWith('preset-')) deviceForm.groups = [deviceForm.category]
  flash(`Applied template: ${tpl.name}`)
}

async function saveCurrentAsTemplate() {
  const defaultName = deviceForm.name ? `${deviceForm.name} Template` : `${deviceForm.category} Template`
  const name = await askPrompt({
    title: 'Save Device Template',
    message: 'Enter a reusable name for this sensor and configuration preset.',
    defaultValue: defaultName,
    placeholder: 'e.g. Core Switch Template',
    confirmText: 'Save Template'
  })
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
  if (!currentUser.value?.permissions?.view_logs) {
    incidentTickets.value = []
    return
  }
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

async function importDiscoveredDevice(dev) {
  if (dev.is_local_host) return selectLocalHostSensors()
  await openAddDeviceModal()
  deviceForm.name = dev.hostname && dev.hostname !== dev.ip ? dev.hostname : dev.ip
  deviceForm.ip = dev.ip
  const hn = (dev.hostname || '').toLowerCase()
  const ports = Array.isArray(dev.ports) ? dev.ports : []
  const portNames = ports.map(p => p.split('/')[0].toUpperCase())
  const hasPort8000 = ports.some(p => p.endsWith('/8000'))

  const sensors = new Set(['Ping'])
  if (portNames.includes('HTTP')) {
    sensors.add('Http')
    deviceForm.http_path = hasPort8000 ? `http://${dev.ip}:8000` : `http://${dev.ip}`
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

  const pickedCategory = hn.includes('nas') || hn.includes('storage') ? 'Storage'
    : sensors.has('Database') || hn.includes('db') || hn.includes('sql') || hn.includes('mongo') ? 'Database'
    : sensors.has('Http') || sensors.has('Https') || hn.includes('api') || hn.includes('web') ? 'Services'
    : hn.includes('router') || hn.includes('gateway') || hn.includes('gw') ? 'Network'
    : 'Network'

  deviceForm.category = pickedCategory
  deviceForm.groups = [pickedCategory]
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
  enabled: true,
  smtp_server: '', smtp_port: '587', smtp_username: '', smtp_password: '',
  from_email: '', to_email: '', test_email: '',
  email_subject: '', email_body: '',
  password_configured: false
})
const emailToggleBusy = ref(false)
const defaultSettings = {
  theme: 'Light',
  graphStyle: 'Area',
  density: 'Comfortable',
  refreshRate: 5000,
  timeFormat: '24h',
  navLayout: 'Sidebar',
  accentColor: 'emerald',
  bgStyle: 'midnight'
}
const savedSettings = JSON.parse(localStorage.getItem('rustping-settings') || '{}')
const userSettings = reactive({ ...defaultSettings, ...savedSettings })
const draftSettings = reactive({
  theme: theme.value === 'dark' ? 'Dark' : 'Light',
  graphStyle: userSettings.graphStyle || 'Area',
  density: userSettings.density || 'Comfortable',
  refreshRate: Number(userSettings.refreshRate || 5000),
  timeFormat: userSettings.timeFormat || '24h',
  navLayout: userSettings.navLayout === 'Topbar' ? 'Topbar' : 'Sidebar',
  accentColor: ACCENT_PRESETS.some(p => p.id === userSettings.accentColor) ? userSettings.accentColor : 'emerald',
  bgStyle: SURFACE_PRESETS.some(s => s.id === userSettings.bgStyle) ? userSettings.bgStyle : 'midnight'
})

const previewingInterface = computed(() => route.value === 'settings')
const displayTheme = computed(() => (
  previewingInterface.value
    ? (draftSettings.theme === 'Light' ? 'light' : 'dark')
    : theme.value
))
const displayDensity = computed(() => (
  previewingInterface.value ? (draftSettings.density || 'Comfortable') : (userSettings.density || 'Comfortable')
))
const displayNavLayout = computed(() => (
  previewingInterface.value ? draftSettings.navLayout : userSettings.navLayout
))

const activeAccentPreset = computed(() => {
  const accentId = previewingInterface.value ? draftSettings.accentColor : userSettings.accentColor
  return ACCENT_PRESETS.find(p => p.id === (accentId || 'emerald')) || ACCENT_PRESETS[0]
})
const activeSurfacePreset = computed(() => {
  const surfaceId = previewingInterface.value ? draftSettings.bgStyle : userSettings.bgStyle
  return SURFACE_PRESETS.find(s => s.id === (surfaceId || 'midnight')) || SURFACE_PRESETS[0]
})
const brandIcon = computed(() => {
  const p = activeAccentPreset.value
  const isLight = displayTheme.value === 'light'
  const fill = isLight ? p.solid : (p.solidDark || p.solid)
  const stroke = isLight ? (p.iconStrokeLight || '#ffffff') : (p.iconStrokeDark || '#ffffff')
  return buildAccentFaviconDataUri(fill, stroke)
})
const siteAccentVars = computed(() => {
  const p = activeAccentPreset.value
  const s = activeSurfacePreset.value
  const isLight = displayTheme.value === 'light'
  const surf = isLight ? s.light : s.dark
  const brand = isLight ? p.solid : (p.solidDark || p.solid)
  const brandHover = isLight ? p.hover : (p.hoverDark || p.hover)
  const brandFg = isLight ? (p.fgLight || '#ffffff') : (p.fgDark || '#ffffff')
  const green = isLight ? p.chartLight : p.chartDark
  const greenText = isLight ? p.solid : p.darkBright
  return {
    '--ink': surf.ink,
    '--surface': surf.surface,
    '--surface-nav': surf.nav,
    '--surface-elevated': surf.elevated,
    '--surface-hover': surf.hover,
    '--surface-input': surf.input,
    '--topbar-bg': surf.topbar,
    '--donut-track': surf.track,
    '--line': surf.line,
    '--border': surf.line,
    '--line-strong': surf.strong,
    '--sb-track': surf.nav,
    '--brand-green': brand,
    '--brand-green-hover': brandHover,
    '--brand-fg': brandFg,
    '--lime': greenText,
    '--accent': green,
    '--green': green,
    '--green-text': greenText,
    '--ok': greenText,
    '--accent-soft': isLight ? p.softLight : p.softDark,
    '--accent-border': isLight ? p.borderLight : p.borderDark,
    '--accent-tint': isLight ? p.tintLight : p.tintDark,
    '--nav-count-active-bg': isLight ? (p.navBadgeBgLight || p.tintLight) : (p.navBadgeBgDark || p.tintDark),
    '--nav-count-active-fg': isLight ? (p.navBadgeFgLight || brandHover) : (p.navBadgeFgDark || brandHover),
    '--accent-ring': p.ring
  }
})
if (typeof document !== 'undefined') {
  watch([siteAccentVars, brandIcon, displayTheme], ([vars, iconUrl, curTheme]) => {
    const rootStyle = document.documentElement.style
    for (const [k, v] of Object.entries(vars)) rootStyle.setProperty(k, v)
    document.documentElement.classList.toggle('theme-light', curTheme === 'light')
    let link = document.querySelector('link[rel="icon"]')
    if (!link) {
      link = document.createElement('link')
      link.rel = 'icon'
      link.type = 'image/svg+xml'
      document.head.appendChild(link)
    }
    link.href = iconUrl
  }, { immediate: true })
}

const hasUnsavedSettings = computed(() => (
  draftSettings.theme !== (theme.value === 'dark' ? 'Dark' : 'Light') ||
  draftSettings.graphStyle !== userSettings.graphStyle ||
  draftSettings.density !== userSettings.density ||
  Number(draftSettings.refreshRate) !== Number(userSettings.refreshRate) ||
  draftSettings.timeFormat !== userSettings.timeFormat ||
  draftSettings.navLayout !== userSettings.navLayout ||
  draftSettings.accentColor !== userSettings.accentColor ||
  draftSettings.bgStyle !== (userSettings.bgStyle || 'midnight')
))

function syncDraftFromActive() {
  draftSettings.theme = theme.value === 'dark' ? 'Dark' : 'Light'
  draftSettings.graphStyle = userSettings.graphStyle
  draftSettings.density = userSettings.density
  draftSettings.refreshRate = Number(userSettings.refreshRate)
  draftSettings.timeFormat = userSettings.timeFormat
  draftSettings.navLayout = userSettings.navLayout === 'Topbar' ? 'Topbar' : 'Sidebar'
  draftSettings.accentColor = ACCENT_PRESETS.some(p => p.id === userSettings.accentColor) ? userSettings.accentColor : 'emerald'
  draftSettings.bgStyle = SURFACE_PRESETS.some(s => s.id === userSettings.bgStyle) ? userSettings.bgStyle : 'midnight'
}

async function saveInterfaceSettings() {
  const next = {
    ...draftSettings,
    refreshRate: Number(draftSettings.refreshRate)
  }
  const nextTheme = next.theme === 'Dark' ? 'dark' : 'light'
  if (currentUser.value?.permissions?.manage_settings) {
    try {
      await saveSettingsUpdate({
        theme: nextTheme,
        graph_style: next.graphStyle,
        density: next.density,
        refresh_rate: next.refreshRate,
        time_format: next.timeFormat,
        nav_layout: next.navLayout,
        accent_color: next.accentColor,
        bg_style: next.bgStyle
      })
    } catch {
      flash('Could not save display and monitoring preferences.')
      return
    }
  }
  theme.value = nextTheme
  Object.assign(userSettings, next)
  localStorage.setItem('rustping-theme', theme.value)
  localStorage.setItem('rustping-settings', JSON.stringify(userSettings))
  flash('Display and monitoring preferences saved in database.')
}

async function saveSettingsUpdate(fields) {
  const response = await fetch('/api/settings', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(fields)
  })
  if (!response.ok) throw new Error('Settings update failed')
}

async function loadSiteSettings() {
  try {
    const response = await fetch('/api/settings', { cache: 'no-store' })
    if (!response.ok) return
    const data = await response.json()
    if (data.theme === 'dark' || data.theme === 'light') {
      theme.value = data.theme
      userSettings.theme = data.theme === 'dark' ? 'Dark' : 'Light'
      localStorage.setItem('rustping-theme', data.theme)
    }
    if (data.graph_style) userSettings.graphStyle = data.graph_style
    if (data.density) userSettings.density = data.density
    if (Number(data.refresh_rate) >= 1000) userSettings.refreshRate = Number(data.refresh_rate)
    if (data.time_format) userSettings.timeFormat = data.time_format
    if (data.nav_layout === 'Topbar' || data.nav_layout === 'Sidebar') userSettings.navLayout = data.nav_layout
    if (data.accent_color && ACCENT_PRESETS.some(p => p.id === data.accent_color)) userSettings.accentColor = data.accent_color
    if (data.bg_style && SURFACE_PRESETS.some(s => s.id === data.bg_style)) userSettings.bgStyle = data.bg_style
    localStorage.setItem('rustping-settings', JSON.stringify(userSettings))
    syncDraftFromActive()
  } catch { /* ignore */ }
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

  const evaluated = devices.value.filter(d => {
    const st = deviceAggregateState(d)
    return st !== 'paused' && st !== 'checking'
  })
  if (evaluated.length) {
    const allUp = evaluated.every(d => deviceAggregateState(d) === 'up')
    append(uptimeHistory, allUp)
  }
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

const isAuthenticated = computed(() => Boolean(currentUser.value))
const isApp = computed(() => appRoutes.includes(route.value))
const onlineCount = computed(() => devices.value.filter(d => !d.paused && d.health_status === 'Up').length)
const offlineCount = computed(() => devices.value.filter(d => !d.paused && d.health_status === 'Down').length)
const health = computed(() => devices.value.length ? Math.round((onlineCount.value / devices.value.length) * 100) : null)
const filteredDevices = computed(() => {
  return devices.value.filter(d => {
    const s = search.value.toLowerCase()
    const dGroups = effectiveDeviceGroups(d)
    const matchesSearch = !s || d.name.toLowerCase().includes(s) || d.ip.toLowerCase().includes(s) || dGroups.some(g => g.toLowerCase().includes(s))
    const agg = deviceAggregateState(d)
    const matchesStatus = statusFilter.value === 'all'
      || (statusFilter.value === 'online' && agg === 'up')
      || (statusFilter.value === 'warning' && agg === 'warning')
      || (statusFilter.value === 'offline' && agg === 'down')
      || (statusFilter.value === 'paused' && agg === 'paused')
    const matchesCategory = selectedCategoryFilter.value === 'all' || dGroups.includes(selectedCategoryFilter.value)
    const matchesTag = selectedTagFilter.value === 'all' || (Array.isArray(d.tags) && d.tags.includes(selectedTagFilter.value))
    return matchesSearch && matchesStatus && matchesCategory && matchesTag
  })
})

const groupedDeviceTree = computed(() => {
  const s = search.value.trim().toLowerCase()
  const matched = devices.value.filter(d => {
    const dGroups = effectiveDeviceGroups(d)
    const matchesSearch = !s || d.name.toLowerCase().includes(s) || d.ip.toLowerCase().includes(s) || dGroups.some(g => g.toLowerCase().includes(s))
    const agg = deviceAggregateState(d)
    const matchesStatus = statusFilter.value === 'all'
      || (statusFilter.value === 'online' && agg === 'up')
      || (statusFilter.value === 'warning' && agg === 'warning')
      || (statusFilter.value === 'offline' && agg === 'down')
      || (statusFilter.value === 'paused' && agg === 'paused')
    const matchesCategory = selectedCategoryFilter.value === 'all' || dGroups.includes(selectedCategoryFilter.value)
    return matchesSearch && matchesStatus && matchesCategory
  })

  const groupMap = Object.create(null)
  const groupRecords = Object.create(null)
  deviceGroups.value.forEach(g => {
    groupRecords[g.name] = g
  })
  matched.forEach(d => {
    const dGroups = effectiveDeviceGroups(d)
    const sensors = getDeviceAttachedSensors(d)
    const agg = deviceAggregateState(d)
    const upCnt = sensors.filter(x => x.state === 'up').length
    const warnCnt = sensors.filter(x => x.state === 'warning').length
    const downCnt = sensors.filter(x => x.state === 'down').length
    const pausedCnt = sensors.filter(x => x.state === 'paused').length

    dGroups.forEach(gName => {
      if (selectedCategoryFilter.value !== 'all' && gName !== selectedCategoryFilter.value) return
      if (!groupMap[gName]) {
        groupMap[gName] = { name: gName, record: groupRecords[gName] || null, devices: [], up: 0, warn: 0, down: 0, paused: 0 }
      }
      if (agg === 'paused') groupMap[gName].paused++
      else if (agg === 'down') groupMap[gName].down++
      else if (agg === 'warning') groupMap[gName].warn++
      else groupMap[gName].up++
      groupMap[gName].devices.push({
        device: d,
        agg,
        sensors,
        up: upCnt,
        warn: warnCnt,
        down: downCnt,
        paused: pausedCnt
      })
    })
  })

  // Always include every group created/stored in deviceGroups so freshly created empty groups stay visible drop targets.
  deviceGroups.value.forEach(g => {
    if (!groupMap[g.name] && !s && statusFilter.value === 'all' && (selectedCategoryFilter.value === 'all' || selectedCategoryFilter.value === g.name)) {
      groupMap[g.name] = { name: g.name, record: g, devices: [], up: 0, warn: 0, down: 0, paused: 0 }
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
    if (sensor.key === 'HostDisk' || sensor.key === 'HostThermal') return ['param']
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
    if (remove && !(await askConfirm({ title: 'Remove Sensor', message: `Remove the sensor “${sensor.name}” from ${latest.name}?`, confirmText: 'Remove', danger: true }))) return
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
  const attached = new Set(getDeviceAttachedSensors(dev).map(s => s.uid))
  const latest = new Map()
  for (const row of deviceChannelHistory.value) {
    if (!isHostAttachment(row.attachment_id) || !attached.has(row.attachment_id)) continue
    if (selectedSensorObj.value && selectedSensorObj.value.uid !== row.attachment_id) continue
    if (row.value == null || !Number.isFinite(Number(row.value))) continue
    latest.set(row.channel_id, row)
  }
  for (const row of latest.values()) {
    const value = Number(row.value)
    channels.push({
      name: row.channel_name, sensor: row.attachment_id, value, unit: row.unit,
      display: `${value} ${row.unit}`, status: row.status,
      pct: Math.min(100, Math.max(0, value)), min: '—', max: '—',
    })
  }
  const probeRes = deviceProbeResults.value[dev.id]
  if (probeRes && Array.isArray(probeRes.results)) {
    probeRes.results.forEach(r => {
      if (selectedSensorObj.value && r.attachment_key !== selectedSensorObj.value.uid) return
      ;(r.channels || []).forEach(ch => {
        if (isHostAttachment(r.attachment_key) || ch.numeric_value == null) return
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
  const cpu = String(dev.cpu_load || '').match(/CPU (\d+(?:\.\d+)?)%/)
  if (cpu && !channels.some(c => c.name === 'CPU Load')) {
    const pct = Number(cpu[1])
    channels.push({ name: 'CPU Load', sensor: 'CpuLoad', value: pct, unit: '%', display: String(dev.cpu_load), status: pct >= 85 ? 'Warning' : 'Up', pct, min: '0%', max: '100%' })
  }
  const disk = String(dev.disk_space || '').match(/(\d+(?:\.\d+)?)% free/)
  if (disk && !channels.some(c => c.name === 'Disk Free')) {
    const pct = Number(disk[1])
    channels.push({ name: 'Disk Free', sensor: 'DiskSpace', value: pct, unit: '%', display: String(dev.disk_space), status: pct <= 10 ? 'Warning' : 'Up', pct, min: '0%', max: '100%' })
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
  const bw = recent.map(l => parseFloat(String(l.bandwidth || '0')) || 0)
  const up = recent.map(l => l.down ? 0 : 100)
  return {
    bw: bw.length === 1 ? [bw[0], bw[0]] : bw,
    up: up.length === 1 ? [up[0], up[0]] : up
  }
})

function buildMiniPolyline(vals, maxVal) {
  if (!vals.length) return '32,126 512,126'
  const pts = vals.length === 1 ? [vals[0], vals[0]] : vals
  const max = Math.max(1, maxVal || Math.max(...pts))
  const w = 480
  const h = 110
  return pts.map((v, i) => {
    const x = Math.round((i / Math.max(1, pts.length - 1)) * w) + 32
    const y = Math.round(126 - (Math.min(max, Math.max(0, v)) / max) * h)
    return `${x},${y}`
  }).join(' ')
}

function openIncidentDevice(id, sensorKey) {
  const device = devices.value.find(candidate => candidate.id === id)
  if (!device || !canOpenPage('devices')) return
  selectTreeDevice(device, sensorKey)
  go('devices')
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
  return true
}

function toggleDeviceExpand(ip) {
  expandedDevices.value[ip] = !isDeviceExpanded(ip)
}

function isDeviceExpanded(ip) {
  return expandedDevices.value[ip] === true
}

function isHostAttachment(id) {
  return /^core:Host(Cpu|Memory|Disk|Thermal|Uptime)(@|$)/.test(id || '')
}

let deviceHistoryRequest = 0
async function loadSelectedDeviceHistory(deviceId) {
  const request = ++deviceHistoryRequest
  if (!deviceId) {
    deviceChannelHistory.value = []
    return
  }
  try {
    const res = await fetch(`/api/analytics/device-history/${encodeURIComponent(deviceId)}`)
    if (!res.ok) return
    const rows = await res.json()
    if (request === deviceHistoryRequest) deviceChannelHistory.value = rows
  } catch { /* keep the current history */ }
}

const selectedDeviceChannelSeries = computed(() => {
  const attached = new Set(getDeviceAttachedSensors(selectedDevice.value).map(s => s.uid))
  const byChannel = new Map()
  for (const row of deviceChannelHistory.value) {
    const value = Number(row.value)
    if (row.value == null || !Number.isFinite(value)) continue
    if (row.attachment_id && !attached.has(row.attachment_id)) continue
    const key = row.channel_id || row.channel_name
    if (!byChannel.has(key)) byChannel.set(key, {
      key, attachment: row.attachment_id, name: row.channel_name || 'Reading', unit: row.unit || '',
      values: [], time: row.timestamp_utc || row.timestamp, status: row.status
    })
    const series = byChannel.get(key)
    series.values.push(value)
    series.time = row.timestamp_utc || row.timestamp
    series.status = row.status
  }
  const series = [...byChannel.values()]
  const host = series.filter(ch => isHostAttachment(ch.attachment))
  const other = series.filter(ch => !isHostAttachment(ch.attachment)).slice(0, 6)
  return [...host, ...other].map(ch => {
    const vals = ch.values.slice(-24)
    const min = Math.min(...vals)
    const max = Math.max(...vals)
    const axisMin = ch.unit === '%' ? 0 : min
    const axisMax = ch.unit === '%' ? 100 : Math.max(max, min + 1)
    return {
      ...ch, vals, min: Number(min.toFixed(2)), max: Number(max.toFixed(2)),
      latest: vals.at(-1), axisMin, axisMax,
      polyline: buildMiniPolyline(vals.map(v => v - axisMin), axisMax - axisMin)
    }
  })
})
const selectedHostSeries = computed(() => selectedDeviceChannelSeries.value.filter(ch => isHostAttachment(ch.attachment)))
const selectedHostSensorSeries = computed(() =>
  selectedHostSeries.value.filter(ch => ch.attachment === selectedSensorObj.value?.uid)
)

function showHostChartHover(event, series) {
  handleGraphMouseMove(event, series.vals, series.name, series.unit, 'Host telemetry')
}
const remoteNativeDevice = computed(() =>
  selectedDevice.value?.probe_id && selectedDevice.value.probe_id !== 'local' &&
  getDeviceAttachedSensors(selectedDevice.value).some(s => isHostAttachment(s.uid))
)

watch(selectedDevice, (dev, previous) => {
  if (dev?.id !== previous?.id) deviceChannelHistory.value = []
  if (!dev) {
    loadSelectedDeviceHistory()
    return
  }
  Object.assign(inlineSettingsForm, {
    name: dev.name || '',
    ip: dev.ip || '',
    category: dev.category || 'Network',
    groups: effectiveDeviceGroups(dev),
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
  loadSelectedDeviceHistory(dev.id || dev.name)
}, { immediate: true })

async function togglePauseDevice(device) {
  if (!device.id) return
  try {
    const nextPaused = !device.paused
    const payload = {
      name: device.name,
      ip: device.ip,
      category: device.category || 'Network',
      groups: effectiveDeviceGroups(device),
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
    await loadSelectedDeviceHistory(device.id || device.name)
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
    const primaryCat = inlineSettingsForm.category.trim() || 'Network'
    const normalizedGroups = Array.from(new Set([
      primaryCat,
      ...(inlineSettingsForm.groups || []).map(g => String(g || '').trim()).filter(Boolean)
    ]))
    const payload = {
      name: inlineSettingsForm.name.trim() || dev.name,
      ip: inlineSettingsForm.ip.trim() || dev.ip,
      category: primaryCat,
      groups: normalizedGroups,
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

function canOpenPage(page) {
  const rights = currentUser.value?.permissions
  if (Array.isArray(rights?.pages)) return rights.pages.includes(page)
  if (['logs', 'reports'].includes(page)) return Boolean(rights?.view_logs)
  if (['settings', 'integrations'].includes(page)) return Boolean(rights?.manage_settings)
  if (page === 'enterprise_admin') return Boolean(rights?.manage_users || rights?.manage_settings || rights?.view_logs)
  return true
}

const canReboot = computed(() => ['Owner', 'Admin'].includes(currentUser.value?.role)
  && Boolean(currentUser.value?.permissions?.manage_settings) && canOpenPage('settings'))

const canManageAlerts = computed(() => Boolean(
  currentUser.value?.permissions?.manage_alerts ?? currentUser.value?.permissions?.manage_settings
))

function defaultConsolePage() {
  return appRoutes.find(canOpenPage) || 'no_access'
}

function go(next) {
  if (next === 'home') next = isAuthenticated.value ? defaultConsolePage() : 'login'
  if (appRoutes.includes(next)) {
    if (!isAuthenticated.value) next = 'login'
    else if (!canOpenPage(next)) next = defaultConsolePage()
  }
  window.location.hash = `/${next}`
  route.value = next
  mobileMenu.value = false
  openTopMenu.value = null
  window.scrollTo({ top: 0, behavior: 'smooth' })
}

function toggleTheme() {
  theme.value = displayTheme.value === 'dark' ? 'light' : 'dark'
  userSettings.theme = theme.value === 'dark' ? 'Dark' : 'Light'
  draftSettings.theme = userSettings.theme
  localStorage.setItem('rustping-theme', theme.value)
  localStorage.setItem('rustping-settings', JSON.stringify(userSettings))
  if (isAuthenticated.value && currentUser.value?.permissions?.manage_settings) {
    saveSettingsUpdate({ theme: theme.value }).catch(() => {})
  }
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
  if (!currentUser.value?.permissions?.view_logs) {
    logs.value = []
    return
  }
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
  if (!(await askConfirm({ title: 'Clear Event Stream', message: 'Clear the entire monitoring event stream history?', confirmText: 'Clear Logs', danger: true }))) return;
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
  if (!(await askConfirm({ title: 'Clear System Logs', message: 'Clear captured backend runtime & error logs?', confirmText: 'Clear', danger: true }))) return;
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
      loadSiteSettings()
      loadDeviceGroups()
      loadRemoteProbes()
      loadNotifications()
      loadSystemInfo()
      loadDashboardExtras()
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
  usersSection.value = 'access'
  devices.value = []
  logs.value = []
  systemLogs.value = []
  Object.assign(emailForm, {
    enabled: true, smtp_server: '', smtp_port: '587', smtp_username: '', smtp_password: '',
    from_email: '', to_email: '', test_email: '', email_subject: '', email_body: '', password_configured: false
  })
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
  // Auto-resolve target IP/Hostname and default fields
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
  const normalizedGroups = Array.from(new Set([
    deviceForm.category.trim(),
    ...(deviceForm.groups || []).map(g => String(g || '').trim()).filter(Boolean)
  ]))
  if (!isEditingDevice.value && (!deviceForm.sensors || !deviceForm.sensors.length) && (!deviceForm.prtg_sensors || !deviceForm.prtg_sensors.length)) {
    deviceForm.sensors = deviceForm.http_path ? ['Http', 'Https'] : ['Ping']
  }

  if (!deviceForm.name || !deviceForm.ip) {
    flash('Please complete the target IP, Hostname, or URL field.')
    return
  }
  const payload = { 
    ...deviceForm, 
    groups: normalizedGroups,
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
    name: '', ip: '', category: 'Network', groups: ['Network'], sensors: ['Ping'], prtg_sensors: [], http_path: '', ws_url: '', disk_path: '/', port: null,
    snmp_community: '', snmp_version: 'v2c', snmp_username: '', snmp_security_level: 'authPriv',
    snmp_auth_protocol: 'SHA256', snmp_auth_password: '', snmp_priv_protocol: 'AES128', snmp_priv_password: '',
    credential_username: '', credential_password: '', cloud_region: 'us-east-1', insecure_tls: false, probe_id: '', probe_policy: 'pinned', parent_device: ''
  })
  showDeviceModal.value = true
  await Promise.all([loadRemoteProbes(), deviceTemplates.value.length ? Promise.resolve() : loadDeviceTemplates()])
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
    groups: effectiveDeviceGroups(device),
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
  if (selectedSensorObj.value || !device.id) return
  if (!(await askConfirm({ title: 'Delete Device', message: `Delete the device profile for ${device.name} and remove all its attached sensors?`, confirmText: 'Delete Device', danger: true }))) return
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
    userForm.permissions = { manage_devices: true, view_logs: true, manage_settings: true, manage_users: true, manage_alerts: true }
  } else if (userForm.role === 'Read-Only') {
    userForm.permissions = { manage_devices: false, view_logs: false, manage_settings: false, manage_users: false, manage_alerts: false }
  } else {
    userForm.permissions = { manage_devices: false, view_logs: true, manage_settings: false, manage_users: false, manage_alerts: false }
  }
}

function openCreateUserModal() {
  editingUsername.value = null
  customUserPages.value = currentUserHasCustomPages.value
  userPages.value = []
  Object.assign(userForm, {
    username: '',
    email: '',
    password: '',
    role: 'Operator',
    permissions: { manage_devices: false, view_logs: true, manage_settings: false, manage_users: false, manage_alerts: false }
  })
  showUserModal.value = true
}

function openEditUserModal(user) {
  editingUsername.value = user.username
  customUserPages.value = Array.isArray(user.permissions?.pages)
  userPages.value = customUserPages.value ? [...user.permissions.pages] : []
  Object.assign(userForm, {
    username: user.username,
    email: user.email || '',
    password: '',
    role: user.role || 'Operator',
    permissions: {
      manage_devices: Boolean(user.permissions?.manage_devices),
      view_logs: Boolean(user.permissions?.view_logs),
      manage_settings: Boolean(user.permissions?.manage_settings),
      manage_users: Boolean(user.permissions?.manage_users),
      manage_alerts: Boolean(user.permissions?.manage_alerts ?? user.permissions?.manage_settings)
    }
  })
  showUserModal.value = true
}

function openResetPasswordModal(user) {
  resetPasswordForm.username = user.username
  resetPasswordForm.new_password = ''
  resetPasswordForm.confirm_password = ''
  resetPasswordForm.busy = false
  showResetPasswordModal.value = true
}

async function submitResetPassword() {
  const target = resetPasswordForm.username
  if (!target) return
  if (!resetPasswordForm.new_password.trim()) {
    flash('Please enter a new password.')
    return
  }
  if (resetPasswordForm.new_password !== resetPasswordForm.confirm_password) {
    flash('New password and confirmation do not match.')
    return
  }
  resetPasswordForm.busy = true
  try {
    const res = await fetch(`/api/users/${encodeURIComponent(target)}/password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ new_password: resetPasswordForm.new_password })
    })
    const data = await res.json().catch(() => ({}))
    if (!res.ok) {
      flash(res.status === 404 ? `User ${target} was not found.` : 'Could not reset user password.')
      return
    }
    showResetPasswordModal.value = false
    resetPasswordForm.new_password = ''
    resetPasswordForm.confirm_password = ''
    if (data.self_reset) {
      await logout()
      flash(`Password updated for ${target}. Sign in with your new password.`)
    } else {
      flash(`Password reset for ${target} in database.`)
    }
  } catch {
    flash('Could not reach backend to reset password.')
  } finally {
    resetPasswordForm.busy = false
  }
}

async function saveUser() {
  if (!canSubmitUserAccess.value) return
  if (editingUsername.value) {
    const target = editingUsername.value
    const email = userForm.email.trim() || `${target}@rustping.local`
    try {
      const res = await fetch(`/api/users/${encodeURIComponent(target)}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email,
          role: userForm.role,
          permissions: userPermissionsPayload()
        })
      })
      if (!res.ok) {
        flash(res.status === 409 ? 'The primary admin and your own account must retain access to Users and user management.'
          : res.status === 403 ? 'You can only grant or edit access within your own permissions.' : 'Could not update user details.')
        return
      }
      const updated = await res.json()
      const idx = appUsers.value.findIndex(u => u.username === target)
      if (idx !== -1) appUsers.value[idx] = updated
      if (currentUser.value?.username === target) {
        currentUser.value = {
          ...currentUser.value,
          role: updated.role,
          permissions: updated.permissions
        }
      }
      editingUsername.value = null
      showUserModal.value = false
      flash(`User ${target} updated in database.`)
    } catch {
      flash('Could not update user details.')
    }
    return
  }

  const username = userForm.username.trim()
  if (!username || !userForm.password) {
    flash('Username and password are required.')
    return
  }

  try {
    const res = await fetch('/api/users', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username,
        email: userForm.email.trim() || `${username}@rustping.local`,
        password: userForm.password,
        role: userForm.role,
        permissions: userPermissionsPayload()
      })
    })
    if (!res.ok) {
      flash(res.status === 409 ? 'A user with that username already exists.' : 'Could not create user.')
      return
    }
    appUsers.value.push(await res.json())
  } catch {
    flash('Could not create user.')
    return
  }
  Object.assign(userForm, { username: '', email: '', password: '', role: 'Operator', permissions: { manage_devices: false, view_logs: true, manage_settings: false, manage_users: false } })
  showUserModal.value = false
  flash('User created successfully in database.')
}

async function deleteUser(index) {
  const user = appUsers.value[index]
  if (!user) return
  if (user.username === 'admin' && appUsers.value.length === 1) {
    flash('Cannot delete the primary admin user.')
    return
  }
  if (!(await askConfirm({ title: 'Delete User', message: `Remove user "${user.username}"?`, confirmText: 'Delete', danger: true }))) return

  try {
    const response = await fetch(`/api/users/${encodeURIComponent(user.username)}`, { method: 'DELETE' })
    if (!response.ok) throw new Error()
  } catch { flash('Could not delete user.'); return }

  appUsers.value.splice(index, 1)
  flash(`User ${user.username} deleted from database.`)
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
  if (!currentUser.value?.permissions?.manage_settings) return
  try {
    const response = await fetch('/api/email/config', { cache: 'no-store' })
    if (!response.ok) return
    const data = await response.json()
    emailForm.enabled = data.enabled !== false
    emailForm.smtp_server = data.smtp_server || ''
    emailForm.smtp_port = String(data.smtp_port || '587')
    emailForm.smtp_username = data.smtp_username || ''
    emailForm.smtp_password = ''
    emailForm.from_email = data.from_email || ''
    emailForm.to_email = data.to_email || ''
    emailForm.email_subject = data.email_subject || ''
    emailForm.email_body = data.email_body || ''
    emailForm.password_configured = Boolean(data.password_configured)
  } catch { /* disconnected state */ }
}

async function toggleEmailEnabled(nextEnabled = !emailForm.enabled) {
  if (emailToggleBusy.value) return
  emailToggleBusy.value = true
  try {
    const response = await fetch('/api/email/config/toggle', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: Boolean(nextEnabled) })
    })
    const data = await response.json().catch(() => ({}))
    if (!response.ok) {
      flash(data.error || 'Could not update SMTP delivery state.')
      return
    }
    emailForm.enabled = Boolean(data.enabled)
    flash(data.message || (emailForm.enabled ? 'SMTP mail delivery enabled.' : 'SMTP mail delivery paused; saved configuration preserved.'))
  } catch {
    flash('Start the Rust service to update SMTP delivery state.')
  } finally {
    emailToggleBusy.value = false
  }
}

async function saveEmailConfig(test = false) {
  const endpoint = test ? '/api/email/config/test' : '/api/email/config'
  const payload = test
    ? { test_email: emailForm.test_email || emailForm.to_email }
    : {
        enabled: Boolean(emailForm.enabled),
        smtp_server: emailForm.smtp_server,
        smtp_port: emailForm.smtp_port,
        smtp_username: emailForm.smtp_username,
        smtp_password: emailForm.smtp_password,
        from_email: emailForm.from_email,
        to_email: emailForm.to_email,
        ...(emailForm.email_subject.trim() ? { email_subject: emailForm.email_subject.trim() } : {}),
        ...(emailForm.email_body.trim() ? { email_body: emailForm.email_body.trim() } : {})
      }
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
    if (!test) await loadEmailConfig()
    flash(test ? (data.message || 'Test alert email sent.') : 'SMTP alert configuration saved in database.')
  } catch {
    flash('Start the Rust service to update alert settings.')
  }
}

async function loadWebhookConfig() {
  if (!currentUser.value?.permissions?.manage_settings) return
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
  const requested = readPageRoute()
  let next = requested
  if (!next || next === 'home' || (next === 'login' && isAuthenticated.value)) {
    next = isAuthenticated.value ? defaultConsolePage() : 'login'
  } else if (next === 'no_access') {
    next = isAuthenticated.value ? defaultConsolePage() : 'login'
  } else if (appRoutes.includes(next)) {
    if (!isAuthenticated.value) next = 'login'
    else if (!canOpenPage(next)) next = defaultConsolePage()
  }
  if (next !== requested && isAuthenticated.value) {
    window.history?.replaceState?.(null, '', '#/' + next)
  }
  route.value = next
}

async function refreshSessionAccess() {
  const user = currentUser.value
  if (!user) return
  try {
    const response = await fetch('/api/session', { cache: 'no-store' })
    if (currentUser.value !== user) return
    if (response.status === 401) {
      currentUser.value = null
      devices.value = []
      go('login')
    } else if (response.ok) {
      const latest = await response.json()
      if (currentUser.value !== user) return
      if (JSON.stringify(latest.permissions) !== JSON.stringify(user.permissions) || latest.role !== user.role) {
        currentUser.value = latest
        handleHash()
      }
    }
  } catch { /* Retain the current view during a transient connection failure. */ }
}

async function refreshData() {
  await refreshSessionAccess()
  if (!isApp.value) return
  await loadDevices()
  await loadNotifications()
  if (route.value === 'dashboard') { await loadActiveMonitoringIncidents(); await loadHostTraffic(); await loadLogs(); await loadTickets(); await loadChannelBaselines(); await loadDashboardExtras(); await loadRemoteProbes(); updateChartMetrics() }
  if (route.value === 'logs') { await loadLogs(); await loadTickets(); await loadSystemLogs() }
  if (route.value === 'system_health') await loadSystemInfo()
  if (route.value === 'reports' && currentUser.value?.permissions?.view_logs) { await loadReportData(); await loadChannelBaselines() }
  if (route.value === 'sensors' && !sensorCatalog.value.length && !sensorCatalogError.value) await loadSensorCatalog()
  if (route.value === 'discovery') await Promise.all([detectLocalSubnet(), loadProbeHostInventory()])
  if (route.value === 'devices') { await loadDeviceGroups(); await loadRemoteProbes(); await loadDashboardExtras(); if (!sensorCatalog.value.length) await loadSensorCatalog(); if (!deviceTemplates.value.length) await loadDeviceTemplates() }
  if (route.value === 'integrations' || route.value === 'ha_cluster') await loadRemoteProbes()
}

async function loadRouteData(next) {
  if (!appRoutes.includes(next) || !isAuthenticated.value || !canOpenPage(next)) return
  if (next === 'dashboard') { await loadActiveMonitoringIncidents(); await loadHostTraffic(); await loadLogs(); await loadTickets(); await loadChannelBaselines(); await loadDashboardExtras(); await loadRemoteProbes(); updateChartMetrics() }
  if (next === 'logs') { await loadLogs(); await loadTickets(); await loadSystemLogs() }
  if (next === 'system_health') await loadSystemInfo()
  if (next === 'reports' && currentUser.value?.permissions?.view_logs) { await loadReportData(); await loadChannelBaselines(); await loadDeviceGroups() }
  if (next === 'sensors') await loadSensorCatalog()
  if (next === 'devices') { await loadDeviceGroups(); await loadRemoteProbes(); await loadDashboardExtras(); await loadSensorCatalog(); await loadDeviceTemplates(); await loadLogs(); await loadChannelBaselines() }
  if (next === 'integrations') await Promise.all([loadRemoteProbes(), loadWebhookConfig(), loadEmailConfig()])
  if (next === 'boards' || next === 'alerts') { await loadDeviceGroups(); await loadRemoteProbes() }
  if (next === 'ha_cluster') { await loadDeviceGroups(); await loadRemoteProbes() }
  if (next === 'settings') { await Promise.all([loadEmailConfig(), loadStatusPages(), loadSiteSettings()]); syncDraftFromActive() }
  if (next === 'users') await loadUsers()
  if (next === 'discovery') await Promise.all([
    detectLocalSubnet(), loadRemoteProbes(), loadDeviceGroups(), loadProbeHostInventory()
  ])
}

watch(route, async (next, prev) => {
  if (prev === 'alerts' && next !== 'alerts') alertSensorDraft.value = null
  if (prev === 'settings' && next !== 'settings') {
    syncDraftFromActive()
  }
  if (!appRoutes.includes(next)) return
  await loadDevices()
  await loadNotifications()
  await loadRouteData(next)
})

watch(userSettings, (val) => {
  localStorage.setItem('rustping-settings', JSON.stringify(val))
  if (refreshTimer) {
    window.clearInterval(refreshTimer)
    refreshTimer = window.setInterval(() => isApp.value && isAuthenticated.value && refreshData(), val.refreshRate)
  }
}, { deep: true })

onMounted(async () => {
  loadSiteSettings()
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
    loadRouteData(route.value)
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
  <div class="site" :class="[`theme-${displayTheme}`, `density-${displayDensity.toLowerCase()}`]" :style="siteAccentVars">
    <!-- Dynamic Interactive Floating Tooltip -->
    <div v-if="hoverTooltip.visible" class="floating-tooltip" :style="{ left: `${hoverTooltip.x}px`, top: `${hoverTooltip.y}px` }">
      <small>{{ hoverTooltip.title }}</small>
      <strong>{{ hoverTooltip.val }}</strong>
      <span>{{ hoverTooltip.sub }}</span>
    </div>
    <Transition name="toast"><div v-if="notice" class="toast" role="status"><Signal :size="15" />{{ notice }}</div></Transition>

    <InfoPage v-if="informationRoutes.includes(route)" :page="route" :signed-in="isAuthenticated" @navigate="go" />

    <main v-else-if="route === 'no_access'" class="empty-state">
      <h1>No console pages assigned</h1>
      <p>Ask an administrator to update your page access.</p>
      <button class="outline-button compact" @click="logout">Sign out</button>
    </main>
    <template v-else-if="route === 'login' || (!isAuthenticated && route === 'home')">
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
            <a href="/#/guide">How to Use</a>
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
      <div :class="['app-shell', displayNavLayout === 'Topbar' ? 'layout-topbar' : '', {collapsed: displayNavLayout !== 'Topbar' && sidebarCollapsed}]">
        <div v-if="mobileMenu" class="sidebar-backdrop" @click="mobileMenu = false"></div>
        <aside id="console-sidebar" :class="['app-sidebar', {open: mobileMenu, collapsed: displayNavLayout !== 'Topbar' && sidebarCollapsed}]">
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
          
          <nav aria-label="Console" :class="{ scrolling: sidebarScrolling }" @scroll="onSidebarScroll">
            <div class="nav-primary" role="group" aria-label="Monitoring">
              <button v-if="canOpenPage('dashboard')" :class="{active: route === 'dashboard'}" title="Overview" @click="go('dashboard')"><LayoutDashboard :size="18" /><span v-if="!sidebarCollapsed">Overview</span></button>
              <button v-if="canOpenPage('devices')" :class="{active: route === 'devices'}" title="Devices" @click="go('devices')"><Server :size="18" /><span v-if="!sidebarCollapsed">Devices</span> <b v-if="!sidebarCollapsed && devices.length > 0" class="nav-count">{{ devices.length }}</b></button>
              <button v-if="canOpenPage('sensors')" :class="{active: route === 'sensors'}" title="Sensors" @click="go('sensors')"><CircleGauge :size="18" /><span v-if="!sidebarCollapsed">Sensors</span> <b v-if="!sidebarCollapsed && monitoredSensorCounts.all > 0" class="nav-count">{{ monitoredSensorCounts.all }}</b></button>
              <button v-if="canOpenPage('map')" :class="{active: route === 'map'}" title="Topology Map" @click="go('map')"><MapIcon :size="18" /><span v-if="!sidebarCollapsed">Topology Map</span></button>
              <button v-if="canOpenPage('logs')" :class="{active: route === 'logs'}" title="Event Stream" @click="go('logs')"><TerminalSquare :size="18" /><span v-if="!sidebarCollapsed">Event Stream</span></button>
              <button v-if="canOpenPage('alerts')" :class="{active: route === 'alerts'}" title="Alert Rules & Volume" @click="go('alerts')"><Bell :size="18" /><span v-if="!sidebarCollapsed">Alert Rules</span></button>
              <button v-if="canOpenPage('reports')" :class="{active: route === 'reports'}" title="Reports" @click="go('reports')"><BarChart2 :size="18" /><span v-if="!sidebarCollapsed">Reports</span></button>
              <button v-if="canOpenPage('boards')" :class="{active: route === 'boards'}" title="Custom Boards & Maps" @click="go('boards')"><LayoutGrid :size="18" /><span v-if="!sidebarCollapsed">Custom Boards</span></button>
              <button v-if="canOpenPage('discovery')" :class="{active: route === 'discovery'}" title="Auto Discovery" @click="go('discovery')"><Search :size="18" /><span v-if="!sidebarCollapsed">Auto Discovery</span></button>
              <button v-if="canOpenPage('interfaces')" :class="{active: route === 'interfaces'}" title="Interfaces & Links" @click="go('interfaces')"><Network :size="18" /><span v-if="!sidebarCollapsed">Interfaces &amp; Links</span></button>
              <button v-if="canOpenPage('flows_events')" :class="{active: route === 'flows_events'}" title="Flows & Events" @click="go('flows_events')"><Activity :size="18" /><span v-if="!sidebarCollapsed">Flows &amp; Events</span></button>
              <button v-if="canOpenPage('assurance')" :class="{active: route === 'assurance'}" title="Service Assurance" @click="go('assurance')"><ShieldCheck :size="18" /><span v-if="!sidebarCollapsed">Service Assurance</span></button>
              <button v-if="canOpenPage('wireless')" :class="{active: route === 'wireless'}" title="Wireless Controllers" @click="go('wireless')"><Wifi :size="18" /><span v-if="!sidebarCollapsed">Wireless</span></button>
              <button v-if="canOpenPage('inventory_ext')" :class="{active: route === 'inventory_ext'}" title="IPAM &amp; Configs" @click="go('inventory_ext')"><Database :size="18" /><span v-if="!sidebarCollapsed">IPAM &amp; Configs</span></button>
            </div>
            <div class="nav-secondary" role="group" aria-label="System and administration">
              <button v-if="canOpenPage('settings')" :class="{active: route === 'settings'}" title="Settings" @click="settingsSection = 'all'; go('settings')"><Settings :size="18" /><span v-if="!sidebarCollapsed">Settings</span></button>
              <button v-if="canOpenPage('users')" :class="{active: route === 'users'}" title="Users" @click="usersSection = 'access'; go('users')"><Users :size="18" /><span v-if="!sidebarCollapsed">Users</span></button>
              <button v-if="canOpenPage('integrations')" :class="{active: route === 'integrations'}" title="Integrations" @click="go('integrations')"><Webhook :size="18" /><span v-if="!sidebarCollapsed">Integrations</span></button>
              <button v-if="canOpenPage('ha_cluster')" :class="{active: route === 'ha_cluster'}" title="HA Cluster & Probes" @click="go('ha_cluster')"><ShieldCheck :size="18" /><span v-if="!sidebarCollapsed">HA &amp; Probes</span></button>
              <button v-if="canOpenPage('system_health')" :class="{active: route === 'system_health'}" title="Host System" @click="go('system_health')"><Cpu :size="18" /><span v-if="!sidebarCollapsed">Host System</span></button>
              <button v-if="canOpenPage('enterprise_admin')" :class="{active: route === 'enterprise_admin'}" title="Enterprise Auth &amp; Ops" @click="go('enterprise_admin')"><ShieldCheck :size="18" /><span v-if="!sidebarCollapsed">Enterprise Auth</span></button>
            </div>
          </nav>
          <div class="side-bottom"><button :title="displayTheme === 'dark' ? 'Light mode' : 'Dark mode'" @click="toggleTheme"><Sun v-if="displayTheme === 'dark'" :size="17" /><Moon v-else :size="17" /><span v-if="!sidebarCollapsed">{{ displayTheme === 'dark' ? 'Light' : 'Dark' }} mode</span></button><button title="Sign out" @click="logout"><LogOut :size="17" /><span v-if="!sidebarCollapsed">Sign out</span></button><div class="operator" :title="currentUser?.username"><span>{{ currentUser?.username?.slice(0,1).toUpperCase() }}</span><div v-if="!sidebarCollapsed"><strong>{{ currentUser?.username }}</strong><small v-if="currentUser?.role">{{ currentUser.role === 'Admin' ? 'Administrator' : currentUser.role }}</small></div></div></div>
        </aside>
        <div class="app-body">
          <svg width="0" height="0" style="position:absolute">
            <defs>
              <linearGradient id="chartGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#38bdf8" stop-opacity="0.8"/><stop offset="100%" stop-color="#38bdf8" stop-opacity="0.0"/></linearGradient>
              <linearGradient id="latencyGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" :stop-color="displayTheme === 'light' ? activeAccentPreset.chartLight : activeAccentPreset.chartDark" stop-opacity="0.6"/><stop offset="100%" :stop-color="displayTheme === 'light' ? activeAccentPreset.chartLight : activeAccentPreset.chartDark" stop-opacity="0.0"/></linearGradient>
            </defs>
          </svg>
          <header v-if="displayNavLayout === 'Topbar'" class="topbar-nav-header">
            <button type="button" class="mobile-toggle" aria-label="Toggle navigation" :aria-expanded="mobileMenu" aria-controls="console-sidebar" @click="toggleMobileMenu"><Menu :size="20" /></button>
            <button type="button" class="brand-lockup" aria-label="RustPing overview" @click="go('dashboard')">
              <img class="brand-mark" :src="brandIcon" alt="" />
              <span class="brand-wordmark"><b>RUST</b><em>PING</em></span>
            </button>
            <nav ref="topNavRef" class="topbar-links" aria-label="Primary navigation">
              <button v-if="canOpenPage('dashboard')" type="button" :class="['topbar-link', {active: route === 'dashboard'}]" @click="go('dashboard')"><LayoutDashboard :size="15" /><span>Overview</span></button>
              <button v-if="canOpenPage('devices')" type="button" :class="['topbar-link', {active: route === 'devices'}]" @click="go('devices')"><Server :size="15" /><span>Devices</span><b v-if="devices.length > 0" class="topbar-badge">{{ devices.length }}</b></button>
              <button v-if="canOpenPage('sensors')" type="button" :class="['topbar-link', {active: route === 'sensors'}]" @click="go('sensors')"><CircleGauge :size="15" /><span>Sensors</span><b v-if="monitoredSensorCounts.all > 0" class="topbar-badge">{{ monitoredSensorCounts.all }}</b></button>
              <button v-if="canOpenPage('map')" type="button" :class="['topbar-link', {active: route === 'map'}]" @click="go('map')"><MapIcon :size="15" /><span>Map</span></button>
              <button v-if="canOpenPage('logs')" type="button" :class="['topbar-link', {active: route === 'logs'}]" @click="go('logs')"><TerminalSquare :size="15" /><span>Events</span></button>
              <button v-if="canOpenPage('alerts')" type="button" :class="['topbar-link', {active: route === 'alerts'}]" @click="go('alerts')"><Bell :size="15" /><span>Alerts</span></button>
              <button v-if="canOpenPage('reports')" type="button" :class="['topbar-link', {active: route === 'reports'}]" @click="go('reports')"><BarChart2 :size="15" /><span>Reports</span></button>
              <div v-if="['boards', 'discovery', 'interfaces', 'flows_events', 'assurance', 'wireless', 'inventory_ext'].some(canOpenPage)" class="topbar-group">
                <button type="button" :class="['topbar-link', {active: ['boards','discovery','interfaces','flows_events','assurance','wireless','inventory_ext'].includes(route)}]" :aria-expanded="openTopMenu === 'infra'" @click.stop="openTopMenu = openTopMenu === 'infra' ? null : 'infra'">
                  <Network :size="15" /><span>Infrastructure</span><ChevronDown :size="13" />
                </button>
                <div v-if="openTopMenu === 'infra'" class="topbar-dropdown" role="menu">
                  <button v-if="canOpenPage('boards')" type="button" :class="{active: route === 'boards'}" @click="go('boards')"><LayoutGrid :size="15" /><span>Custom Boards</span></button>
                  <button v-if="canOpenPage('discovery')" type="button" :class="{active: route === 'discovery'}" @click="go('discovery')"><Search :size="15" /><span>Auto Discovery</span></button>
                  <div class="topbar-dropdown-divider"></div>
                  <button v-if="canOpenPage('interfaces')" type="button" :class="{active: route === 'interfaces'}" @click="go('interfaces')"><Network :size="15" /><span>Interfaces &amp; Links</span></button>
                  <button v-if="canOpenPage('flows_events')" type="button" :class="{active: route === 'flows_events'}" @click="go('flows_events')"><Activity :size="15" /><span>Flows &amp; Events</span></button>
                  <button v-if="canOpenPage('assurance')" type="button" :class="{active: route === 'assurance'}" @click="go('assurance')"><ShieldCheck :size="15" /><span>Service Assurance</span></button>
                  <button v-if="canOpenPage('wireless')" type="button" :class="{active: route === 'wireless'}" @click="go('wireless')"><Wifi :size="15" /><span>Wireless</span></button>
                  <button v-if="canOpenPage('inventory_ext')" type="button" :class="{active: route === 'inventory_ext'}" @click="go('inventory_ext')"><Database :size="15" /><span>IPAM &amp; Configs</span></button>
                </div>
              </div>
              <div v-if="['users', 'integrations', 'ha_cluster', 'system_health', 'enterprise_admin', 'settings'].some(canOpenPage)" class="topbar-group">
                <button type="button" :class="['topbar-link', {active: ['users','integrations','ha_cluster','system_health','enterprise_admin','settings'].includes(route)}]" :aria-expanded="openTopMenu === 'system'" @click.stop="openTopMenu = openTopMenu === 'system' ? null : 'system'">
                  <Settings :size="15" /><span>System</span><ChevronDown :size="13" />
                </button>
                <div v-if="openTopMenu === 'system'" class="topbar-dropdown" role="menu">
                  <button v-if="canOpenPage('settings')" type="button" :class="{active: route === 'settings'}" @click="settingsSection = 'all'; go('settings')"><Settings :size="15" /><span>Settings</span></button>
                  <button v-if="canOpenPage('users')" type="button" :class="{active: route === 'users'}" @click="usersSection = 'access'; go('users')"><Users :size="15" /><span>Users</span></button>
                  <button v-if="canOpenPage('integrations')" type="button" :class="{active: route === 'integrations'}" @click="go('integrations')"><Webhook :size="15" /><span>Integrations</span></button>
                  <div class="topbar-dropdown-divider"></div>
                  <button v-if="canOpenPage('ha_cluster')" type="button" :class="{active: route === 'ha_cluster'}" @click="go('ha_cluster')"><ShieldCheck :size="15" /><span>HA &amp; Probes</span></button>
                  <button v-if="canOpenPage('system_health')" type="button" :class="{active: route === 'system_health'}" @click="go('system_health')"><Cpu :size="15" /><span>Host System</span></button>
                  <button v-if="canOpenPage('enterprise_admin')" type="button" :class="{active: route === 'enterprise_admin'}" @click="go('enterprise_admin')"><ShieldCheck :size="15" /><span>Enterprise Auth</span></button>
                </div>
              </div>
            </nav>
            <div ref="notifArea" class="top-actions">
              <button aria-label="Refresh data" title="Refresh" @click="refreshData"><RefreshCw :class="{spin: loading}" :size="16" /></button>
              <button type="button" aria-label="Notifications" title="Notifications" :aria-expanded="showNotificationWindow" aria-controls="notification-popover" @click="showNotificationWindow = !showNotificationWindow; if (showNotificationWindow) loadNotifications()">
                <Bell :size="16" /><i v-if="notifications.length > 0"></i>
              </button>
              <button type="button" :aria-label="displayTheme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'" :title="displayTheme === 'dark' ? 'Light mode' : 'Dark mode'" @click="toggleTheme">
                <Sun v-if="displayTheme === 'dark'" :size="16" /><Moon v-else :size="16" />
              </button>
              <button v-if="canOpenPage('settings')" type="button" aria-label="Settings" title="Settings" @click="settingsSection = 'all'; go('settings')">
                <Settings :size="16" />
              </button>
              <div class="topbar-operator-pill" :title="currentUser?.username"><i>{{ currentUser?.username?.slice(0,1).toUpperCase() }}</i><span>{{ currentUser?.username }}</span></div>
              <button type="button" aria-label="Sign out" title="Sign out" @click="logout"><LogOut :size="16" /></button>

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
                    <button class="signal-button compact" @click="showNotificationWindow = false; go('logs')"><Activity :size="13" /> Event Logs</button>
                    <button class="outline-button compact" @click="showNotificationWindow = false; go('devices'); statusFilter = 'offline'"><Server :size="13" /> Offline Devices</button>
                  </div>
                </div>
              </div>
            </div>
          </header>
          <div v-if="displayNavLayout === 'Topbar'" class="topbar-subbar">
            <div class="app-breadcrumb"><span>RUSTPING</span><ChevronRight :size="13" /><b>{{ pageTitles[route] || route }}</b></div>
            <span v-if="deviceReadError" class="status-pill offline" role="status">
              {{ lastDeviceRead ? `Stale device readings · ${lastDeviceRead.toLocaleTimeString()}` : 'Device readings unavailable' }}
            </span>
          </div>
          <header v-else class="app-topbar">
            <button type="button" class="mobile-toggle" aria-label="Toggle navigation" :aria-expanded="mobileMenu" aria-controls="console-sidebar" @click="toggleMobileMenu"><Menu :size="20" /></button>
            <div class="app-breadcrumb"><span>RUSTPING</span><ChevronRight :size="13" /><b>{{ pageTitles[route] || route }}</b></div>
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
                <button v-if="currentUser?.permissions?.manage_devices" type="button" class="signal-button compact" @click="openAddDeviceModal">Add Device</button>
              </div>
              <section class="metric-grid">
                <article :title="`Total monitored targets: ${devices.length}`" @click="go('devices')"><div><small>TOTAL DEVICES</small><strong>{{ devices.length }}</strong></div><span><Server :size="18" /></span><p><b>{{ devices.length }}</b> active monitors</p></article>
                <article :title="`Operational devices: ${onlineCount} (${health == null ? 'no data' : health + '% healthy'})`" @click="go('devices'); statusFilter = 'online'"><div><small>OPERATIONAL</small><strong>{{ onlineCount }}</strong></div><span><Signal :size="18" /></span><p><b>{{ health == null ? '—' : health + '%' }}</b> network health</p></article>
                <article @click="canOpenPage('assurance') && go('assurance')"><div><small>INCIDENTS</small><strong>{{ activeMonitoringIncidents ?? '—' }}</strong></div><span class="warn"><Bell :size="18" /></span><p :class="{danger: activeMonitoringIncidents}">{{ activeMonitoringIncidents == null ? 'Awaiting incident status' : activeMonitoringIncidents ? 'Requires attention' : 'No active incidents' }}</p></article>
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
                  <div v-if="!hostTraffic.available || hostTrafficError" class="traffic-empty">{{ trafficStatus }}</div>
                  <div v-else class="chart-box compact host-traffic-chart" :class="(userSettings.graphStyle || 'Area').toLowerCase()" @mousemove="handleGraphMouseMove($event, trafficIngress, 'INGRESS TRAFFIC', 'Mbps', `Current egress: ${readableRate(latestEgress)}`, trafficTimes)" @mouseleave="hideGraphHover">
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
                    <div><small>TELEMETRY</small><h2 id="overview-sensors-title">Sensor inventory</h2></div>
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

                <article class="panel span-12" aria-labelledby="sensor-attention-title">
                  <div class="panel-title">
                    <h2 id="sensor-attention-title">Sensors needing attention</h2>
                    <span v-if="lastDeviceRead">{{ attentionSensors.length }} affected</span>
                  </div>
                  <div v-if="attentionSensors.length" class="data-table" style="max-height:320px;overflow:auto">
                    <div v-for="{ device, sensor } in attentionSensors" :key="device.id + ':' + sensor.uid" class="table-row"
                      style="grid-template-columns:minmax(0,1fr) minmax(0,1.4fr) auto;gap:12px">
                      <span>
                        <button v-if="canOpenPage('devices')" type="button" class="outline-button compact" @click="openSensorDetails(device, sensor)">{{ sensor.name }}</button>
                        <strong v-else>{{ sensor.name }}</strong>
                        <small>{{ device.name }}</small>
                      </span>
                      <span><b :class="sensorStatusBadge[sensor.state]">{{ sensor.label }}</b> {{ sensor.reading }}</span>
                      <button v-if="canOpenPage('alerts') && canManageAlerts" type="button" class="outline-button compact" @click="openSensorAlert(device, sensor)">Set alert</button>
                    </div>
                  </div>
                  <p v-else class="empty-inline">{{ lastDeviceRead ? 'No active sensor failures or warnings.' : deviceReadError ? 'Sensor status is unavailable.' : 'Loading sensor status…' }}</p>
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
                        <i :style="{ width: `${cat.healthPct}%`, background: cat.healthPct === 100 ? 'var(--green)' : cat.healthPct >= 50 ? '#f59e0b' : 'var(--danger)' }"></i>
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
                  <div class="panel-title"><div><small>PRIORITY VIEW</small><h2>Device Status</h2></div><button class="outline-button compact" @click="go('devices')">View all</button></div>
                  <div class="device-list">
                    <div v-for="device in devices.slice(0,5)" :key="device.name" @click="editDevice(device)">
                      <span class="device-icon"><Router :size="16" /></span>
                      <div><strong>{{ device.name }}</strong><small>{{ device.ip }} · {{ device.category }}</small></div>
                      <span :class="['status-pill', {offline: deviceAggregateState(device) === 'down', unreachable: device.ping_status === 'Unreachable'}]"><i></i>{{ formatStatus(device) }}</span>
                    </div>
                  </div>
                </article>

                <article class="panel span-4">
                  <div class="panel-title"><div><small>ACTIVITY</small><h2>Recent Events</h2></div><button class="outline-button compact" @click="go('logs')">Open stream</button></div>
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
                    <button class="outline-button compact" @click="go('devices')">Inspect Devices</button>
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
                    <button class="outline-button compact" @click="go('alerts')">Manage Rules</button>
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
                      {{ b.title }}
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
                    New Group
                  </button>
                  <button v-if="currentUser?.permissions?.manage_devices" type="button" class="signal-button compact" @click="openAddDeviceModal">
                    Add Device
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
                    <div class="prtg-tree-head-actions">
                      <span class="mono" style="font-size:10px;color:var(--muted)">{{ groupedDeviceTree.length }} groups · {{ devices.length }} devices</span>
                      <button v-if="currentUser?.permissions?.manage_devices" type="button" class="outline-button compact" style="min-height:24px;padding:0 8px;font-size:10px" @click="openInlineGroupForm">+ Group</button>
                    </div>
                  </div>
                  <div v-if="currentUser?.permissions?.manage_devices" class="prtg-tree-subbar">
                    <span>Drag devices onto any group</span>
                    <div class="view-switch-bar" role="group" aria-label="Drag and drop mode">
                      <button type="button" :class="{ active: groupDragMode === 'move' }" @click="groupDragMode = 'move'">Move</button>
                      <button type="button" :class="{ active: groupDragMode === 'add' }" @click="groupDragMode = 'add'">+ Add to Group</button>
                    </div>
                  </div>

                  <div v-if="showGroupForm" class="prtg-group-inline">
                    <input ref="groupNameInput" v-model="groupForm.name" placeholder="Group name (e.g. Core Routers, DMZ)..." @keyup.enter="createDeviceGroup" />
                    <input v-model="groupForm.description" placeholder="Description (optional)" @keyup.enter="createDeviceGroup" />
                    <button class="signal-button compact" style="min-height:32px;padding:0 12px" @click="createDeviceGroup">Create</button>
                    <button type="button" class="outline-button compact" aria-label="Cancel new group" style="min-height:32px;padding:0 10px" @click="showGroupForm = false"><X :size="14" /></button>
                  </div>

                  <div class="prtg-tree-body">
                    <div
                      v-for="grp in groupedDeviceTree"
                      :key="grp.name"
                      :class="['prtg-group-node', { 'drop-target': dropTargetGroup === grp.name }]"
                      @dragover.prevent="onGroupDragOver($event, grp.name)"
                      @dragleave="onGroupDragLeave(grp.name)"
                      @drop.prevent="onGroupDrop($event, grp.name)"
                    >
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
                          Empty group — drag any existing device here or click Add Device.
                        </div>
                        <div
                          v-for="entry in grp.devices"
                          :key="grp.name + '::' + entry.device.id"
                          :draggable="Boolean(currentUser?.permissions?.manage_devices)"
                          :class="['prtg-device-node', {selected: selectedDevice?.id === entry.device.id, 'is-dragging': draggingDevicePayload?.deviceId === entry.device.id}]"
                          @dragstart="onDeviceDragStart($event, entry.device, grp.name)"
                          @dragend="onDeviceDragEnd"
                        >
                          <div class="prtg-device-head">
                            <span v-if="currentUser?.permissions?.manage_devices" class="prtg-drag-handle" title="Drag to move or add to another group" aria-hidden="true">
                              <GripVertical :size="13" />
                            </span>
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
                                <strong>
                                  {{ entry.device.name }}
                                  <span v-if="effectiveDeviceGroups(entry.device).length > 1" class="prtg-device-group-tag" :title="`Groups: ${effectiveDeviceGroups(entry.device).join(', ')}`">{{ effectiveDeviceGroups(entry.device).length }} groups</span>
                                </strong>
                                <small>{{ entry.device.ip }} · {{ entry.sensors.length }} {{ entry.sensors.length === 1 ? 'sensor' : 'sensors' }}</small>
                              </span>
                              <span class="prtg-count-strip">
                                <span v-if="entry.down" class="prtg-badge-down" :aria-label="`${entry.down} down sensors`" :title="`${entry.down} down sensors`">{{ entry.down }}</span>
                                <span v-if="entry.warn" class="prtg-badge-warn" :aria-label="`${entry.warn} warning sensors`" :title="`${entry.warn} warning sensors`">{{ entry.warn }}</span>
                                <span v-if="entry.paused" class="prtg-badge-paused" :aria-label="`${entry.paused} paused sensors`" :title="`${entry.paused} paused sensors`">{{ entry.paused }}</span>
                                <span v-if="entry.up" class="prtg-badge-up" :aria-label="`${entry.up} up sensors`" :title="`${entry.up} up sensors`">{{ entry.up }}</span>
                              </span>
                            </button>
                            <button
                              v-if="currentUser?.permissions?.manage_devices && effectiveDeviceGroups(entry.device).length > 1"
                              type="button"
                              class="icon-button prtg-tree-action"
                              :title="`Remove ${entry.device.name} from ${grp.name}`"
                              :aria-label="`Remove ${entry.device.name} from ${grp.name}`"
                              @click.stop="removeDeviceFromGroup(entry.device, grp.name)"
                            >
                              <X :size="12" aria-hidden="true" />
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
                          <button v-if="canOpenPage('alerts') && canManageAlerts" type="button" class="outline-button compact"
                            @click="openSensorAlert(selectedDevice, selectedSensorObj)">Set alert</button>
                          <button type="button" class="outline-button compact" :disabled="sensorSaving" @click="editSelectedSensor">
                            Edit Sensor
                          </button>
                          <button type="button" class="outline-button compact danger-button" :disabled="sensorSaving" @click="changeSelectedSensor(true)">
                            Remove Sensor
                          </button>
                        </template>
                      </template>
                      <template v-else-if="currentUser?.permissions?.manage_devices">
                        <button class="outline-button compact" @click="openDeviceDeepDiscovery(selectedDevice)">
                          Deep Discover
                        </button>
                        <button v-if="!remoteNativeDevice" class="outline-button compact" :disabled="deviceScanLoading" @click="scanDeviceNow(selectedDevice)">
                          {{ deviceScanLoading ? 'Scanning...' : 'Scan Device' }}
                        </button>
                        <button class="outline-button compact" @click="togglePauseDevice(selectedDevice)">
                          {{ selectedDevice.paused ? 'Resume Device' : 'Pause Device' }}
                        </button>
                        <button class="outline-button compact" @click="editDevice(selectedDevice)">
                          Edit Device
                        </button>
                        <button class="outline-button compact danger-button" @click="deleteDevice(selectedDevice)">
                          Delete Device
                        </button>
                      </template>
                    </div>
                  </header>

                  <!-- Last Status Message Strip -->
                  <div :class="['prtg-status-banner', {down: deviceAggregateState(selectedDevice) === 'down', paused: selectedDevice.paused}]">
                    <span>
                      <b>Last Message:</b>&nbsp;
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
                    <div v-if="!sensorEditOpen && selectedHostSensorSeries.length" class="dashboard-grid" style="margin:16px 0">
                      <HostMetricChart v-for="ch in selectedHostSensorSeries" :key="ch.key" :series="ch"
                        @hover="showHostChartHover" @leave="hideGraphHover" />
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
                        <div><small>POLL INTERVAL</small><strong>{{ configuredPollSeconds }}s</strong></div>
                        <div><small>PARENT DEPENDENCY</small><strong>{{ selectedDevice.parent_device || 'None' }}</strong></div>
                        <div><small>EXECUTION PROBE</small><strong class="mono">{{ selectedDevice.observing_site || selectedDevice.probe_id || 'Central Primary' }} ({{ selectedDevice.probe_policy || 'allow_central_fallback' }})</strong></div>
                        <div><small>SNMP MODE</small><strong class="mono">{{ (selectedDevice.snmp_version || 'v2c').toUpperCase() }}{{ selectedDevice.snmp_username ? ` (${selectedDevice.snmp_username})` : '' }}</strong></div>
                        <div><small>24H TRANSFERRED</small><strong class="mono">{{ selectedDeviceVolumeMb }} MB</strong></div>
                        <div><small>ALERT BREACHES</small><strong :style="selectedDeviceActiveAlerts ? 'color:var(--danger)' : ''">{{ selectedDeviceActiveAlerts ? `${selectedDeviceActiveAlerts} Firing` : 'Nominal' }}</strong></div>
                      </div>

                      <div class="panel-title" style="margin-bottom:10px">
                        <div><small>CHANNEL GAUGES</small><h2>Primary Readings</h2></div>
                        <button class="outline-button compact" @click="activeDeviceTab = 'channels'">View Channel List</button>
                      </div>
                      <div v-if="selectedDeviceChannels.length" class="prtg-channel-cards">
                        <div v-for="ch in selectedDeviceChannels" :key="ch.name" class="prtg-channel-card">
                          <small>{{ ch.name }}</small>
                          <strong>{{ ch.display }}</strong>
                          <div class="prtg-gauge-track">
                            <div :class="['prtg-gauge-fill', {warn: ch.status === 'Warning', down: ch.status === 'Down'}]" :style="{width: `${ch.pct}%`}"></div>
                          </div>
                        </div>
                      </div>
                      <div v-else class="empty-inline" style="margin-bottom:16px">Awaiting first sample reading from active sensors.</div>

                      <div v-if="selectedHostSeries.length" class="dashboard-grid" style="margin:16px 0">
                        <HostMetricChart v-for="ch in selectedHostSeries" :key="ch.key" :series="ch"
                          @hover="showHostChartHover" @leave="hideGraphHover" />
                      </div>

                      <div v-if="selectedDeviceSensors.some(sensorNeedsAttention)" class="panel" style="margin:16px 0">
                        <div class="panel-title"><h2>Sensors needing attention</h2></div>
                        <div v-for="sensor in selectedDeviceSensors.filter(sensorNeedsAttention)" :key="sensor.uid" class="table-row"
                          style="grid-template-columns:minmax(0,1fr) minmax(0,1.4fr) auto;gap:12px">
                          <button type="button" class="outline-button compact" @click="selectTreeDevice(selectedDevice, sensor.uid)">{{ sensor.name }}</button>
                          <span><b :class="sensorStatusBadge[sensor.state]">{{ sensor.label }}</b> {{ sensor.reading }}</span>
                          <button v-if="canOpenPage('alerts') && canManageAlerts" type="button" class="outline-button compact" @click="openSensorAlert(selectedDevice, sensor)">Set alert</button>
                        </div>
                      </div>

                      <div class="panel-title" style="margin-bottom:10px">
                        <div><small>MAPPED PROBES</small><h2>All Attached Sensors ({{ selectedDeviceSensors.length }})</h2></div>
                        <button v-if="currentUser?.permissions?.manage_devices" class="outline-button compact" @click="editDevice(selectedDevice)">Manage Sensors</button>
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
                                <line x1="36" y1="16" x2="512" y2="16" class="chart-grid-line" />
                                <line x1="36" y1="71" x2="512" y2="71" class="chart-grid-line" />
                                <line x1="36" y1="126" x2="512" y2="126" class="chart-axis-line" />
                                <text x="30" y="20" class="chart-y-label">{{ Math.max(20, ...selectedDeviceGraphPoints.bw) }}</text>
                                <text x="30" y="75" class="chart-y-label">{{ Math.round(Math.max(20, ...selectedDeviceGraphPoints.bw) / 2) }}</text>
                                <text x="30" y="129" class="chart-y-label">0</text>
                                <polygon v-if="userSettings.graphStyle === 'Area'" :points="`36,126 ${buildMiniPolyline(selectedDeviceGraphPoints.bw, Math.max(20, ...selectedDeviceGraphPoints.bw))} 512,126`" class="chart-area-primary" />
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
                                <line x1="36" y1="16" x2="512" y2="16" class="chart-grid-line" />
                                <line x1="36" y1="71" x2="512" y2="71" class="chart-grid-line" />
                                <line x1="36" y1="126" x2="512" y2="126" class="chart-axis-line" />
                                <text x="30" y="20" class="chart-y-label">100%</text>
                                <text x="30" y="75" class="chart-y-label">50%</text>
                                <text x="30" y="129" class="chart-y-label">0%</text>
                                <polygon v-if="userSettings.graphStyle === 'Area'" :points="`36,126 ${buildMiniPolyline(selectedDeviceGraphPoints.up, 100)} 512,126`" class="chart-area-blue" />
                                <polyline :points="buildMiniPolyline(selectedDeviceGraphPoints.up, 100)" fill="none" stroke="var(--blue)" stroke-width="2.2" stroke-linejoin="round" />
                              </svg>
                            </template>
                          </div>
                        </article>
                        <article v-for="ch in selectedDeviceChannelSeries" :key="ch.key" class="panel span-6">
                          <div class="panel-title">
                            <div><small>MIN {{ ch.min }} · MAX {{ ch.max }}</small><h2>{{ ch.name }}</h2></div>
                            <span>{{ ch.latest }} {{ ch.unit }}</span>
                          </div>
                          <div class="chart-box compact" :class="(userSettings.graphStyle || 'Area').toLowerCase()" @mousemove="handleGraphMouseMove($event, ch.vals, ch.name.toUpperCase(), ch.unit, 'Persisted SQLite telemetry')" @mouseleave="hideGraphHover">
                            <template v-if="userSettings.graphStyle === 'Bar'">
                              <div class="y-scale"><span>{{ ch.axisMax }}</span><span>{{ ch.axisMin }}</span></div>
                              <div class="bar-plot">
                                <i v-for="(v, idx) in ch.vals" :key="idx" :style="{ height: `${Math.max(8, Math.round(((v - ch.axisMin) / Math.max(0.01, ch.axisMax - ch.axisMin)) * 100))}%` }"></i>
                              </div>
                            </template>
                            <template v-else>
                              <svg viewBox="0 0 540 150" class="svg-chart">
                                <line x1="36" y1="16" x2="512" y2="16" class="chart-grid-line" />
                                <line x1="36" y1="71" x2="512" y2="71" class="chart-grid-line" />
                                <line x1="36" y1="126" x2="512" y2="126" class="chart-axis-line" />
                                <text x="30" y="20" class="chart-y-label">{{ ch.axisMax }}</text>
                                <text x="30" y="129" class="chart-y-label">{{ ch.axisMin }}</text>
                                <polygon v-if="userSettings.graphStyle === 'Area'" :points="`36,126 ${ch.polyline} 512,126`" class="chart-area-primary" />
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
                        <div class="prtg-info-card"><small>MONITORING STATE</small><strong>{{ selectedDevice.paused ? 'Paused' : `Active (${configuredPollSeconds}s poll)` }}</strong></div>
                        <div class="prtg-info-card"><small>HISTORICAL CHECKS</small><strong>{{ selectedDeviceLogs.length }} logged events shown</strong></div>
                      </div>
                    </template>

                    <!-- 5. LOG TAB -->
                    <template v-else-if="activeDeviceTab === 'log'">
                      <div class="panel-title">
                        <div><small>DEVICE EVENT LOG</small><h2>History for {{ selectedDevice.name }}</h2></div>
                        <a class="outline-button compact" :href="`/export_log?devices=${encodeURIComponent(selectedDevice.name)}&format=csv`">Export CSV</a>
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
                          Configure Attached Sensors ({{ selectedDeviceSensors.length }})
                        </button>
                      </div>
                      <div class="prtg-settings-form">
                        <label>Device Name
                          <input v-model="inlineSettingsForm.name" placeholder="e.g. Core Router" />
                        </label>
                        <label>IP Address or Hostname
                          <input v-model="inlineSettingsForm.ip" placeholder="e.g. 192.168.1.1" />
                        </label>
                        <label>Primary Group
                          <CustomSelect
                            v-model="inlineSettingsForm.category"
                            min-width="100%"
                            :options="availableCategories.map(c => ({ label: c, value: c }))"
                            @change="val => { if (!inlineSettingsForm.groups.includes(val)) inlineSettingsForm.groups = [val, ...inlineSettingsForm.groups] }"
                          />
                        </label>
                        <div style="grid-column: span 2">
                          <span style="display:block;font-size:11px;font-weight:600;color:var(--muted)">Assigned Groups ({{ (inlineSettingsForm.groups || []).length }})</span>
                          <div class="group-chip-list">
                            <button
                              v-for="gName in availableCategories"
                              :key="gName"
                              type="button"
                              :class="['group-chip-btn', { active: (inlineSettingsForm.groups || []).some(g => g.toLowerCase() === gName.toLowerCase()) }]"
                              @click="toggleInlineGroup(gName)"
                            >
                              <Check v-if="(inlineSettingsForm.groups || []).some(g => g.toLowerCase() === gName.toLowerCase())" :size="12" />
                              <span>{{ gName }}</span>
                            </button>
                          </div>
                        </div>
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
                          <label class="rp-toggle-box">
                            <input type="checkbox" v-model="inlineSettingsForm.insecure_tls" />
                            <span>Allow self-signed vCenter / Proxmox TLS</span>
                          </label>
                        </label>
                        <label>Monitoring State
                          <label class="rp-toggle-box">
                            <input type="checkbox" v-model="inlineSettingsForm.paused" />
                            <span>Pause probes for this device</span>
                          </label>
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
                    <CustomSelect v-model="sensorCategoryFilter" compact label="Category" min-width="0" :options="[{ label: 'All categories', value: 'all' }, ...deviceSensorCategoryOptions]" />
                  </div>
                  <div class="sensor-directory-field">
                    <span>Support level</span>
                    <CustomSelect v-model="sensorLifecycleFilter" compact label="Support level" min-width="0" :options="sensorLifecycleOptions" />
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
                    {{ scanningNetwork ? 'Scanning Subnet...' : 'Scan Subnet CIDR' }}
                  </button>
                </div>
              </div>

              <div id="host-hardware-selection" style="margin-bottom:20px">
                <DeepDiscoveryPanel
                  :device-groups="deviceGroups"
                  :remote-probes="remoteProbes"
                  :initial-target="discoveryInitial.target"
                  :initial-name="discoveryInitial.name"
                  :initial-category="discoveryInitial.category"
                  :initial-snmp-version="discoveryInitial.snmpVersion"
                  :initial-snmp-username="discoveryInitial.snmpUsername"
                  :initial-probe-id="discoveryInitial.probeId"
                  :initial-host-hardware="discoveryInitial.hostHardware"
                  :selected-host-inventory="selectedHostInventory"
                  :can-manage="Boolean(currentUser?.permissions?.manage_devices)"
                  @flash="flash"
                  @provisioned="async () => { await loadDevices(); await loadDeviceGroups() }"
                />
              </div>

              <section v-if="localHostSummary" class="panel discovery-local-card">
                <div class="discovery-local-meta">
                  <small class="discovery-local-kicker">LOCAL SYSTEM</small>
                  <div class="discovery-local-title">
                    <strong>{{ localHostSummary.hostname }}</strong>
                    <em class="host-self-tag">THIS HOST</em>
                    <span class="mono" style="font-size:12px;color:var(--muted)">{{ localHostSummary.ip }}</span>
                  </div>
                  <div class="discovery-local-specs mono">
                    OS: {{ localHostSummary.os }} · Interface: {{ localHostSummary.interface }} · MAC: {{ localHostSummary.mac || '—' }} · Probes: {{ (localHostSummary.ports || []).join(', ') }}
                  </div>
                </div>
                <div v-if="localHostSensors.length" class="sensor-list">
                  <b v-for="obj in localHostSensors.filter(o => o.kind !== 'disk' || o.selected)" :key="obj.object_id" :title="obj.name">{{ obj.detail }}</b>
                </div>
                <div class="panel-actions">
                  <span v-if="isHostInDevices(localHostSummary.ip)" class="status-pill"><Check :size="12" /> In Devices</span>
                  <button class="signal-button compact" @click="selectLocalHostSensors">Select Host Sensors</button>
                </div>
              </section>

              <section v-if="probeHostInventory.length" class="panel" style="margin-bottom:16px">
                <div class="panel-title">
                  <h2>Remote Probe Hardware</h2>
                  <button class="outline-button compact" @click="loadProbeHostInventory">Refresh Probes</button>
                </div>
                <details v-for="probe in probeHostInventory" :key="probe.probe_id" open style="padding:10px 0">
                  <summary>
                    <strong>{{ probe.name }}</strong>
                    <span v-if="probe.host" class="mono"> · {{ probe.host.hostname }} · {{ probe.host.os_info }} · {{ probe.host.target }}</span>
                    <span v-else> · Hardware data unavailable</span>
                  </summary>
                  <template v-if="probe.host">
                    <div class="sensor-list" style="margin:8px 0">
                      <b v-for="obj in probe.host.objects.filter(o => o.kind !== 'disk' || o.selected)" :key="obj.object_id" :title="obj.name">
                        {{ obj.detail }}
                      </b>
                    </div>
                    <button class="signal-button compact" @click="selectHostInventory(probe.host, probe.probe_id)">Select Host Sensors</button>
                  </template>
                </details>
              </section>

              <section class="table-tools">
                <label style="flex:1;max-width:480px"><Search :size="15" /><input v-model="scanSubnet" placeholder="Target Subnet CIDR (e.g. 192.0.2.8/30 — leave blank to auto-detect)" /></label>
                <div style="display:flex;gap:8px">
                  <button class="active" :disabled="scanningNetwork" @click="runNetworkScan">{{ scanningNetwork ? 'Scanning...' : 'Run Scan' }}</button>
                  <button v-if="scanningNetwork" class="outline-button compact" @click="cancelNetworkScan">Cancel Scan</button>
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
                  <span class="device-cell"><i></i><b>{{ dev.hostname }}</b><em v-if="dev.is_local_host" class="host-self-tag">{{ dev.os || 'THIS HOST' }}</em></span>
                  <span class="mono">{{ dev.ip }}</span>
                  <span class="mono" style="font-size:10px">{{ dev.mac }}</span>
                  <span class="sensor-list"><b v-for="p in dev.ports" :key="p">{{ p }}</b></span>
                  <span class="mono" style="color:var(--lime)">{{ dev.latency }}</span>
                  <span style="text-align:right">
                    <button v-if="dev.is_local_host || !isHostInDevices(dev.ip)" class="signal-button compact" style="min-height:28px;padding:0 12px;font-size:10px" @click="importDiscoveredDevice(dev)">{{ dev.is_local_host ? 'Select Sensors' : '+ Import' }}</button>
                    <span v-else class="status-pill"><Check :size="12" /> Added</span>
                  </span>
                </div>
                <div v-if="scanningNetwork" class="empty-state">
                  <RefreshCw :size="24" class="spin" />
                  <strong>Scanning subnet {{ scanSubnet || 'local network' }}...</strong>
                  <span>Checking host reachability and service ports.</span>
                </div>
                <div v-else-if="!discoveredDevices.length" class="empty-state">
                  <Search :size="24" />
                  <strong>{{ hasScannedNetwork ? 'No active hosts found' : 'Ready to scan your network' }}</strong>
                  <span>{{ hasScannedNetwork ? 'Verify the CIDR subnet (e.g. 192.0.2.0/24) and try again.' : 'Click "Scan Subnet CIDR" or "Run Scan" above to discover devices and open ports.' }}</span>
                </div>
              </section>
            </template>

            <template v-else-if="route === 'system_health'">
              <div class="page-title">
                <div><h1>Host System &amp; Telemetry</h1><p>Real-time CPU thermal state, memory utilization, and disk filesystem partitions.</p></div>
                <button class="outline-button compact" @click="refreshData">Refresh Host</button>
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
                <article><div><small>CPU LOAD</small><strong>{{ systemTelemetry.cpu_percent ?? '—' }}<sup v-if="systemTelemetry.cpu_percent != null">%</sup></strong></div><span><Cpu :size="19" /></span><p><b>{{ systemTelemetry.cpu_cores }} Cores</b> · Active Load</p></article>
                <article>
                  <div><small>THERMAL STATE</small><strong>{{ systemTelemetry.host_temperature_celsius ?? '—' }}<sup v-if="systemTelemetry.host_temperature_celsius != null">°C</sup></strong></div>
                  <span><Thermometer :size="19" /></span>
                  <p>{{ systemTelemetry.host_temperature_celsius != null ? systemTelemetry.host_temperature_status : 'Temperature unavailable' }}</p>
                </article>
                <article><div><small>MEMORY (RAM)</small><strong>{{ systemTelemetry.ram_used_gb?.toFixed(1) ?? '—' }} <sup v-if="systemTelemetry.ram_used_gb != null">GiB used</sup></strong></div><span><Activity :size="19" /></span><p v-if="systemTelemetry.ram_total_gb != null">Of <b>{{ systemTelemetry.ram_total_gb.toFixed(1) }} GiB</b> ({{ systemTelemetry.ram_percent }}% used)</p><p v-else>RAM readings unavailable</p></article>
                <article v-if="visibleSystemDisks.length"><div><small>PRIMARY DISK</small><strong>{{ visibleSystemDisks[0].used }}<sup> used</sup></strong></div><span><HardDrive :size="19" /></span><p>of <b>{{ visibleSystemDisks[0].total }}</b> on <b>{{ visibleSystemDisks[0].mount }}</b></p></article>
                <article v-else><div><small>PRIMARY DISK</small><strong>—</strong></div><span><HardDrive :size="19" /></span><p>Checking volumes...</p></article>
              </section>

              <section class="dashboard-grid" style="margin-top:16px">
                <article class="panel span-6">
                  <div class="panel-title"><div><small>STORAGE PARTITIONS</small><h2>Filesystems &amp; Disk Volumes</h2></div><span>LOCAL AGENT</span></div>
                  <div class="category-list" style="margin-top:12px">
                    <div v-if="!visibleSystemDisks.length" style="padding:20px;color:var(--muted);text-align:center">No mounted filesystems available.</div>
                    <div v-for="disk in visibleSystemDisks" :key="disk.mount" style="padding: 8px 0">
                      <div class="cat-label"><strong>{{ disk.mount }}</strong><b>{{ disk.used }} / {{ disk.total }} ({{ disk.percent }}%)</b></div>
                      <div class="cat-bar"><i :style="{width: `${disk.percent}%`, background: disk.percent > 90 ? 'var(--danger)' : disk.percent > 70 ? '#f5a623' : 'var(--lime)'}"></i></div>
                    </div>
                  </div>
                </article>

                <article class="panel span-6">
                  <div class="panel-title"><div><small>INTERFACES</small><h2>Network Adapters</h2></div><span>HW STATE</span></div>
                  <div class="device-list" style="margin-top:8px">
                    <p v-if="!systemTelemetry.network_interfaces || !systemTelemetry.network_interfaces.length" class="empty-inline" style="text-align:center">{{ systemTelemetry.hostname ? 'No active network adapters detected.' : 'Loading interface data...' }}</p>
                    <div v-for="iface in systemTelemetry.network_interfaces" :key="`${iface.name}:${iface.ip}`">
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
                <div class="topo-toolbar-actions">
                  <div class="topo-search-box">
                    <Search :size="15" />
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
                <div class="panel-actions">
                  <button class="outline-button compact" @click="exportReportCsv">Export CSV</button>
                  <button class="outline-button compact" @click="printReport">Export PDF</button>
                  <button class="signal-button compact" :disabled="reportLoading" @click="generateCustomReport">
                    {{ reportLoading ? 'Loading...' : 'Run Report' }}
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
                        <div class="cat-bar" style="flex:1;min-width:52px;"><i :style="{ width: `${dev.uptime_pct ?? 0}%`, background: dev.uptime_pct == null ? 'var(--muted)' : dev.uptime_pct >= 99 ? 'var(--green)' : dev.uptime_pct >= 80 ? '#f59e0b' : 'var(--danger)' }"></i></div>
                        <b class="mono" style="white-space:nowrap">{{ dev.uptime_pct == null ? 'Insufficient data' : dev.uptime_pct + '%' }}</b>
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
              <div class="page-title"><div><h1>Integrations</h1><p>Manage external alert dispatching via webhooks and SMTP delivery.</p></div></div>
              <section class="settings-grid" style="margin-top: 16px">
                <article class="panel full-width">
                  <div class="panel-title">
                    <div><small>EMAIL TRANSPORT</small><h2>SMTP Email Alerts</h2></div>
                    <div class="panel-actions" style="display:flex;align-items:center;gap:10px;">
                      <span :class="['status-pill', { unreachable: !emailForm.enabled }]"><i></i>{{ emailForm.enabled ? 'Enabled' : 'Paused' }}</span>
                      <button class="outline-button compact" @click="go('settings'); settingsSection = 'smtp'">Open SMTP Configuration</button>
                    </div>
                  </div>
                  <p style="margin:0;font-size:12px;color:var(--muted)">
                    <template v-if="!emailForm.enabled">
                      SMTP mail sending is paused{{ emailForm.smtp_server ? ` (saved gateway preserved: ${emailForm.smtp_server}:${emailForm.smtp_port})` : '' }}. Turn it back on in Settings when ready to resume sending.
                    </template>
                    <template v-else>
                      {{ emailForm.smtp_server ? `Active Gateway: ${emailForm.smtp_server}:${emailForm.smtp_port}` : 'Configure your SMTP server in Settings to enable instant email alerts.' }}
                    </template>
                  </p>
                </article>
                <article class="panel full-width">
                  <div class="panel-title">
                    <div><small>OUTBOUND WEBHOOKS</small><h2>Alert Webhooks</h2></div>
                  </div>
                  <p style="margin:0 0 14px;font-size:12px;color:var(--muted)">Send JSON event payloads to external incident endpoints (Slack, Teams, PagerDuty).</p>
                  <div class="field-grid">
                    <label style="grid-column: span 2">Webhook URL<input v-model="webhookUrl" type="password" autocomplete="new-password" :placeholder="webhookConfigured ? 'Enter a replacement URL' : 'https://example.com/api/webhook'" /></label>
                  </div>
                  <div class="panel-actions" style="justify-content:flex-start;margin-top:16px">
                    <button class="signal-button compact" :disabled="!webhookUrl.trim()" @click="saveWebhookConfig()">Save webhook</button>
                    <button v-if="webhookConfigured" class="outline-button compact danger-button" @click="saveWebhookConfig(true)">Clear webhook</button>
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
              <div class="view-switch-bar" style="margin-bottom:16px">
                <button :class="{ active: alertsTab === 'rules' }" @click="alertsTab = 'rules'">Alert rules</button>
                <button :class="{ active: alertsTab === 'delivery' }" @click="alertsTab = 'delivery'">Notification delivery</button>
              </div>
              <DeliveryHistoryView v-if="alertsTab === 'delivery'"
                :can-retry="canManageAlerts && ['Owner', 'Admin'].includes(currentUser?.role)" />
              <AlertRulesView v-else
                :devices="devices"
                :device-groups="deviceGroups"
                :can-manage="canManageAlerts"
                :sensor-draft="alertSensorDraft"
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
                :can-open-device="canOpenPage('devices')"
                @open-device="openIncidentDevice"
                :can-manage-devices="Boolean(currentUser?.permissions?.manage_devices)"
                :can-manage-settings="Boolean(currentUser?.permissions?.manage_settings)"
                :can-view-logs="Boolean(currentUser?.permissions?.view_logs)"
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
                :can-manage-identity-providers="!currentUserHasCustomPages && ['Owner', 'Admin'].includes(currentUser?.role) && Boolean(currentUser?.permissions?.manage_users)"
                :can-manage-users="Boolean(currentUser?.permissions?.manage_users)"
                :can-manage-settings="Boolean(currentUser?.permissions?.manage_settings)"
                :can-view-logs="Boolean(currentUser?.permissions?.view_logs)"
                @flash="flash"
              />
            </template>

            <template v-else-if="route === 'logs'">
              <div class="page-title">
                <div><h1>Live event stream &amp; Incidents</h1><p>Raw evidence from active network checks plus automated operator incident tickets.</p></div>
                <div class="panel-actions">
                  <div class="view-switch-bar">
                    <button :class="{active: logsTab === 'events'}" @click="logsTab = 'events'">Event Stream</button>
                    <button :class="{active: logsTab === 'tickets'}" @click="logsTab = 'tickets'; loadTickets()">Incident Tickets ({{ openTicketsCount }})</button>
                    <button :class="{active: logsTab === 'system'}" @click="logsTab = 'system'; loadSystemLogs()">System &amp; Errors ({{ systemLogsErrorCount }})</button>
                  </div>
                  <button v-if="currentUser?.permissions?.manage_settings" class="outline-button compact danger-button" @click="clearLogs">Clear Logs</button>
                  <button class="outline-button compact" @click="exportLogs">Export CSV</button>
                </div>
              </div>
              <section class="metric-grid" style="margin-bottom:16px">
                <article><div><small>TOTAL LOGGED EVENTS</small><strong>{{ logs.length }}</strong></div><span><TerminalSquare :size="18" /></span><p>Matching current filter: <b>{{ advancedFilteredLogs.length }}</b></p></article>
                <article><div><small>HEALTHY CHECKS</small><strong>{{ logs.filter(l => !l.down).length }}</strong></div><span><Check :size="18" /></span><p>Probes passed cleanly</p></article>
                <article><div><small>FAILED CHECKS</small><strong>{{ logs.filter(l => l.down).length }}</strong></div><span class="warn"><Bell :size="18" /></span><p>Incidents or host timeouts</p></article>
                <article><div><small>OPEN TICKETS</small><strong>{{ openTicketsCount }}</strong></div><span><ShieldCheck :size="18" /></span><p>Automated incident queue</p></article>
              </section>
              <template v-if="logsTab === 'system'">
                <div class="table-tools">
                  <label style="flex: 1; min-width: 240px;"><Search :size="16" /><input v-model="systemLogSearch" placeholder="Filter system &amp; error messages..." /></label>
                  <div class="view-switch-bar">
                    <button type="button" :class="{active: systemLogLevel === 'ALL'}" @click="systemLogLevel = 'ALL'">All</button>
                    <button type="button" :class="{active: systemLogLevel === 'ERROR'}" @click="systemLogLevel = 'ERROR'">Errors ({{ systemLogsErrorCount }})</button>
                    <button type="button" :class="{active: systemLogLevel === 'WARN'}" @click="systemLogLevel = 'WARN'">Warnings</button>
                    <button type="button" :class="{active: systemLogLevel === 'INFO'}" @click="systemLogLevel = 'INFO'">Info</button>
                  </div>
                  <button type="button" class="outline-button compact" @click="loadSystemLogs">Refresh</button>
                  <button v-if="currentUser?.permissions?.manage_settings" type="button" class="outline-button compact danger-button" @click="clearSystemLogs">Clear</button>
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
              <div class="table-tools">
                <label style="flex: 1;"><Search :size="16" /><input v-model="logSearch" placeholder="Search logs by IP, device, timestamp, or protocol..." /></label>
                <CustomSelect
                  v-model="logSelectedDevice"
                  compact
                  min-width="190px"
                  :options="[{ label: `All Devices (${devices.length})`, value: 'all' }, ...devices.map(d => ({ label: d.name, value: d.name }))]"
                />
                <div class="view-switch-bar">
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
                <div><h1>Settings &amp; SMTP</h1><p>Configure interface options, appearance, status pages, and SMTP email alerts.</p></div>
              </div>
              <div class="view-switch-bar" style="margin-bottom: 18px;">
                <button :class="{active: settingsSection === 'all'}" @click="settingsSection = 'all'">All Settings</button>
                <button :class="{active: settingsSection === 'smtp'}" @click="settingsSection = 'smtp'">SMTP &amp; Email Alerts</button>
                <button :class="{active: settingsSection === 'appearance'}" @click="settingsSection = 'appearance'">Appearance &amp; Polling</button>
                <button v-if="currentUser?.permissions?.manage_settings" :class="{active: settingsSection === 'status-pages'}" @click="settingsSection = 'status-pages'">Status Pages</button>
                <button v-if="canReboot" :class="{active: settingsSection === 'reboot'}" @click="settingsSection = 'reboot'">Reboot</button>
              </div>
              <section class="settings-grid">
                <RestartPanel v-if="canReboot && settingsSection === 'reboot'" />
                <article v-if="settingsSection === 'status-pages' && currentUser?.permissions?.manage_settings" class="panel full-width">
                  <div class="panel-title">
                    <div><small>PUBLIC PUBLISHING</small><h2>Status Pages</h2></div>
                    <div class="panel-actions">
                      <button v-if="statusPageForm.id" type="button" class="outline-button compact" @click="editStatusPage()">New status page</button>
                    </div>
                  </div>
                  <p v-if="statusPagesError" class="form-error" role="alert">{{ statusPagesError }}</p>
                  <div v-if="statusPages.length" class="data-table" style="margin-bottom:16px">
                    <div class="table-row table-head" style="grid-template-columns:1.2fr 1fr 0.7fr 165px">
                      <span>Title</span><span>URL Path</span><span>Visibility</span><span style="text-align:right">Actions</span>
                    </div>
                    <div v-for="page in statusPages" :key="page.id" class="table-row" style="grid-template-columns:1.2fr 1fr 0.7fr 165px">
                      <span><b>{{ page.title }}</b></span>
                      <span class="mono">/status/{{ page.slug }}</span>
                      <span><em :class="['status-pill', { unreachable: !page.is_public }]"><i></i>{{ page.is_public ? 'Public' : 'Draft' }}</em></span>
                      <span class="row-action-btns">
                        <button type="button" class="outline-button compact" @click="editStatusPage(page)">Edit</button>
                        <a :href="`/status/${encodeURIComponent(page.slug)}`" target="_blank" rel="noopener" class="outline-button compact">Open</a>
                      </span>
                    </div>
                  </div>
                  <form @submit.prevent="saveStatusPage">
                    <div class="field-grid" style="margin-bottom:14px">
                      <label>Title<input v-model="statusPageForm.title" required placeholder="Production Status" /></label>
                      <label>URL slug<input v-model="statusPageForm.slug" pattern="[A-Za-z0-9_\-]+" required placeholder="prod-status" /></label>
                      <label style="grid-column:span 2">Description<input v-model="statusPageForm.description" placeholder="Customer-facing infrastructure status" /></label>
                    </div>
                    <div style="margin-bottom:14px">
                      <span class="enterprise-kicker" style="color:var(--muted)">Devices to Display</span>
                      <div v-if="devices.length" class="rp-toggle-row">
                        <label v-for="device in devices" :key="device.id" class="rp-toggle-box">
                          <input type="checkbox" v-model="statusPageForm.device_ids" :value="device.id" />
                          <span>{{ device.name }}</span>
                        </label>
                      </div>
                      <div v-else class="empty-inline">Add devices first to expose them on a status page.</div>
                    </div>
                    <div class="alerts-form-footer">
                      <label class="rp-toggle-box">
                        <input type="checkbox" v-model="statusPageForm.is_public" />
                        <span>Publish to anyone with the link</span>
                      </label>
                      <button type="submit" class="signal-button compact" :disabled="statusPageBusy">Save status page</button>
                    </div>
                  </form>
                </article>
                <!-- Email Alerts (SMTP) -->
                <article v-if="settingsSection === 'all' || settingsSection === 'smtp'" class="panel">
                  <div class="panel-title">
                    <div><small>MAIL RELAY</small><h2>SMTP Gateway</h2></div>
                    <div style="display:flex;align-items:center;gap:10px;">
                      <span :class="['status-pill', { unreachable: !emailForm.enabled }]"><i></i>{{ emailForm.enabled ? 'Active' : 'Paused' }}</span>
                      <div class="view-switch-bar" role="group" aria-label="SMTP mail delivery toggle">
                        <button type="button" :class="{active: emailForm.enabled}" :disabled="emailToggleBusy" @click="toggleEmailEnabled(true)">On</button>
                        <button type="button" :class="{active: !emailForm.enabled}" :disabled="emailToggleBusy" @click="toggleEmailEnabled(false)">Off</button>
                      </div>
                    </div>
                  </div>
                  <p style="margin:0 0 12px;font-size:12px;color:var(--muted);">
                    <template v-if="emailForm.enabled">
                      SMTP delivery is enabled for incident alerts and scheduled reports.
                    </template>
                    <template v-else>
                      SMTP sending is turned off to conserve mail quota. All saved server details and credentials remain preserved.
                    </template>
                  </p>
                  <div class="field-grid">
                    <label>SMTP server<input v-model="emailForm.smtp_server" placeholder="smtp.gmail.com" /></label>
                    <label>Port<input v-model="emailForm.smtp_port" inputmode="numeric" placeholder="587" /></label>
                    <label>Username<input v-model="emailForm.smtp_username" autocomplete="username" placeholder="alerts@gmail.com" /></label>
                    <label>App Password<input v-model="emailForm.smtp_password" type="password" autocomplete="new-password" :placeholder="emailForm.password_configured ? 'Saved (leave blank to keep)' : 'Enter app password'" /></label>
                  </div>
                  <div style="margin-top: 16px; display:flex; align-items:center; justify-content:space-between; gap:12px;">
                    <span style="font-size:11px;color:var(--muted);">{{ emailForm.password_configured ? 'Password encrypted & saved' : 'No password saved yet' }}</span>
                    <button class="signal-button compact" @click="saveEmailConfig(false)">Save SMTP Settings</button>
                  </div>
                </article>
                <article v-if="settingsSection === 'all' || settingsSection === 'smtp'" class="panel">
                  <div class="panel-title">
                    <div><small>DISPATCH RULES</small><h2>Alert Delivery Route</h2></div>
                    <div style="display:flex;align-items:center;">
                      <span :class="['status-pill', { unreachable: !emailForm.enabled }]"><i></i>{{ emailForm.enabled ? 'Ready' : 'Mail Off' }}</span>
                    </div>
                  </div>
                  <div class="field-grid one">
                    <label>From address<input v-model="emailForm.from_email" type="email" placeholder="alerts@gmail.com" /></label>
                    <label>Alert recipient(s)<input v-model="emailForm.to_email" type="email" placeholder="you@example.com, team@example.com" /></label>
                    <label>Subject template<input v-model="emailForm.email_subject" placeholder="RustPing Alert | Host Unreachable: {device_name}" /></label>
                    <label>Body template<input v-model="emailForm.email_body" placeholder="Device {device_name} is unreachable at {date} {time}. Ping: {ping_status}, HTTP: {http_status}." /></label>
                    <label>Test recipient<input v-model="emailForm.test_email" type="email" placeholder="you@example.com" /></label>
                    <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;">
                      <button class="outline-button compact" @click="saveEmailConfig(true)">Send test alert email</button>
                      <span v-if="!emailForm.enabled" style="font-size:11px;color:var(--muted);">Turn SMTP On above to send test or alert mail.</span>
                    </div>
                  </div>
                </article>

                <!-- Appearance & Monitoring Preferences (Staged with Save Button) -->
                <article v-if="settingsSection === 'all' || settingsSection === 'appearance'" class="panel full-width">
                  <div class="panel-title">
                    <div><small>CONSOLE INTERFACE</small><h2>Interface, Graph Style &amp; Density</h2></div>
                    <span v-if="hasUnsavedSettings" style="border-color:#f59e0b;color:#d97706">UNSAVED CHANGES</span>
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
                    <div class="setting-item">
                      <label>Navigation Layout</label>
                      <div class="view-switch-bar" role="group" aria-label="Navigation layout">
                        <button type="button" :class="{active: draftSettings.navLayout === 'Sidebar'}" @click="draftSettings.navLayout = 'Sidebar'">Sidebar</button>
                        <button type="button" :class="{active: draftSettings.navLayout === 'Topbar'}" @click="draftSettings.navLayout = 'Topbar'">Top Bar</button>
                      </div>
                    </div>
                    <div class="setting-item" style="flex:1 1 100%;">
                      <label>Accent Color</label>
                      <div class="accent-picker-bar" role="group" aria-label="Accent color">
                        <button
                          v-for="preset in ACCENT_PRESETS"
                          :key="preset.id"
                          type="button"
                          :class="['accent-swatch', { active: draftSettings.accentColor === preset.id }]"
                          :style="{
                            '--swatch-color': displayTheme === 'light' ? preset.solid : (preset.solidDark || preset.solid),
                            '--swatch-fg': displayTheme === 'light' ? (preset.fgLight || '#ffffff') : (preset.fgDark || '#ffffff'),
                            '--swatch-dot': displayTheme === 'light' ? preset.solid : preset.darkBright
                          }"
                          :aria-pressed="draftSettings.accentColor === preset.id"
                          @click="draftSettings.accentColor = preset.id"
                        >
                          <i class="accent-swatch-dot" aria-hidden="true"></i>
                          <span>{{ preset.label }}</span>
                        </button>
                      </div>
                    </div>
                    <div class="setting-item" style="flex:1 1 100%;">
                      <label>Background Tone</label>
                      <div class="accent-picker-bar" role="group" aria-label="Background tone">
                        <button
                          v-for="bg in SURFACE_PRESETS"
                          :key="bg.id"
                          type="button"
                          :class="['accent-swatch', { active: draftSettings.bgStyle === bg.id }]"
                          :style="{
                            '--swatch-color': 'var(--brand-green)',
                            '--swatch-fg': 'var(--brand-fg, #ffffff)',
                            '--bg-swatch-ink': (draftSettings.theme === 'Light') ? bg.light.ink : bg.dark.ink,
                            '--bg-swatch-surface': (draftSettings.theme === 'Light') ? bg.light.surface : bg.dark.surface
                          }"
                          :aria-pressed="draftSettings.bgStyle === bg.id"
                          @click="draftSettings.bgStyle = bg.id"
                        >
                          <i class="accent-swatch-split" aria-hidden="true"></i>
                          <span>{{ bg.label }}</span>
                        </button>
                      </div>
                    </div>
                  </div>
                  <div class="alerts-form-footer" style="justify-content:flex-end">
                    <button v-if="hasUnsavedSettings" class="outline-button compact" @click="syncDraftFromActive">Reset</button>
                    <button class="signal-button compact" @click="saveInterfaceSettings">Save Preferences</button>
                  </div>
                </article>

              </section>
            </template>

            <template v-else-if="route === 'users'">
              <div class="page-title">
                <div>
                  <h1>Users</h1>
                  <p>Manage user access rights and account password security.</p>
                </div>
                <button v-if="usersSection === 'access' && currentUser?.permissions?.manage_users" class="signal-button compact" @click="openCreateUserModal">Add user</button>
              </div>
              <div class="view-switch-bar" style="margin-bottom: 18px;">
                <button :class="{active: usersSection === 'access'}" @click="usersSection = 'access'">Access</button>
                <button :class="{active: usersSection === 'security'}" @click="usersSection = 'security'">Security</button>
              </div>
              <section v-if="usersSection === 'access' && currentUser?.permissions?.manage_users" class="data-table">
                <div class="table-row table-head" style="grid-template-columns:1.3fr 0.7fr 1.4fr 275px"><span>User</span><span>Role</span><span>Access</span><span style="text-align:right">Actions</span></div>
                <div v-for="(user, index) in appUsers" :key="user.username" class="table-row" style="grid-template-columns:1.3fr 0.7fr 1.4fr 275px">
                  <span class="device-cell"><i></i><div><b>{{ user.username }}</b><small style="display:block;color:var(--muted);font-size:11px;font-weight:400">{{ user.email }}</small></div></span>
                  <span>{{ user.role }}</span>
                  <span class="sensor-list">
                    <b v-if="user.permissions?.manage_devices">Manage Devices</b>
                    <b v-if="user.permissions?.view_logs">View Logs</b>
                    <b v-if="user.permissions?.manage_settings">Modify Settings</b>
                    <b v-if="user.permissions?.manage_users">Manage Users</b>
                    <b v-if="user.permissions?.manage_alerts ?? user.permissions?.manage_settings">Manage Alerts</b>
                    <b v-if="Array.isArray(user.permissions?.pages)">{{ user.permissions.pages.length }} pages</b>
                  </span>
                  <span class="row-action-btns">
                    <button type="button" class="outline-button compact" @click="openEditUserModal(user)">Edit</button>
                    <button type="button" class="outline-button compact" @click="openResetPasswordModal(user)">Reset Password</button>
                    <button v-if="user.username !== 'admin' && user.username !== currentUser?.username" type="button" class="outline-button compact danger-button" @click="deleteUser(index)">Remove</button>
                  </span>
                </div>
              </section>
              <section v-else-if="usersSection === 'access'" class="settings-grid">
                <article class="panel full-width">
                  <div class="panel-title">
                    <div><small>ACCOUNT PERMISSIONS</small><h2>Your Access Profile</h2></div>
                    <div class="panel-actions">
                      <button type="button" class="outline-button compact" @click="usersSection = 'security'">Change Password</button>
                    </div>
                  </div>
                  <div class="field-grid" style="margin-bottom: 14px;">
                    <div><small style="display:block;color:var(--muted);margin-bottom:4px;">USERNAME</small><strong>{{ currentUser?.username }}</strong></div>
                    <div><small style="display:block;color:var(--muted);margin-bottom:4px;">ROLE</small><strong>{{ currentUser?.role || 'Viewer' }}</strong></div>
                  </div>
                  <div>
                    <small style="display:block;color:var(--muted);margin-bottom:8px;">GRANTED ACCESS</small>
                    <span class="sensor-list">
                      <b v-if="currentUser?.permissions?.manage_devices">Manage Devices</b>
                      <b v-if="currentUser?.permissions?.view_logs">View Logs</b>
                      <b v-if="currentUser?.permissions?.manage_settings">Modify Settings</b>
                      <b v-if="currentUser?.permissions?.manage_users">Manage Users</b>
                      <b v-if="!currentUser?.permissions?.manage_devices && !currentUser?.permissions?.view_logs && !currentUser?.permissions?.manage_settings && !currentUser?.permissions?.manage_users">Dashboard &amp; Devices (Read-Only)</b>
                    </span>
                  </div>
                </article>
              </section>
              <section v-else class="settings-grid">
                <article class="panel full-width">
                  <div class="panel-title"><div><small>CREDENTIALS</small><h2>Account &amp; Password Security</h2></div></div>
                  <div class="field-grid">
                    <label>Current Password<input v-model="changePasswordForm.old_password" type="password" autocomplete="current-password" placeholder="••••••••" /></label>
                    <label>New Password<input v-model="changePasswordForm.new_password" type="password" autocomplete="new-password" placeholder="••••••••" /></label>
                    <label style="grid-column: span 2">Confirm New Password<input v-model="changePasswordForm.confirm_password" type="password" autocomplete="new-password" placeholder="••••••••" /></label>
                  </div>
                  <div style="margin-top: 15px; display: flex; align-items: center; justify-content: flex-end;">
                    <button class="signal-button compact" @click="changeUserPassword">Update Password</button>
                  </div>
                </article>
              </section>
            </template>

          </main>
          <footer class="app-footer">
            <div class="app-footer-left">
              <img class="brand-mark" style="width:18px;height:18px" :src="brandIcon" alt="" />
              <span>© 2026 RustPing. All rights reserved.</span>
            </div>
            <nav class="footer-links" aria-label="RustPing information">
            <a href="/#/guide">How to Use</a>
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
              <div style="display:flex;gap:6px;align-items:center;margin-top:6px">
                <CustomSelect
                  v-if="!deviceForm.custom_category_active"
                  v-model="deviceForm.category"
                  min-width="100%"
                  :options="[...availableCategories.map(c => ({ label: c, value: c })), { label: '+ Add New Category...', value: '__NEW__' }]"
                  @change="val => val === '__NEW__' && (deviceForm.custom_category_active = true, deviceForm.category = '')"
                />
                <input v-else v-model="deviceForm.category" placeholder="Enter custom category..." style="flex:1;height:40px;margin-top:0" />
                <button v-if="deviceForm.custom_category_active" type="button" class="outline-button compact" style="height:40px" @click="deviceForm.custom_category_active = false">Existing List</button>
              </div>
            </label>
            <label>Parent Device (IP)<input v-model="deviceForm.parent_device" placeholder="Dependency IP (optional)" /></label>
          </div>

          <div v-if="!isEditingDevice" class="panel-actions" aria-label="Quick monitoring presets">
            <button v-for="template in deviceTemplates.filter(t => t.id.startsWith('preset-'))" :key="template.id"
              type="button" class="outline-button compact" @click="selectedTemplateId = template.id; applyDeviceTemplate(template.id)">{{ template.name }}</button>
          </div>
          <details class="device-modal-options">
            <summary>Device templates</summary>
            <div class="field-grid">
            <label>Apply Device Template
              <CustomSelect
                v-model="selectedTemplateId"
                style="margin-top:6px"
                min-width="100%"
                placeholder="Select template (optional)..."
                :options="deviceTemplates.map(t => ({ label: `${t.name} (${(t.sensors?.length || 0) + (t.prtg_sensors?.length || 0)} probes)`, value: t.id }))"
                @change="applyDeviceTemplate"
              />
            </label>
            <label>Save Current Selection as Reusable Template
              <button type="button" class="outline-button compact" style="width:100%;height:40px;margin-top:6px" @click="saveCurrentAsTemplate">Save as Template</button>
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

          <button class="signal-button modal-action" @click="addDevice">{{ isEditingDevice ? 'Save changes' : 'Begin monitoring' }}</button>
        </section>
      </div>
      <div v-if="showUserModal" class="modal-backdrop" @click.self="showUserModal = false">
        <section class="modal-card" role="dialog" aria-modal="true" aria-labelledby="user-modal-title">
          <div class="modal-head">
            <div><small>USER ACCESS</small><h2 id="user-modal-title">{{ editingUsername ? `Edit user · ${editingUsername}` : 'Create user' }}</h2></div>
            <button aria-label="Close" @click="showUserModal = false"><X :size="19" /></button>
          </div>
          <div class="field-grid">
            <label>Username<input v-model="userForm.username" :disabled="Boolean(editingUsername)" placeholder="Username" autocomplete="new-password" /></label>
            <label v-if="!editingUsername">Password<input type="password" v-model="userForm.password" placeholder="••••••••" autocomplete="new-password" /></label>
            <label :style="editingUsername ? '' : 'grid-column:span 2'">Email<input v-model="userForm.email" type="email" placeholder="user@rustping.local" /></label>
            <label style="grid-column:span 2">Role Template
              <CustomSelect v-model="userForm.role" style="margin-top:6px" min-width="100%" :options="[{ label: 'Admin (Full Access)', value: 'Admin' }, { label: 'Operator (Standard)', value: 'Operator' }, { label: 'Read-Only', value: 'Read-Only' }]" @change="applyUserTemplate" />
            </label>
          </div>
          <div style="margin-top:18px">
            <span class="enterprise-kicker" style="color:var(--muted)">Advanced Permissions</span>
            <div style="display:grid;grid-template-columns:1fr;gap:8px">
              <label class="rp-toggle-box"><input type="checkbox" v-model="userForm.permissions.manage_devices" /><span>Manage network devices</span></label>
              <label class="rp-toggle-box"><input type="checkbox" v-model="userForm.permissions.view_logs" /><span>View and export live event stream</span></label>
              <label class="rp-toggle-box"><input type="checkbox" v-model="userForm.permissions.manage_settings" /><span>Manage system and integration settings</span></label>
              <label class="rp-toggle-box"><input type="checkbox" v-model="userForm.permissions.manage_alerts" /><span>Create and manage alert rules</span></label>
              <label class="rp-toggle-box"><input type="checkbox" v-model="userForm.permissions.manage_users" :disabled="editingUsername === 'admin' || editingUsername === currentUser?.username" /><span>Manage users and access</span></label>
            </div>
          </div>
          <fieldset style="margin-top:16px">
            <legend>Page access</legend>
            <label class="rp-toggle-box">
              <input type="checkbox" :checked="customUserPages" :disabled="currentUserHasCustomPages" @change="useCustomPageAccess" />
              <span>Choose which pages this user can open</span>
            </label>
            <p v-if="customUserPages" class="empty-inline">Operation permissions still apply inside the selected pages.</p>
            <div v-if="customUserPages" class="field-grid" style="margin-top:10px">
              <label v-for="page in delegablePages" :key="page" class="rp-toggle-box">
                <input v-model="userPages" type="checkbox" :value="page" :disabled="editingOwnAccess && page === 'users'" />
                <span>{{ pageTitles[page] }}</span>
              </label>
            </div>
          </fieldset>
          <button class="signal-button modal-action" :disabled="!canSubmitUserAccess" @click="saveUser">{{ editingUsername ? 'Save user changes' : 'Create user' }}</button>
        </section>
      </div>

      <div v-if="showResetPasswordModal" class="modal-backdrop" @click.self="!resetPasswordForm.busy && (showResetPasswordModal = false)">
        <section class="modal-card" role="dialog" aria-modal="true" aria-labelledby="reset-password-modal-title">
          <div class="modal-head">
            <div><small>ADMIN PASSWORD RESET</small><h2 id="reset-password-modal-title">Reset password · {{ resetPasswordForm.username }}</h2></div>
            <button type="button" aria-label="Close" :disabled="resetPasswordForm.busy" @click="showResetPasswordModal = false"><X :size="19" /></button>
          </div>
          <form @submit.prevent="submitResetPassword">
            <p style="margin:0 0 14px;font-size:12px;color:var(--muted);">
              Updates the Argon2id password hash directly in the database and signs out active sessions for <strong>{{ resetPasswordForm.username }}</strong>.
            </p>
            <div class="field-grid">
              <label style="grid-column:span 2">New Password<input v-model="resetPasswordForm.new_password" type="password" autocomplete="new-password" placeholder="••••••••" /></label>
              <label style="grid-column:span 2">Confirm New Password<input v-model="resetPasswordForm.confirm_password" type="password" autocomplete="new-password" placeholder="••••••••" /></label>
            </div>
            <button type="submit" class="signal-button modal-action" :disabled="resetPasswordForm.busy">
              {{ resetPasswordForm.busy ? 'Updating password...' : 'Reset password' }}
            </button>
          </form>
        </section>
      </div>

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
              <span>{{ runningCustomProbe ? 'Running test…' : 'Run test' }}</span>
            </button>
          </form>
        </section>
      </div>
    </template>

      <!-- Reusable Confirmation / Prompt Modal -->
      <div v-if="confirmState.open" class="modal-backdrop" style="z-index:200" @click.self="cancelDialog">
        <section class="modal-card" style="width:min(460px,95vw)" role="dialog" aria-modal="true" aria-labelledby="confirm-dialog-title">
          <div class="modal-head" style="padding-bottom:16px;margin-bottom:16px">
            <div>
              <small>{{ confirmState.danger ? 'DESTRUCTIVE ACTION' : 'CONFIRMATION' }}</small>
              <h2 id="confirm-dialog-title" style="font-size:20px">{{ confirmState.title }}</h2>
            </div>
            <button type="button" aria-label="Close" @click="cancelDialog"><X :size="18" /></button>
          </div>
          <p v-if="confirmState.message" style="margin:0 0 16px;font-size:13px;line-height:1.55;color:var(--muted-2)">{{ confirmState.message }}</p>
          <form v-if="confirmState.mode === 'prompt'" @submit.prevent="submitDialog">
            <label>Value
              <input v-model="confirmState.inputValue" :placeholder="confirmState.placeholder" autofocus />
            </label>
            <div class="panel-actions" style="margin-top:18px">
              <button type="button" class="outline-button compact" @click="cancelDialog">{{ confirmState.cancelText }}</button>
              <button type="submit" class="signal-button compact" :disabled="!String(confirmState.inputValue || '').trim()">{{ confirmState.confirmText }}</button>
            </div>
          </form>
          <div v-else class="panel-actions" style="margin-top:8px">
            <button type="button" class="outline-button compact" @click="cancelDialog">{{ confirmState.cancelText }}</button>
            <button type="button" :class="['signal-button compact', { 'danger-confirm-btn': confirmState.danger }]" :style="confirmState.danger ? 'background:var(--danger);border-color:var(--danger)' : ''" @click="submitDialog">
              {{ confirmState.confirmText }}
            </button>
          </div>
        </section>
      </div>
  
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
