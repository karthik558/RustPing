<script setup>
import { ref, reactive, computed, onMounted, onUnmounted, watch } from 'vue'
import CustomSelect from './CustomSelect.vue'
import { Map as MapIcon, Plus, Trash2, ExternalLink, Save, Globe, Lock, Eye, Edit3, RefreshCw } from 'lucide-vue-next'

const props = defineProps({
  devices: { type: Array, default: () => [] },
  canManage: { type: Boolean, default: true }
})

const emit = defineEmits(['flash'])

const boards = ref([])
const activeBoard = ref(null)
const liveData = ref(null)
const mode = ref('preview')
const loading = ref(false)
const saving = ref(false)
const draggingId = ref(null)
const resizingId = ref(null)
let refreshTimer = null

function scheduleAutoRefresh() {
  if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null }
  const id = activeBoard.value?.id
  if (!id) return
  const secs = Math.max(5, Math.min(300, Number(activeBoard.value?.refresh_seconds || 30)))
  refreshTimer = setInterval(() => { refreshLiveData(id) }, secs * 1000)
}

function safeBoardUrl(url, allowRelative = false) {
  const s = (url || '').trim()
  if (!s) return ''
  if (s.startsWith('http://') || s.startsWith('https://') || (allowRelative && s.startsWith('/'))) return s
  return ''
}

function moveWidget(idx, delta) {
  const arr = activeBoard.value?.widgets
  if (!arr) return
  const target = idx + delta
  if (target < 0 || target >= arr.length) return
  const [item] = arr.splice(idx, 1)
  arr.splice(target, 0, item)
}

const newConn = reactive({ from_widget_id: '', to_widget_id: '', label: '', style: 'solid' })

const boardKindOptions = [
  { label: 'Widget Grid Dashboard', value: 'dashboard' },
  { label: 'Spatial Topology Map', value: 'map' }
]
const colSpanOptions = [
  { label: '4 / 12 Columns', value: 4 },
  { label: '6 / 12 Columns', value: 6 },
  { label: '12 / 12 Full Row', value: 12 }
]
const connStyleOptions = [
  { label: 'Solid Line', value: 'solid' },
  { label: 'Dashed Link', value: 'dashed' },
  { label: 'Critical Alert Link', value: 'critical' }
]

const deviceOptions = computed(() => props.devices.map(d => ({ label: `${d.name} (${d.ip})`, value: d.id })))
const widgetNodeOptions = computed(() => (activeBoard.value?.widgets || []).map(w => ({ label: w.title, value: w.id })))

function blankBoard(kind = 'dashboard') {
  const slug = `${kind}-${Math.random().toString(36).slice(2, 7)}`
  return {
    id: '',
    title: kind === 'map' ? 'Core Topology Map' : 'Operations Overview Board',
    slug,
    description: '',
    kind,
    is_public: false,
    refresh_seconds: 30,
    background_url: '',
    widgets: kind === 'map'
      ? [
          { id: 'w-core', widget_type: 'kpi_summary', title: 'Global Fleet Health', col_span: 6, x: 40, y: 40, w: 230, h: 120, device_id: null, category: null, sensor_key: null, channel_name: null, chart_style: 'line', external_url: null, image_url: null, notes: null, object_kind: null },
          { id: 'w-doc', widget_type: 'external_object', title: 'NOC Runbook', col_span: 6, x: 350, y: 40, w: 230, h: 120, device_id: null, category: null, sensor_key: null, channel_name: null, chart_style: null, external_url: 'https://example.org/runbook', image_url: null, notes: 'Shift escalation playbook', object_kind: 'runbook' }
        ]
      : [
          { id: 'w-kpi', widget_type: 'kpi_summary', title: 'Fleet Availability KPIs', col_span: 12, x: 20, y: 20, w: 320, h: 120, device_id: null, category: null, sensor_key: null, channel_name: null, chart_style: null, external_url: null, image_url: null, notes: null, object_kind: null },
          { id: 'w-list', widget_type: 'device_list', title: 'Monitored Targets', col_span: 6, x: 20, y: 160, w: 300, h: 160, device_id: null, category: '', sensor_key: null, channel_name: null, chart_style: null, external_url: null, image_url: null, notes: null, object_kind: null },
          { id: 'w-alerts', widget_type: 'alert_feed', title: 'Active Rule Breaches', col_span: 6, x: 360, y: 160, w: 300, h: 160, device_id: null, category: null, sensor_key: null, channel_name: null, chart_style: null, external_url: null, image_url: null, notes: null, object_kind: null }
        ],
    connections: kind === 'map' ? [{ id: 'c-1', from_widget_id: 'w-core', to_widget_id: 'w-doc', label: 'Escalation', style: 'dashed' }] : []
  }
}

async function loadBoards() {
  loading.value = true
  try {
    const res = await fetch('/api/dashboards')
    if (res.ok) {
      boards.value = await res.json()
      if (!activeBoard.value && boards.value.length) {
        await selectBoard(boards.value[0])
      } else if (!activeBoard.value) {
        activeBoard.value = blankBoard('dashboard')
        mode.value = 'builder'
      }
    }
  } finally {
    loading.value = false
  }
}

async function selectBoard(b) {
  activeBoard.value = JSON.parse(JSON.stringify(b))
  if (b.id) await refreshLiveData(b.id)
}

async function refreshLiveData(id = activeBoard.value?.id) {
  if (!id) return
  try {
    const res = await fetch(`/api/dashboards/${encodeURIComponent(id)}/data`)
    if (res.ok) liveData.value = await res.json()
  } catch {}
}

function createNewBoard(kind) {
  activeBoard.value = blankBoard(kind)
  liveData.value = null
  mode.value = 'builder'
}

function addWidget(widget_type) {
  if (!activeBoard.value) return
  const idx = activeBoard.value.widgets.length
  const titles = {
    kpi_summary: 'Fleet Health Summary',
    device_list: 'Group Device Status',
    metric_chart: 'Live Channel Metric Chart',
    alert_feed: 'Active Alert Rules',
    traffic_volume: '24h Transferred Volume',
    external_object: 'External Status / Reference'
  }
  activeBoard.value.widgets.push({
    id: `w-${Date.now().toString(36)}-${idx}`,
    widget_type,
    title: titles[widget_type] || 'Widget',
    col_span: widget_type === 'kpi_summary' ? 12 : 6,
    x: 40 + (idx % 3) * 240,
    y: 40 + Math.floor(idx / 3) * 160,
    w: 230,
    h: 130,
    device_id: props.devices[0]?.id || null,
    category: null,
    sensor_key: null,
    channel_name: null,
    chart_style: 'line',
    external_url: widget_type === 'external_object' ? 'https://example.org' : null,
    image_url: null,
    notes: widget_type === 'external_object' ? 'External resource or embed link' : null,
    object_kind: widget_type === 'external_object' ? 'link' : null
  })
}

function removeWidget(wid) {
  if (!activeBoard.value) return
  activeBoard.value.widgets = activeBoard.value.widgets.filter(w => w.id !== wid)
  activeBoard.value.connections = activeBoard.value.connections.filter(c => c.from_widget_id !== wid && c.to_widget_id !== wid)
}

function addConnection() {
  if (!activeBoard.value || !newConn.from_widget_id || !newConn.to_widget_id || newConn.from_widget_id === newConn.to_widget_id) return
  activeBoard.value.connections.push({
    id: `c-${Date.now().toString(36)}`,
    from_widget_id: newConn.from_widget_id,
    to_widget_id: newConn.to_widget_id,
    label: newConn.label.trim() || 'Link',
    style: newConn.style || 'solid'
  })
  newConn.label = ''
}

function removeConnection(cid) {
  if (!activeBoard.value) return
  activeBoard.value.connections = activeBoard.value.connections.filter(c => c.id !== cid)
}

async function saveBoard() {
  if (!activeBoard.value) return
  saving.value = true
  try {
    const isEdit = Boolean(activeBoard.value.id)
    const url = isEdit ? `/api/dashboards/${encodeURIComponent(activeBoard.value.id)}` : '/api/dashboards'
    const res = await fetch(url, {
      method: isEdit ? 'PUT' : 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(activeBoard.value)
    })
    if (res.status === 409) {
      emit('flash', 'A dashboard with that URL slug already exists.')
      return
    }
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const saved = await res.json()
    activeBoard.value = saved
    await loadBoards()
    await refreshLiveData(saved.id)
    emit('flash', `Saved ${saved.kind}: ${saved.title}${saved.is_public ? ' (Published)' : ''}`)
  } catch (e) {
    emit('flash', `Could not save board: ${e.message || 'check slug and http(s) URLs'}`)
  } finally {
    saving.value = false
  }
}

async function deleteBoard(id) {
  if (!id || !window.confirm('Delete this custom dashboard/map?')) return
  const res = await fetch(`/api/dashboards/${encodeURIComponent(id)}`, { method: 'DELETE' })
  if (res.ok) {
    if (activeBoard.value?.id === id) activeBoard.value = null
    await loadBoards()
    emit('flash', 'Deleted custom board.')
  }
}

const fleetKpis = computed(() => {
  const devs = liveData.value?.devices || props.devices || []
  const up = devs.filter(d => !d.paused && d.health_status === 'Up').length
  const down = devs.filter(d => !d.paused && d.health_status === 'Down').length
  const alerts = (liveData.value?.alert_states || []).filter(s => s.active_alert).length
  const pct = devs.length ? Math.round((up / devs.length) * 100) : 100
  return { total: devs.length, up, down, alerts, pct }
})

function filteredWidgetDevices(w) {
  const devs = liveData.value?.devices || props.devices || []
  if (!w.category) return devs.slice(0, 8)
  return devs.filter(d => (d.category || 'Network').toLowerCase() === w.category.toLowerCase()).slice(0, 8)
}

function chartPointsForWidget(w) {
  const raw = liveData.value?.series?.[w.id] || []
  if (!raw.length) return { points: '', last: 'No channel samples recorded yet', min: 0, max: 0 }
  const rawVals = raw.map(s => Number(s.value) || 0).reverse()
  const vals = rawVals.length === 1 ? [rawVals[0], rawVals[0]] : rawVals
  const min = Math.min(...vals)
  const max = Math.max(...vals, min + 1)
  const pts = vals.map((v, i) => {
    const x = Math.round((i / (vals.length - 1)) * 280) + 10
    const y = Math.round(85 - ((v - min) / (max - min)) * 70)
    return `${x},${y}`
  }).join(' ')
  return { points: pts, last: `${vals[vals.length - 1]} ${raw[0]?.unit || ''}`.trim(), min, max }
}

function widgetStatusColor(w) {
  if (!w.device_id) return 'var(--lime)'
  const devs = liveData.value?.devices || props.devices || []
  const d = devs.find(x => x.id === w.device_id || x.name === w.device_id)
  if (!d) return 'var(--muted)'
  return d.health_status === 'Up' ? 'var(--lime)' : 'var(--danger)'
}

function connCoords(conn) {
  const widgets = activeBoard.value?.widgets || []
  const a = widgets.find(w => w.id === conn.from_widget_id)
  const b = widgets.find(w => w.id === conn.to_widget_id)
  if (!a || !b) return null
  const x1 = Number(a.x || 0) + Number(a.w || 220) / 2
  const y1 = Number(a.y || 0) + Number(a.h || 110) / 2
  const x2 = Number(b.x || 0) + Number(b.w || 220) / 2
  const y2 = Number(b.y || 0) + Number(b.h || 110) / 2
  return { x1, y1, x2, y2, mx: (x1 + x2) / 2, my: (y1 + y2) / 2 }
}

function startDrag(wid, ev) {
  if (mode.value !== 'builder' || resizingId.value) return
  draggingId.value = { wid, startX: ev.clientX, startY: ev.clientY, origX: 0, origY: 0 }
  const w = activeBoard.value?.widgets.find(x => x.id === wid)
  if (w) {
    draggingId.value.origX = Number(w.x || 0)
    draggingId.value.origY = Number(w.y || 0)
  }
}

function startResize(wid, ev) {
  if (mode.value !== 'builder') return
  ev.stopPropagation()
  const w = activeBoard.value?.widgets.find(x => x.id === wid)
  if (!w) return
  resizingId.value = { wid, startX: ev.clientX, startY: ev.clientY, origW: Number(w.w || 230), origH: Number(w.h || 120) }
}

function onCanvasMove(ev) {
  if (!activeBoard.value) return
  if (resizingId.value) {
    const w = activeBoard.value.widgets.find(x => x.id === resizingId.value.wid)
    if (!w) return
    w.w = Math.max(180, Math.round(resizingId.value.origW + (ev.clientX - resizingId.value.startX)))
    w.h = Math.max(100, Math.round(resizingId.value.origH + (ev.clientY - resizingId.value.startY)))
    return
  }
  if (!draggingId.value) return
  const w = activeBoard.value.widgets.find(x => x.id === draggingId.value.wid)
  if (!w) return
  w.x = Math.max(8, Math.round(draggingId.value.origX + (ev.clientX - draggingId.value.startX)))
  w.y = Math.max(8, Math.round(draggingId.value.origY + (ev.clientY - draggingId.value.startY)))
}

function stopDrag() {
  draggingId.value = null
  resizingId.value = null
}

watch(() => [activeBoard.value?.id, activeBoard.value?.refresh_seconds], scheduleAutoRefresh)
onMounted(() => { loadBoards(); scheduleAutoRefresh() })
onUnmounted(() => { if (refreshTimer) clearInterval(refreshTimer) })
</script>

<template>
  <div data-testid="custom-boards-view">
    <div class="page-title">
      <div>
        <h1>Custom Dashboards &amp; Map Builder</h1>
        <p>Design publishable executive dashboards, NOC maps with external objects, and live channel widgets.</p>
      </div>
      <div class="panel-actions">
        <button v-if="canManage" class="outline-button compact" @click="createNewBoard('dashboard')">
          <Plus :size="14" /> New Dashboard
        </button>
        <button v-if="canManage" class="outline-button compact" @click="createNewBoard('map')">
          <MapIcon :size="14" /> New Map
        </button>
        <button v-if="activeBoard?.id" class="outline-button compact" @click="refreshLiveData()">
          <RefreshCw :class="{ spin: loading }" :size="14" /> Refresh Data
        </button>
      </div>
    </div>

    <div class="boards-layout">
      <section class="panel" style="padding:14px">
        <div class="panel-title" style="margin-bottom:10px">
          <div><small>SAVED BOARDS ({{ boards.length }})</small><h2>Library</h2></div>
        </div>
        <div
          v-for="b in boards"
          :key="b.id"
          class="board-library-item"
          :class="{ active: activeBoard?.id === b.id }"
          @click="selectBoard(b)"
        >
          <div style="display:flex;justify-content:space-between;align-items:center;gap:6px">
            <strong style="font-size:13px">{{ b.title }}</strong>
            <span class="mono" style="font-size:10px">{{ b.kind.toUpperCase() }}</span>
          </div>
          <div style="display:flex;justify-content:space-between;align-items:center;margin-top:6px;font-size:11px;color:var(--muted)">
            <span class="mono">/dashboard/{{ b.slug }}</span>
            <span :style="b.is_public ? 'color:var(--lime);font-weight:700' : ''">{{ b.is_public ? 'PUBLIC' : 'DRAFT' }}</span>
          </div>
        </div>
        <div v-if="!boards.length" style="font-size:12px;color:var(--muted);padding:12px 0">
          No saved boards yet. Create a Dashboard or Map above.
        </div>
      </section>

      <section v-if="activeBoard" class="panel">
        <div class="panel-title">
          <div>
            <small>{{ activeBoard.kind.toUpperCase() }} · /dashboard/{{ activeBoard.slug }}</small>
            <h2>{{ activeBoard.title }}</h2>
          </div>
          <div class="panel-actions">
            <div class="view-switch-bar">
              <button :class="{ active: mode === 'preview' }" @click="mode = 'preview'"><Eye :size="13" /> Live View</button>
              <button v-if="canManage" :class="{ active: mode === 'builder' }" @click="mode = 'builder'"><Edit3 :size="13" /> Builder</button>
            </div>
            <a v-if="activeBoard.id && activeBoard.is_public" :href="`/dashboard/${encodeURIComponent(activeBoard.slug)}`" target="_blank" rel="noopener" class="outline-button compact">
              <ExternalLink :size="13" /> Open Published
            </a>
            <button v-if="canManage" class="signal-button compact" :disabled="saving" @click="saveBoard">
              <Save :size="13" /> {{ saving ? 'Saving...' : 'Save Board' }}
            </button>
            <button v-if="canManage && activeBoard.id" class="outline-button compact danger-button" aria-label="Delete board" @click="deleteBoard(activeBoard.id)">
              <Trash2 :size="13" />
            </button>
          </div>
        </div>

        <div v-if="mode === 'builder'" class="board-builder-box">
          <div class="field-grid">
            <label>Board Title <input v-model="activeBoard.title" /></label>
            <label>URL Slug (/dashboard/...) <input v-model="activeBoard.slug" placeholder="noc-core-map" /></label>
            <label>Board Type
              <CustomSelect v-model="activeBoard.kind" min-width="100%" :options="boardKindOptions" />
            </label>
            <label>Auto-Refresh (seconds) <input type="number" min="5" v-model.number="activeBoard.refresh_seconds" /></label>
            <label>Background Image URL (Optional) <input v-model="activeBoard.background_url" placeholder="https://..." /></label>
            <div style="display:flex;align-items:flex-end">
              <label class="rp-toggle-box" style="width:100%">
                <input type="checkbox" v-model="activeBoard.is_public" />
                <Globe v-if="activeBoard.is_public" :size="14" style="color:var(--lime)" />
                <Lock v-else :size="14" />
                <span>Publish Publicly (IP/Secrets Redacted)</span>
              </label>
            </div>
          </div>

          <div class="board-widget-palette">
            <span class="enterprise-kicker" style="width:100%;color:var(--muted);margin-bottom:2px">Add Widget or External Object</span>
            <button type="button" class="outline-button compact" @click="addWidget('kpi_summary')">+ Fleet KPI Strip</button>
            <button type="button" class="outline-button compact" @click="addWidget('device_list')">+ Device Status List</button>
            <button type="button" class="outline-button compact" @click="addWidget('metric_chart')">+ Live Channel Chart</button>
            <button type="button" class="outline-button compact" @click="addWidget('alert_feed')">+ Active Alerts Feed</button>
            <button type="button" class="outline-button compact" @click="addWidget('traffic_volume')">+ 24h Traffic Volume</button>
            <button type="button" class="outline-button compact" @click="addWidget('external_object')">+ External Object / URL</button>
          </div>

          <div v-if="activeBoard.widgets.length" style="margin-top:14px;display:flex;flex-direction:column;gap:8px">
            <div v-for="(w, idx) in activeBoard.widgets" :key="w.id" class="field-grid widget-config-row">
              <label>Title ({{ w.widget_type }}) <input v-model="w.title" /></label>
              <label v-if="activeBoard.kind === 'dashboard'">Grid Width
                <CustomSelect v-model="w.col_span" min-width="100%" :options="colSpanOptions" />
              </label>
              <label v-if="activeBoard.kind === 'dashboard'">Min Height (px)
                <input type="number" min="100" max="900" v-model.number="w.h" />
              </label>
              <template v-if="activeBoard.kind === 'map'">
                <label>X / Y (px)
                  <div style="display:flex;gap:6px"><input type="number" min="0" v-model.number="w.x" /><input type="number" min="0" v-model.number="w.y" /></div>
                </label>
                <label>W / H (px)
                  <div style="display:flex;gap:6px"><input type="number" min="180" v-model.number="w.w" /><input type="number" min="100" v-model.number="w.h" /></div>
                </label>
              </template>
              <label v-if="w.widget_type === 'metric_chart'">Target Device
                <CustomSelect v-model="w.device_id" min-width="100%" :options="deviceOptions" />
              </label>
              <label v-if="w.widget_type === 'metric_chart'">Channel Name (Optional)
                <input v-model="w.channel_name" placeholder="Ping Latency or blank" />
              </label>
              <label v-if="w.widget_type === 'device_list'">Filter Group (Optional)
                <input v-model="w.category" placeholder="All groups" />
              </label>
              <template v-if="w.widget_type === 'external_object'">
                <label>External URL (http/https) <input v-model="w.external_url" placeholder="https://..." /></label>
                <label>Image Preview URL (Optional) <input v-model="w.image_url" placeholder="https://..." /></label>
                <label>Notes <input v-model="w.notes" placeholder="Runbook or label" /></label>
              </template>
              <div style="display:flex;gap:6px;align-items:flex-end">
                <button v-if="activeBoard.kind === 'dashboard'" type="button" class="outline-button compact" style="height:40px" :disabled="idx === 0" @click="moveWidget(idx, -1)">Up</button>
                <button v-if="activeBoard.kind === 'dashboard'" type="button" class="outline-button compact" style="height:40px" :disabled="idx === activeBoard.widgets.length - 1" @click="moveWidget(idx, 1)">Down</button>
                <button type="button" class="outline-button compact danger-button" style="height:40px" @click="removeWidget(w.id)"><Trash2 :size="13" /> Remove</button>
              </div>
            </div>
          </div>

          <div v-if="activeBoard.kind === 'map'" class="enterprise-subsection">
            <span class="enterprise-kicker" style="color:var(--muted)">Map Node Connections (Drag nodes on canvas below)</span>
            <div class="field-grid board-conn-bar">
              <label>From Widget
                <CustomSelect v-model="newConn.from_widget_id" min-width="100%" placeholder="Select source..." :options="widgetNodeOptions" />
              </label>
              <label>To Widget
                <CustomSelect v-model="newConn.to_widget_id" min-width="100%" placeholder="Select target..." :options="widgetNodeOptions" />
              </label>
              <label>Label <input v-model="newConn.label" placeholder="10GbE Uplink" /></label>
              <label>Style
                <CustomSelect v-model="newConn.style" min-width="100%" :options="connStyleOptions" />
              </label>
              <button type="button" class="outline-button compact" style="height:40px" @click="addConnection"><Plus :size="13" /> Connect</button>
            </div>
            <div v-if="activeBoard.connections.length" style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px">
              <span v-for="c in activeBoard.connections" :key="c.id" class="rp-toggle-box" style="min-height:30px;padding:0 10px">
                <span class="mono">{{ c.label }} ({{ c.style }})</span>
                <button type="button" style="border:0;background:none;color:var(--danger);cursor:pointer;font-weight:700" @click="removeConnection(c.id)">×</button>
              </span>
            </div>
          </div>
        </div>

        <div
          v-if="activeBoard.kind === 'map'"
          class="board-map-stage"
          :style="safeBoardUrl(activeBoard.background_url, true) ? { backgroundImage: `url(${safeBoardUrl(activeBoard.background_url, true)})`, backgroundSize: 'cover' } : {}"
          @mousemove="onCanvasMove"
          @mouseup="stopDrag"
          @mouseleave="stopDrag"
        >
          <svg style="position:absolute;inset:0;width:100%;height:100%;pointer-events:none">
            <template v-for="c in activeBoard.connections" :key="c.id">
              <g v-if="connCoords(c)">
                <line
                  :x1="connCoords(c).x1" :y1="connCoords(c).y1"
                  :x2="connCoords(c).x2" :y2="connCoords(c).y2"
                  :stroke="c.style === 'critical' ? '#ef4444' : 'var(--lime)'"
                  stroke-width="2"
                  :stroke-dasharray="c.style === 'dashed' ? '6,5' : undefined"
                />
                <text :x="connCoords(c).mx" :y="connCoords(c).my - 6" fill="currentColor" font-size="10" text-anchor="middle">{{ c.label }}</text>
              </g>
            </template>
          </svg>
          <div
            v-for="w in activeBoard.widgets"
            :key="w.id"
            class="board-map-node"
            :style="{ left: `${w.x || 20}px`, top: `${w.y || 20}px`, width: `${w.w || 230}px`, minHeight: `${w.h || 110}px`, borderTop: `3px solid ${widgetStatusColor(w)}`, cursor: mode === 'builder' ? 'move' : 'default' }"
            @mousedown="startDrag(w.id, $event)"
          >
            <div style="display:flex;justify-content:space-between;font-size:12px;font-weight:700;margin-bottom:6px">
              <span>{{ w.title }}</span>
              <span class="mono" style="font-size:10px">{{ w.widget_type }}</span>
            </div>
            <div v-if="w.widget_type === 'kpi_summary'" style="font-size:12px">
              <b>{{ fleetKpis.up }}/{{ fleetKpis.total }}</b> Up · <span>{{ fleetKpis.pct }}% SLA</span>
            </div>
            <div v-else-if="w.widget_type === 'device_list'" style="font-size:11px">
              <div v-for="d in filteredWidgetDevices(w).slice(0, 4)" :key="d.id" style="display:flex;justify-content:space-between;padding:2px 0">
                <span>{{ d.name }}</span><span>{{ d.health_status || 'Checking' }}</span>
              </div>
              <div v-if="!filteredWidgetDevices(w).length" style="color:var(--muted)">No matching devices</div>
            </div>
            <div v-else-if="w.widget_type === 'metric_chart'" style="font-size:11px">
              <div class="mono" style="color:var(--lime)">{{ chartPointsForWidget(w).last }}</div>
              <svg v-if="chartPointsForWidget(w).points" viewBox="0 0 300 95" style="width:100%;height:54px"><polyline :points="chartPointsForWidget(w).points" fill="none" stroke="var(--lime)" stroke-width="2" /></svg>
            </div>
            <div v-else-if="w.widget_type === 'alert_feed'" style="font-size:11px">
              <div v-for="st in (liveData?.alert_states || []).slice(0, 3)" :key="st.rule_id + st.target_key">{{ st.device_name }} · {{ st.active_alert ? 'FIRING' : 'BREACH' }}</div>
              <div v-if="!(liveData?.alert_states || []).length" style="color:var(--muted)">No active alert breaches</div>
            </div>
            <div v-else-if="w.widget_type === 'traffic_volume'" style="font-size:11px">
              <div v-for="v in (liveData?.traffic_volume || []).slice(0, 3)" :key="v.device_id + v.device_name">{{ v.device_name }}: {{ v.total_mb ?? 0 }} MB</div>
              <div v-if="!(liveData?.traffic_volume || []).length" style="color:var(--muted)">Awaiting traffic samples</div>
            </div>
            <div v-else-if="w.widget_type === 'external_object'" style="font-size:11px">
              <img v-if="safeBoardUrl(w.image_url, true)" :src="safeBoardUrl(w.image_url, true)" alt="" style="max-width:100%;max-height:70px;display:block;margin-bottom:6px" />
              <div v-if="w.notes" style="color:var(--muted);margin-bottom:4px">{{ w.notes }}</div>
              <a v-if="safeBoardUrl(w.external_url, false)" :href="safeBoardUrl(w.external_url, false)" target="_blank" rel="noopener noreferrer" style="color:var(--lime)">Open Link</a>
            </div>
            <div v-if="mode === 'builder'" title="Drag to resize widget" style="position:absolute;right:4px;bottom:4px;width:12px;height:12px;cursor:nwse-resize;border-right:2px solid var(--muted);border-bottom:2px solid var(--muted)" @mousedown="startResize(w.id, $event)"></div>
          </div>
        </div>

        <div v-else class="board-widget-grid">
          <article
            v-for="w in activeBoard.widgets"
            :key="w.id"
            class="board-widget-card"
            :style="{ gridColumn: `span ${w.col_span || 6}`, minHeight: `${w.h || 120}px` }"
          >
            <div class="panel-title" style="margin-bottom:10px">
              <div><small>{{ w.widget_type.toUpperCase() }}</small><h2>{{ w.title }}</h2></div>
            </div>

            <div v-if="w.widget_type === 'kpi_summary'" class="board-kpi-strip">
              <div class="board-kpi-cell"><small class="mono" style="color:var(--muted)">DEVICES</small><div style="font-size:20px;font-weight:700">{{ fleetKpis.total }}</div></div>
              <div class="board-kpi-cell"><small class="mono" style="color:var(--muted)">HEALTHY</small><div style="font-size:20px;font-weight:700;color:var(--lime)">{{ fleetKpis.up }}</div></div>
              <div class="board-kpi-cell"><small class="mono" style="color:var(--muted)">DOWN</small><div style="font-size:20px;font-weight:700" :style="fleetKpis.down ? 'color:var(--danger)' : ''">{{ fleetKpis.down }}</div></div>
              <div class="board-kpi-cell"><small class="mono" style="color:var(--muted)">SLA AVAILABILITY</small><div style="font-size:20px;font-weight:700">{{ fleetKpis.pct }}%</div></div>
            </div>

            <div v-else-if="w.widget_type === 'device_list'">
              <div v-for="d in filteredWidgetDevices(w)" :key="d.id" style="display:flex;justify-content:space-between;padding:7px 0;border-bottom:1px solid var(--line);font-size:12px">
                <span><b>{{ d.name }}</b> <small class="mono">({{ d.category }})</small></span>
                <em :class="['status-pill', { offline: d.health_status === 'Down' }]"><i></i>{{ d.health_status || 'Checking' }}</em>
              </div>
              <div v-if="!filteredWidgetDevices(w).length" style="font-size:12px;color:var(--muted)">No matching devices in scope.</div>
            </div>

            <div v-else-if="w.widget_type === 'metric_chart'">
              <div class="mono" style="font-size:12px;margin-bottom:6px;color:var(--lime)">Latest: {{ chartPointsForWidget(w).last }}</div>
              <svg viewBox="0 0 300 95" style="width:100%;height:95px;border:1px solid var(--line)">
                <polyline v-if="chartPointsForWidget(w).points" :points="chartPointsForWidget(w).points" fill="none" stroke="var(--lime)" stroke-width="2" />
              </svg>
            </div>

            <div v-else-if="w.widget_type === 'alert_feed'">
              <div v-for="st in (liveData?.alert_states || []).slice(0, 6)" :key="st.rule_id + st.target_key" style="display:flex;justify-content:space-between;padding:7px 0;border-bottom:1px solid var(--line);font-size:12px">
                <span><b>{{ st.device_name }}</b> · {{ st.last_message }}</span>
                <em :class="['status-pill', { offline: st.active_alert }]"><i></i>{{ st.active_alert ? 'FIRING' : 'BREACH' }}</em>
              </div>
              <div v-if="!(liveData?.alert_states || []).length" style="font-size:12px;color:var(--muted)">No active alert rule breaches.</div>
            </div>

            <div v-else-if="w.widget_type === 'traffic_volume'">
              <div v-for="v in (liveData?.traffic_volume || []).slice(0, 6)" :key="v.device_id + v.device_name" style="display:flex;justify-content:space-between;padding:7px 0;border-bottom:1px solid var(--line);font-size:12px">
                <span><b>{{ v.device_name }}</b> <small class="mono">({{ v.measured_mb ?? 0 }}m / {{ v.estimated_mb ?? 0 }}e MB)</small></span>
                <span class="mono">{{ v.total_mb ?? 0 }} MB · Peak {{ v.peak_mbps }} Mbps</span>
              </div>
              <div v-if="!(liveData?.traffic_volume || []).length" style="font-size:12px;color:var(--muted)">Awaiting traffic volume ledger samples.</div>
            </div>

            <div v-else-if="w.widget_type === 'external_object'" style="font-size:12px">
              <img v-if="safeBoardUrl(w.image_url, true)" :src="safeBoardUrl(w.image_url, true)" alt="" style="max-width:100%;max-height:140px;margin-bottom:8px;display:block" />
              <p v-if="w.notes" style="margin:0 0 8px;color:var(--muted)">{{ w.notes }}</p>
              <a v-if="safeBoardUrl(w.external_url, false)" :href="safeBoardUrl(w.external_url, false)" target="_blank" rel="noopener noreferrer" class="outline-button compact">
                <ExternalLink :size="13" /> Open External Object
              </a>
            </div>
          </article>
        </div>
      </section>
    </div>
  </div>
</template>
