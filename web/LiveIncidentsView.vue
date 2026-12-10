<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

const props = defineProps({
  devices: { type: Array, default: () => [] },
  canOpenDevice: Boolean,
})
const emit = defineEmits(['openDevice'])
const incidents = ref([])
const now = ref(Date.now())
const loading = ref(false)
const error = ref('')
const history = ref(false)
let timer
let request
const byId = computed(() => new Map(props.devices.map(device => [device.id, device])))
const visible = computed(() => history.value ? incidents.value : incidents.value.filter(item => !item.resolved_at_utc))

function when(value) {
  return value ? new Date(value).toLocaleString() : '—'
}

function age(item) {
  const seconds = Math.max(0, Math.floor(((item.resolved_at_utc ? Date.parse(item.resolved_at_utc) : now.value) - Date.parse(item.opened_at_utc)) / 1000))
  if (seconds < 60) return `${seconds}s`
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes}m`
  const hours = Math.floor(minutes / 60)
  return hours < 24 ? `${hours}h ${minutes % 60}m` : `${Math.floor(hours / 24)}d ${hours % 24}h`
}

function label(deviceId, key) {
  if (key === 'device') return 'Device health'
  const device = byId.value.get(deviceId)
  return device?.sensor_settings?.[key]?.label ||
    device?.sensor_instances?.find(attachment => attachment.id === key)?.sensor_id ||
    key.replace(/^core:|^prtg:/, '')
}

async function load() {
  if (loading.value) return
  loading.value = true
  request = new AbortController()
  try {
    const response = await fetch('/api/operations/incidents', { cache: 'no-store', signal: request.signal })
    if (!response.ok) throw new Error()
    incidents.value = await response.json()
    now.value = Date.now()
    error.value = ''
  } catch (reason) {
    if (reason.name !== 'AbortError') error.value = 'Could not refresh incidents.'
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  load()
  timer = setInterval(load, 5000)
})
onBeforeUnmount(() => {
  clearInterval(timer)
  request?.abort()
})
</script>

<template>
  <section class="panel" aria-labelledby="live-incidents-heading">
    <div class="panel-title">
      <h2 id="live-incidents-heading">Live incidents</h2>
      <div class="panel-actions">
        <label class="rp-toggle-box"><input v-model="history" type="checkbox"> Include resolved</label>
        <button class="outline-button compact" :disabled="loading" @click="load">Refresh</button>
      </div>
    </div>
    <p v-if="error" class="form-error" role="alert">{{ error }}</p>
    <div v-else-if="loading && !incidents.length" class="empty-inline">Loading incidents…</div>
    <div v-else-if="!visible.length" class="empty-inline">No {{ history ? '' : 'active ' }}incidents.</div>
    <details v-for="item in visible" :key="item.id" class="monitoring-incident">
      <summary>
        <strong>{{ item.device_name }}</strong>
        <span>{{ item.device_ip }}</span>
        <span :class="['status-pill', { offline: !item.resolved_at_utc && item.severity === 'critical', warning: !item.resolved_at_utc && item.severity === 'warning' }]">{{ item.resolved_at_utc ? 'Resolved' : item.severity }}</span>
        <span>{{ age(item) }}</span>
      </summary>
      <p>Opened {{ when(item.opened_at_utc) }} · Last successful device check {{ when(item.last_success_utc) }} · Notification {{ item.notification_status }}</p>
      <div v-for="check in item.affected_checks" :key="check.key" class="monitoring-incident-check">
        <button v-if="canOpenDevice && byId.has(item.device_id)" class="outline-button compact"
          @click="emit('openDevice', item.device_id, check.key === 'device' ? null : check.key)">{{ label(item.device_id, check.key) }}</button>
        <strong v-else>{{ label(item.device_id, check.key) }}</strong>
        <span>{{ check.status === 'Up' && !item.resolved_at_utc ? 'Recovery pending · ' : '' }}{{ check.reading }}</span>
        <small>Last successful check {{ when(check.last_success_utc) }}</small>
      </div>
    </details>
  </section>
</template>

<style scoped>
.monitoring-incident { border-top: 1px solid var(--line); padding: 10px 0; }
.monitoring-incident summary { cursor: pointer; }
.monitoring-incident summary > * { margin-right: 14px; }
.monitoring-incident p, .monitoring-incident small { color: var(--muted); }
.monitoring-incident-check { display: flex; align-items: center; flex-wrap: wrap; gap: 8px 14px; padding-block: 5px; }
</style>
