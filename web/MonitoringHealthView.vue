<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

const health = ref(null)
const busy = ref(false)
const error = ref('')
const stale = computed(() => health.value?.probes.filter(probe => probe.stale) || [])
let timer
let request

function date(value) { return value ? new Date(value).toLocaleString() : '—' }

async function load() {
  if (busy.value) return
  busy.value = true
  request = new AbortController()
  try {
    const response = await fetch('/api/system/monitoring-health', { cache: 'no-store', signal: request.signal })
    if (!response.ok) throw new Error()
    health.value = await response.json()
    error.value = ''
  } catch (cause) {
    if (cause.name !== 'AbortError') error.value = 'Could not refresh monitoring health.'
  } finally {
    busy.value = false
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
  <section class="panel monitoring-health" aria-labelledby="monitoring-health-heading">
    <div class="panel-title">
      <h2 id="monitoring-health-heading">Monitoring health</h2>
      <button type="button" class="outline-button compact" :disabled="busy" @click="load">Refresh</button>
    </div>
    <p v-if="error" class="form-error" role="alert">{{ error }}</p>
    <div v-if="health" class="monitoring-health-grid">
      <div>
        <small>Stale remote probes</small>
        <strong>{{ stale.length }} / {{ health.probes.length }}</strong>
        <p v-if="stale.length">{{ stale.map(probe => probe.name).join(', ') }}</p>
      </div>
      <div>
        <small>Polling</small>
        <strong>{{ health.poll_overdue_seconds == null ? 'Awaiting schedule' : health.poll_overdue_seconds > 0 ? `${health.poll_overdue_seconds}s overdue` : 'On schedule' }}</strong>
        <p>Last success {{ date(health.scheduler.last_success_utc) }}</p>
        <p>{{ health.scheduler.in_flight_polls }} active · {{ health.scheduler.writer_failures }} write failures</p>
      </div>
      <div v-if="health.delivery">
        <small>Notification backlog</small>
        <strong>{{ health.delivery.pending }} queued</strong>
        <p>{{ health.delivery.exhausted }} exhausted retries</p>
      </div>
      <div>
        <small>Current server</small>
        <strong>{{ health.restart.status }}</strong>
        <p>Started {{ date(health.restart.started_at_utc) }}</p>
        <p v-if="health.startup_alert_hold_seconds">{{ health.startup_alert_hold_seconds }}s startup alert hold</p>
      </div>
    </div>
    <div v-else-if="!error" class="empty-inline">Loading monitoring health…</div>
    <details v-if="health?.recent_starts?.length" style="margin-top:12px">
      <summary>Recent server starts</summary>
      <div v-for="(entry, index) in health.recent_starts" :key="index">{{ date(entry.started_at_utc) }} · {{ entry.outcome }}</div>
    </details>
  </section>
</template>

<style scoped>
.monitoring-health { margin-bottom: 16px; }
.monitoring-health-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 16px; }
.monitoring-health-grid strong { display: block; font-size: 1.15rem; }
.monitoring-health-grid small, .monitoring-health-grid p { color: var(--muted); }
.monitoring-health-grid p { margin: 5px 0 0; }
</style>
