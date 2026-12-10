<script setup>
import { onBeforeUnmount, onMounted, ref } from 'vue'
defineProps({ canRetry: Boolean })

const entries = ref([])
const busy = ref(false)
const retrying = ref('')
const error = ref('')
let timer
let request

function date(value) { return value ? new Date(value).toLocaleString() : '—' }
function status(entry) {
  if (entry.status === 'failed') return entry.attempts >= 5 ? 'Failed' : 'Retry pending'
  return ({ sent: 'Sent', pending: 'Queued', skipped: 'Skipped', superseded: 'Superseded' })[entry.status] || entry.status
}

async function load() {
  if (busy.value) return
  busy.value = true
  request = new AbortController()
  try {
    const response = await fetch('/api/operations/deliveries', { cache: 'no-store', signal: request.signal })
    if (!response.ok) throw new Error()
    entries.value = await response.json()
    error.value = ''
  } catch (cause) {
    if (cause.name !== 'AbortError') error.value = 'Could not load notification deliveries.'
  } finally {
    busy.value = false
  }
}

async function retry(id) {
  retrying.value = id
  try {
    const response = await fetch(`/api/operations/deliveries/${encodeURIComponent(id)}/retry`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' })
    if (!response.ok) throw new Error()
    entries.value = entries.value.map(entry => entry.id === id ? { ...entry, status: 'pending' } : entry)
    await load()
  } catch {
    error.value = 'Could not queue a retry. Refresh to check the current status.'
  } finally {
    retrying.value = ''
  }
}

onMounted(() => {
  load()
  timer = setInterval(load, 8000)
})
onBeforeUnmount(() => {
  clearInterval(timer)
  request?.abort()
})
</script>

<template>
  <section class="panel" aria-labelledby="delivery-heading">
    <div class="panel-title">
      <h2 id="delivery-heading">Notification delivery</h2>
      <button type="button" class="outline-button compact" :disabled="busy" @click="load">Refresh</button>
    </div>
    <p v-if="error" role="alert" class="form-error">{{ error }}</p>
    <div v-else-if="!entries.length" class="empty-inline">{{ busy ? 'Loading deliveries…' : 'No notifications recorded.' }}</div>
    <details v-for="entry in entries" :key="entry.id" class="delivery-entry">
      <summary>
        <strong>{{ entry.title }}</strong>
        <span :class="['status-pill', { offline: entry.status === 'failed' }]">{{ status(entry) }}</span>
        <small>{{ date(entry.sent_at_utc || entry.created_at_utc) }}</small>
      </summary>
      <div v-if="!entry.channels.length" class="empty-inline">No channel details recorded.</div>
      <div v-for="(attempt, index) in entry.channels" :key="index" class="delivery-attempt">
        <strong>{{ attempt.channel === 'email' ? 'Email' : 'Webhook' }} · {{ attempt.status }}</strong>
        <span>{{ attempt.detail }}</span>
        <small>{{ date(attempt.attempted_at_utc) }}</small>
      </div>
      <button v-if="canRetry && entry.status === 'failed'" class="outline-button compact" :disabled="Boolean(retrying)" @click="retry(entry.id)">Retry delivery</button>
    </details>
  </section>
</template>

<style scoped>
.delivery-entry { border-top: 1px solid var(--line); padding: 10px 0; }
.delivery-entry summary { cursor: pointer; }
.delivery-entry summary > * { margin-right: 12px; }
.delivery-entry small { color: var(--muted); }
.delivery-attempt { display: flex; flex-wrap: wrap; gap: 6px 12px; padding-block: 7px; }
</style>
