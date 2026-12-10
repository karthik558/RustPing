<script setup>
import { ref, computed, onMounted, onBeforeUnmount } from 'vue'
import { RotateCw, Bell } from 'lucide-vue-next'
import { askConfirm } from './confirmDialog.js'

const server = ref(null)
const phase = ref('idle')
const error = ref('')
const checking = ref(false)
const checkedAt = ref('')
const reachable = ref(false)
let timer
let disposed = false
let beforeRestart
let deadline = 0

const active = computed(() => ['requesting', 'reconnecting'].includes(phase.value))
const statusLabel = computed(() => {
  if (active.value || server.value?.restarting && reachable.value) return 'Restarting'
  if (checking.value) return 'Checking…'
  if (!reachable.value) return 'Status unavailable'
  if (server.value.rollback) return 'Previous build online'
  return 'Online'
})

function schedule() {
  if (!disposed) timer = setTimeout(check, 1500)
}

async function check(manual = false) {
  if (checking.value || disposed) return
  clearTimeout(timer)
  checking.value = true
  try {
    const response = await fetch('/api/system/reboot', {
      cache: 'no-store', signal: AbortSignal.timeout(5000)
    })
    if (!response.ok) throw new Error('Status unavailable.')
    const status = await response.json()
    if (disposed) return
    server.value = status
    reachable.value = true
    if (manual) checkedAt.value = new Date().toLocaleTimeString()
    if (phase.value === 'reconnecting' && status.instance !== beforeRestart) {
      phase.value = 'idle'
      error.value = ''
    }
    if (phase.value === 'idle' && status.restarting) {
      beforeRestart = status.instance
      deadline = Date.now() + 180_000
      phase.value = 'reconnecting'
    }
  } catch {
    if (!disposed) {
      reachable.value = false
      if (manual) checkedAt.value = ''
    }
  } finally {
    checking.value = false
  }
  if (phase.value === 'reconnecting' && Date.now() >= deadline) {
    error.value = 'Still waiting. Check the launcher terminal.'
  }
  if (phase.value === 'reconnecting' || server.value?.alert_hold_seconds > 0) schedule()
}

async function reboot(clean) {
  if (!reachable.value || !server.value?.managed || active.value || server.value.restarting) return
  const confirmed = await askConfirm({
    title: clean ? 'Clean and reboot RustPing?' : 'Reboot RustPing?',
    message: clean
      ? 'The launcher will clear the Rust build cache and rebuild the server. The database and saved settings are preserved.'
      : 'The launcher will rebuild and restart the RustPing server. Monitoring will briefly disconnect.',
    confirmText: clean ? 'Clean and reboot' : 'Reboot'
  })
  if (!confirmed || disposed || !reachable.value || active.value) return
  clearTimeout(timer)
  phase.value = 'requesting'
  error.value = ''
  beforeRestart = server.value.instance
  deadline = Date.now() + 180_000
  try {
    const response = await fetch('/api/system/reboot', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: AbortSignal.timeout(5000),
      body: JSON.stringify({ clean })
    })
    if (!response.ok && response.status !== 409) {
      phase.value = 'idle'
      error.value = response.status === 503
        ? 'Start RustPing through its launcher to enable reboot.'
        : 'RustPing could not accept the restart request.'
      return
    }
  } catch {
    // A dropped connection may mean the server shut down before the response arrived.
  }
  phase.value = 'reconnecting'
  schedule()
}

onMounted(check)
onBeforeUnmount(() => {
  disposed = true
  clearTimeout(timer)
})
</script>

<template>
  <article class="panel full-width reboot-panel" aria-labelledby="reboot-heading">
    <div class="panel-title">
      <h2 id="reboot-heading">Reboot</h2>
      <button type="button" class="outline-button compact" :disabled="active || checking" @click="check(true)">Check status</button>
    </div>

    <div class="reboot-status" role="status">
      <RotateCw v-if="active || checking" :size="15" class="spin" aria-hidden="true" />
      <strong>{{ statusLabel }}</strong>
      <small v-if="checkedAt && reachable && !checking && !active">Checked {{ checkedAt }}</small>
    </div>
    <div v-if="active" class="reboot-track" aria-hidden="true"><i></i></div>

    <p v-if="reachable && !server?.managed" class="reboot-note">Launch with <code>run.sh</code> or <code>run.bat</code> to enable reboot.</p>
    <p v-if="error" class="form-error" role="alert">{{ error }}</p>
    <div class="panel-actions">
      <button type="button" class="signal-button compact" :disabled="!reachable || !server?.managed || active || server.restarting" @click="reboot(false)">Reboot</button>
      <button type="button" class="outline-button compact" :disabled="!reachable || !server?.managed || active || server.restarting" @click="reboot(true)">Clean and reboot</button>
    </div>
  </article>

  <article v-if="reachable && server?.alert_hold_seconds > 0 && !active" class="panel full-width alert-countdown" aria-labelledby="reboot-alert-heading">
    <h2 id="reboot-alert-heading"><Bell :size="16" aria-hidden="true" /> Alert delivery paused</h2>
    <span>{{ server.alert_hold_seconds }}s remaining</span>
  </article>
</template>

<style scoped>
.reboot-status { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-block: 12px; }
.reboot-status small, .reboot-note { color: var(--muted); }
.reboot-track { height: 4px; overflow: hidden; background: var(--line); margin-bottom: 12px; }
.reboot-track i { display: block; height: 100%; width: 32%; background: var(--accent); animation: sweep 1.6s ease-in-out infinite alternate; }
.alert-countdown { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; }
.alert-countdown h2 { display: flex; align-items: center; gap: 8px; font-size: inherit; margin: 0; }
.alert-countdown span { color: var(--muted); font-variant-numeric: tabular-nums; }
@keyframes sweep { to { transform: translateX(210%); } }
@media (prefers-reduced-motion: reduce) { .reboot-track i, .spin { animation: none; } }
</style>
