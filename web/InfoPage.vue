<script setup>
import { ArrowRight } from 'lucide-vue-next'
import licenseText from '../LICENSE.md?raw'

defineProps({
  page: { type: String, required: true },
  signedIn: { type: Boolean, default: false },
})
defineEmits(['navigate'])

const pages = [
  { id: 'terms', label: 'Terms & conditions' },
  { id: 'privacy', label: 'Privacy' },
  { id: 'help', label: 'Help & license' },
]
</script>

<template>
  <main class="info-page">
    <div class="page-title">
      <div v-if="page === 'terms'"><h1>Terms &amp; conditions</h1><p>Using a self-hosted RustPing instance</p></div>
      <div v-else-if="page === 'privacy'"><h1>Privacy</h1><p>How a self-hosted RustPing instance handles information</p></div>
      <div v-else-if="page === 'help'"><h1>Help &amp; license</h1><p>Find operating instructions and project support.</p></div>
      <div v-else><h1>Page not found</h1><p>Error 404. This RustPing page may have moved or been removed.</p></div>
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
      <p>Use Devices to manage monitored targets, the Sensor catalog to add specific checks, and Event Stream to review changes. Contact your instance administrator for account or configuration help.</p>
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

    <div class="info-actions">
      <button type="button" class="signal-button compact" @click="$emit('navigate', signedIn ? 'dashboard' : 'login')">
        {{ signedIn ? 'Overview' : 'Sign in' }} <ArrowRight :size="14" />
      </button>
      <nav class="footer-links" aria-label="RustPing information">
        <a v-for="entry in pages" :key="entry.id" :href="'/#/' + entry.id" :aria-current="page === entry.id ? 'page' : undefined">{{ entry.label }}</a>
      </nav>
    </div>
  </main>
</template>
