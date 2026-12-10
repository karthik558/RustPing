<script setup>
defineProps({
  series: { type: Object, required: true }
})

defineEmits(['hover', 'leave'])
</script>

<template>
  <article class="panel span-6">
    <div class="panel-title">
      <div>
        <small>{{ series.status }} · {{ series.vals.length }} {{ series.vals.length === 1 ? 'sample' : 'samples' }}</small>
        <h2>{{ series.name }}</h2>
      </div>
      <strong :title="series.time">{{ series.latest }} {{ series.unit }}</strong>
    </div>
    <div v-if="series.vals.length > 1" class="chart-box compact"
      @mousemove="$emit('hover', $event, series)" @mouseleave="$emit('leave')">
      <svg viewBox="0 0 540 150" class="svg-chart" role="img" :aria-label="`${series.name} history`">
        <line x1="36" y1="16" x2="512" y2="16" class="chart-grid-line" />
        <line x1="36" y1="126" x2="512" y2="126" class="chart-axis-line" />
        <text x="30" y="20" class="chart-y-label">{{ series.axisMax }}</text>
        <text x="30" y="129" class="chart-y-label">{{ series.axisMin }}</text>
        <polyline :points="series.polyline" fill="none" :stroke="series.status === 'Warning' ? 'var(--danger)' : 'var(--lime)'"
          stroke-width="2.2" stroke-linejoin="round" />
      </svg>
    </div>
  </article>
</template>
