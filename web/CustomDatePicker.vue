<script setup>
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { Calendar, ChevronLeft, ChevronRight } from 'lucide-vue-next'

const props = defineProps({
  modelValue: { type: String, default: '' },
  placeholder: { type: String, default: 'YYYY-MM-DD' },
  alignRight: { type: Boolean, default: false },
  allowClear: { type: Boolean, default: false }
})

const emit = defineEmits(['update:modelValue', 'change'])
const open = ref(false)
const root = ref(null)

function parseIso(str) {
  if (!str || !/^\d{4}-\d{2}-\d{2}$/.test(str)) return new Date()
  const [y, m, d] = str.split('-').map(Number)
  return new Date(y, m - 1, d)
}

function toIso(date) {
  const y = date.getFullYear()
  const m = String(date.getMonth() + 1).padStart(2, '0')
  const d = String(date.getDate()).padStart(2, '0')
  return `${y}-${m}-${d}`
}

const initial = parseIso(props.modelValue)
const viewYear = ref(initial.getFullYear())
const viewMonth = ref(initial.getMonth())

watch(
  () => props.modelValue,
  val => {
    const dt = parseIso(val)
    viewYear.value = dt.getFullYear()
    viewMonth.value = dt.getMonth()
  }
)

const monthNames = [
  'January', 'February', 'March', 'April', 'May', 'June',
  'July', 'August', 'September', 'October', 'November', 'December'
]

const displayValue = computed(() => {
  if (!props.modelValue) return props.placeholder
  const dt = parseIso(props.modelValue)
  return dt.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
})

const calendarDays = computed(() => {
  const firstDay = new Date(viewYear.value, viewMonth.value, 1)
  const startOffset = (firstDay.getDay() + 6) % 7 // Monday-start
  const daysInMonth = new Date(viewYear.value, viewMonth.value + 1, 0).getDate()
  const cells = []
  for (let i = 0; i < startOffset; i++) {
    cells.push({ empty: true, key: `e-${i}` })
  }
  const todayIso = toIso(new Date())
  for (let d = 1; d <= daysInMonth; d++) {
    const iso = `${viewYear.value}-${String(viewMonth.value + 1).padStart(2, '0')}-${String(d).padStart(2, '0')}`
    cells.push({
      empty: false,
      day: d,
      iso,
      isToday: iso === todayIso,
      isSelected: iso === props.modelValue,
      key: iso
    })
  }
  return cells
})

function prevMonth() {
  if (viewMonth.value === 0) {
    viewMonth.value = 11
    viewYear.value -= 1
  } else {
    viewMonth.value -= 1
  }
}

function nextMonth() {
  if (viewMonth.value === 11) {
    viewMonth.value = 0
    viewYear.value += 1
  } else {
    viewMonth.value += 1
  }
}

function pickDate(iso) {
  emit('update:modelValue', iso)
  emit('change', iso)
  open.value = false
}

function pickToday() {
  pickDate(toIso(new Date()))
}

function clearDate() {
  emit('update:modelValue', '')
  emit('change', '')
  open.value = false
}

function onDocClick(e) {
  if (root.value && !root.value.contains(e.target)) {
    open.value = false
  }
}

function onKeyDown(e) {
  if (e.key === 'Escape') open.value = false
}

onMounted(() => {
  document.addEventListener('click', onDocClick)
  document.addEventListener('keydown', onKeyDown)
})

onBeforeUnmount(() => {
  document.removeEventListener('click', onDocClick)
  document.removeEventListener('keydown', onKeyDown)
})
</script>

<template>
  <div ref="root" class="rp-date" :class="{ open }">
    <button type="button" class="rp-date-trigger" :aria-expanded="open" @click="open = !open">
      <Calendar :size="14" class="rp-date-icon" />
      <span>{{ displayValue }}</span>
    </button>
    <div v-if="open" class="rp-date-popover" :class="{ 'align-right': alignRight }">
      <div class="rp-date-head">
        <button type="button" class="rp-date-nav" aria-label="Previous month" @click="prevMonth"><ChevronLeft :size="14" /></button>
        <strong>{{ monthNames[viewMonth] }} {{ viewYear }}</strong>
        <button type="button" class="rp-date-nav" aria-label="Next month" @click="nextMonth"><ChevronRight :size="14" /></button>
      </div>
      <div class="rp-date-weekdays">
        <span>Mo</span><span>Tu</span><span>We</span><span>Th</span><span>Fr</span><span>Sa</span><span>Su</span>
      </div>
      <div class="rp-date-grid">
        <template v-for="cell in calendarDays" :key="cell.key">
          <span v-if="cell.empty" class="rp-date-empty"></span>
          <button
            v-else
            type="button"
            class="rp-date-cell"
            :class="{ today: cell.isToday, selected: cell.isSelected }"
            :aria-label="cell.iso" :aria-pressed="cell.isSelected" @click="pickDate(cell.iso)"
          >
            {{ cell.day }}
          </button>
        </template>
      </div>
      <div class="rp-date-foot">
        <button v-if="allowClear && modelValue" type="button" class="rp-date-today" @click="clearDate">Clear</button>
        <button type="button" class="rp-date-today" @click="pickToday">Today</button>
      </div>
    </div>
  </div>
</template>
