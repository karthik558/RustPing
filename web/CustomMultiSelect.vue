<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { Check, ChevronDown } from 'lucide-vue-next'

const props = defineProps({
  modelValue: { type: Array, default: () => [] },
  options: { type: Array, default: () => [] },
  placeholder: { type: String, default: 'All Sensor Categories' },
  compact: { type: Boolean, default: false },
  minWidth: { type: String, default: '220px' }
})

const emit = defineEmits(['update:modelValue', 'change'])
const open = ref(false)
const root = ref(null)

const normalizedOptions = computed(() =>
  props.options.map(opt =>
    typeof opt === 'object' && opt !== null
      ? { label: String(opt.label ?? opt.value), value: opt.value, count: opt.count }
      : { label: String(opt), value: opt, count: null }
  )
)

const buttonLabel = computed(() => {
  if (!props.modelValue || props.modelValue.length === 0) return props.placeholder
  if (props.modelValue.length === 1) {
    const match = normalizedOptions.value.find(o => o.value === props.modelValue[0])
    return match ? match.label : String(props.modelValue[0])
  }
  return `${props.modelValue.length} categories selected`
})

function toggleOption(val) {
  const next = new Set(props.modelValue || [])
  if (next.has(val)) next.delete(val)
  else next.add(val)
  const arr = [...next]
  emit('update:modelValue', arr)
  emit('change', arr)
}

function selectAll() {
  const arr = normalizedOptions.value.map(o => o.value)
  emit('update:modelValue', arr)
  emit('change', arr)
}

function clearAll() {
  emit('update:modelValue', [])
  emit('change', [])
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
  <div ref="root" class="rp-select rp-multiselect" :class="{ open, compact }" :style="{ minWidth }">
    <button
      type="button"
      class="rp-select-trigger"
      :aria-expanded="open"
      @click="open = !open"
    >
      <span class="rp-select-text">{{ buttonLabel }}</span>
      <ChevronDown :size="14" class="rp-select-arrow" />
    </button>
    <div v-if="open" class="rp-select-menu rp-multiselect-menu" role="listbox" aria-multiselectable="true">
      <div class="rp-multi-actions">
        <button type="button" @click="selectAll">Select All</button>
        <button type="button" @click="clearAll">Show All (Reset)</button>
      </div>
      <div class="rp-multi-scroll">
        <button
          v-for="opt in normalizedOptions"
          :key="String(opt.value)"
          type="button"
          class="rp-select-option"
          :class="{ active: (modelValue || []).includes(opt.value) }"
          role="option"
          :aria-selected="(modelValue || []).includes(opt.value)"
          @click="toggleOption(opt.value)"
        >
          <span class="rp-multi-opt-label">
            <span class="rp-multi-box" :class="{ checked: (modelValue || []).includes(opt.value) }">
              <Check v-if="(modelValue || []).includes(opt.value)" :size="11" />
            </span>
            <span>{{ opt.label }}</span>
          </span>
          <small v-if="opt.count != null" class="mono">{{ opt.count }}</small>
        </button>
      </div>
    </div>
  </div>
</template>
