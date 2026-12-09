<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { Check, ChevronDown } from 'lucide-vue-next'

const props = defineProps({
  label: { type: String, default: '' },
  modelValue: { type: [String, Number], default: '' },
  options: { type: Array, default: () => [] },
  placeholder: { type: String, default: 'Select option' },
  compact: { type: Boolean, default: false },
  minWidth: { type: String, default: '160px' }
})

const emit = defineEmits(['update:modelValue', 'change'])
const open = ref(false)
const root = ref(null)

const normalizedOptions = computed(() =>
  props.options.map(opt =>
    typeof opt === 'object' && opt !== null
      ? { label: String(opt.label ?? opt.value), value: opt.value }
      : { label: String(opt), value: opt }
  )
)

const selectedLabel = computed(() => {
  const match = normalizedOptions.value.find(o => o.value === props.modelValue)
  return match ? match.label : props.placeholder
})

function selectOption(opt) {
  emit('update:modelValue', opt.value)
  emit('change', opt.value)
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
  <div ref="root" class="rp-select" :class="{ open, compact }" :style="{ minWidth }">
    <button
      type="button"
      class="rp-select-trigger"
      :aria-label="label ? label + ': ' + selectedLabel : undefined"
      :aria-expanded="open"
      @click="open = !open"
    >
      <span class="rp-select-text">{{ selectedLabel }}</span>
      <ChevronDown :size="14" class="rp-select-arrow" />
    </button>
    <div v-if="open" class="rp-select-menu" role="listbox">
      <button
        v-for="opt in normalizedOptions"
        :key="String(opt.value)"
        type="button"
        class="rp-select-option"
        :class="{ active: opt.value === modelValue }"
        role="option"
        :aria-selected="opt.value === modelValue"
        @click="selectOption(opt)"
      >
        <span>{{ opt.label }}</span>
        <Check v-if="opt.value === modelValue" :size="13" />
      </button>
    </div>
  </div>
</template>
