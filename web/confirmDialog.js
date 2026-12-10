import { reactive } from 'vue'

export const confirmState = reactive({
  open: false,
  mode: 'confirm',
  title: 'Confirm Action',
  message: '',
  confirmText: 'Confirm',
  cancelText: 'Cancel',
  danger: false,
  inputValue: '',
  placeholder: '',
  resolver: null
})

function closeWith(value) {
  const resolve = confirmState.resolver
  confirmState.open = false
  confirmState.resolver = null
  if (resolve) resolve(value)
}

export function askConfirm(options) {
  if (confirmState.resolver) closeWith(false)
  const opts = typeof options === 'string' ? { message: options } : (options || {})
  return new Promise(resolve => {
    confirmState.mode = 'confirm'
    confirmState.title = opts.title || 'Confirm Action'
    confirmState.message = opts.message || ''
    confirmState.confirmText = opts.confirmText || (opts.danger ? 'Remove' : 'Confirm')
    confirmState.cancelText = opts.cancelText || 'Cancel'
    confirmState.danger = Boolean(opts.danger)
    confirmState.inputValue = ''
    confirmState.placeholder = ''
    confirmState.resolver = resolve
    confirmState.open = true
  })
}

export function askPrompt(options) {
  if (confirmState.resolver) closeWith(null)
  const opts = typeof options === 'string' ? { message: options } : (options || {})
  return new Promise(resolve => {
    confirmState.mode = 'prompt'
    confirmState.title = opts.title || 'Enter Value'
    confirmState.message = opts.message || ''
    confirmState.confirmText = opts.confirmText || 'Save'
    confirmState.cancelText = opts.cancelText || 'Cancel'
    confirmState.danger = false
    confirmState.inputValue = opts.defaultValue ?? ''
    confirmState.placeholder = opts.placeholder || ''
    confirmState.resolver = resolve
    confirmState.open = true
  })
}

export function submitDialog() {
  if (confirmState.mode === 'prompt') {
    const val = String(confirmState.inputValue || '').trim()
    if (!val) return
    closeWith(val)
  } else {
    closeWith(true)
  }
}

export function cancelDialog() {
  closeWith(confirmState.mode === 'prompt' ? null : false)
}
