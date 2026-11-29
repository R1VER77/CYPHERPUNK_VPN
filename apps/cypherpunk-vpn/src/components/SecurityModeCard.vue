<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { operator } from '../controller/real'
import type { CypherpunkCustomSettings, SecurityLevelState, SecurityModeId } from '../controller/types'

const DEFAULT_CYPHERPUNK_CUSTOM: CypherpunkCustomSettings = {
  signer_isolation: 'hardware_vm',
  cover_defense: 'wire_clock_strict',
  hop_topology: 'multi_hop_bridge',
  dns_time: 'multi_dot_pq_strict_nts',
  app_containment: 'ephemeral_browser_wipe',
  wire_clock_jitter_us: 75,
}

const KNOBS: Array<{
  key: Exclude<keyof CypherpunkCustomSettings, 'wire_clock_jitter_us'>
  label: string
  cypherpunkValue: string
  cypherpunkLabel: string
  advancedValue: string
  advancedLabel: string
  warning: string
}> = [
  {
    key: 'signer_isolation',
    label: 'Key & signer isolation',
    cypherpunkValue: 'hardware_vm',
    cypherpunkLabel: 'Hardware token inside isolated signing VM (qrexec / KVM)',
    advancedValue: 'hardware_local',
    advancedLabel: 'Hardware token on local host signer (Advanced floor)',
    warning: 'Removes the VM boundary between the VPN host and hardware token (matches Advanced mode).',
  },
  {
    key: 'cover_defense',
    label: 'Traffic-analysis defense',
    cypherpunkValue: 'wire_clock_strict',
    cypherpunkLabel: 'Kernel SO_TXTIME Wire-Clock + CSPRNG SlotJitter',
    advancedValue: 'daita_constant_rate',
    advancedLabel: 'DAITA constant-rate padding (Advanced floor)',
    warning: 'Switches from kernel SO_TXTIME Wire-Clock to DAITA cover padding (matches Advanced mode).',
  },
  {
    key: 'hop_topology',
    label: 'Multi-hop path',
    cypherpunkValue: 'multi_hop_bridge',
    cypherpunkLabel: '3-hop client -> bridge -> relay -> exit',
    advancedValue: 'two_hop_pinned',
    advancedLabel: '2-hop pinned relay -> exit (Advanced floor)',
    warning: 'Drops bridge hop from 3 hops to 2 hops (matches Advanced mode).',
  },
  {
    key: 'dns_time',
    label: 'DNS & authenticated time',
    cypherpunkValue: 'multi_dot_pq_strict_nts',
    cypherpunkLabel: 'Multi-upstream PQ DoT + pinned strict RFC 8915 NTS',
    advancedValue: 'multi_dot_pq',
    advancedLabel: 'Multi-upstream PQ DoT without strict NTS pin (Advanced floor)',
    warning: 'Relaxes pinned strict-NTS enforcement while retaining multi-upstream PQ DoT (matches Advanced mode).',
  },
  {
    key: 'app_containment',
    label: 'App & browser containment',
    cypherpunkValue: 'ephemeral_browser_wipe',
    cypherpunkLabel: 'Isolated namespace + overwrite-on-exit browser profile',
    advancedValue: 'isolated_netns',
    advancedLabel: 'Isolated namespace only (Advanced floor)',
    warning: 'Disables overwrite-on-exit ephemeral browser profiles while keeping namespace isolation (matches Advanced mode).',
  },
]

const state = ref<SecurityLevelState | null>(null)
const selectedMode = ref<SecurityModeId>('basic')
const custom = ref<CypherpunkCustomSettings>({ ...DEFAULT_CYPHERPUNK_CUSTOM })
const showCustom = ref(false)
const ackWarning = ref(false)
const loading = ref(false)
const saving = ref(false)
const notice = ref('')
const err = ref('')

const activeTier = computed(() => state.value?.tiers.find(t => t.id === selectedMode.value) ?? null)

const utmostActiveCount = computed(() =>
  KNOBS.reduce((acc, k) => acc + (custom.value[k.key] === k.cypherpunkValue ? 1 : 0), 0),
)

const jitterOutOfBounds = computed(() =>
  !Number.isInteger(custom.value.wire_clock_jitter_us)
  || custom.value.wire_clock_jitter_us < 50
  || custom.value.wire_clock_jitter_us > 150,
)

const floorBlocked = computed(() =>
  selectedMode.value === 'cypherpunk' && (utmostActiveCount.value < 1 || jitterOutOfBounds.value),
)

const liveWarnings = computed<string[]>(() => {
  if (selectedMode.value !== 'cypherpunk') return []
  const list: string[] = []
  for (const knob of KNOBS) {
    if (custom.value[knob.key] !== knob.cypherpunkValue) list.push(`${knob.label}: ${knob.warning}`)
  }
  if (custom.value.cover_defense === 'wire_clock_strict' && custom.value.wire_clock_jitter_us < 65 && !jitterOutOfBounds.value) {
    list.push(`Wire-Clock SlotJitter tightened to +/-${custom.value.wire_clock_jitter_us} us (default +/-75 us): reduces margin above Linux fq softirq timing noise.`)
  }
  return list
})

const canSave = computed(() => {
  if (!activeTier.value?.available || saving.value) return false
  if (floorBlocked.value) return false
  if (selectedMode.value === 'cypherpunk' && liveWarnings.value.length > 0 && !ackWarning.value) return false
  return true
})

async function refresh() {
  loading.value = true
  err.value = ''
  try {
    const res = await operator.securityLevelState()
    state.value = res
    const initialMode = res.saved?.mode ?? res.recommended
    selectedMode.value = initialMode
    custom.value = res.saved?.custom ? { ...res.saved.custom } : { ...DEFAULT_CYPHERPUNK_CUSTOM }
    ackWarning.value = false
  } catch {
    err.value = 'Could not read local hardware and security mode status.'
  } finally {
    loading.value = false
  }
}

function chooseMode(mode: SecurityModeId) {
  selectedMode.value = mode
  notice.value = ''
  err.value = ''
  ackWarning.value = false
}

function resetCypherpunkMax() {
  custom.value = { ...DEFAULT_CYPHERPUNK_CUSTOM }
  ackWarning.value = false
  notice.value = ''
}

async function save() {
  if (!canSave.value) return
  saving.value = true
  err.value = ''
  notice.value = ''
  try {
    const payload = selectedMode.value === 'cypherpunk' ? { ...custom.value } : null
    const updated = await operator.selectSecurityLevel(selectedMode.value, payload)
    state.value = updated
    notice.value = `Saved ${selectedMode.value.charAt(0).toUpperCase()}${selectedMode.value.slice(1)} mode.`
  } catch (e) {
    err.value = e instanceof Error ? e.message : 'Security mode update was refused.'
  } finally {
    saving.value = false
  }
}

onMounted(() => { void refresh() })
</script>

<template>
  <details class="security-modes">
    <summary>
      <div>
        <span class="eyebrow">Protection mode</span>
        <strong class="current-label">{{ state?.saved?.mode ? `${state.saved.mode.charAt(0).toUpperCase()}${state.saved.mode.slice(1)} mode` : state?.recommended ? `Recommended: ${state.recommended}` : 'Detecting hardware…' }}</strong>
      </div>
      <span>{{ state ? `${state.detected.hardware_keys_count} hardware key(s)` : '…' }}</span>
    </summary>

    <div class="body">
      <div v-if="state" class="detected">
        <span>Hardware key: <strong>{{ state.detected.hardware_keys_count > 0 ? state.detected.hardware_keys.join(', ') : 'None detected' }}</strong></span>
        <span>VM isolation: <strong>{{ state.detected.qubes_available ? 'Qubes qrexec' : state.detected.kvm_available || state.detected.signing_vm_configured ? 'KVM / Signing VM' : 'Local isolated' }}</strong></span>
      </div>

      <div v-if="state" class="tiers" role="radiogroup" aria-label="Security protection modes">
        <button
          v-for="tier in state.tiers"
          :key="tier.id"
          type="button"
          class="tier"
          :class="{ selected: selectedMode === tier.id, unavailable: !tier.available }"
          :disabled="!tier.available"
          :aria-checked="selectedMode === tier.id"
          role="radio"
          @click="chooseMode(tier.id)"
        >
          <div class="tier-head">
            <strong>{{ tier.id === 'basic' ? 'Basic mode' : tier.id === 'advanced' ? 'Advanced mode' : 'Cypherpunk mode' }}</strong>
            <span v-if="tier.id === state.recommended" class="pill ok">Recommended</span>
            <span v-else-if="!tier.available" class="pill muted">Needs hardware/VM</span>
          </div>
          <p>{{ tier.summary }}</p>
          <p v-if="!tier.available && tier.missing.length" class="missing">{{ tier.missing.join(' · ') }}</p>
        </button>
      </div>

      <div v-if="selectedMode === 'cypherpunk' && activeTier?.available" class="custom-box">
        <div class="custom-head">
          <button type="button" class="btn quiet small" @click="showCustom = !showCustom">
            {{ showCustom ? 'Hide Cypherpunk custom settings' : 'Customize Cypherpunk settings' }}
          </button>
          <span class="utmost-badge">{{ utmostActiveCount }} / {{ KNOBS.length }} utmost layers</span>
        </div>

        <div v-if="showCustom" class="custom-controls">
          <p class="hint">Variations stay strictly within utmost-protection bounds. Weakening below Advanced mode is blocked; any relaxation below Cypherpunk maximum shows a warning.</p>

          <label v-for="knob in KNOBS" :key="knob.key" class="knob">
            <span>{{ knob.label }}</span>
            <select v-model="custom[knob.key]" @change="ackWarning = false">
              <option :value="knob.cypherpunkValue">{{ knob.cypherpunkLabel }}</option>
              <option :value="knob.advancedValue">{{ knob.advancedLabel }}</option>
            </select>
          </label>

          <label class="knob">
            <span>Wire-Clock SlotJitter (50–150 µs, default 75 µs)</span>
            <input
              v-model.number="custom.wire_clock_jitter_us"
              type="number"
              min="50"
              max="150"
              step="5"
              @input="ackWarning = false"
            />
          </label>

          <button type="button" class="btn secondary small" @click="resetCypherpunkMax">Restore Cypherpunk maximum</button>
        </div>

        <div v-if="floorBlocked" class="alert bad" role="alert">
          <strong>Blocked by Advanced-mode floor:</strong>
          <span v-if="utmostActiveCount < 1"> Cypherpunk mode cannot relax every hardening layer down to Advanced mode as a whole. Keep at least 1 utmost layer active or choose Advanced mode.</span>
          <span v-else> Wire-Clock SlotJitter must remain between 50 and 150 µs.</span>
        </div>

        <div v-else-if="liveWarnings.length" class="alert warn" role="alert">
          <strong>Warning: custom settings relax Cypherpunk maximum</strong>
          <p>Aggregate protection stays above Advanced mode, with these trade-offs:</p>
          <ul>
            <li v-for="w in liveWarnings" :key="w">{{ w }}</li>
          </ul>
          <label class="ack">
            <input v-model="ackWarning" type="checkbox" />
            <span>I understand these relaxations stay above Advanced mode but below Cypherpunk maximum.</span>
          </label>
        </div>
      </div>

      <div class="actions">
        <button type="button" class="btn" :disabled="!canSave" @click="save">
          {{ saving ? 'Saving…' : 'Apply mode' }}
        </button>
        <button type="button" class="btn quiet" :disabled="loading" @click="refresh">Re-detect hardware</button>
      </div>

      <p v-if="notice" class="ok-msg" role="status">{{ notice }}</p>
      <p v-if="err" class="err-msg" role="alert">{{ err }}</p>
    </div>
  </details>
</template>

<style scoped>
.security-modes { border-bottom: 1px solid var(--line); padding: 18px 24px; }
summary { display: flex; align-items: center; justify-content: space-between; gap: 12px; cursor: pointer; list-style: none; }
summary::-webkit-details-marker { display: none; }
.current-label { display: block; font-size: 13px; margin-top: 3px; }
summary > span { font-size: 11px; color: var(--muted); }
.body { margin-top: 14px; display: grid; gap: 12px; }
.detected { display: grid; gap: 4px; font-size: 11px; color: var(--muted); padding: 8px 10px; border-radius: 7px; background: var(--bg); border: 1px solid var(--line); }
.detected strong { color: var(--text); }
.tiers { display: grid; gap: 8px; }
.tier { text-align: left; padding: 11px 12px; border-radius: 8px; border: 1px solid var(--line); background: var(--bg); color: var(--text); display: grid; gap: 5px; }
.tier.selected { border-color: var(--primary); box-shadow: 0 0 0 1px var(--primary); }
.tier.unavailable { opacity: .6; cursor: not-allowed; }
.tier-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.tier p { margin: 0; font-size: 11px; color: var(--muted); line-height: 1.5; }
.missing { color: var(--bad) !important; }
.pill { font-size: 10px; font-weight: 600; padding: 2px 7px; border-radius: 99px; }
.pill.ok { background: var(--ok-soft); color: var(--ok-text); }
.pill.muted { background: var(--primary-soft); color: var(--muted); }
.custom-box { display: grid; gap: 10px; padding: 10px; border-radius: 8px; border: 1px solid var(--line); background: var(--bg); }
.custom-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.utmost-badge { font-size: 11px; font-weight: 600; color: var(--ok-text); }
.custom-controls { display: grid; gap: 10px; }
.knob { display: grid; gap: 5px; font-size: 11px; color: var(--muted); }
.knob select, .knob input { width: 100%; font: inherit; color: var(--text); background: var(--panel); border: 1px solid var(--line); border-radius: 6px; padding: 7px 8px; }
.small { min-height: 28px; padding: 4px 10px; font-size: 11px; }
.alert { padding: 10px 12px; border-radius: 7px; font-size: 11px; line-height: 1.5; display: grid; gap: 6px; }
.alert.warn { background: var(--warn-soft); color: var(--warn); border: 1px solid var(--warn); }
.alert.bad { background: var(--bad-soft); color: var(--bad); border: 1px solid var(--bad); }
.alert ul { margin: 0; padding-left: 16px; }
.ack { display: flex; align-items: flex-start; gap: 8px; margin-top: 4px; cursor: pointer; }
.actions { display: flex; gap: 8px; align-items: center; }
.ok-msg { margin: 0; font-size: 11px; color: var(--ok-text); }
.err-msg { margin: 0; font-size: 11px; color: var(--bad); }
.hint { margin: 0; font-size: 11px; color: var(--muted); line-height: 1.5; }
</style>
