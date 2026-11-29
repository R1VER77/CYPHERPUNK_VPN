<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { operator } from '../controller/real'
import type {
  CypherpunkCustomSettings,
  CypherpunkKnobSpec,
  LayerEnforcement,
  SecurityLevelState,
  SecurityModeId,
} from '../controller/types'

// No policy table lives here. The options, their protection levels, their warning text,
// the jitter bounds and how each layer is enforced all arrive from the helper, which
// reads them from tools/vault_vm.py. This component used to keep its own copy, which
// drifted: it still offered a `multi_dot_pq_strict_nts` DNS option after that claim was
// removed from the backend for being unimplemented, so saving Cypherpunk mode from the
// app would have been refused outright.
type KnobKey = Exclude<keyof CypherpunkCustomSettings, 'wire_clock_jitter_us'>

const JITTER_FALLBACK: [number, number] = [50, 150]

const state = ref<SecurityLevelState | null>(null)
const selectedMode = ref<SecurityModeId>('basic')
const custom = ref<CypherpunkCustomSettings | null>(null)
const showCustom = ref(false)
const ackWarning = ref(false)
const loading = ref(false)
const saving = ref(false)
const notice = ref('')
const err = ref('')

const activeTier = computed(() => state.value?.tiers.find(t => t.id === selectedMode.value) ?? null)
const cypherpunkTier = computed(() => state.value?.tiers.find(t => t.id === 'cypherpunk') ?? null)
const schema = computed<Record<string, CypherpunkKnobSpec>>(() => cypherpunkTier.value?.custom_schema ?? {})
const jitterBounds = computed<[number, number]>(() => cypherpunkTier.value?.jitter_bounds_us ?? JITTER_FALLBACK)
const jitterDefault = computed(() => cypherpunkTier.value?.custom_defaults?.wire_clock_jitter_us ?? 75)
const jitterWarnBelow = computed(() => cypherpunkTier.value?.jitter_warn_below_us ?? 0)

function enforcementNote(how: LayerEnforcement | undefined): string {
  if (!how) return ''
  return state.value?.enforcement_notes?.[how] ?? how
}

/** One row per shipped knob, with the option at each protection level picked out by level. */
const knobs = computed(() =>
  Object.entries(schema.value).map(([key, spec]) => {
    const entries = Object.entries(spec.options)
    const utmost = entries.find(([, o]) => o.level === 'cypherpunk')
    const floor = entries.find(([, o]) => o.level === 'advanced')
    return {
      key: key as KnobKey,
      label: spec.label,
      enforcement: spec.enforcement,
      options: entries.map(([value, o]) => ({ value, label: o.label, level: o.level })),
      utmostValue: utmost?.[0] ?? spec.default,
      floorWarning: floor?.[1]?.warning ?? null,
    }
  }),
)

const defaults = computed<CypherpunkCustomSettings | null>(() => cypherpunkTier.value?.custom_defaults ?? null)

const utmostActiveCount = computed(() => {
  if (!custom.value) return 0
  return knobs.value.reduce((acc, k) => acc + (custom.value![k.key] === k.utmostValue ? 1 : 0), 0)
})

const jitterOutOfBounds = computed(() => {
  const v = custom.value?.wire_clock_jitter_us
  const [lo, hi] = jitterBounds.value
  return !Number.isInteger(v) || (v as number) < lo || (v as number) > hi
})

const floorBlocked = computed(() =>
  selectedMode.value === 'cypherpunk'
  && (!custom.value || utmostActiveCount.value < 1 || jitterOutOfBounds.value),
)

// A preview of the warnings the helper will raise, built from the same strings it ships.
// The helper remains the decider: if it disagrees it refuses with
// `warnings_not_acknowledged`, which is surfaced below rather than swallowed.
const liveWarnings = computed<string[]>(() => {
  if (selectedMode.value !== 'cypherpunk' || !custom.value) return []
  const list: string[] = []
  for (const knob of knobs.value) {
    if (custom.value[knob.key] !== knob.utmostValue && knob.floorWarning) list.push(knob.floorWarning)
  }
  const jitter = custom.value.wire_clock_jitter_us
  if (
    custom.value.cover_defense === 'wire_clock_strict'
    && !jitterOutOfBounds.value
    && jitter < jitterWarnBelow.value
  ) {
    list.push(
      `Wire-Clock SlotJitter tightened to +/-${jitter} us (default +/-${jitterDefault.value} us): `
      + 'reduces margin above Linux fq softirq timing noise.',
    )
  }
  return list
})

const canSave = computed(() => {
  if (!activeTier.value?.available || saving.value) return false
  if (floorBlocked.value) return false
  if (selectedMode.value === 'cypherpunk' && liveWarnings.value.length > 0 && !ackWarning.value) return false
  return true
})

/** The saved mode is only the current protection if the hardware it needs is still here. */
const savedUnavailable = computed(() => state.value?.saved != null && !state.value.saved.available)
const modeDiverges = computed(() => state.value?.effective_matches_saved === false)

async function refresh() {
  loading.value = true
  err.value = ''
  try {
    const res = await operator.securityLevelState()
    state.value = res
    selectedMode.value = res.saved?.mode ?? res.recommended
    custom.value = res.saved?.custom
      ? { ...res.saved.custom }
      : (res.tiers.find(t => t.id === 'cypherpunk')?.custom_defaults ?? null)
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
  if (defaults.value) custom.value = { ...defaults.value }
  ackWarning.value = false
  notice.value = ''
}

async function save() {
  if (!canSave.value) return
  saving.value = true
  err.value = ''
  notice.value = ''
  try {
    const payload = selectedMode.value === 'cypherpunk' && custom.value ? { ...custom.value } : null
    const relaxed = liveWarnings.value.length > 0
    const updated = await operator.selectSecurityLevel(selectedMode.value, payload, relaxed && ackWarning.value)
    state.value = updated
    notice.value = `Saved ${selectedMode.value.charAt(0).toUpperCase()}${selectedMode.value.slice(1)} mode.`
  } catch (e) {
    const code = e instanceof Error ? e.message : ''
    err.value = code === 'warnings_not_acknowledged'
      ? 'This configuration relaxes Cypherpunk maximum. Tick the acknowledgement to save it.'
      : code || 'Security mode update was refused.'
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
      <p v-if="state?.saved_error" class="alert bad" role="alert">
        <strong>The saved protection mode could not be read back.</strong>
        It is being ignored, so no mode is selected on this device until one is saved again.
        <span class="code">{{ state.saved_error }}</span>
      </p>

      <p v-if="savedUnavailable" class="alert warn" role="alert">
        <strong>{{ state?.saved?.mode }} mode was saved, but this device no longer meets it.</strong>
        <span v-if="state?.saved?.missing?.length"> {{ state.saved.missing.join(' · ') }}.</span>
        The connection will be refused until the hardware is reattached or another mode is chosen.
      </p>

      <p v-if="modeDiverges" class="alert warn" role="status">
        <strong>This app and the enrolled device disagree about the current mode.</strong>
        The app has <strong>{{ state?.saved?.mode }}</strong>; the daemons will enforce
        <strong>{{ state?.effective?.mode }}</strong>, which is what the enrolled profile says.
        Run <span class="code">sudo cypherpunk security-level --select {{ state?.saved?.mode }}</span> to apply it.
      </p>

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
          <span class="utmost-badge">{{ utmostActiveCount }} / {{ knobs.length }} utmost layers</span>
        </div>

        <div v-if="showCustom" class="custom-controls">
          <p class="hint">Variations stay strictly within utmost-protection bounds. Weakening below Advanced mode is blocked; any relaxation below Cypherpunk maximum shows a warning.</p>

          <label v-for="knob in knobs" :key="knob.key" class="knob">
            <span>
              {{ knob.label }}
              <em class="enforce" :class="knob.enforcement">{{ enforcementNote(knob.enforcement) }}</em>
            </span>
            <select v-if="custom" v-model="custom[knob.key]" @change="ackWarning = false">
              <option v-for="opt in knob.options" :key="opt.value" :value="opt.value">{{ opt.label }}</option>
            </select>
          </label>

          <label v-if="custom" class="knob">
            <span>
              Wire-Clock SlotJitter ({{ jitterBounds[0] }}–{{ jitterBounds[1] }} µs, default {{ jitterDefault }} µs)
              <em class="enforce recorded_only">effective only while the wire clock runs; the data plane also clamps it to a third of the clock's grid step</em>
            </span>
            <input
              v-model.number="custom.wire_clock_jitter_us"
              type="number"
              :min="jitterBounds[0]"
              :max="jitterBounds[1]"
              step="5"
              @input="ackWarning = false"
            />
          </label>

          <button type="button" class="btn secondary small" @click="resetCypherpunkMax">Restore Cypherpunk maximum</button>
        </div>

        <div v-if="floorBlocked" class="alert bad" role="alert">
          <strong>Blocked by Advanced-mode floor:</strong>
          <span v-if="utmostActiveCount < 1"> Cypherpunk mode cannot relax every hardening layer down to Advanced mode as a whole. Keep at least 1 utmost layer active or choose Advanced mode.</span>
          <span v-else> Wire-Clock SlotJitter must remain between {{ jitterBounds[0] }} and {{ jitterBounds[1] }} µs.</span>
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
.enforce { display: block; font-style: normal; font-size: 10px; margin-top: 2px; line-height: 1.4; }
.enforce.applied { color: var(--ok-text); }
.enforce.verified_against_profile { color: var(--ok-text); }
.enforce.recorded_only { color: var(--warn); }
.code { font-family: ui-monospace, monospace; font-size: 10px; word-break: break-all; }
</style>
