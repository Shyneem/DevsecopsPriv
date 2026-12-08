<template>
  <section class="unified-timeline-section card">
    <div class="uts-header">
      <div class="uts-title-block">
        <div class="uts-title-row">
          <h2 class="uts-title">📈 Línea de Tiempo &amp; Trazabilidad Forense</h2>
          <span v-if="hasBuilt && paintedCount > 0" class="uts-slots-badge">
            {{ paintedCount }} {{ paintedCount === 1 ? 'evento temporal' : 'eventos temporales' }}
          </span>
        </div>
        <p class="uts-subtitle">
          Usa <strong>Por Agente</strong> o <strong>Por CVE</strong> para rastrear la evolución temporal o filtrar la tabla inferior en 1 clic.
        </p>
      </div>

      <div class="uts-controls">
        <div class="period-chip-group" role="group" aria-label="Rango temporal de línea de tiempo">
          <button
            v-for="p in periods"
            :key="p.v"
            type="button"
            class="period-chip"
            :class="{ active: period === p.v }"
            @click="emit('set-period', p.v)"
          >
            {{ p.l }}
          </button>
        </div>

        <input
          v-if="period === 'day'"
          type="date"
          :value="customDate"
          @input="emit('update:customDate', $event.target.value)"
          class="uts-date-input"
          aria-label="Seleccionar día específico"
        />
      </div>
    </div>

    <div v-if="statusError" class="uts-banner uts-error">{{ statusError }}</div>

    <div v-if="statusWarning && !warningDismissed" class="uts-banner uts-warning" role="alert">
      <div class="warning-icon-wrapper">
        <svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z" />
          <line x1="12" y1="9" x2="12" y2="13" />
          <line x1="12" y1="17" x2="12.01" y2="17" />
        </svg>
      </div>
      <div class="warning-body">
        <strong v-if="isTruncated" class="warning-headline">Límite de eventos alcanzado (2.000 registros):</strong>
        <span>{{ statusWarning }}</span>
      </div>
      <button
        type="button"
        class="warning-dismiss-btn"
        @click="emit('dismiss-warning')"
        title="Descartar advertencia"
        aria-label="Descartar advertencia"
      >
        ✕
      </button>
    </div>

    <div v-if="loading" class="uts-state">
      <svg class="spin" xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="var(--primary)" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
        <line x1="12" y1="2" x2="12" y2="6" />
        <line x1="12" y1="18" x2="12" y2="22" />
        <line x1="4.93" y1="4.93" x2="7.76" y2="7.76" />
        <line x1="16.24" y1="16.24" x2="19.07" y2="19.07" />
        <line x1="2" y1="12" x2="6" y2="12" />
        <line x1="18" y1="12" x2="22" y2="12" />
        <line x1="4.93" y1="19.07" x2="7.76" y2="16.24" />
        <line x1="16.24" y1="7.76" x2="19.07" y2="4.93" />
      </svg>
      <span>Construyendo línea temporal y agrupaciones...</span>
    </div>

    <TimelineCanvas
      v-else-if="hasBuilt && visibleSlots.length > 0"
      :all-slots="allSlots"
      :visible-slots="visibleSlots"
      :painted-count="paintedCount"
      :year-label="yearLabel"
      :active-zoom="activeZoom"
      :can-move-left="canMoveLeft"
      :can-move-right="canMoveRight"
      :can-zoom-in="canZoomIn"
      :can-zoom-out="canZoomOut"
      :agent-summary-list="agentSummaryList"
      :cve-summary-list="cveSummaryList"
      :view-mode="viewMode"
      :interactive-filter="true"
      :focused-agent="focusedAgent"
      :focused-cve="focusedCve"
      @update:view-mode="emit('update:viewMode', $event)"
      @move-left="emit('move-left')"
      @move-right="emit('move-right')"
      @zoom-in="emit('zoom-in')"
      @zoom-out="emit('zoom-out')"
      @open-slot="(slot, filter) => emit('open-slot', slot, filter)"
      @filter-agent="emit('filter-agent', $event)"
      @filter-cve="emit('filter-cve', $event)"
    />

    <div v-else class="uts-state uts-empty">
      <p class="uts-empty-title">Sin actividad registrada en la ventana seleccionada ({{ period.toUpperCase() }})</p>
      <p class="uts-empty-sub">Prueba ampliando el rango temporal a <strong>30D</strong> o <strong>Todo</strong>, o cambia los filtros activos.</p>
    </div>

    <TimelineDetailModal
      :show="modalOpen"
      :event-data="selectedEvent"
      :allow-table-filter="true"
      @close="emit('close-modal')"
      @filter-agent="handleModalFilterAgent"
      @filter-cve="handleModalFilterCve"
    />
  </section>
</template>

<script setup>
import TimelineCanvas from '../timeline/components/TimelineCanvas.vue'
import TimelineDetailModal from '../timeline/components/TimelineDetailModal.vue'

defineProps({
  loading: { type: Boolean, default: false },
  hasBuilt: { type: Boolean, default: false },
  allSlots: { type: Array, default: () => [] },
  visibleSlots: { type: Array, default: () => [] },
  paintedCount: { type: Number, default: 0 },
  yearLabel: { type: String, default: '' },
  activeZoom: { type: Object, required: true },
  canMoveLeft: { type: Boolean, default: false },
  canMoveRight: { type: Boolean, default: false },
  canZoomIn: { type: Boolean, default: false },
  canZoomOut: { type: Boolean, default: false },
  agentSummaryList: { type: Array, default: () => [] },
  cveSummaryList: { type: Array, default: () => [] },
  viewMode: { type: String, default: 'agent' },
  period: { type: String, default: '7d' },
  periods: { type: Array, default: () => [] },
  customDate: { type: String, default: '' },
  statusError: { type: String, default: '' },
  statusWarning: { type: String, default: '' },
  isTruncated: { type: Boolean, default: false },
  warningDismissed: { type: Boolean, default: false },
  focusedAgent: { type: String, default: '' },
  focusedCve: { type: String, default: '' },
  modalOpen: { type: Boolean, default: false },
  selectedEvent: { type: Object, default: null }
})

const emit = defineEmits([
  'set-period',
  'update:customDate',
  'update:viewMode',
  'move-left',
  'move-right',
  'zoom-in',
  'zoom-out',
  'open-slot',
  'close-modal',
  'dismiss-warning',
  'filter-agent',
  'filter-cve'
])

const handleModalFilterAgent = agentName => {
  emit('filter-agent', agentName)
  emit('close-modal')
}

const handleModalFilterCve = cveId => {
  emit('filter-cve', cveId)
  emit('close-modal')
}
</script>

<style scoped>
.unified-timeline-section {
  padding: 1rem 1.2rem;
  margin-bottom: 1.25rem;
  background: var(--bg-panel);
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  box-shadow: var(--shadow-sm);
}

.uts-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 1rem;
  margin-bottom: 0.85rem;
  flex-wrap: wrap;
}

.uts-title-block {
  display: flex;
  flex-direction: column;
  gap: 0.2rem;
}

.uts-title-row {
  display: flex;
  align-items: center;
  gap: 0.6rem;
  flex-wrap: wrap;
}

.uts-title {
  font-size: 1rem;
  font-weight: 700;
  color: var(--text-main);
  margin: 0;
}

.uts-slots-badge {
  font-size: 0.72rem;
  font-weight: 700;
  padding: 0.15rem 0.55rem;
  border-radius: 999px;
  background: rgba(110, 164, 42, 0.12);
  color: var(--primary-hover);
  border: 1px solid rgba(110, 164, 42, 0.3);
}

.uts-subtitle {
  font-size: 0.78rem;
  color: var(--text-muted);
  margin: 0;
}

.uts-controls {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  flex-wrap: wrap;
}

.period-chip-group {
  display: flex;
  background: var(--bg-dark);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 3px;
  gap: 3px;
}

.period-chip {
  border: none;
  background: transparent;
  color: var(--text-muted);
  font-size: 0.74rem;
  font-weight: 700;
  padding: 0.32rem 0.65rem;
  border-radius: 4px;
  cursor: pointer;
  transition: all 0.16s ease;
}

.period-chip:hover {
  color: var(--text-main);
}

.period-chip.active {
  background: var(--primary);
  color: #ffffff;
  box-shadow: 0 1px 4px var(--primary-glow);
}

.uts-date-input {
  padding: 0.32rem 0.6rem;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: var(--bg-dark);
  color: var(--text-main);
  font-size: 0.76rem;
}

.uts-banner {
  border-radius: var(--radius-sm);
  padding: 0.65rem 0.9rem;
  margin-bottom: 0.85rem;
  font-size: 0.8rem;
  display: flex;
  align-items: flex-start;
  gap: 0.65rem;
}

.uts-error {
  color: var(--danger);
  background: var(--danger-bg);
  border: 1px solid rgba(220, 38, 38, 0.3);
  font-weight: 600;
}

.uts-warning {
  background: rgba(217, 119, 6, 0.12);
  border: 1px solid rgba(217, 119, 6, 0.4);
  color: #92400e;
}

.warning-icon-wrapper {
  color: var(--warning);
  display: flex;
  align-items: center;
  flex-shrink: 0;
  margin-top: 2px;
}

.warning-body {
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 0.15rem;
  line-height: 1.4;
}

.warning-headline {
  font-weight: 700;
  color: #78350f;
}

.warning-dismiss-btn {
  border: none;
  background: transparent;
  color: var(--warning);
  font-weight: 700;
  cursor: pointer;
  padding: 0 0.35rem;
  font-size: 1rem;
}

.uts-state {
  min-height: 160px;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 0.55rem;
  color: var(--text-muted);
  font-size: 0.85rem;
  border: 1px dashed var(--border);
  border-radius: var(--radius-md);
  background: var(--bg-hover);
  padding: 1.5rem;
  text-align: center;
}

.uts-empty-title {
  font-weight: 700;
  color: var(--text-main);
  margin: 0;
}

.uts-empty-sub {
  font-size: 0.78rem;
  margin: 0;
}

@media (max-width: 768px) {
  .uts-header {
    flex-direction: column;
    align-items: flex-start;
  }
}
</style>
