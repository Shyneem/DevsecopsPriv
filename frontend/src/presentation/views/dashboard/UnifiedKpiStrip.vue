<template>
  <div class="unified-kpi-strip" :class="{ 'kpi-loading': loading }">
    <button
      type="button"
      class="kpi-card kpi-interactive"
      :class="{ 'kpi-selected': activePreset === 'all' }"
      @click="emit('select-all')"
      title="Ver todo el catálogo sin restricción de severidad"
    >
      <div class="kpi-top">
        <span class="kpi-label">Total en Vista</span>
      </div>
      <div class="kpi-main">
        <span class="kpi-val">{{ formatNum(totalInScope) }}</span>
        <span class="kpi-unit">registros</span>
      </div>
      <span class="kpi-sub">
        {{ activePreset === 'all' ? 'Catálogo completo sin filtros' : 'Registros coincidentes con filtro' }}
      </span>
    </button>

    <button
      type="button"
      class="kpi-card kpi-danger kpi-interactive"
      :class="{ 'kpi-selected': activePreset === 'critical' }"
      @click="emit('select-critical')"
      title="Aplicar filtro rápido de vulnerabilidades críticas activas"
    >
      <div class="kpi-top">
        <span class="kpi-label kpi-label-danger">Críticas Activas</span>
      </div>
      <div class="kpi-main">
        <span class="kpi-val kpi-val-danger">{{ formatNum(criticalActiveCount) }}</span>
        <span class="kpi-pill-danger">Alta Prioridad</span>
      </div>
      <span class="kpi-sub">Requieren mitigación prioritaria</span>
    </button>

    <div class="kpi-card">
      <div class="kpi-top">
        <span class="kpi-label">Dwell Time Promedio</span>
      </div>
      <div class="kpi-main">
        <span class="kpi-val">{{ formattedDwell }}</span>
        <span class="kpi-unit kpi-unit-warn">días</span>
      </div>
      <span class="kpi-sub">Cálculo nativo en motor PostgreSQL</span>
    </div>

    <div class="kpi-card kpi-success">
      <div class="kpi-top">
        <span class="kpi-label">Alcance Temporal</span>
      </div>
      <div class="kpi-main">
        <span class="kpi-val">{{ formatNum(uniqueAgentsCount) }}</span>
        <span class="kpi-unit kpi-unit-ok">agentes</span>
      </div>
      <span class="kpi-sub">{{ formatNum(uniqueCvesCount) }} CVEs únicos en línea de tiempo</span>
    </div>
  </div>
</template>

<script setup>
import { computed } from 'vue'

const props = defineProps({
  totalInScope: { type: Number, default: 0 },
  criticalActiveCount: { type: Number, default: 0 },
  avgDwellTimeDays: { type: Number, default: 0 },
  uniqueAgentsCount: { type: Number, default: 0 },
  uniqueCvesCount: { type: Number, default: 0 },
  activePreset: { type: String, default: 'critical' },
  loading: { type: Boolean, default: false }
})

const emit = defineEmits(['select-critical', 'select-all'])

const formatNum = value => Number(value || 0).toLocaleString('es-ES')

const formattedDwell = computed(() => {
  const val = Number(props.avgDwellTimeDays || 0)
  return Number.isNaN(val) ? '0.0' : val.toFixed(1)
})
</script>

<style scoped>
.unified-kpi-strip {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 0.9rem;
  margin-bottom: 1.15rem;
  transition: opacity 0.2s ease;
}

.kpi-loading {
  opacity: 0.72;
}

.kpi-card {
  background: var(--bg-panel);
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  padding: 0.95rem 1.1rem;
  display: flex;
  flex-direction: column;
  gap: 0.3rem;
  text-align: left;
  box-shadow: var(--shadow-sm);
  transition: transform 0.18s ease, border-color 0.18s ease, box-shadow 0.18s ease;
}

.kpi-interactive {
  cursor: pointer;
  font-family: inherit;
}

.kpi-interactive:hover {
  transform: translateY(-2px);
  border-color: var(--primary);
  box-shadow: var(--shadow-md);
}

.kpi-selected {
  border-color: var(--primary);
  box-shadow: 0 0 0 2px var(--primary-glow);
}

.kpi-danger {
  border-left: 4px solid var(--danger);
}

.kpi-success {
  border-left: 4px solid var(--primary);
}

.kpi-top {
  display: flex;
  justify-content: space-between;
  align-items: center;
  width: 100%;
}

.kpi-label {
  font-size: 0.7rem;
  font-weight: 700;
  color: var(--text-muted);
  text-transform: uppercase;
  letter-spacing: 0.05em;
}

.kpi-label-danger {
  color: var(--danger);
}

.kpi-icon {
  font-size: 0.95rem;
}

.kpi-main {
  display: flex;
  align-items: baseline;
  gap: 0.45rem;
  flex-wrap: wrap;
}

.kpi-val {
  font-size: 1.55rem;
  font-weight: 800;
  color: var(--text-main);
  line-height: 1.15;
}

.kpi-val-danger {
  color: var(--danger);
}

.kpi-unit {
  font-size: 0.76rem;
  font-weight: 600;
  color: var(--text-muted);
}

.kpi-unit-warn {
  color: var(--warning);
}

.kpi-unit-ok {
  color: var(--primary-hover);
}

.kpi-pill-danger {
  font-size: 0.68rem;
  font-weight: 700;
  padding: 0.12rem 0.45rem;
  border-radius: 999px;
  background: var(--danger-bg);
  color: var(--danger);
  border: 1px solid rgba(220, 38, 38, 0.25);
}

.kpi-sub {
  font-size: 0.72rem;
  color: var(--text-muted);
}

@media (max-width: 1100px) {
  .unified-kpi-strip {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 640px) {
  .unified-kpi-strip {
    grid-template-columns: 1fr;
  }
}
</style>
