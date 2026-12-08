<template>
  <div v-if="show && eventData" class="modal-overlay" @click.self="emit('close')">
    <div class="modal-box fade-in">
      <div class="modal-top">
        <div>
          <h2>Detalle de {{ eventData.cardLabel }}</h2>
          <p class="text-muted">{{ eventData.details.length }} registros</p>
        </div>
        <div class="modal-top-right">
          <label class="visually-hidden" for="timeline-detail-search">Buscar vulnerabilidades en el detalle</label>
          <input id="timeline-detail-search" type="text" v-model="search" placeholder="Buscar por agente, CVE o severidad..." class="modal-search">
          <button class="modal-close" @click="emit('close')" aria-label="Cerrar modal">&times;</button>
        </div>
      </div>
      <div class="modal-content custom-scroll">
        <table class="modal-table" aria-label="Tabla de vulnerabilidades detectadas en el período seleccionado, mostrando detalles como conexión, equipo, CVE, severidad y estado">
          <thead>
            <tr>
              <th @click="sortBy('connection_name')">Conexion</th>
              <th @click="sortBy('agent_name')">Equipo</th>
              <th @click="sortBy('cve_id')">CVE</th>
              <th @click="sortBy('severity')">Severidad</th>
              <th @click="sortBy('timeline_event_at')">Evento en slot</th>
              <th @click="sortBy('detected_at')">Detectado (Wazuh)</th>
              <th @click="sortBy('first_seen')">Primera vez (App)</th>
              <th @click="sortBy('last_seen')">Ultimo sync</th>
              <th @click="sortBy('dwell_time_days')">Días Activa</th>
              <th @click="sortBy('total_age_days')">Edad Total</th>
              <th @click="sortBy('status')">Estado</th>
              <th @click="sortBy('resolved_at')">Resolucion</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="vuln in rows" :key="vuln.id + '-' + vuln.cve_id">
              <td>{{ vuln.connection_name }}</td>
              <td>
                <button
                  v-if="allowTableFilter && vuln.agent_name"
                  type="button"
                  class="modal-link-btn"
                  @click="emit('filter-agent', vuln.agent_name)"
                  title="Filtrar tabla principal por este equipo"
                >
                  <strong>{{ vuln.agent_name }}</strong>
                </button>
                <strong v-else>{{ vuln.agent_name }}</strong>
              </td>
              <td>
                <button
                  v-if="allowTableFilter && vuln.cve_id"
                  type="button"
                  class="modal-link-btn"
                  @click="emit('filter-cve', vuln.cve_id)"
                  title="Filtrar tabla principal por este CVE"
                >
                  <code>{{ vuln.cve_id }}</code>
                </button>
                <code v-else>{{ vuln.cve_id }}</code>
              </td>
              <td>
                <span class="sev-badge" :class="getSeverityCategory(vuln.severity)">
                  {{ vuln.severity }}
                </span>
              </td>
              <td>
                <span v-if="vuln.timeline_event_at">
                  {{ fmtDateTime(vuln.timeline_event_at) }}
                  <small class="event-chip">{{ vuln.timeline_event_label }}</small>
                </span>
                <span v-else>-</span>
              </td>
              <td>{{ vuln.detected_at ? fmtDateTime(vuln.detected_at) : '-' }}</td>
              <td>{{ fmtDateTime(vuln.first_seen) }}</td>
              <td>{{ vuln.last_seen ? fmtDateTime(vuln.last_seen) : '-' }}</td>
              <td>{{ vuln.dwell_time_days !== undefined && vuln.dwell_time_days !== null ? vuln.dwell_time_days.toFixed(2) : '-' }}</td>
              <td>{{ vuln.total_age_days !== undefined && vuln.total_age_days !== null ? vuln.total_age_days.toFixed(2) : '-' }}</td>
              <td>
                <span class="status-pill" :class="vuln.status === 'ACTIVE' ? 'status-active' : 'status-resolved'">
                  {{ vuln.status === 'ACTIVE' ? 'ACTIVO' : 'RESUELTO' }}
                </span>
              </td>
              <td>{{ vuln.resolved_at ? fmtDateTime(vuln.resolved_at) : '-' }}</td>
            </tr>
            <tr v-if="rows.length === 0"><td colspan="12" class="empty-row">Sin coincidencias</td></tr>
          </tbody>
        </table>
      </div>
      <div class="modal-bottom">
        <span>{{ rows.length }} de {{ eventData.details.length }} registros</span>
        <button class="btn modal-outline" @click="emit('close')">Cerrar</button>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed, ref, watch } from 'vue'
import {
  fmtDateTime,
  getSeverityCategory,
  getSeverityLabel
} from '../timelineFormatters'

const props = defineProps({
  show: { type: Boolean, default: false },
  eventData: { type: Object, default: null },
  allowTableFilter: { type: Boolean, default: false }
})

const emit = defineEmits(['close', 'filter-agent', 'filter-cve'])

const search = ref('')
const sortKey = ref('status')
const sortOrder = ref(1)

watch(
  () => props.eventData,
  () => {
    search.value = ''
    sortKey.value = 'status'
    sortOrder.value = 1
  }
)

const sortBy = key => {
  if (sortKey.value === key) {
    sortOrder.value *= -1
    return
  }
  sortKey.value = key
  sortOrder.value = 1
}

const rows = computed(() => {
  if (!props.eventData || !props.show) return []
  const list = props.eventData.details || []
  
  // Filtro rápido
  let filtered = list
  if (search.value) {
    const q = search.value.toLowerCase()
    filtered = list.filter(v => 
      v.agent_name?.toLowerCase().includes(q) ||
      v.cve_id?.toLowerCase().includes(q) ||
      v.severity?.toLowerCase().includes(q)
    )
  }

  // Ordenar
  const key = sortKey.value
  const order = sortOrder.value
  return filtered.slice().sort((a, b) => {
    const av = a[key] ?? ''
    const bv = b[key] ?? ''

    if (av < bv) return -order
    if (av > bv) return order
    return 0
  })
})
</script>

<style scoped>
.visually-hidden {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  white-space: nowrap;
  border: 0;
}

.modal-overlay { position: fixed; inset: 0; background: rgba(0, 0, 0, 0.45); z-index: 200; display: flex; align-items: center; justify-content: center; padding: 1rem; }
.modal-box { width: 100%; max-width: 1050px; max-height: 88vh; background: var(--bg-panel); border-radius: var(--radius-lg); display: flex; flex-direction: column; overflow: hidden; box-shadow: var(--shadow-lg); }
.modal-top { display: flex; justify-content: space-between; align-items: center; gap: 1rem; padding: 1rem 1.2rem; border-bottom: 1px solid var(--border); }
.modal-search { padding: 0.45rem 0.8rem; border: 1px solid var(--border); border-radius: 20px; background: var(--bg-hover); color: var(--text-main); min-width: 260px; font-size: 0.82rem; }
.modal-close { border: none; background: transparent; color: var(--text-muted); font-size: 1.5rem; cursor: pointer; padding: 0 0.3rem; }
.modal-top-right { display: flex; align-items: center; gap: 0.6rem; }
.modal-content { overflow: auto; }
.modal-table { width: 100%; border-collapse: collapse; }
.modal-table th, .modal-table td { padding: 0.7rem 1rem; border-bottom: 1px solid var(--border); font-size: 0.8rem; }
.modal-table th { font-size: 0.67rem; text-transform: uppercase; color: var(--text-muted); background: var(--bg-hover); position: sticky; top: 0; cursor: pointer; white-space: nowrap; user-select: none; }
.modal-table th:hover { color: var(--text-main); }
.event-chip { margin-left: 0.4rem; padding: 0.12rem 0.35rem; border-radius: 999px; background: var(--bg-hover); color: var(--text-muted); font-size: 0.64rem; font-weight: 700; }
.empty-row { text-align: center; color: var(--text-muted); }
.modal-bottom { display: flex; justify-content: space-between; align-items: center; padding: 0.75rem 1.2rem; border-top: 1px solid var(--border); font-size: 0.78rem; color: var(--text-muted); }
.modal-outline { background: transparent; color: var(--text-muted); border: 1px solid var(--border); }

.sev-badge {
  display: inline-block;
  padding: 0.15rem 0.45rem;
  border-radius: 4px;
  font-size: 0.68rem;
  font-weight: 800;
  text-transform: uppercase;
}
.sev-badge.critical { background: #fee2e2; color: #991b1b; border: 1px solid #fca5a5; }
.sev-badge.high { background: #ffedd5; color: #9a3412; border: 1px solid #fdba74; }
.sev-badge.medium { background: #fef9c3; color: #854d0e; border: 1px solid #fde047; }
.sev-badge.low { background: #dbeafe; color: #1e40af; border: 1px solid #bfdbfe; }

.status-pill {
  display: inline-block;
  padding: 0.15rem 0.45rem;
  border-radius: 999px;
  font-size: 0.68rem;
  font-weight: 800;
}
.status-active { background: #fee2e2; color: #991b1b; }
.status-resolved { background: #dcfce7; color: #166534; }

.modal-link-btn {
  border: none;
  background: transparent;
  color: inherit;
  cursor: pointer;
  padding: 0.1rem 0.25rem;
  border-radius: 4px;
  text-decoration: underline dotted var(--primary);
  transition: background 0.15s ease, color 0.15s ease;
}

.modal-link-btn:hover {
  background: rgba(110, 164, 42, 0.12);
  color: var(--primary-hover);
}
</style>
