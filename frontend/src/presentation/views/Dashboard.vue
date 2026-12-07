<template>
  <div class="fade-in">
    <!-- Header Area -->
    <div class="header-actions">
      <div>
        <div class="title-row">
          <h1 class="title">Panorama de Amenazas</h1>
        </div>
        <p class="subtitle">Consola integrada de vulnerabilidades reportadas por Wazuh y trazabilidad forense temporal.</p>
      </div>
      <div class="header-right-actions">
        <div class="layout-switcher" role="tablist" aria-label="Modo de diseño de consola">
          <button
            type="button"
            role="tab"
            class="layout-btn"
            :class="{ active: layoutMode === 'split' }"
            :aria-selected="layoutMode === 'split'"
            @click="layoutMode = 'split'"
          >
            Dividida
          </button>
          <button
            type="button"
            role="tab"
            class="layout-btn"
            :class="{ active: layoutMode === 'timeline' }"
            :aria-selected="layoutMode === 'timeline'"
            @click="layoutMode = 'timeline'"
          >
            Timeline
          </button>
          <button
            type="button"
            role="tab"
            class="layout-btn"
            :class="{ active: layoutMode === 'table' }"
            :aria-selected="layoutMode === 'table'"
            @click="layoutMode = 'table'"
          >
            Tabla
          </button>
        </div>

        <button class="btn btn-primary" @click="syncVulns" :disabled="syncing">
          <svg v-if="syncing" class="spin" xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="2" x2="12" y2="6"></line><line x1="12" y1="18" x2="12" y2="22"></line><line x1="4.93" y1="4.93" x2="7.76" y2="7.76"></line><line x1="16.24" y1="16.24" x2="19.07" y2="19.07"></line><line x1="2" y1="12" x2="6" y2="12"></line><line x1="18" y1="12" x2="22" y2="12"></line><line x1="4.93" y1="19.07" x2="7.76" y2="16.24"></line><line x1="16.24" y1="7.76" x2="19.07" y2="4.93"></line></svg>
          <svg v-else xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21.5 2v6h-6M21.34 15.57a10 10 0 1 1-.59-9.5l1.75 1.93"></path></svg>
          {{ syncing ? 'Sincronizando con Wazuh...' : 'Forzar Sincronización' }}
        </button>
      </div>
    </div>

    <!-- Error/Loading states -->
    <div v-if="error" class="alert alert-danger fade-in">
      <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>
      {{ error }}
    </div>

    <!-- KPI Strip -->
    <UnifiedKpiStrip
      v-if="!loading || vulns.length > 0 || totalItemsCount > 0"
      :total-in-scope="totalItemsCount"
      :critical-active-count="kpiCriticalActiveCount"
      :avg-dwell-time-days="kpiAvgDwellDays"
      :unique-agents-count="kpiUniqueAgentsCount"
      :unique-cves-count="kpiUniqueCvesCount"
      :active-preset="activePreset"
      :loading="loading || timelineLoading"
      @select-critical="setPreset('critical')"
      @select-all="setPreset('all')"
    />

    <!-- Toolbar: Búsqueda y Botón de Filtros -->
    <div v-if="!loading && (vulns.length > 0 || totalItemsCount > 0 || hasActiveFilters)" class="dashboard-toolbar">
      <div class="search-box">
        <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="search-icon">
          <circle cx="11" cy="11" r="8"></circle>
          <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
        </svg>
        <label class="visually-hidden" for="dashboard-search">Buscar vulnerabilidades</label>
        <input
          id="dashboard-search"
          type="text"
          v-model="searchQuery"
          @input="onSearchInput"
          placeholder="Buscar por CVE, software, agente o descripción..."
          class="search-input"
        />
        <button v-if="searchQuery" class="btn-clear-search" @click="clearSearch" title="Limpiar búsqueda">✕</button>
      </div>

      <div class="filter-toggle-bar">
        <button
          class="btn-preset"
          :class="{ 'btn-preset-active': activePreset === 'critical' }"
          @click="setPreset('critical')"
          title="Ver solo vulnerabilidades críticas activas (Alta Prioridad)"
        >
          Críticas Activas
        </button>
        <button
          class="btn-preset"
          :class="{ 'btn-preset-active': activePreset === 'all' }"
          @click="setPreset('all')"
          title="Ver todas las vulnerabilidades sin restricción de severidad o estado"
        >
          Todas
        </button>
        <button class="btn-filter-toggle" @click="showFilters = !showFilters">
          <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <polygon points="22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3"></polygon>
          </svg>
          <span>{{ showFilters ? 'Ocultar filtros' : 'Filtros avanzados' }}</span>
        </button>
        <button v-if="showFilters || hasActiveFilters" class="btn-clear-filters" @click="clearFilters">
          <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M3 6h18"></path>
            <path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"></path>
            <path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"></path>
          </svg>
          <span>Limpiar</span>
        </button>
      </div>
    </div>

    <!-- Dashboard Filters -->
    <div v-show="showFilters" class="card filter-panel">
      <div class="filter-row">
        <div class="f-group">
          <label for="connection-filter">Conexión Wazuh</label>
          <select id="connection-filter" v-model="selectedConnection" @change="onConnectionChange" class="filter-input">
            <option value="">Todas las conexiones</option>
            <option v-for="conn in connections" :key="conn.id" :value="conn.id">{{ conn.name }}</option>
          </select>
        </div>

        <div class="f-group">
          <label for="status-filter">Estado</label>
          <select id="status-filter" v-model="selectedStatus" class="filter-input">
            <option value="">Todos los estados</option>
            <option value="ACTIVE">Activas (Sin resolver)</option>
            <option value="RESOLVED">Resueltas</option>
          </select>
        </div>

        <div class="f-group popover-wrap" v-click-outside="() => (dropdowns.agents = false)">
          <span class="filter-label">Agentes</span>
          <button class="filter-input dd-btn" aria-label="Agentes" @click="dropdowns.agents = !dropdowns.agents" :disabled="!agentOptions.length">
            <span>{{ selectedAgents.length ? selectedAgents.length + ' sel.' : 'Todos' }}</span>
            <span>▼</span>
          </button>
          <div v-if="dropdowns.agents" class="dd-panel fade-in">
            <label class="visually-hidden" for="agent-filter-search">Buscar agente</label>
            <input id="agent-filter-search" type="text" v-model="search.agent" placeholder="Buscar agente..." class="dd-search">
            <div class="dd-actions">
              <span @click="selectedAgents = [...agentOptions]">Todos</span>
              <span @click="selectedAgents = []">Limpiar</span>
            </div>
            <div class="dd-list custom-scroll">
              <label v-for="agent in filteredAgents" :key="agent" class="dd-item">
                <input type="checkbox" :value="agent" v-model="selectedAgents"> {{ agent }}
              </label>
            </div>
          </div>
        </div>

        <div class="f-group popover-wrap" v-click-outside="() => (dropdowns.vulns = false)">
          <span class="filter-label">CVE ID</span>
          <button class="filter-input dd-btn" aria-label="CVE ID" @click="dropdowns.vulns = !dropdowns.vulns" :disabled="!vulnOptions.length">
            <span>{{ selectedVulns.length ? selectedVulns.length + ' sel.' : 'Todas' }}</span>
            <span>▼</span>
          </button>
          <div v-if="dropdowns.vulns" class="dd-panel fade-in">
            <label class="visually-hidden" for="cve-filter-search">Buscar CVE</label>
            <input id="cve-filter-search" type="text" v-model="search.vuln" placeholder="Buscar CVE..." class="dd-search">
            <div class="dd-actions">
              <span @click="selectedVulns = [...vulnOptions]">Todas</span>
              <span @click="selectedVulns = []">Limpiar</span>
            </div>
            <div class="dd-list custom-scroll">
              <label v-for="vuln in filteredCVEOptions" :key="vuln" class="dd-item">
                <input type="checkbox" :value="vuln" v-model="selectedVulns"> {{ vuln }}
              </label>
            </div>
          </div>
        </div>

        <div class="f-group popover-wrap" v-click-outside="() => (dropdowns.packages = false)">
          <span class="filter-label">Software Afectado</span>
          <button class="filter-input dd-btn" aria-label="Software afectado" @click="dropdowns.packages = !dropdowns.packages" :disabled="!packageOptions.length">
            <span>{{ selectedPackages.length ? selectedPackages.length + ' sel.' : 'Todos' }}</span>
            <span>▼</span>
          </button>
          <div v-if="dropdowns.packages" class="dd-panel fade-in">
            <label class="visually-hidden" for="package-filter-search">Buscar software</label>
            <input id="package-filter-search" type="text" v-model="search.package" placeholder="Buscar software..." class="dd-search">
            <div class="dd-actions">
              <span @click="selectedPackages = [...packageOptions]">Todos</span>
              <span @click="selectedPackages = []">Limpiar</span>
            </div>
            <div class="dd-list custom-scroll">
              <label v-for="pkg in filteredPackages" :key="pkg" class="dd-item">
                <input type="checkbox" :value="pkg" v-model="selectedPackages"> {{ pkg }}
              </label>
            </div>
          </div>
        </div>

        <div class="f-group popover-wrap" v-click-outside="() => (dropdowns.severity = false)">
          <span class="filter-label">Severidad</span>
          <button class="filter-input dd-btn" aria-label="Severidad" @click="dropdowns.severity = !dropdowns.severity" :disabled="!severityOptions.length">
            <span>{{ selectedSeverities.length && selectedSeverities.length < severityOptions.length ? selectedSeverities.length + ' sel.' : (activePreset === 'critical' && selectedSeverities.length === 0 ? 'CRITICAL (defecto)' : 'Todas') }}</span>
            <span>▼</span>
          </button>
          <div v-if="dropdowns.severity" class="dd-panel fade-in">
            <div class="dd-actions">
              <span @click="selectedSeverities = [...severityOptions]; activePreset = 'custom'">Todas</span>
              <span @click="selectedSeverities = []; activePreset = 'all'">Limpiar</span>
            </div>
            <div class="dd-list custom-scroll">
              <label v-for="sev in severityOptions" :key="sev" class="dd-item">
                <input type="checkbox" :value="sev" v-model="selectedSeverities"> 
                <span :class="'badge-mini ' + getSeverityBadgeClass(sev)">{{ sev }}</span>
              </label>
            </div>
          </div>
        </div>

        <div class="f-group">
          <span class="filter-label">Score CVSS (Base)</span>
          <div class="range-inputs">
            <label class="visually-hidden" for="score-min">CVSS mínimo</label>
            <input id="score-min" type="number" v-model.number="scoreMin" min="0" max="10" step="0.1" placeholder="Min" class="filter-input-sm">
            <span>-</span>
            <label class="visually-hidden" for="score-max">CVSS máximo</label>
            <input id="score-max" type="number" v-model.number="scoreMax" min="0" max="10" step="0.1" placeholder="Max" class="filter-input-sm">
          </div>
        </div>
      </div>
    </div>

    <!-- Barra de Píldoras de Filtros Activos (Sincronización Unificada) -->
    <div v-if="!loading && activeFilterChips.length > 0" class="active-filters-strip">
      <span class="afs-label">Filtro activo:</span>
      <div
        v-for="chip in activeFilterChips"
        :key="chip.id"
        class="afs-pill"
        :class="chip.variant"
      >
        <span>{{ chip.label }}</span>
        <button
          v-if="chip.removable"
          type="button"
          class="afs-remove"
          @click="chip.onRemove"
          title="Quitar filtro"
          aria-label="Quitar filtro"
        >
          ✕
        </button>
      </div>
      <span v-if="layoutMode === 'split'" class="afs-sync-badge">
        🔗 Timeline y Tabla Sincronizados
      </span>
    </div>

    <!-- Panel Superior: Línea de Tiempo Operativa & Swimlanes -->
    <UnifiedTimelineSection
      v-if="layoutMode !== 'table' && (!loading || timelineHasBuilt || timelineLoading)"
      :loading="timelineLoading"
      :has-built="timelineHasBuilt"
      :all-slots="timelineAllSlots"
      :visible-slots="timelineVisibleSlots"
      :painted-count="timelinePaintedCount"
      :year-label="timelineYearLabel"
      :active-zoom="timelineActiveZoom"
      :can-move-left="timelineCanMoveLeft"
      :can-move-right="timelineCanMoveRight"
      :can-zoom-in="timelineCanZoomIn"
      :can-zoom-out="timelineCanZoomOut"
      :agent-summary-list="timelineAgentSummaryList"
      :cve-summary-list="timelineCveSummaryList"
      :view-mode="timelineViewMode"
      :period="timelinePeriod"
      :periods="timelinePeriods"
      :custom-date="timelineCustomDate"
      :status-error="timelineError"
      :status-warning="timelineWarning"
      :is-truncated="timelineTruncated"
      :warning-dismissed="timelineWarningDismissed"
      :focused-agent="timelineFocusFilter?.type === 'agent' ? timelineFocusFilter.value : ''"
      :focused-cve="timelineFocusFilter?.type === 'cve' ? timelineFocusFilter.value : ''"
      :modal-open="timelineModalOpen"
      :selected-event="timelineSelectedEvent"
      @set-period="setTimelinePeriod"
      @update:custom-date="timelineCustomDate = $event"
      @update:view-mode="timelineViewMode = $event"
      @move-left="timelineMoveLeft"
      @move-right="timelineMoveRight"
      @zoom-in="timelineZoomIn"
      @zoom-out="timelineZoomOut"
      @open-slot="openTimelineModal"
      @close-modal="timelineModalOpen = false"
      @dismiss-warning="timelineWarningDismissed = true"
      @filter-agent="toggleTimelineEntityFilter('agent', $event)"
      @filter-cve="toggleTimelineEntityFilter('cve', $event)"
    />

    <div v-if="loading && layoutMode !== 'timeline'" class="empty-state">
      <div class="spinner-box">
        <svg class="spin" xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="var(--primary)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="2" x2="12" y2="6"></line><line x1="12" y1="18" x2="12" y2="22"></line><line x1="4.93" y1="4.93" x2="7.76" y2="7.76"></line><line x1="16.24" y1="16.24" x2="19.07" y2="19.07"></line><line x1="2" y1="12" x2="6" y2="12"></line><line x1="18" y1="12" x2="22" y2="12"></line><line x1="4.93" y1="19.07" x2="7.76" y2="16.24"></line><line x1="16.24" y1="7.76" x2="19.07" y2="4.93"></line></svg>
      </div>
      <p>Cargando datos del cluster...</p>
    </div>

    <!-- Table -->
    <div v-else-if="!loading && layoutMode !== 'timeline'" class="card" style="padding: 0;">
      <div class="table-wrapper">
        <div v-if="totalPages > 1 || totalItemsCount > 0" class="pagination-header">
          <div class="pagination-info-group">
            <span class="pagination-info">
              Mostrando {{ totalItemsCount === 0 ? 0 : (currentPage - 1) * itemsPerPage + 1 }} - {{ Math.min(currentPage * itemsPerPage, totalItemsCount) }} de {{ totalItemsCount }} vulnerabilidades
            </span>
            <div class="page-size-selector">
              <label for="page-size-select">Mostrar:</label>
              <select id="page-size-select" v-model.number="itemsPerPage" @change="onPageSizeChange" class="filter-input-sm select-page-size">
                <option :value="25">25 por pág.</option>
                <option :value="50">50 por pág.</option>
                <option :value="100">100 por pág.</option>
              </select>
            </div>
          </div>
          <div class="pagination-nav">
            <button class="btn-icon-page" :disabled="currentPage === 1" @click="jumpBackward" title="Retroceder 5 páginas" aria-label="Retroceder 5 páginas">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><polyline points="13 17 8 12 13 7"></polyline><polyline points="19 17 14 12 19 7"></polyline></svg>
            </button>
            <button class="btn-icon-page" :disabled="currentPage === 1" @click="prevPage" title="Anterior">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="15 18 9 12 15 6"></polyline></svg>
            </button>
            <div class="page-numbers">
              <template v-for="(item, idx) in visiblePages" :key="`top-${item}-${idx}`">
                <button
                  v-if="typeof item === 'number'"
                  class="btn-page"
                  :class="{ 'active': currentPage === item }"
                  @click="goToPage(item)"
                >
                  {{ item }}
                </button>
                <span v-else class="pagination-ellipsis">...</span>
              </template>
            </div>
            <button class="btn-icon-page" :disabled="currentPage === totalPages" @click="nextPage" title="Siguiente">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"></polyline></svg>
            </button>
            <button class="btn-icon-page" :disabled="currentPage === totalPages" @click="jumpForward" title="Avanzar 5 páginas" aria-label="Avanzar 5 páginas">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><polyline points="11 17 16 12 11 7"></polyline><polyline points="5 17 10 12 5 7"></polyline></svg>
            </button>
          </div>
        </div>

        <table v-if="paginatedVulns.length > 0" class="vuln-table">
          <caption class="visually-hidden">
            Tabla de vulnerabilidades con severidad, CVE, agente, software afectado y linea de tiempo de actividad.
          </caption>
          <thead>
            <tr>
              <th style="width: 10%;" @click="sortBy('connection_name')">
                Conexión Wazuh
                <span v-if="sortKey === 'connection_name'" class="sort-indicator">
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="4" :class="sortOrder === 'asc' ? '' : 'rotate-180'">
                    <path d="M7 14l5-5 5 5z"/>
                  </svg>
                </span>
              </th>
              <th style="width: 12%;" @click="sortBy('severity')">
                Severidad
                <span v-if="sortKey === 'severity'" class="sort-indicator">
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="4" :class="sortOrder === 'asc' ? '' : 'rotate-180'">
                    <path d="M7 14l5-5 5 5z"/>
                  </svg>
                </span>
              </th>
              <th style="width: 8%;" @click="sortBy('score_base')">
                Score CVSS
                <span v-if="sortKey === 'score_base'" class="sort-indicator">
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="4" :class="sortOrder === 'asc' ? '' : 'rotate-180'">
                    <path d="M7 14l5-5 5 5z"/>
                  </svg>
                </span>
              </th>
              <th class="col-cve" @click="sortBy('cve_id')">
                CVE ID
                <span v-if="sortKey === 'cve_id'" class="sort-indicator">
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="4" :class="sortOrder === 'asc' ? '' : 'rotate-180'">
                    <path d="M7 14l5-5 5 5z"/>
                  </svg>
                </span>
              </th>
              <th class="col-agent" @click="sortBy('agent_name')">
                Agente
                <span v-if="sortKey === 'agent_name'" class="sort-indicator">
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="4" :class="sortOrder === 'asc' ? '' : 'rotate-180'">
                    <path d="M7 14l5-5 5 5z"/>
                  </svg>
                </span>
              </th>
              <th class="col-package" @click="sortBy('package_name')">
                Software Afectado
                <span v-if="sortKey === 'package_name'" class="sort-indicator">
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="4" :class="sortOrder === 'asc' ? '' : 'rotate-180'">
                    <path d="M7 14l5-5 5 5z"/>
                  </svg>
                </span>
              </th>
              <th style="width: 8%;" @click="sortBy('dwell_time_days')">
                Días Activa
                <span v-if="sortKey === 'dwell_time_days'" class="sort-indicator">
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="4" :class="sortOrder === 'asc' ? '' : 'rotate-180'">
                    <path d="M7 14l5-5 5 5z"/>
                  </svg>
                </span>
              </th>
              <th style="width: 8%;" @click="sortBy('total_age_days')">
                Tiempo Total (Días)
                <span v-if="sortKey === 'total_age_days'" class="sort-indicator">
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="4" :class="sortOrder === 'asc' ? '' : 'rotate-180'">
                    <path d="M7 14l5-5 5 5z"/>
                  </svg>
                </span>
              </th>
              <th class="col-timeline" @click="sortBy('last_seen')">
                Línea de Tiempo
                <span v-if="sortKey === 'last_seen'" class="sort-indicator">
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="4" :class="sortOrder === 'asc' ? '' : 'rotate-180'">
                    <path d="M7 14l5-5 5 5z"/>
                  </svg>
                </span>
              </th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="vuln in paginatedVulns" :key="vuln.id">
              <td>{{ vuln.connection_name || '-' }}</td>
              <td>
                <span :class="getSeverityClass(vuln.severity)">
                  {{ (vuln.severity || 'UNKNOWN').toUpperCase() }}
                </span>
              </td>
              <td class="font-medium score-cell">
                {{ vuln.score_base != null ? vuln.score_base.toFixed(1) : 'N/A' }}
              </td>
              <td class="font-medium text-black">{{ vuln.cve_id || 'N/A' }}</td>
              <td>
                <div class="agent-info">
                  <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="16" height="16" rx="2" ry="2"></rect><rect x="9" y="9" width="6" height="6"></rect><line x1="9" y1="1" x2="9" y2="4"></line><line x1="15" y1="1" x2="15" y2="4"></line><line x1="9" y1="20" x2="9" y2="23"></line><line x1="15" y1="20" x2="15" y2="23"></line><line x1="20" y1="9" x2="23" y2="9"></line><line x1="20" y1="14" x2="23" y2="14"></line><line x1="1" y1="9" x2="4" y2="9"></line><line x1="1" y1="14" x2="4" y2="14"></line></svg>
                  <span>{{ vuln.agent_name || vuln.agent_id || 'N/A' }}</span>
                </div>
              </td>
              <td>
                <div class="package-info">
                  <span class="pkg-name">{{ vuln.package_name }}</span>
                  <span class="pkg-version">v{{ vuln.package_version }}</span>
                </div>
              </td>
              <td class="font-medium text-center">
                {{ vuln.dwell_time_days !== undefined && vuln.dwell_time_days !== null ? vuln.dwell_time_days.toFixed(2) : '-' }}
              </td>
              <td class="font-medium text-center">
                {{ vuln.total_age_days !== undefined && vuln.total_age_days !== null ? vuln.total_age_days.toFixed(2) : '-' }}
              </td>
              <td>
                <div class="visual-timeline">
                  <!-- Punto de Detección -->
                  <div class="timeline-point start">
                    <div class="point-marker">
                      <svg xmlns="http://www.w3.org/2000/svg" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>
                    </div>
                    <div class="point-content">
                      <span class="point-title">Detectado</span>
                      <span class="point-time" :title="formatDate(vuln.first_seen)">{{ timeAgo(vuln.first_seen) }}</span>
                    </div>
                  </div>

                  <!-- Línea Conectora y Dwell Time -->
                  <div style="display: flex; align-items: center;">
                    <div class="timeline-track">
                      <div class="track-progress" :style="{ width: getTimelineProgress(vuln) + '%' }"></div>
                    </div>
                    <span v-if="vuln.dwell_time_days !== undefined" style="font-size: 0.7rem; color: #9ca3af; margin-left: 12px; font-weight: 600; text-transform: uppercase;">
                      Dwell: {{ Math.floor(vuln.dwell_time_days) }}d
                    </span>
                  </div>

                  <!-- Punto de Última Vista -->
                  <div class="timeline-point end">
                    <div class="point-marker" :class="{ 'pulse-radar': isRecentlySeen(vuln.last_seen) }">
                      <svg xmlns="http://www.w3.org/2000/svg" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path><polyline points="22 4 12 14.01 9 11.01"></polyline></svg>
                    </div>
                    <div class="point-content">
                      <span class="point-title">Última actividad</span>
                      <span class="point-time" :title="formatDate(vuln.last_seen)">{{ timeAgo(vuln.last_seen) }}</span>
                    </div>
                  </div>
                </div>
              </td>
            </tr>
          </tbody>
        </table>

        <!-- Controles de Paginación Abajo -->
        <div v-if="totalPages > 1" class="pagination-controls-bottom">
          <div class="pagination-nav" style="margin-left: auto;">
            <button class="btn-icon-page" :disabled="currentPage === 1" @click="jumpBackward" title="Retroceder 5 páginas" aria-label="Retroceder 5 páginas">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><polyline points="13 17 8 12 13 7"></polyline><polyline points="19 17 14 12 19 7"></polyline></svg>
            </button>
            <button class="btn-icon-page" :disabled="currentPage === 1" @click="prevPage" title="Anterior">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="15 18 9 12 15 6"></polyline></svg>
            </button>
            <div class="page-numbers">
              <template v-for="(item, idx) in visiblePages" :key="`bottom-${item}-${idx}`">
                <button
                  v-if="typeof item === 'number'"
                  class="btn-page"
                  :class="{ 'active': currentPage === item }"
                  @click="goToPage(item)"
                >
                  {{ item }}
                </button>
                <span v-else class="pagination-ellipsis">...</span>
              </template>
            </div>
            <button class="btn-icon-page" :disabled="currentPage === totalPages" @click="nextPage" title="Siguiente">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"></polyline></svg>
            </button>
            <button class="btn-icon-page" :disabled="currentPage === totalPages" @click="jumpForward" title="Avanzar 5 páginas" aria-label="Avanzar 5 páginas">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><polyline points="11 17 16 12 11 7"></polyline><polyline points="5 17 10 12 5 7"></polyline></svg>
            </button>
          </div>
        </div>

        <div v-if="(paginatedVulns.length === 0 || totalItemsCount === 0) && !loading" class="empty-state" style="padding: 4rem 2rem;">
          <div class="shield-box">
             <svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="var(--primary)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line></svg>
          </div>
          <p style="color: var(--text-main); font-weight: 500; font-size: 1.1rem; margin-bottom: 0.5rem;">No se encontraron vulnerabilidades</p>
          <p style="color: var(--text-muted); font-size: 0.9rem;">Prueba modificando los filtros de búsqueda o la severidad seleccionada.</p>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted, computed, watch, reactive } from 'vue'
import vulnService from '../../application/services/vulnService'
import wazuhService from '../../application/services/wazuhService'
import UnifiedKpiStrip from './dashboard/UnifiedKpiStrip.vue'
import UnifiedTimelineSection from './dashboard/UnifiedTimelineSection.vue'
import useTimelineData from './timeline/useTimelineData'
import useTimelineNavigation from './timeline/useTimelineNavigation'
import { fmtYear } from './timeline/timelineFormatters'

const vulns = ref([])
const loading = ref(true)
const syncing = ref(false)
const error = ref('')
const sortKey = ref('last_seen')
const sortOrder = ref('desc')
const showFilters = ref(false)
const layoutMode = ref('split')

// Paginación y Servidor
const currentPage = ref(1)
const itemsPerPage = ref(50)
const pageJump = 10
const isServerPaginated = ref(false)
const serverVulns = ref([])
const serverTotal = ref(0)
const serverTotalPages = ref(1)
const searchQuery = ref('')
let searchDebounceTimer = null

// Filter state
const connections = ref([])
const agentOptions = ref([])
const vulnOptions = ref([])
const packageOptions = ref([])
const severityOptions = ref(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'])

const selectedConnection = ref('')
const selectedStatus = ref('')
const selectedAgents = ref([])
const selectedVulns = ref([])
const selectedPackages = ref([])
const selectedSeverities = ref([])
const scoreMin = ref('')
const scoreMax = ref('')
const timelineFocusFilter = ref(null)

// Preset state: 'critical' por defecto para priorizar incidentes críticos activos
const activePreset = ref('critical')

// Estado de Línea de Tiempo Unificada
const timelinePeriods = [
  { l: '24H', v: '24h' },
  { l: '7D', v: '7d' },
  { l: '30D', v: '30d' },
  { l: 'Dia', v: 'day' },
  { l: 'Todo', v: 'all' }
]
const timelinePeriod = ref('7d')
const timelineCustomDate = ref(new Date().toISOString().split('T')[0])
const timelineViewMode = ref('agent')
const timelineWarningDismissed = ref(false)
const timelineModalOpen = ref(false)
const timelineSelectedEvent = ref(null)

const getTimelineConnectionName = () => {
  if (!selectedConnection.value) return ''
  const found = connections.value.find(c => String(c.id) === String(selectedConnection.value))
  return found?.name || ''
}

let timelineAllSlotsRef = null
const timelineNavigation = useTimelineNavigation(() => (timelineAllSlotsRef ? timelineAllSlotsRef.value.length : 0))

const {
  loading: timelineLoading,
  hasBuilt: timelineHasBuilt,
  allSlots: timelineAllSlots,
  paintedCount: timelinePaintedCount,
  errorMessage: timelineError,
  warningMessage: timelineWarning,
  isTruncated: timelineTruncated,
  agentSummaryList: timelineAgentSummaryList,
  cveSummaryList: timelineCveSummaryList,
  filteredVulnsData: timelineFilteredVulnsData,
  avgDwellTimeDays: timelineAvgDwellDays,
  build: timelineBuild,
  buildFromVulns: timelineBuildFromVulns,
  rebuildFromCache: timelineRebuildFromCache
} = useTimelineData({
  selectedConnection,
  selectedAgents,
  selectedVulns,
  selectedPackages,
  selectedSeverities,
  selectedStatus,
  searchQuery,
  scoreMin,
  scoreMax,
  activePreset,
  allowAllConnections: true,
  period: timelinePeriod,
  customDate: timelineCustomDate,
  activeZoom: timelineNavigation.activeZoom,
  getConnectionName: getTimelineConnectionName
})

timelineAllSlotsRef = timelineAllSlots

const {
  activeZoom: timelineActiveZoom,
  visibleCount: timelineVisibleCount,
  viewStartIndex: timelineViewStartIndex,
  canMoveLeft: timelineCanMoveLeft,
  canMoveRight: timelineCanMoveRight,
  canZoomIn: timelineCanZoomIn,
  canZoomOut: timelineCanZoomOut,
  setZoomLevel: timelineSetZoomLevel,
  zoomIn: timelineZoomIn,
  zoomOut: timelineZoomOut,
  moveLeft: timelineMoveLeft,
  moveRight: timelineMoveRight,
  jumpToEnd: timelineJumpToEnd
} = timelineNavigation

const timelineVisibleSlots = computed(() =>
  timelineAllSlots.value.slice(
    timelineViewStartIndex.value,
    timelineViewStartIndex.value + timelineVisibleCount.value
  )
)

const timelineYearLabel = computed(() => {
  if (!timelineVisibleSlots.value.length) return ''
  const start = fmtYear(timelineVisibleSlots.value[0].startMs)
  const end = fmtYear(timelineVisibleSlots.value[timelineVisibleSlots.value.length - 1].startMs)
  return start === end ? start : `${start} - ${end}`
})

// Dropdown state
const search = reactive({ agent: '', vuln: '', package: '' })
const dropdowns = reactive({ agents: false, vulns: false, packages: false, severity: false })

// Filtered lists for dropdown search
const filteredAgents = computed(() =>
  agentOptions.value.filter(agent => agent.toLowerCase().includes(search.agent.toLowerCase()))
)

const filteredCVEOptions = computed(() =>
  vulnOptions.value.filter(vuln => vuln.toLowerCase().includes(search.vuln.toLowerCase()))
)

const filteredPackages = computed(() =>
  packageOptions.value.filter(pkg => pkg.toLowerCase().includes(search.package.toLowerCase()))
)

const hasActiveFilters = computed(() => {
  return !!(
    selectedConnection.value ||
    selectedStatus.value ||
    selectedAgents.value.length ||
    selectedVulns.value.length ||
    selectedPackages.value.length ||
    selectedSeverities.value.length ||
    scoreMin.value !== '' ||
    scoreMax.value !== '' ||
    searchQuery.value ||
    timelineFocusFilter.value ||
    activePreset.value !== 'all'
  )
})

const activeFilterChips = computed(() => {
  const chips = []

  if (activePreset.value === 'critical' && !selectedStatus.value && selectedSeverities.value.length === 0) {
    chips.push({
      id: 'preset-critical',
      label: 'Críticas Activas (Alta Prioridad)',
      variant: 'pill-danger',
      removable: true,
      onRemove: () => setPreset('all')
    })
  }

  if (selectedConnection.value) {
    chips.push({
      id: 'conn',
      label: `Conexión: ${getTimelineConnectionName() || selectedConnection.value}`,
      variant: 'pill-default',
      removable: true,
      onRemove: () => {
        selectedConnection.value = ''
        onConnectionChange()
      }
    })
  }

  if (selectedStatus.value) {
    chips.push({
      id: 'status',
      label: `Estado: ${selectedStatus.value}`,
      variant: 'pill-default',
      removable: true,
      onRemove: () => {
        selectedStatus.value = ''
      }
    })
  }

  if (selectedSeverities.value.length > 0) {
    chips.push({
      id: 'severities',
      label: `Severidad: ${selectedSeverities.value.join(', ')}`,
      variant: 'pill-default',
      removable: true,
      onRemove: () => {
        selectedSeverities.value = []
      }
    })
  }

  if (timelineFocusFilter.value) {
    const icon = timelineFocusFilter.value.type === 'agent' ? '🖥️ Host' : '🛡️ CVE'
    chips.push({
      id: 'timeline-focus',
      label: `${icon} (Timeline): ${timelineFocusFilter.value.value}`,
      variant: 'pill-primary',
      removable: true,
      onRemove: () => toggleTimelineEntityFilter(timelineFocusFilter.value.type, timelineFocusFilter.value.value)
    })
  }

  if (searchQuery.value && searchQuery.value.trim()) {
    chips.push({
      id: 'search',
      label: `🔍 "${searchQuery.value.trim()}"`,
      variant: 'pill-default',
      removable: true,
      onRemove: clearSearch
    })
  }

  return chips
})

const getSeverityLevel = (s) => {
  if (!s) return 0
  const severity = s.toLowerCase()
  if (severity === 'critical' || severity === 'critica') return 4
  if (severity === 'high' || severity === 'alta') return 3
  if (severity === 'medium' || severity === 'media') return 2
  return 1 // low or unknown
}

const compareValues = (a, b, key) => {
  let aVal = a[key]
  let bVal = b[key]

  if (key === 'first_seen' || key === 'last_seen') {
    aVal = aVal ? new Date(aVal).getTime() : 0
    bVal = bVal ? new Date(bVal).getTime() : 0
    return aVal - bVal
  } else if (key === 'severity') {
    aVal = getSeverityLevel(aVal)
    bVal = getSeverityLevel(bVal)
    return aVal - bVal
  } else {
    aVal = aVal || ''
    bVal = bVal || ''
    if (typeof aVal === 'string') {
      return aVal.toLowerCase().localeCompare(bVal.toLowerCase())
    }
    return aVal - bVal
  }
}

const updateFilterOptions = () => {
  const agents = new Set(agentOptions.value)
  const vulnIds = new Set(vulnOptions.value)
  const packages = new Set(packageOptions.value)
  const standardSeverities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
  const severities = new Set(severityOptions.value.length ? severityOptions.value : standardSeverities)
  standardSeverities.forEach(s => severities.add(s))

  vulns.value.forEach(vuln => {
    if (vuln.agent_name) agents.add(vuln.agent_name)
    if (vuln.cve_id) vulnIds.add(vuln.cve_id)
    if (vuln.package_name) packages.add(vuln.package_name)
    if (vuln.severity) severities.add(vuln.severity.toUpperCase())
  })

  if (agents.size || !agentOptions.value.length) {
    agentOptions.value = Array.from(agents).sort((a, b) => a.localeCompare(b, 'es', { sensitivity: 'base' }))
  }
  if (vulnIds.size || !vulnOptions.value.length) {
    vulnOptions.value = Array.from(vulnIds).sort((a, b) => a.localeCompare(b, 'es', { sensitivity: 'base' }))
  }
  if (packages.size || !packageOptions.value.length) {
    packageOptions.value = Array.from(packages).sort((a, b) => a.localeCompare(b, 'es', { sensitivity: 'base' }))
  }
  severityOptions.value = Array.from(severities).sort((a, b) => {
    const levelA = getSeverityLevel(a.toLowerCase())
    const levelB = getSeverityLevel(b.toLowerCase())
    return levelB - levelA
  })
}

const matchesConnection = (vuln) => 
  !selectedConnection.value || vuln.connection_id === selectedConnection.value

const matchesAgent = (vuln) => 
  selectedAgents.value.length === 0 || selectedAgents.value.includes(vuln.agent_name)

const matchesVuln = (vuln) => 
  selectedVulns.value.length === 0 || selectedVulns.value.includes(vuln.cve_id)

const matchesPackage = (vuln) => 
  selectedPackages.value.length === 0 || selectedPackages.value.includes(vuln.package_name)

const matchesSeverity = (vuln) => {
  if (selectedSeverities.value.length === 0) return true
  const vulnSeverity = (vuln.severity || 'UNKNOWN').toUpperCase()
  return selectedSeverities.value.includes(vulnSeverity)
}

const matchesScore = (vuln) => {
  if (scoreMin.value === '' && scoreMax.value === '') return true
  
  const score = vuln.score_base
  if (score === null || score === undefined) return false
  
  const minOk = scoreMin.value === '' || score >= scoreMin.value
  const maxOk = scoreMax.value === '' || score <= scoreMax.value
  
  return minOk && maxOk
}

const matchesTimelineFocus = (vuln) => {
  if (!timelineFocusFilter.value) return true
  if (timelineFocusFilter.value.type === 'agent') {
    return vuln.agent_name === timelineFocusFilter.value.value
  }
  if (timelineFocusFilter.value.type === 'cve') {
    return vuln.cve_id === timelineFocusFilter.value.value
  }
  return true
}

const filteredVulns = computed(() => {
  if (isServerPaginated.value) {
    return serverVulns.value
  }
  return vulns.value.filter(vuln => {
    return matchesConnection(vuln) &&
           matchesAgent(vuln) &&
           matchesVuln(vuln) &&
           matchesPackage(vuln) &&
           matchesSeverity(vuln) &&
           matchesScore(vuln) &&
           matchesTimelineFocus(vuln)
  })
})

const sortedVulns = computed(() => {
  if (isServerPaginated.value) {
    return serverVulns.value
  }
  if (!sortKey.value) return filteredVulns.value
  return [...filteredVulns.value].sort((a, b) => {
    const cmp = compareValues(a, b, sortKey.value)
    return sortOrder.value === 'asc' ? cmp : -cmp
  })
})

// === KPIs COMPUTADOS PARA VISTA UNIFICADA ===
const kpiCriticalActiveCount = computed(() => {
  if (
    isServerPaginated.value &&
    activePreset.value === 'critical' &&
    !selectedStatus.value &&
    selectedSeverities.value.length === 0 &&
    !timelineFocusFilter.value
  ) {
    return totalItemsCount.value
  }
  const source = timelineFilteredVulnsData.value.length ? timelineFilteredVulnsData.value : filteredVulns.value
  return source.filter(v => (v.severity || '').toUpperCase() === 'CRITICAL' && (v.status || 'ACTIVE').toUpperCase() === 'ACTIVE').length
})

const kpiAvgDwellDays = computed(() => {
  if (timelineFilteredVulnsData.value.length > 0) {
    return timelineAvgDwellDays.value
  }
  const source = filteredVulns.value
  if (!source.length) return 0
  let sum = 0
  let count = 0
  source.forEach(v => {
    if (v.dwell_time_days !== undefined && v.dwell_time_days !== null && !Number.isNaN(Number(v.dwell_time_days))) {
      sum += Number(v.dwell_time_days)
      count += 1
    } else if (v.first_seen && v.last_seen) {
      const diff = new Date(v.last_seen).getTime() - new Date(v.first_seen).getTime()
      if (!Number.isNaN(diff) && diff >= 0) {
        sum += diff / 86400000
        count += 1
      }
    }
  })
  return count > 0 ? sum / count : 0
})

const kpiUniqueAgentsCount = computed(() => {
  if (timelineHasBuilt.value && timelineAgentSummaryList.value.length > 0) {
    return timelineAgentSummaryList.value.length
  }
  const set = new Set(filteredVulns.value.map(v => v.agent_name).filter(Boolean))
  return set.size || agentOptions.value.length
})

const kpiUniqueCvesCount = computed(() => {
  if (timelineHasBuilt.value && timelineCveSummaryList.value.length > 0) {
    return timelineCveSummaryList.value.length
  }
  const set = new Set(filteredVulns.value.map(v => v.cve_id).filter(Boolean))
  return set.size || vulnOptions.value.length
})

// === ACCIONES LINEA DE TIEMPO UNIFICADA ===
const applyTimelineNavigationDefaults = (initialZoom) => {
  if (initialZoom !== undefined) {
    timelineSetZoomLevel(initialZoom)
  }
  timelineJumpToEnd()
}

const refreshUnifiedTimeline = async () => {
  timelineWarningDismissed.value = false
  try {
    const { initialZoom } = await timelineBuild()
    applyTimelineNavigationDefaults(initialZoom)
    // Enriquecer opciones desplegables con datos de la ventana temporal
    const agents = new Set(agentOptions.value)
    const cves = new Set(vulnOptions.value)
    timelineAgentSummaryList.value.forEach(a => agents.add(a.name))
    timelineCveSummaryList.value.forEach(c => cves.add(c.cve_id))
    agentOptions.value = Array.from(agents).sort((a, b) => a.localeCompare(b, 'es', { sensitivity: 'base' }))
    vulnOptions.value = Array.from(cves).sort((a, b) => a.localeCompare(b, 'es', { sensitivity: 'base' }))
  } catch (err) {
    console.error('Error refreshing unified timeline:', err)
  }
}

const rebuildTimelineRange = () => {
  if (!timelineHasBuilt.value) return
  const { initialZoom } = timelineRebuildFromCache()
  applyTimelineNavigationDefaults(initialZoom)
}

const setTimelinePeriod = (value) => {
  timelinePeriod.value = value
  rebuildTimelineRange()
}

watch(timelineCustomDate, () => {
  if (timelinePeriod.value === 'day') {
    rebuildTimelineRange()
  }
})

watch(layoutMode, (newMode) => {
  if (newMode !== 'table' && !timelineHasBuilt.value && isServerPaginated.value) {
    void refreshUnifiedTimeline()
  }
})

const openTimelineModal = (slot, filter = null) => {
  if (filter && filter.agent) {
    const filteredDetails = (slot.details || []).filter(v => v.agent_name === filter.agent)
    timelineSelectedEvent.value = {
      ...slot,
      cardLabel: `${slot.cardLabel} — Equipo: ${filter.agent}`,
      details: filteredDetails,
      total: filteredDetails.length,
      pending: filteredDetails.filter(v => v.status === 'ACTIVE').length,
      resolved: filteredDetails.filter(v => v.status === 'RESOLVED').length
    }
  } else if (filter && filter.cve) {
    const filteredDetails = (slot.details || []).filter(v => v.cve_id === filter.cve)
    timelineSelectedEvent.value = {
      ...slot,
      cardLabel: `${slot.cardLabel} — CVE: ${filter.cve}`,
      details: filteredDetails,
      total: filteredDetails.length,
      pending: filteredDetails.filter(v => v.status === 'ACTIVE').length,
      resolved: filteredDetails.filter(v => v.status === 'RESOLVED').length
    }
  } else {
    timelineSelectedEvent.value = slot
  }
  timelineModalOpen.value = true
}

const toggleTimelineEntityFilter = (type, value) => {
  if (
    timelineFocusFilter.value &&
    timelineFocusFilter.value.type === type &&
    timelineFocusFilter.value.value === value
  ) {
    timelineFocusFilter.value = null
  } else {
    timelineFocusFilter.value = { type, value }
    if (layoutMode.value === 'timeline') {
      layoutMode.value = 'split'
    }
  }
  currentPage.value = 1
  if (isServerPaginated.value) {
    void fetchVulns(false)
  }
}

// === LOGICA DE PAGINACION ===
const totalPages = computed(() => {
  if (isServerPaginated.value) {
    return serverTotalPages.value
  }
  return Math.ceil(sortedVulns.value.length / itemsPerPage.value) || 1
})

const totalItemsCount = computed(() => {
  if (isServerPaginated.value) {
    return serverTotal.value
  }
  return sortedVulns.value.length
})

const paginatedVulns = computed(() => {
  if (isServerPaginated.value) {
    return serverVulns.value
  }
  const start = (currentPage.value - 1) * itemsPerPage.value
  const end = start + itemsPerPage.value
  return sortedVulns.value.slice(start, end)
})

const visiblePages = computed(() => {
  const pages = []
  const total = totalPages.value
  const current = currentPage.value
  const maxNumericButtons = 7

  if (total <= maxNumericButtons) {
    for (let i = 1; i <= total; i++) pages.push(i)
    return pages
  }

  const middleSlots = maxNumericButtons - 2
  pages.push(1)

  let start = Math.max(2, current - Math.floor(middleSlots / 2))
  let end = start + middleSlots - 1

  if (end > total - 1) {
    end = total - 1
    start = end - middleSlots + 1
  }

  if (start > 2) pages.push('left-ellipsis')
  for (let i = start; i <= end; i++) pages.push(i)
  if (end < total - 1) pages.push('right-ellipsis')

  pages.push(total)
  return pages
})

const goToPage = (p) => {
  if (currentPage.value !== p && p >= 1 && p <= totalPages.value) {
    currentPage.value = p
    if (isServerPaginated.value) {
      void fetchVulns(false)
    }
  }
}

const nextPage = () => {
  if (currentPage.value < totalPages.value) {
    currentPage.value++
    if (isServerPaginated.value) {
      void fetchVulns(false)
    }
  }
}

const prevPage = () => {
  if (currentPage.value > 1) {
    currentPage.value--
    if (isServerPaginated.value) {
      void fetchVulns(false)
    }
  }
}

const jumpBackward = () => {
  const target = Math.max(1, currentPage.value - pageJump)
  if (currentPage.value !== target) {
    currentPage.value = target
    if (isServerPaginated.value) {
      void fetchVulns(false)
    }
  }
}

const jumpForward = () => {
  const target = Math.min(totalPages.value, currentPage.value + pageJump)
  if (currentPage.value !== target) {
    currentPage.value = target
    if (isServerPaginated.value) {
      void fetchVulns(false)
    }
  }
}

const onPageSizeChange = () => {
  currentPage.value = 1
  if (isServerPaginated.value) {
    void fetchVulns(false)
  }
}

const onSearchInput = () => {
  if (searchDebounceTimer) clearTimeout(searchDebounceTimer)
  searchDebounceTimer = setTimeout(() => {
    currentPage.value = 1
    if (isServerPaginated.value) {
      void fetchVulns(true)
    } else {
      rebuildTimelineRange()
    }
  }, 300)
}

const clearSearch = () => {
  searchQuery.value = ''
  currentPage.value = 1
  if (isServerPaginated.value) {
    void fetchVulns(true)
  } else {
    rebuildTimelineRange()
  }
}

// Al filtrar o ordenar volvemos a la pagina 1
watch(selectedConnection, () => {
  currentPage.value = 1
  if (isServerPaginated.value) void fetchVulns(true)
  else rebuildTimelineRange()
})
watch(selectedStatus, () => {
  if (selectedStatus.value) {
    activePreset.value = 'custom'
  }
  currentPage.value = 1
  if (isServerPaginated.value) void fetchVulns(true)
  else rebuildTimelineRange()
})
watch(selectedAgents, () => {
  currentPage.value = 1
  if (isServerPaginated.value) void fetchVulns(true)
  else rebuildTimelineRange()
})
watch(selectedVulns, () => {
  currentPage.value = 1
  if (isServerPaginated.value) void fetchVulns(true)
  else rebuildTimelineRange()
})
watch(selectedPackages, () => {
  currentPage.value = 1
  if (isServerPaginated.value) void fetchVulns(true)
  else rebuildTimelineRange()
})
watch(selectedSeverities, () => {
  if (selectedSeverities.value.length > 0) {
    activePreset.value = 'custom'
  }
  currentPage.value = 1
  if (isServerPaginated.value) void fetchVulns(true)
  else rebuildTimelineRange()
}, { deep: true })
watch(scoreMin, () => { currentPage.value = 1; if (!isServerPaginated.value) rebuildTimelineRange() })
watch(scoreMax, () => { currentPage.value = 1; if (!isServerPaginated.value) rebuildTimelineRange() })
watch(sortKey, () => { currentPage.value = 1 })
watch(sortOrder, () => { currentPage.value = 1 })

const sortBy = (key) => {
  if (sortKey.value !== key) {
    sortKey.value = key
    sortOrder.value = 'asc'
  } else if (sortOrder.value === 'asc') {
    sortOrder.value = 'desc'
  } else {
    sortKey.value = ''
    sortOrder.value = ''
  }
  currentPage.value = 1
  if (isServerPaginated.value) {
    void fetchVulns(false)
  }
}

const onConnectionChange = () => {
  selectedAgents.value = []
  selectedVulns.value = []
  selectedPackages.value = []
  selectedSeverities.value = []
  scoreMin.value = ''
  scoreMax.value = ''
  timelineFocusFilter.value = null
  currentPage.value = 1
  if (isServerPaginated.value) {
    void fetchVulns(true)
  } else {
    rebuildTimelineRange()
  }
}

const setPreset = (preset) => {
  activePreset.value = preset
  selectedConnection.value = ''
  selectedAgents.value = []
  selectedVulns.value = []
  selectedPackages.value = []
  selectedSeverities.value = []
  selectedStatus.value = ''
  scoreMin.value = ''
  scoreMax.value = ''
  searchQuery.value = ''
  timelineFocusFilter.value = null
  currentPage.value = 1

  if (isServerPaginated.value) {
    void fetchVulns(true)
  } else {
    rebuildTimelineRange()
  }
}

const clearFilters = () => {
  activePreset.value = 'all'
  selectedConnection.value = ''
  selectedStatus.value = ''
  selectedAgents.value = []
  selectedVulns.value = []
  selectedPackages.value = []
  selectedSeverities.value = []
  scoreMin.value = ''
  scoreMax.value = ''
  searchQuery.value = ''
  timelineFocusFilter.value = null
  currentPage.value = 1
  if (isServerPaginated.value) {
    void fetchVulns(true)
  } else {
    rebuildTimelineRange()
  }
}

const fetchVulns = async (refreshTimeline = true) => {
  loading.value = true
  error.value = ''
  try {
    const params = {
      page: currentPage.value,
      pageSize: itemsPerPage.value,
      sortBy: sortKey.value || 'detected_at',
      sortOrder: sortOrder.value || 'desc',
    }

    if (selectedConnection.value) {
      params.connectionId = selectedConnection.value
    }

    if (selectedStatus.value) {
      params.status = selectedStatus.value
    } else if (activePreset.value === 'critical') {
      params.status = 'ACTIVE'
    }

    if (selectedSeverities.value.length > 0 && selectedSeverities.value.length < severityOptions.value.length) {
      params.severity = selectedSeverities.value.join(',')
    } else if (activePreset.value === 'critical' && selectedSeverities.value.length === 0) {
      params.severity = 'CRITICAL'
    }

    if (searchQuery.value && searchQuery.value.trim()) {
      params.search = searchQuery.value.trim()
    }

    if (selectedAgents.value.length === 1) {
      params.agentName = selectedAgents.value[0]
    } else if (timelineFocusFilter.value?.type === 'agent') {
      params.agentName = timelineFocusFilter.value.value
    }

    if (selectedVulns.value.length === 1) {
      params.cveId = selectedVulns.value[0]
    } else if (timelineFocusFilter.value?.type === 'cve') {
      params.cveId = timelineFocusFilter.value.value
    }

    if (selectedPackages.value.length === 1) {
      params.packageName = selectedPackages.value[0]
    }

    const res = await vulnService.getVulns(params)

    if (res?.data) {
      if (res.data.items !== undefined) {
        // Respuesta paginada server-side
        isServerPaginated.value = true
        serverVulns.value = res.data.items || []
        serverTotal.value = res.data.total || 0
        serverTotalPages.value = res.data.total_pages || 1
        currentPage.value = res.data.page || 1
        vulns.value = res.data.items || []

        if (refreshTimeline && layoutMode.value !== 'table') {
          void refreshUnifiedTimeline()
        }
      } else if (Array.isArray(res.data)) {
        // Lista directa (compatibilidad hacia atrás y pruebas unitarias con mock)
        isServerPaginated.value = false
        vulns.value = res.data
        serverTotal.value = res.data.length
        serverTotalPages.value = Math.ceil(res.data.length / itemsPerPage.value) || 1

        if (refreshTimeline) {
          const { initialZoom } = timelineBuildFromVulns(res.data)
          applyTimelineNavigationDefaults(initialZoom)
        }
      } else {
        vulns.value = []
        serverTotal.value = 0
        serverTotalPages.value = 1
      }
      updateFilterOptions()
    } else {
      vulns.value = []
      serverTotal.value = 0
      serverTotalPages.value = 1
    }
  } catch (err) {
    console.error('Error fetching vulns:', err)
  } finally {
    loading.value = false
  }
}

const fetchConnections = async () => {
  try {
    const res = await wazuhService.getConnections()
    connections.value = res?.data || []
  } catch (err) {
    console.error('Error fetching connections:', err)
    connections.value = []
  }
}

const syncVulns = async () => {
  syncing.value = true
  error.value = ''
  try {
    await vulnService.syncVulns()
    await fetchVulns(true)
  } catch (err) {
    error.value = 'Error durante la sincronización con Wazuh. Verifica tu configuración en Admin Wazuh.'
  } finally {
    syncing.value = false
  }
}

const formatDate = (dateString) => {
  if (!dateString) return 'N/A'
  const d = new Date(dateString)
  return d.toLocaleDateString('es-ES', { 
    day: '2-digit', month: 'short', year: 'numeric', 
    hour: '2-digit', minute: '2-digit' 
  })
}

const isNew = (firstSeenDate) => {
  if (!firstSeenDate) return false
  const firstSeenMs = new Date(firstSeenDate).getTime()
  if (Number.isNaN(firstSeenMs)) return false
  const diffTime = Math.abs(Date.now() - firstSeenMs)
  return diffTime <= 24 * 60 * 60 * 1000
}

const getSeverityClass = (severity) => {
  if (!severity) return 'badge badge-low'
  const s = severity.toLowerCase()
  if (['critical', 'high', 'alta', 'critica'].includes(s)) return 'badge badge-critical'
  if (['medium', 'media'].includes(s)) return 'badge badge-medium'
  return 'badge badge-low'
}

const getSeverityBadgeClass = (severity) => {
  const s = severity.toLowerCase()
  if (['critical', 'critica'].includes(s)) return 'badge-critical'
  if (['high', 'alta'].includes(s)) return 'badge-high'
  if (['medium', 'media'].includes(s)) return 'badge-medium'
  return 'badge-low'
}

const isRecentlySeen = (lastSeenDate) => {
  if (!lastSeenDate) return false
  const now = new Date()
  const lastSeen = new Date(lastSeenDate)
  const diffMinutes = Math.floor((now - lastSeen) / (1000 * 60))
  return diffMinutes <= 60 // Visto en la última hora
}

const getTimelineProgress = (vuln) => {
  if (vuln.dwell_time_days !== undefined && vuln.total_age_days !== undefined && vuln.total_age_days > 0) {
    if (vuln.dwell_time_days === 0) return 0
    return Math.min(100, Math.max(5, (vuln.dwell_time_days / vuln.total_age_days) * 100))
  }
  if (vuln.first_seen && vuln.last_seen) {
    const first = new Date(vuln.first_seen).getTime()
    const last = new Date(vuln.last_seen).getTime()
    const diff = last - first
    if (diff <= 0) return 0
    const age = Math.max(1, Date.now() - first)
    return Math.min(100, Math.max(5, (diff / age) * 100 || 50))
  }
  return 0
}

const timeAgo = (date) => {
  if (!date) return 'N/A'
  const seconds = Math.floor((new Date() - new Date(date)) / 1000)
  
  let interval = seconds / 31536000
  if (interval > 1) return `Hace ${Math.floor(interval)} años`
  
  interval = seconds / 2592000
  if (interval > 1) return `Hace ${Math.floor(interval)} meses`
  
  interval = seconds / 86400
  if (interval > 1) return `Hace ${Math.floor(interval)} días`
  
  interval = seconds / 3600
  if (interval > 1) return `Hace ${Math.floor(interval)} horas`
  
  interval = seconds / 60
  if (interval > 1) return `Hace ${Math.floor(interval)} min`
  
  return 'Justo ahora'
}

onMounted(() => {
  void fetchConnections()
  void fetchVulns()
})
</script>

<style scoped>
.visual-timeline {
  display: flex;
  flex-direction: column;
  gap: 0.5rem;
  padding: 0.5rem 0;
  min-width: 180px;
}

.timeline-point {
  display: flex;
  align-items: center;
  gap: 0.75rem;
}

.point-marker {
  width: 22px;
  height: 22px;
  border-radius: 50%;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.start .point-marker {
  background-color: #f3f4f6;
  color: #6b7280;
  border: 1px solid #e5e7eb;
}

.end .point-marker {
  background-color: rgba(59, 130, 246, 0.1);
  color: #3b82f6;
  border: 1px solid rgba(59, 130, 246, 0.2);
}

.point-content {
  display: flex;
  flex-direction: column;
  line-height: 1.2;
}

.point-title {
  font-size: 0.7rem;
  text-transform: uppercase;
  letter-spacing: 0.025em;
  color: #9ca3af;
  font-weight: 600;
}

.point-time {
  font-size: 0.85rem;
  color: var(--text-main);
  font-weight: 500;
}

.timeline-track {
  background-color: #f3f4f6;
  border-radius: 2px;
  margin-left: 10px;
  width: 2px;
  height: 12px;
  position: relative;
}

.track-progress {
  position: absolute;
  top: 0;
  left: 0;
  width: 100%;
  background-color: #3b82f6;
  border-radius: 2px;
}

.pulse-radar {
  position: relative;
}

.pulse-radar::after {
  content: '';
  position: absolute;
  width: 100%;
  height: 100%;
  border-radius: 50%;
  background-color: #3b82f6;
  opacity: 0.4;
  animation: radar-pulse 2s infinite;
}

@keyframes radar-pulse {
  0% { transform: scale(1); opacity: 0.4; }
  100% { transform: scale(2.5); opacity: 0; }
}

.header-actions {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 2rem;
}

.title {
  font-size: 1.75rem;
  font-weight: 700;
  color: var(--text-main);
  margin-bottom: 0.25rem;
}

.subtitle {
  color: var(--text-muted);
  font-size: 0.95rem;
}

.dashboard-toolbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 1rem;
  margin-bottom: 0.75rem;
  flex-wrap: wrap;
}

.search-box {
  position: relative;
  display: flex;
  align-items: center;
  flex: 1;
  max-width: 460px;
  min-width: 260px;
}

.search-box .search-icon {
  position: absolute;
  left: 0.85rem;
  color: var(--text-muted);
  pointer-events: none;
}

.search-box .search-input {
  width: 100%;
  padding: 0.55rem 2.2rem 0.55rem 2.4rem;
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  color: var(--text-main);
  font-size: 0.85rem;
  transition: all 0.2s;
}

.search-box .search-input:focus {
  outline: none;
  border-color: var(--primary);
  box-shadow: 0 0 0 2px rgba(16, 185, 129, 0.15);
}

.btn-clear-search {
  position: absolute;
  right: 0.6rem;
  background: transparent;
  border: none;
  color: var(--text-muted);
  cursor: pointer;
  padding: 0.2rem 0.4rem;
  font-size: 0.8rem;
  border-radius: 4px;
}

.btn-clear-search:hover {
  color: var(--text-main);
}

.pagination-info-group {
  display: flex;
  align-items: center;
  gap: 1.25rem;
  flex-wrap: wrap;
}

.page-size-selector {
  display: flex;
  align-items: center;
  gap: 0.4rem;
  font-size: 0.82rem;
  color: var(--text-muted);
}

.select-page-size {
  width: auto;
  cursor: pointer;
}

.table-wrapper {
  overflow-x: auto;
}

.vuln-table {
  width: 100%;
  border-collapse: collapse;
  text-align: left;
  font-size: 0.9rem;
}

.vuln-table th {
  background-color: var(--bg-panel);
  padding: 0.85rem 1.2rem;
  font-weight: 600;
  color: var(--text-muted);
  font-size: 0.75rem;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  border-bottom: 1px solid var(--border);
  cursor: pointer;
  user-select: none;
  transition: color 0.15s;
}

.vuln-table th:hover {
  color: var(--text-main);
}

.sort-indicator {
  display: inline-block;
  vertical-align: middle;
  margin-left: 0.25rem;
}

.rotate-180 {
  transform: rotate(180deg);
}

.vuln-table td {
  padding: 1rem 1.2rem;
  border-bottom: 1px solid var(--border);
  color: var(--text-main);
  vertical-align: middle;
}

.vuln-table tr:hover td {
  background-color: var(--bg-hover);
}

.font-medium {
  font-weight: 500;
}

.text-black {
  color: var(--text-main);
  font-family: monospace;
}

.agent-info {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  color: var(--text-main);
}

.agent-info svg {
  color: var(--text-muted);
}

.package-info {
  display: flex;
  flex-direction: column;
}

.pkg-name {
  font-weight: 500;
}

.pkg-version {
  font-size: 0.75rem;
  color: var(--text-muted);
}

.badge {
  display: inline-block;
  padding: 0.25rem 0.6rem;
  border-radius: 9999px;
  font-size: 0.75rem;
  font-weight: 600;
  text-align: center;
}

.badge-critical {
  background-color: rgba(239, 68, 68, 0.15);
  color: var(--danger);
  border: 1px solid rgba(239, 68, 68, 0.2);
}

.badge-medium {
  background-color: rgba(245, 158, 11, 0.15);
  color: var(--warning);
  border: 1px solid rgba(245, 158, 11, 0.2);
}

.badge-low {
  background-color: rgba(16, 185, 129, 0.15);
  color: var(--primary);
  border: 1px solid rgba(16, 185, 129, 0.2);
}

.empty-state {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 5rem 2rem;
  color: var(--text-muted);
}

.spinner-box, .shield-box {
  margin-bottom: 1rem;
}

.alert {
  padding: 1rem;
  border-radius: var(--radius-sm);
  margin-bottom: 1.5rem;
  font-size: 0.9rem;
  display: flex;
  align-items: center;
  gap: 0.5rem;
  font-weight: 500;
}
.alert-danger {
  color: var(--danger);
  background-color: var(--danger-bg);
  border: 1px solid rgba(239, 68, 68, 0.3);
}

/* PAGINACION */
.pagination-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 1rem 1.5rem;
  border-bottom: 1px solid var(--border);
  background-color: var(--bg-panel);
}

.pagination-info {
  font-size: 0.85rem;
  font-weight: 500;
  color: var(--text-muted);
}

.pagination-controls-bottom {
  display: flex;
  justify-content: flex-end;
  align-items: center;
  padding: 1rem 1.5rem;
  border-top: 1px solid var(--border);
  background-color: var(--bg-card);
}

.pagination-nav {
  display: flex;
  align-items: center;
  gap: 0.35rem;
}

.page-numbers {
  display: flex;
  gap: 0.2rem;
}

.btn-icon-page {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  background: transparent;
  border: 1px solid var(--border);
  color: var(--text-main);
  border-radius: 6px;
  cursor: pointer;
  transition: all 0.2s;
}

.btn-icon-page:hover:not(:disabled) {
  background-color: var(--bg-hover);
  border-color: var(--text-muted);
}

.btn-icon-page:disabled {
  opacity: 0.3;
  cursor: not-allowed;
  border-color: transparent;
}

.btn-page {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 28px;
  height: 28px;
  padding: 0 0.25rem;
  border: 1px solid transparent;
  background: transparent;
  color: var(--text-muted);
  border-radius: 6px;
  font-size: 0.8rem;
  font-weight: 500;
  cursor: pointer;
  transition: all 0.2s;
}

.btn-page:hover:not(.active) {
  background-color: var(--bg-hover);
  color: var(--text-main);
}

.btn-page.active {
  background-color: var(--primary);
  color: #000;
}

.filter-toggle-bar {
  display: flex;
  justify-content: flex-end;
  align-items: center;
  gap: 0.5rem;
}

.btn-preset {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  padding: 0.55rem 0.85rem;
  background-color: var(--bg-dark);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  color: var(--text-muted);
  cursor: pointer;
  font-size: 0.82rem;
  font-weight: 500;
  transition: all 0.2s ease;
}

.btn-preset:hover {
  background-color: var(--bg-hover);
  color: var(--text-main);
  border-color: var(--border);
}

.btn-preset-active {
  background-color: rgba(34, 197, 94, 0.15);
  color: var(--primary);
  border-color: var(--primary);
  font-weight: 600;
}

.btn-filter-toggle {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  padding: 0.5rem 0.85rem;
  background: transparent;
  border: 1px solid var(--border);
  color: var(--text-muted);
  border-radius: 6px;
  font-size: 0.85rem;
  cursor: pointer;
  transition: all 0.2s;
  font-weight: 500;
}

.btn-filter-toggle:hover {
  background-color: var(--bg-hover);
  border-color: var(--text-muted);
  color: var(--text-main);
}

.btn-filter-toggle svg {
  width: 16px;
  height: 16px;
}

.btn-clear-filters {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  padding: 0.5rem 0.85rem;
  background: transparent;
  border: 1px solid var(--border);
  color: var(--text-muted);
  border-radius: 6px;
  font-size: 0.85rem;
  cursor: pointer;
  transition: all 0.2s;
  font-weight: 500;
}

.btn-clear-filters:hover {
  background-color: var(--bg-hover);
  border-color: var(--danger);
  color: var(--danger);
}

.btn-clear-filters svg {
  width: 16px;
  height: 16px;
}

.pagination-ellipsis {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 20px;
  color: var(--text-muted);
  font-size: 0.8rem;
  font-weight: 600;
}

/* FILTER PANEL STYLES */
.filter-panel { 
  padding: 0; 
  margin-bottom: 1.5rem; 
  overflow: visible; 
}

.filter-row { 
  display: grid; 
  grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); 
  align-items: center; 
}

.f-group { 
  display: flex; 
  flex-direction: column; 
  padding: 1rem 1.2rem; 
  border-right: 1px solid var(--border); 
}

.f-group:last-child { 
  border-right: none; 
}

.f-group > label,
.f-group > .filter-label {
  font-size: 0.7rem; 
  font-weight: 700; 
  color: var(--text-muted); 
  text-transform: uppercase; 
  margin-bottom: 0.5rem; 
}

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

.filter-input, .dd-btn { 
  width: 100%; 
  padding: 0.55rem 0.8rem; 
  border: 1px solid var(--border); 
  background: var(--bg-dark); 
  border-radius: var(--radius-sm); 
  color: var(--text-main); 
  cursor: pointer; 
  font-size: 0.85rem;
}

.filter-input:disabled, .dd-btn:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}

.filter-input-sm {
  width: 100%;
  padding: 0.45rem 0.6rem;
  border: 1px solid var(--border);
  background: var(--bg-dark);
  border-radius: var(--radius-sm);
  color: var(--text-main);
  font-size: 0.8rem;
}

.range-inputs {
  display: flex;
  align-items: center;
  gap: 0.4rem;
}

.range-inputs span {
  color: var(--text-muted);
  font-weight: 600;
}

.popover-wrap { 
  position: relative; 
}

.dd-btn { 
  display: flex; 
  justify-content: space-between; 
}

.dd-panel { 
  position: absolute; 
  top: calc(100% + 6px); 
  left: 0; 
  width: 280px; 
  border: 1px solid var(--border); 
  border-radius: var(--radius-md); 
  background: var(--bg-panel); 
  z-index: 20; 
  overflow: hidden; 
  box-shadow: 0 4px 12px rgba(0, 0, 0, 0.15);
}

.dd-search { 
  width: 100%; 
  border: none; 
  border-bottom: 1px solid var(--border); 
  padding: 0.65rem 0.9rem; 
  background: var(--bg-hover); 
  color: var(--text-main); 
}

.dd-actions { 
  display: flex; 
  justify-content: space-between; 
  padding: 0.5rem 0.9rem; 
  border-bottom: 1px solid var(--border); 
  font-size: 0.75rem; 
  color: var(--primary); 
}

.dd-actions span { 
  cursor: pointer; 
}

.dd-actions span:hover {
  text-decoration: underline;
}

.dd-list { 
  max-height: 220px; 
  overflow-y: auto; 
}

.dd-item { 
  display: flex; 
  gap: 0.6rem; 
  padding: 0.5rem 0.9rem; 
  font-size: 0.82rem; 
  cursor: pointer;
  align-items: center;
}

.dd-item:hover {
  background: var(--bg-hover);
}

.badge-mini {
  padding: 0.15rem 0.5rem;
  border-radius: 4px;
  font-size: 0.7rem;
  font-weight: 700;
  text-transform: uppercase;
}

.badge-critical {
  background: rgba(220, 38, 38, 0.15);
  color: #dc2626;
}

.badge-high {
  background: rgba(234, 88, 12, 0.15);
  color: #ea580c;
}

.badge-medium {
  background: rgba(234, 179, 8, 0.15);
  color: #eab308;
}

.badge-low {
  background: rgba(59, 130, 246, 0.15);
  color: #3b82f6;
}

/* Unified Console Layout & Filter Strip */
.title-row {
  display: flex;
  align-items: center;
  gap: 0.65rem;
  flex-wrap: wrap;
}

.unified-badge {
  font-size: 0.72rem;
  font-weight: 700;
  padding: 0.18rem 0.6rem;
  border-radius: 999px;
  background: rgba(110, 164, 42, 0.12);
  color: var(--primary-hover);
  border: 1px solid rgba(110, 164, 42, 0.35);
}

.header-right-actions {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  flex-wrap: wrap;
}

.layout-switcher {
  display: flex;
  background: var(--bg-panel);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 3px;
  gap: 3px;
  box-shadow: var(--shadow-sm);
}

.layout-btn {
  border: none;
  background: transparent;
  color: var(--text-muted);
  font-size: 0.78rem;
  font-weight: 700;
  padding: 0.42rem 0.75rem;
  border-radius: 4px;
  cursor: pointer;
  transition: all 0.16s ease;
  white-space: nowrap;
}

.layout-btn:hover {
  color: var(--text-main);
}

.layout-btn.active {
  background: var(--primary);
  color: #ffffff;
  box-shadow: 0 2px 6px var(--primary-glow);
}

.active-filters-strip {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 0.5rem;
  padding: 0.6rem 0.9rem;
  margin-bottom: 1.15rem;
  background: var(--bg-panel);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  font-size: 0.78rem;
}

.afs-label {
  font-weight: 700;
  color: var(--text-muted);
}

.afs-pill {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  padding: 0.22rem 0.6rem;
  border-radius: 999px;
  font-weight: 700;
  font-size: 0.73rem;
}

.pill-default {
  background: var(--bg-dark);
  color: var(--text-main);
  border: 1px solid var(--border);
}

.pill-primary {
  background: rgba(110, 164, 42, 0.14);
  color: var(--primary-hover);
  border: 1px solid rgba(110, 164, 42, 0.35);
}

.pill-danger {
  background: var(--danger-bg);
  color: var(--danger);
  border: 1px solid rgba(220, 38, 38, 0.3);
}

.afs-remove {
  border: none;
  background: transparent;
  color: inherit;
  font-weight: 800;
  cursor: pointer;
  padding: 0 0.15rem;
  line-height: 1;
}

.afs-sync-badge {
  margin-left: auto;
  font-size: 0.72rem;
  font-weight: 700;
  color: #1d4ed8;
  background: rgba(59, 130, 246, 0.1);
  border: 1px solid rgba(59, 130, 246, 0.25);
  padding: 0.2rem 0.55rem;
  border-radius: 999px;
}

@media (max-width: 1400px) {
  .filter-row { 
    grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); 
  }
}

@media (max-width: 1100px) {
  .filter-row { 
    grid-template-columns: 1fr 1fr; 
  }
  .f-group { 
    border-right: none; 
    border-bottom: 1px solid var(--border); 
  }
}
</style>
