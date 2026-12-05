import { computed, ref } from 'vue'
import vulnService from '../../../application/services/vulnService'
import {
  DAY_MS,
  HOUR_MS,
  alignHour,
  fmtDDMM,
  fmtHour,
  fmtYear,
  getSeverityCategory,
  getSeverityWeight
} from './timelineFormatters'

const LIMIT = 2000

const startOfLocalDay = ms => {
  const date = new Date(ms)
  date.setHours(0, 0, 0, 0)
  return date.getTime()
}

const initialZoomForPeriod = period => {
  if (period === '7d') return 2
  if (period === '24h') return 4
  if (period === 'day') return 5
  return 0
}

export default function useTimelineData({
  selectedConnection,
  selectedAgents,
  selectedVulns,
  period,
  customDate,
  activeZoom,
  getConnectionName,
  selectedPackages = null,
  selectedSeverities = null,
  selectedStatus = null,
  searchQuery = null,
  scoreMin = null,
  scoreMax = null,
  activePreset = null,
  allowAllConnections = false
}) {
  const loading = ref(false)
  const hasBuilt = ref(false)
  const filteredVulnsData = ref([])
  const changeEvents = ref([])
  const latestSnap = ref({ total: 0, pending: 0, resolved: 0 })
  const rangeStartMs = ref(0)
  const rangeEndMs = ref(0)
  const errorMessage = ref('')
  const warningMessage = ref('')
  const isTruncated = ref(false)
  const snapshotCache = ref(new Map())
  const rawVulnsSnapshot = ref([])

  const computeRange = vulns => {
    const now = new Date()
    let start = new Date(0)
    let end = now

    if (period.value === '24h') start = new Date(now.getTime() - DAY_MS)
    if (period.value === '7d') start = new Date(now.getTime() - 7 * DAY_MS)
    if (period.value === '30d') start = new Date(now.getTime() - 30 * DAY_MS)

    if (period.value === 'day') {
      start = new Date(`${customDate.value}T00:00:00`)
      end = new Date(`${customDate.value}T23:59:59`)
    }

    if (period.value === 'all' && vulns.length > 0) {
      const earliest = vulns
        .map(vuln => new Date(vuln.first_seen).getTime())
        .filter(ms => !Number.isNaN(ms))
        .sort((a, b) => a - b)[0]
      if (earliest) {
        start = new Date(earliest)
      }
    }

    return { start, end }
  }

  const summarizeChanges = (startMs, endMs) => {
    let hasDetection = false
    let hasResolution = false

    for (const event of changeEvents.value) {
      if (event.ms < startMs) continue
      if (event.ms > endMs) break
      if (event.kind === 'detection') hasDetection = true
      if (event.kind === 'resolution') hasResolution = true
      if (hasDetection && hasResolution) break
    }

    return { hasDetection, hasResolution }
  }

  const getVulnerabilityStateAtTime = (vuln, ms) => {
    const firstSeenMs = new Date(vuln.first_seen).getTime()
    if (Number.isNaN(firstSeenMs) || firstSeenMs > ms) {
      return null // Vulnerability not yet seen
    }

    let state = 'ACTIVE'
    let resolvedAt = null

    for (const historyItem of vuln.historySorted) {
      const historyMs = new Date(historyItem.timestamp).getTime()
      if (Number.isNaN(historyMs) || historyMs > ms) break
      if (historyItem.action === 'RESOLVED') {
        state = 'RESOLVED'
        resolvedAt = historyItem.timestamp
      } else {
        state = 'ACTIVE'
        resolvedAt = null
      }
    }

    return { state, resolvedAt }
  }

  const buildSnapshotDetails = (vulns, ms) => {
    const details = []

    vulns.forEach(vuln => {
      const vulnState = getVulnerabilityStateAtTime(vuln, ms)
      if (!vulnState) return

      details.push({
        ...vuln,
        status: vulnState.state,
        resolved_at: vulnState.resolvedAt,
        connection_name: vulnState.connection_name || getConnectionName()
      })
    })

    return details
  }

  const snapshotAt = ms => {
    if (snapshotCache.value.has(ms)) {
      return snapshotCache.value.get(ms)
    }

    const details = buildSnapshotDetails(filteredVulnsData.value, ms)

    let total = 0
    let pending = 0
    let resolved = 0

    details.forEach(vuln => {
      total += 1
      if (vuln.status === 'ACTIVE') pending += 1
      else resolved += 1
    })

    const snapshot = { total, pending, resolved, details }
    snapshotCache.value.set(ms, snapshot)
    return snapshot
  }

  const getTimelineEventInSlot = (vuln, startMs, endMs) => {
    const candidates = []

    const firstSeenMs = new Date(vuln.first_seen).getTime()
    if (!Number.isNaN(firstSeenMs) && firstSeenMs >= startMs && firstSeenMs <= endMs) {
      candidates.push({
        at: vuln.first_seen,
        label: 'DETECTED_APP',
        source: 'first_seen'
      })
    }

    for (const historyItem of vuln.historySorted) {
      const historyMs = new Date(historyItem.timestamp).getTime()
      if (Number.isNaN(historyMs) || historyMs < startMs || historyMs > endMs) continue

      if (['DETECTED', 'REOPENED', 'RESOLVED'].includes(historyItem.action)) {
        candidates.push({
          at: historyItem.timestamp,
          label: historyItem.action,
          source: 'history'
        })
      }
    }

    if (!candidates.length) return null

    candidates.sort((a, b) => new Date(a.at).getTime() - new Date(b.at).getTime())
    return candidates[0]
  }

  const getSlotType = (summary) => {
    if (summary.hasDetection && summary.hasResolution) return 'mixed'
    if (summary.hasDetection) return 'detection'
    if (summary.hasResolution) return 'resolution'
    return 'none'
  }

  const getSlotDetails = (snapshot, startMs, endMs) => {
    if (!snapshot) return []
    // Solo incluir vulnerabilidades que tienen un evento EN este slot específico
    return snapshot.details
      .map(vuln => {
        const timelineEvent = getTimelineEventInSlot(vuln, startMs, endMs)
        return {
          ...vuln,
          timeline_event_at: timelineEvent?.at ?? null,
          timeline_event_label: timelineEvent?.label ?? null,
          timeline_event_source: timelineEvent?.source ?? null
        }
      })
      .filter(vuln => vuln.timeline_event_at !== null) // Solo vulnerabilidades con eventos reales
  }

  const createSlot = (startMs, endMs, summary, snapshot, slotHours) => {
    const painted = summary.hasDetection || summary.hasResolution
    const type = getSlotType(summary)
    const details = getSlotDetails(snapshot, startMs, endMs)

    // Contadores basados en vulnerabilidades con eventos, no en snapshot completo
    const total = details.length
    const pending = details.filter(v => v.status === 'ACTIVE').length
    const resolved = details.filter(v => v.status === 'RESOLVED').length

    // Agrupación por Agente dentro de este slot
    const byAgent = {}
    // Agrupación por CVE dentro de este slot
    const byCve = {}

    details.forEach(vuln => {
      // Por Agente
      const agent = vuln.agent_name || 'Desconocido'
      if (!byAgent[agent]) {
        byAgent[agent] = {
          agent_name: agent,
          total: 0,
          pending: 0,
          resolved: 0,
          type: 'detection',
          details: [],
          cves: new Set(),
          severities: { critical: 0, high: 0, medium: 0, low: 0 }
        }
      }
      byAgent[agent].total += 1
      if (vuln.status === 'ACTIVE') byAgent[agent].pending += 1
      else byAgent[agent].resolved += 1
      byAgent[agent].details.push(vuln)
      if (vuln.cve_id) byAgent[agent].cves.add(vuln.cve_id)

      const sevCat = getSeverityCategory(vuln.severity)
      byAgent[agent].severities[sevCat] = (byAgent[agent].severities[sevCat] || 0) + 1

      // Por CVE
      const cve = vuln.cve_id || 'Sin CVE'
      if (!byCve[cve]) {
        byCve[cve] = {
          cve_id: cve,
          total: 0,
          pending: 0,
          resolved: 0,
          severity: vuln.severity,
          type: 'detection',
          details: [],
          agents: new Set()
        }
      }
      byCve[cve].total += 1
      if (vuln.status === 'ACTIVE') byCve[cve].pending += 1
      else byCve[cve].resolved += 1
      byCve[cve].details.push(vuln)
      if (vuln.agent_name) byCve[cve].agents.add(vuln.agent_name)
    })

    // Calcular tipo final (detection, resolution, mixed) por agente y cve
    Object.keys(byAgent).forEach(agent => {
      const g = byAgent[agent]
      g.type = g.pending > 0 && g.resolved > 0 ? 'mixed' : (g.pending > 0 ? 'detection' : 'resolution')
      g.cves = Array.from(g.cves)
    })

    Object.keys(byCve).forEach(cve => {
      const g = byCve[cve]
      g.type = g.pending > 0 && g.resolved > 0 ? 'mixed' : (g.pending > 0 ? 'detection' : 'resolution')
      g.agents = Array.from(g.agents)
    })

    return {
      startMs,
      endMs,
      painted,
      type,
      total,
      pending,
      resolved,
      details,
      byAgent,
      byCve,
      tickLabel: slotHours >= 24 ? fmtDDMM(startMs) : fmtHour(startMs),
      cardLabel: slotHours >= 24
        ? `${fmtDDMM(startMs)} ${fmtYear(startMs)}`
        : `${fmtDDMM(startMs)} ${fmtHour(startMs)}`
    }
  }

  const allSlots = computed(() => {
    if (!hasBuilt.value || !rangeStartMs.value || !rangeEndMs.value) return []

    const slots = []
    const slotMs = activeZoom.value.slotHours * HOUR_MS
    const isDayGranularity = activeZoom.value.slotHours >= 24
    const baseStartMs = isDayGranularity ? startOfLocalDay(rangeStartMs.value) : rangeStartMs.value
    const totalSlotCount = Math.max(1, Math.ceil((rangeEndMs.value - baseStartMs + 1) / slotMs))

    for (let index = 0; index < totalSlotCount; index++) {
      const startMs = baseStartMs + index * slotMs
      const endMs = Math.min(rangeEndMs.value, startMs + slotMs - 1)
      const summary = summarizeChanges(startMs, endMs)
      const painted = summary.hasDetection || summary.hasResolution
      
      // Solo crear slot si hay eventos reales (detecciones o resoluciones)
      if (painted) {
        const snapshot = snapshotAt(endMs)
        slots.push(createSlot(startMs, endMs, summary, snapshot, activeZoom.value.slotHours))
      }
    }

    return slots
  })

  const agentSummaryList = computed(() => {
    if (!hasBuilt.value || !filteredVulnsData.value.length) return []

    const map = new Map()

    filteredVulnsData.value.forEach(vuln => {
      const name = vuln.agent_name || 'Desconocido'
      if (!map.has(name)) {
        map.set(name, {
          name,
          totalVulns: 0,
          activeVulns: 0,
          resolvedVulns: 0,
          cves: new Set(),
          severities: { critical: 0, high: 0, medium: 0, low: 0 }
        })
      }
      const entry = map.get(name)
      entry.totalVulns += 1
      if (vuln.status === 'RESOLVED') {
        entry.resolvedVulns += 1
      } else {
        entry.activeVulns += 1
      }
      if (vuln.cve_id) entry.cves.add(vuln.cve_id)
      const cat = getSeverityCategory(vuln.severity)
      entry.severities[cat] = (entry.severities[cat] || 0) + 1
    })

    return Array.from(map.values())
      .map(entry => ({
        ...entry,
        cves: Array.from(entry.cves)
      }))
      .sort((a, b) => {
        if (b.activeVulns !== a.activeVulns) return b.activeVulns - a.activeVulns
        return b.totalVulns - a.totalVulns
      })
  })

  const cveSummaryList = computed(() => {
    if (!hasBuilt.value || !filteredVulnsData.value.length) return []

    const map = new Map()

    filteredVulnsData.value.forEach(vuln => {
      const cveId = vuln.cve_id || 'Sin CVE'
      if (!map.has(cveId)) {
        map.set(cveId, {
          cve_id: cveId,
          severity: vuln.severity,
          severityCategory: getSeverityCategory(vuln.severity),
          severityWeight: getSeverityWeight(vuln.severity),
          totalOccurrences: 0,
          activeOccurrences: 0,
          resolvedOccurrences: 0,
          affectedAgents: new Set(),
          package_name: vuln.package_name || null
        })
      }
      const entry = map.get(cveId)
      entry.totalOccurrences += 1
      if (vuln.status === 'RESOLVED') {
        entry.resolvedOccurrences += 1
      } else {
        entry.activeOccurrences += 1
      }
      if (vuln.agent_name) entry.affectedAgents.add(vuln.agent_name)
    })

    return Array.from(map.values())
      .map(entry => ({
        ...entry,
        affectedAgents: Array.from(entry.affectedAgents)
      }))
      .sort((a, b) => {
        if (b.severityWeight !== a.severityWeight) return b.severityWeight - a.severityWeight
        if (b.activeOccurrences !== a.activeOccurrences) return b.activeOccurrences - a.activeOccurrences
        return b.affectedAgents.length - a.affectedAgents.length
      })
  })

  const paintedCount = computed(() => allSlots.value.filter(slot => slot.painted).length)

  const evaluateTruncation = (data) => {
    if (data.length >= LIMIT) {
      isTruncated.value = true
      warningMessage.value = `Se alcanzaron ${LIMIT} registros. El analisis puede estar truncado. Te recomendamos acotar el rango de fechas (24H o 7D) o filtrar por agentes específicos para asegurar la visualización completa.`
    } else {
      isTruncated.value = false
      warningMessage.value = ''
    }
  }

  const buildFetchParams = () => {
    const params = {
      limit: LIMIT
    }

    if (selectedConnection.value !== '' && selectedConnection.value !== null && selectedConnection.value !== undefined) {
      params.connectionId = selectedConnection.value
    } else if (!allowAllConnections) {
      params.connectionId = selectedConnection.value
    }

    if (selectedStatus?.value) {
      params.status = selectedStatus.value
    } else if (activePreset?.value === 'critical') {
      params.status = 'ACTIVE'
    }

    if (selectedSeverities?.value?.length > 0 && selectedSeverities.value.length < 4) {
      params.severity = selectedSeverities.value.join(',')
    } else if (activePreset?.value === 'critical' && (!selectedSeverities || selectedSeverities.value.length === 0)) {
      params.severity = 'CRITICAL'
    }

    if (searchQuery?.value?.trim()) {
      params.search = searchQuery.value.trim()
    }

    if (selectedAgents.value.length === 1) {
      params.agentName = selectedAgents.value[0]
    }
    if (selectedVulns.value.length === 1) {
      params.cveId = selectedVulns.value[0]
    }
    if (selectedPackages?.value?.length === 1) {
      params.packageName = selectedPackages.value[0]
    }

    return params
  }

  const fetchConnectionVulns = async () => {
    const response = await vulnService.getVulns(buildFetchParams())

    const raw = response?.data
    const data = Array.isArray(raw) ? raw : (Array.isArray(raw?.items) ? raw.items : [])

    evaluateTruncation(data)

    return data
  }

  const resetBuildState = () => {
    loading.value = true
    hasBuilt.value = false
    errorMessage.value = ''
    warningMessage.value = ''
    isTruncated.value = false
    changeEvents.value = []
    filteredVulnsData.value = []
    snapshotCache.value.clear()
  }

  const matchesOptionalFilters = (vuln) => {
    if (allowAllConnections && selectedConnection.value && vuln.connection_id !== undefined) {
      if (String(vuln.connection_id) !== String(selectedConnection.value)) return false
    }

    if (selectedPackages?.value?.length > 0 && !selectedPackages.value.includes(vuln.package_name)) {
      return false
    }

    if (selectedStatus?.value && (vuln.status || '').toUpperCase() !== selectedStatus.value.toUpperCase()) {
      return false
    } else if (activePreset?.value === 'critical' && !selectedStatus?.value) {
      if ((vuln.status || '').toUpperCase() !== 'ACTIVE') return false
    }

    if (selectedSeverities?.value?.length > 0) {
      const sev = (vuln.severity || 'UNKNOWN').toUpperCase()
      if (!selectedSeverities.value.includes(sev)) return false
    } else if (activePreset?.value === 'critical') {
      if ((vuln.severity || '').toUpperCase() !== 'CRITICAL') return false
    }

    if (scoreMin && scoreMax) {
      const minVal = scoreMin.value
      const maxVal = scoreMax.value
      if ((minVal !== '' && minVal !== null && minVal !== undefined) || (maxVal !== '' && maxVal !== null && maxVal !== undefined)) {
        const s = vuln.score_base
        if (s === null || s === undefined) return false
        if (minVal !== '' && minVal !== null && minVal !== undefined && s < minVal) return false
        if (maxVal !== '' && maxVal !== null && maxVal !== undefined && s > maxVal) return false
      }
    }

    if (searchQuery?.value?.trim()) {
      const q = searchQuery.value.trim().toLowerCase()
      const matchesText =
        (vuln.cve_id || '').toLowerCase().includes(q) ||
        (vuln.package_name || '').toLowerCase().includes(q) ||
        (vuln.agent_name || '').toLowerCase().includes(q) ||
        (vuln.description || '').toLowerCase().includes(q)
      if (!matchesText) return false
    }

    return true
  }

  const filterVulnerabilities = (data) => {
    return data.filter(vuln => {
      const byAgent = selectedAgents.value.length === 0 || selectedAgents.value.includes(vuln.agent_name)
      const byVuln = selectedVulns.value.length === 0 || selectedVulns.value.includes(vuln.cve_id)
      return byAgent && byVuln && matchesOptionalFilters(vuln)
    })
  }

  const processVulnerabilities = (vulns) => {
    return vulns.map(vuln => ({
      ...vuln,
      historySorted: [...(vuln.history || [])].sort(
        (a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime()
      )
    }))
  }

  const buildChangeEvents = (vulns) => {
    const events = []

    vulns.forEach(vuln => {
      const firstSeenMs = new Date(vuln.first_seen).getTime()
      if (firstSeenMs >= rangeStartMs.value && firstSeenMs <= rangeEndMs.value) {
        events.push({ ms: firstSeenMs, kind: 'detection' })
      }

      vuln.historySorted.forEach(historyItem => {
        const historyMs = new Date(historyItem.timestamp).getTime()
        if (historyMs < rangeStartMs.value || historyMs > rangeEndMs.value) return
        if (historyItem.action === 'RESOLVED') {
          events.push({ ms: historyMs, kind: 'resolution' })
        }
      })
    })

    return events
  }

  const finalizeBuild = (events) => {
    const sortedEvents = [...events].sort((a, b) => a.ms - b.ms)
    changeEvents.value = sortedEvents
    latestSnap.value = snapshotAt(rangeEndMs.value)
    hasBuilt.value = true
    return { initialZoom: initialZoomForPeriod(period.value) }
  }

  const applyRawData = (data) => {
    rawVulnsSnapshot.value = Array.isArray(data) ? data : []
    evaluateTruncation(rawVulnsSnapshot.value)
    snapshotCache.value.clear()

    const filteredVulns = filterVulnerabilities(rawVulnsSnapshot.value)
    const processedVulns = processVulnerabilities(filteredVulns)

    filteredVulnsData.value = processedVulns

    const { start, end } = computeRange(filteredVulnsData.value)
    rangeStartMs.value = alignHour(start.getTime())
    rangeEndMs.value = end.getTime()

    const events = buildChangeEvents(filteredVulnsData.value)
    return finalizeBuild(events)
  }

  const buildFromVulns = (data) => {
    resetBuildState()
    try {
      return applyRawData(data)
    } finally {
      loading.value = false
    }
  }

  const rebuildFromCache = () => {
    if (!rawVulnsSnapshot.value.length && !hasBuilt.value) return { initialZoom: 0 }
    return applyRawData(rawVulnsSnapshot.value)
  }

  const build = async () => {
    if (!selectedConnection.value && !allowAllConnections) return { initialZoom: 0 }

    resetBuildState()

    try {
      const data = await fetchConnectionVulns()
      return applyRawData(data)
    } catch (error) {
      errorMessage.value = 'No se pudo generar la linea de tiempo. Intenta nuevamente.'
      throw error
    } finally {
      loading.value = false
    }
  }

  const avgDwellTimeDays = computed(() => {
    const source = filteredVulnsData.value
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
          sum += diff / DAY_MS
          count += 1
        }
      }
    })
    return count > 0 ? sum / count : 0
  })

  return {
    loading,
    hasBuilt,
    allSlots,
    paintedCount,
    latestSnap,
    errorMessage,
    warningMessage,
    isTruncated,
    LIMIT,
    agentSummaryList,
    cveSummaryList,
    filteredVulnsData,
    avgDwellTimeDays,
    build,
    buildFromVulns,
    rebuildFromCache,
    fetchConnectionVulns,
    snapshotAt
  }
}
