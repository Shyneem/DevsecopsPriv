import { describe, it, expect } from 'vitest'
import { mount } from '@vue/test-utils'
import UnifiedTimelineSection from '@/presentation/views/dashboard/UnifiedTimelineSection.vue'

const basePeriods = [
  { l: '24H', v: '24h' },
  { l: '7D', v: '7d' },
  { l: '30D', v: '30d' },
  { l: 'Dia', v: 'day' },
  { l: 'Todo', v: 'all' }
]

const sampleSlots = [
  {
    startMs: 1700000000000,
    endMs: 1700086399000,
    painted: true,
    type: 'detection',
    tickLabel: '14/11',
    cardLabel: '14/11 2026',
    total: 1,
    pending: 1,
    resolved: 0,
    details: [{ id: 1, agent_name: 'srv-01', cve_id: 'CVE-2026-0001', severity: 'CRITICAL', status: 'ACTIVE' }],
    byAgent: {
      'srv-01': {
        agent_name: 'srv-01',
        total: 1,
        pending: 1,
        resolved: 0,
        type: 'detection',
        cves: ['CVE-2026-0001'],
        severities: { critical: 1, high: 0, medium: 0, low: 0 },
        details: [{ id: 1 }]
      }
    },
    byCve: {
      'CVE-2026-0001': {
        cve_id: 'CVE-2026-0001',
        total: 1,
        pending: 1,
        resolved: 0,
        type: 'detection',
        severity: 'CRITICAL',
        agents: ['srv-01'],
        details: [{ id: 1 }]
      }
    }
  }
]

const baseProps = {
  loading: false,
  hasBuilt: true,
  allSlots: sampleSlots,
  visibleSlots: sampleSlots,
  paintedCount: 1,
  yearLabel: '2026',
  activeZoom: { label: '7D', slotHours: 24 },
  agentSummaryList: [
    { name: 'srv-01', totalVulns: 1, activeVulns: 1, resolvedVulns: 0, cves: ['CVE-2026-0001'], severities: { critical: 1, high: 0, medium: 0, low: 0 } }
  ],
  cveSummaryList: [
    { cve_id: 'CVE-2026-0001', severity: 'CRITICAL', severityCategory: 'critical', severityWeight: 4, totalOccurrences: 1, activeOccurrences: 1, resolvedOccurrences: 0, affectedAgents: ['srv-01'], package_name: 'openssl' }
  ],
  viewMode: 'agent',
  period: '7d',
  periods: basePeriods,
  customDate: '2026-11-14'
}

describe('UnifiedTimelineSection.vue', () => {
  it('renders canvas, periods, and emits period change', async () => {
    const wrapper = mount(UnifiedTimelineSection, { props: baseProps })

    expect(wrapper.find('.uts-slots-badge').text()).toContain('1 evento temporal')
    const chip30 = wrapper.findAll('.period-chip').find(c => c.text() === '30D')
    await chip30.trigger('click')
    expect(wrapper.emitted('set-period')[0]).toEqual(['30d'])
  })

  it('displays date input when period is day and emits customDate update', async () => {
    const wrapper = mount(UnifiedTimelineSection, {
      props: { ...baseProps, period: 'day' }
    })

    const dateInput = wrapper.find('.uts-date-input')
    expect(dateInput.exists()).toBe(true)
    await dateInput.setValue('2026-11-10')
    expect(wrapper.emitted('update:customDate')[0]).toEqual(['2026-11-10'])
  })

  it('renders truncation warning and error banner and handles dismiss', async () => {
    const wrapper = mount(UnifiedTimelineSection, {
      props: {
        ...baseProps,
        statusError: 'Error cargando',
        statusWarning: 'Advertencia limite',
        isTruncated: true,
        warningDismissed: false
      }
    })

    expect(wrapper.find('.uts-error').text()).toContain('Error cargando')
    expect(wrapper.find('.uts-warning').text()).toContain('Límite de eventos alcanzado (2.000 registros):')
    await wrapper.find('.warning-dismiss-btn').trigger('click')
    expect(wrapper.emitted('dismiss-warning')).toBeTruthy()
  })

  it('renders loading and empty states cleanly', () => {
    const loadingWrapper = mount(UnifiedTimelineSection, {
      props: { ...baseProps, loading: true }
    })
    expect(loadingWrapper.text()).toContain('Construyendo línea temporal')

    const emptyWrapper = mount(UnifiedTimelineSection, {
      props: { ...baseProps, hasBuilt: false, visibleSlots: [] }
    })
    expect(emptyWrapper.text()).toContain('Sin actividad registrada')
  })

  it('forwards modal agent and cve filter clicks and closes modal', async () => {
    const wrapper = mount(UnifiedTimelineSection, {
      props: {
        ...baseProps,
        modalOpen: true,
        selectedEvent: sampleSlots[0]
      }
    })

    const modal = wrapper.findComponent({ name: 'TimelineDetailModal' })
    modal.vm.$emit('filter-agent', 'srv-01')
    expect(wrapper.emitted('filter-agent')[0]).toEqual(['srv-01'])
    expect(wrapper.emitted('close-modal')).toBeTruthy()

    modal.vm.$emit('filter-cve', 'CVE-2026-0001')
    expect(wrapper.emitted('filter-cve')[0]).toEqual(['CVE-2026-0001'])
  })
})
