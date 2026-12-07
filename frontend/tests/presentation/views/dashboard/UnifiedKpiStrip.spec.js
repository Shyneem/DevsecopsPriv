import { describe, it, expect } from 'vitest'
import { mount } from '@vue/test-utils'
import UnifiedKpiStrip from '@/presentation/views/dashboard/UnifiedKpiStrip.vue'

describe('UnifiedKpiStrip.vue', () => {
  it('renders KPI cards with formatted metrics', () => {
    const wrapper = mount(UnifiedKpiStrip, {
      props: {
        totalInScope: 18356,
        criticalActiveCount: 838,
        avgDwellTimeDays: 14.26,
        uniqueAgentsCount: 12,
        uniqueCvesCount: 145,
        activePreset: 'critical',
        loading: false
      }
    })

    const text = wrapper.text()
    expect(text).toContain('Total en Vista')
    expect(text).toContain('Críticas Activas')
    expect(text).toContain('838')
    expect(text).toContain('Alta Prioridad')
    expect(text).toContain('14.3')
    expect(text).toContain('12')
    expect(text).toContain('145 CVEs únicos')
  })

  it('emits select-critical and select-all when interactive cards are clicked', async () => {
    const wrapper = mount(UnifiedKpiStrip, {
      props: {
        totalInScope: 100,
        criticalActiveCount: 10,
        activePreset: 'all'
      }
    })

    const buttons = wrapper.findAll('.kpi-interactive')
    expect(buttons.length).toBe(2)

    await buttons[0].trigger('click')
    expect(wrapper.emitted('select-all')).toBeTruthy()

    await buttons[1].trigger('click')
    expect(wrapper.emitted('select-critical')).toBeTruthy()
  })

  it('handles loading state and NaN dwell values gracefully', () => {
    const wrapper = mount(UnifiedKpiStrip, {
      props: {
        avgDwellTimeDays: Number.NaN,
        loading: true
      }
    })

    expect(wrapper.find('.kpi-loading').exists()).toBe(true)
    expect(wrapper.text()).toContain('0.0')
  })
})
