import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HEALTH, mockBackend, ok, renderApp } from '../test/helpers'

const ITEM = {
  id: '11111111-2222-4333-8444-555555555555', operation_type: 'ENCRYPT', filename: 'alpha_report.pdf', file_size: 2048,
  package_size: 2900, content_type: 'application/pdf', algorithm: 'AES-256-GCM + RSA-OAEP-2048 (SHA-256)',
  duration_ms: 1.5, total_ms: 4.2, throughput_mib_s: 1.3, status: 'SUCCESS', error_code: null, created_at: '2026-11-27T10:00:00.000Z',
}

describe('activity history', () => {
  it('lists records, sends search/type filters to the API and opens details', async () => {
    let items = [ITEM]
    const { calls } = mockBackend((config) =>
      config.url === '/history' ? ok(config, { total: items.length, limit: 20, offset: 0, items }) : undefined,
    )
    const user = userEvent.setup()
    renderApp('/history')
    expect(await screen.findByText('alpha_report.pdf')).toBeInTheDocument()

    await user.type(screen.getByLabelText('Search filename'), 'alpha')
    await user.selectOptions(screen.getByLabelText('Filter by operation type'), 'ENCRYPT')
    await waitFor(() => {
      const last = calls.filter((c) => c.url === '/history').at(-1)
      expect(last.params).toMatchObject({ search: 'alpha', operation_type: 'ENCRYPT', limit: 20, offset: 0 })
    })

    await user.click(screen.getByRole('button', { name: /View details for alpha_report.pdf/ }))
    const dialog = screen.getByRole('dialog', { name: 'Operation details' })
    expect(dialog).toHaveTextContent(ITEM.id)
    expect(dialog).toHaveTextContent('2.0 KiB (2,048 bytes)')
    expect(within(dialog).getByRole('button', { name: /Download operation report/ })).toBeInTheDocument()
    items = []
  })

  it('clears history only after confirmation', async () => {
    let cleared = false
    const { calls } = mockBackend((config) => {
      if (config.url === '/history' && config.method === 'get') {
        return ok(config, cleared ? { total: 0, limit: 20, offset: 0, items: [] } : { total: 1, limit: 20, offset: 0, items: [ITEM] })
      }
      if (config.url === '/history' && config.method === 'delete') {
        cleared = true
        return ok(config, { deleted: 1 })
      }
      return undefined
    })
    const user = userEvent.setup()
    renderApp('/history')
    await screen.findByText('alpha_report.pdf')

    await user.click(screen.getByRole('button', { name: /Clear history/ }))
    const dialog = screen.getByRole('dialog', { name: 'Clear all activity history?' })
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    expect(calls.some((c) => c.method === 'delete')).toBe(false)

    await user.click(screen.getByRole('button', { name: /Clear history/ }))
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete all history' }))
    await waitFor(() => expect(calls.filter((c) => c.method === 'delete')).toHaveLength(1))
    expect(await screen.findByText('No activity yet')).toBeInTheDocument()
  })
})

describe('settings and theme', () => {
  it('toggles dark/light theme and persists it', async () => {
    mockBackend()
    const user = userEvent.setup()
    renderApp('/settings')
    await screen.findByRole('heading', { level: 1, name: 'Settings' })
    expect(document.documentElement).toHaveClass('dark')
    await user.click(screen.getByRole('radio', { name: /Light/ }))
    expect(document.documentElement).not.toHaveClass('dark')
    expect(localStorage.getItem('sv-theme')).toBe('light')
    await user.click(screen.getByRole('button', { name: 'Switch to dark theme' }))
    expect(document.documentElement).toHaveClass('dark')
  })

  it('shows live health, limits and crypto configuration', async () => {
    mockBackend()
    renderApp('/settings')
    expect(await screen.findByText(HEALTH.crypto_backend)).toBeInTheDocument()
    expect(screen.getByText('RSA-OAEP-SHA256-MGF1SHA256')).toBeInTheDocument()
    expect(screen.getByText('25.0 MiB')).toBeInTheDocument()
    expect(screen.getAllByText(/Backend online/).length).toBeGreaterThan(0)
  })

  it('shows offline status and the start command when the backend is down', async () => {
    mockBackend((config) => {
      if (config.url === '/health') {
        const err = new Error('Network Error')
        err.code = 'ERR_NETWORK'
        err.request = {}
        return Promise.reject(err)
      }
      return undefined
    })
    renderApp('/settings')
    expect(await screen.findByText('Cannot reach the backend')).toBeInTheDocument()
    expect(screen.getAllByText(/Backend offline/).length).toBeGreaterThan(0)
  })
})

describe('performance analytics', () => {
  it('runs a real benchmark request and charts the results', async () => {
    let runs = []
    const run = {
      run_id: 'run-1', created_at: '2026-11-27T10:00:00.000Z', iterations: 3, measurement_scope: '...',
      results: [1, 5].map((mb) => ({
        file_size: mb * 1048576, rsa_key_size: 2048, aes_encrypt_ms: mb * 0.8, aes_decrypt_ms: mb * 0.7, rsa_wrap_ms: 0.05,
        rsa_unwrap_ms: 1.4, total_encrypt_ms: mb * 6, total_decrypt_ms: mb * 7, package_size: mb * 1398101,
        aes_encrypt_throughput_mib_s: 1250, aes_decrypt_throughput_mib_s: 1428,
      })),
    }
    const { calls } = mockBackend((config) => {
      if (config.url === '/performance/benchmarks' && config.method === 'get') return ok(config, { runs })
      if (config.url === '/performance/benchmarks' && config.method === 'post') {
        runs = [run]
        return ok(config, run, {}, 201)
      }
      return undefined
    })
    const user = userEvent.setup()
    renderApp('/performance')
    expect(await screen.findByText('No benchmark results yet')).toBeInTheDocument()
    expect(screen.getByText('No operations measured yet')).toBeInTheDocument()
    expect(screen.getByText(/browser upload\/download or network transfer time/)).toBeInTheDocument()

    await user.click(screen.getByRole('checkbox', { name: '10 MB' }))
    await user.click(screen.getByRole('checkbox', { name: '20 MB' }))
    await user.click(screen.getByRole('button', { name: /Run benchmark/ }))

    expect(await screen.findByText('Benchmark: time vs file size')).toBeInTheDocument()
    const post = calls.find((c) => c.method === 'post')
    expect(JSON.parse(post.data)).toEqual({ sizes_mb: [1, 5], iterations: 3 })
    expect(screen.getByText(/RSA-OAEP took about/)).toHaveTextContent('0.050 ms')

    const card = screen.getByText('Benchmark: time vs file size').closest('section')
    // The real Recharts chart rendered (sized via ResizeObserver), with two plotted lines.
    await waitFor(() => expect(card.querySelectorAll('.recharts-line-curve')).toHaveLength(2))
    expect(card.querySelector('svg.recharts-surface')).toHaveAttribute('width', '800')
    await user.click(within(card).getByRole('button', { name: 'Table' }))
    expect(within(card).getByRole('table')).toHaveTextContent('5 MiB')
  })
})
