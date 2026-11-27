import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { mockBackend, renderApp } from '../test/helpers'

const PAGES = [
  ['Encrypt File', 'Encrypt File'],
  ['Decrypt File', 'Decrypt File'],
  ['Key Management', 'Key Management'],
  ['Integrity Verification', 'Integrity Verification'],
  ['Activity History', 'Activity History'],
  ['Performance Analytics', 'Performance Analytics'],
  ['Settings', 'Settings'],
  ['Dashboard', 'Dashboard'],
]

describe('navigation', () => {
  it('renders the sidebar with all 8 modules', async () => {
    mockBackend()
    renderApp('/')
    const nav = screen.getByRole('navigation', { name: 'Main navigation' })
    const links = within(nav).getAllByRole('link')
    expect(links.map((l) => l.textContent)).toEqual(PAGES.map(([l]) => l).sort((a, b) => (a === 'Dashboard' ? -1 : b === 'Dashboard' ? 1 : 0)))
    expect(await screen.findByRole('heading', { level: 1, name: 'Dashboard' })).toBeInTheDocument()
  })

  it('navigates to every page through the sidebar', async () => {
    mockBackend()
    const user = userEvent.setup()
    renderApp('/')
    const nav = screen.getByRole('navigation', { name: 'Main navigation' })
    for (const [link, heading] of PAGES) {
      await user.click(within(nav).getByRole('link', { name: link }))
      expect(await screen.findByRole('heading', { level: 1, name: heading })).toBeInTheDocument()
      expect(within(nav).getByRole('link', { name: link })).toHaveAttribute('aria-current', 'page')
    }
  })

  it('opens the mobile drawer and navigates from it', async () => {
    mockBackend()
    const user = userEvent.setup()
    renderApp('/')
    await user.click(screen.getByRole('button', { name: 'Open menu' }))
    const drawer = screen.getByRole('dialog', { name: 'Navigation menu' })
    await user.click(within(drawer).getByRole('link', { name: 'Key Management' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'Key Management' })).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Navigation menu' })).not.toBeInTheDocument())
  })

  it('shows empty states on an empty database (no hardcoded stats)', async () => {
    mockBackend()
    renderApp('/')
    expect(await screen.findByText('Welcome to SecureVault')).toBeInTheDocument()
    expect(screen.getByText('No activity recorded')).toBeInTheDocument()
    expect(screen.getByText('No encrypted files yet')).toBeInTheDocument()
    expect(screen.getByText('Files encrypted').closest('div').parentElement).toHaveTextContent('0')
  })

  it('renders an unknown route as not found', async () => {
    mockBackend()
    renderApp('/nope')
    expect(await screen.findByText('Page not found')).toBeInTheDocument()
  })
})
