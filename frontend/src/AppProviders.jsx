import { Toaster } from 'react-hot-toast'
import { ThemeProvider } from './hooks/useTheme'
import { HealthProvider } from './hooks/useHealth'

export default function AppProviders({ children, healthPollMs }) {
  return (
    <ThemeProvider>
      <HealthProvider pollMs={healthPollMs}>
        {children}
        <Toaster
          position="top-right"
          toastOptions={{
            duration: 5000,
            className: '!bg-surface !text-fg !border !border-line !shadow-lg !text-sm',
          }}
        />
      </HealthProvider>
    </ThemeProvider>
  )
}
