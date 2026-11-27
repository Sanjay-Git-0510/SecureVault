import {
  Activity, BarChart3, FileLock2, FileKey2, KeyRound, LayoutDashboard, Settings, ShieldCheck,
} from 'lucide-react'

export const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, description: 'Overview of SecureVault activity' },
  { to: '/encrypt', label: 'Encrypt File', icon: FileLock2, description: 'AES-256-GCM + RSA-OAEP hybrid encryption' },
  { to: '/decrypt', label: 'Decrypt File', icon: FileKey2, description: 'Authenticate and recover the original file' },
  { to: '/keys', label: 'Key Management', icon: KeyRound, description: 'Generate and validate RSA key pairs' },
  { to: '/integrity', label: 'Integrity Verification', icon: ShieldCheck, description: 'AES-GCM authentication check' },
  { to: '/history', label: 'Activity History', icon: Activity, description: 'Every operation, recorded as metadata only' },
  { to: '/performance', label: 'Performance Analytics', icon: BarChart3, description: 'Measured cryptographic timings' },
  { to: '/settings', label: 'Settings', icon: Settings, description: 'Theme, connection and server configuration' },
]
