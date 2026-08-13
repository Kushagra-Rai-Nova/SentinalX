import { useState } from 'react'
import { NavLink } from 'react-router-dom'
import {
  LayoutDashboard,
  Bell,
  FileText,
  Search,
  Shield,
  Crosshair,
  Globe,
  Radar,
  Users,
  Settings,
  ChevronLeft,
  ChevronRight,
  ShieldAlert,
  Fingerprint,
  Zap,
} from 'lucide-react'
import { useAuth } from '@/hooks/useAuth'
import type { UserRole } from '@/types/auth'

interface NavItem {
  label: string
  icon: React.ComponentType<{ className?: string }>
  path: string
  roles?: UserRole[]
}

const navItems: NavItem[] = [
  { label: 'Dashboard', icon: LayoutDashboard, path: '/' },
  { label: 'Alerts', icon: Bell, path: '/alerts' },
  { label: 'Incidents', icon: FileText, path: '/incidents' },
  { label: 'IOCs', icon: Fingerprint, path: '/iocs' },
  { label: 'Threat Hunting', icon: Search, path: '/hunting' },
  { label: 'Response', icon: Zap, path: '/response' },
  { label: 'Detections', icon: Shield, path: '/detections' },
  { label: 'MITRE ATT&CK', icon: Crosshair, path: '/mitre' },
  { label: 'Intelligence', icon: Globe, path: '/intelligence' },
  { label: 'Threat Intel', icon: Radar, path: '/intel' },
  { label: 'Users', icon: Users, path: '/users', roles: ['ADMIN', 'SOC_MANAGER'] },
  { label: 'Settings', icon: Settings, path: '/settings' },
]

export default function Sidebar() {
  const [collapsed, setCollapsed] = useState(false)
  const { user } = useAuth()

  const visibleItems = navItems.filter(
    (item) => !item.roles || (user && item.roles.includes(user.role)),
  )

  return (
    <aside
      className={`flex flex-col bg-slate-900 border-r border-slate-800 transition-all duration-200 ${
        collapsed ? 'w-16' : 'w-64'
      }`}
    >
      <div className="flex h-16 items-center gap-2 border-b border-slate-800 px-4">
        <ShieldAlert className="h-6 w-6 text-sentinel-500 shrink-0" />
        {!collapsed && <span className="text-lg font-bold text-white">SentinelX</span>}
      </div>

      <nav className="flex-1 overflow-y-auto py-4 px-2">
        {visibleItems.map((item) => (
          <NavLink
            key={item.path}
            to={item.path}
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-md px-3 py-2.5 text-sm transition-colors ${
                collapsed ? 'justify-center px-2' : ''
              } ${
                isActive
                  ? 'bg-sentinel-600/20 text-sentinel-400'
                  : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
              }`
            }
          >
            <item.icon className="h-5 w-5 shrink-0" />
            {!collapsed && <span>{item.label}</span>}
          </NavLink>
        ))}
      </nav>

      <div className="border-t border-slate-800 p-4">
        {!collapsed && user && (
          <div className="mb-2 text-sm">
            <p className="font-medium text-slate-200">{user.full_name || user.username}</p>
            <p className="text-xs text-slate-500">{user.role}</p>
          </div>
        )}
        <button
          onClick={() => setCollapsed(!collapsed)}
          className="flex w-full items-center justify-center rounded-md p-1.5 text-slate-500 hover:bg-slate-800 hover:text-slate-300 transition-colors"
        >
          {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
        </button>
      </div>
    </aside>
  )
}
