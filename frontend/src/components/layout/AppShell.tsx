import { useState } from 'react'
import Sidebar from './Sidebar'
import Topbar from './Topbar'

interface AppShellProps {
  title: string
  children: React.ReactNode
}

export default function AppShell({ title, children }: AppShellProps) {
  const [sidebarVisible, setSidebarVisible] = useState(false)

  return (
    <div className="flex h-screen bg-slate-950">
      <div className={`fixed inset-y-0 left-0 z-40 lg:static lg:block ${sidebarVisible ? 'block' : 'hidden'}`}>
        <Sidebar />
      </div>

      {sidebarVisible && (
        <div
          className="fixed inset-0 z-30 bg-black/50 lg:hidden"
          onClick={() => setSidebarVisible(false)}
        />
      )}

      <div className="flex flex-1 flex-col overflow-hidden">
        <Topbar title={title} onToggleSidebar={() => setSidebarVisible(!sidebarVisible)} />
        <main className="flex-1 overflow-y-auto p-6">{children}</main>
      </div>
    </div>
  )
}
