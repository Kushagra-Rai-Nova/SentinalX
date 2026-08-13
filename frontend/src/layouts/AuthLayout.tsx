import type { ReactNode } from 'react'
import { ShieldAlert } from 'lucide-react'

export default function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-950 px-4">
      <div className="w-full max-w-sm rounded-lg border border-slate-800 bg-slate-900 p-8">
        <div className="mb-8 flex flex-col items-center gap-2">
          <ShieldAlert className="h-10 w-10 text-sentinel-500" />
          <h1 className="text-xl font-bold text-white">SentinelX</h1>
          <p className="text-sm text-slate-500">SOC Investigation Platform</p>
        </div>
        {children}
      </div>
    </div>
  )
}
