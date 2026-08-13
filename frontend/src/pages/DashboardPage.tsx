import { useEffect, useState } from 'react'
import { AlertCircle, Activity, Shield, CheckCircle, Crosshair } from 'lucide-react'
import { useAuth } from '@/hooks/useAuth'
import AppShell from '@/components/layout/AppShell'
import type { MitreCoverage } from '@/api/client'
import { getMitreCoverage } from '@/api/client'

const stats = [
  { label: 'Total Alerts', value: '1,284', icon: AlertCircle, color: 'text-orange-400', bg: 'bg-orange-500/10' },
  { label: 'Open Incidents', value: '23', icon: Activity, color: 'text-red-400', bg: 'bg-red-500/10' },
  { label: 'Active Detections', value: '47', icon: Shield, color: 'text-sentinel-400', bg: 'bg-sentinel-500/10' },
  { label: 'System Health', value: '98%', icon: CheckCircle, color: 'text-emerald-400', bg: 'bg-emerald-500/10' },
]

export default function DashboardPage() {
  const { user } = useAuth()
  const [coverage, setCoverage] = useState<MitreCoverage | null>(null)

  useEffect(() => {
    getMitreCoverage()
      .then(setCoverage)
      .catch(() => {})
  }, [])

  const pct = coverage?.coverage_percentage ?? 0

  return (
    <AppShell title="Dashboard">
      <div className="flex flex-col gap-6">
        <div>
          <h2 className="text-2xl font-semibold text-white">
            Welcome back, {user?.full_name || user?.username}
          </h2>
          <p className="mt-1 text-sm text-slate-500">Here is what is happening with your SOC today.</p>
        </div>

        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {stats.map((stat) => {
            const Icon = stat.icon
            return (
              <div
                key={stat.label}
                className="rounded-lg border border-slate-800 bg-slate-900 p-5"
              >
                <div className="flex items-center justify-between">
                  <div className={`rounded-md ${stat.bg} p-2`}>
                    <Icon className={`h-5 w-5 ${stat.color}`} />
                  </div>
                </div>
                <p className="mt-4 text-2xl font-bold text-white">{stat.value}</p>
                <p className="mt-1 text-sm text-slate-500">{stat.label}</p>
              </div>
            )
          })}

          <div className="rounded-lg border border-slate-800 bg-slate-900 p-5">
            <div className="flex items-center justify-between">
              <div className="rounded-md bg-sentinel-500/10 p-2">
                <Crosshair className="h-5 w-5 text-sentinel-400" />
              </div>
            </div>
            <p className="mt-4 text-2xl font-bold text-white">
              {coverage ? `${pct}%` : '—'}
            </p>
            <p className="mt-1 text-sm text-slate-500">MITRE Coverage</p>
            {coverage && (
              <p className="mt-1 text-xs text-slate-500">
                {coverage.covered_techniques} of {coverage.selected_techniques} techniques covered
              </p>
            )}
          </div>
        </div>
      </div>
    </AppShell>
  )
}
