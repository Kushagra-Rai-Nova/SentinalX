import { useState, useEffect } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { AlertTriangle, User } from 'lucide-react'
import AppShell from '@/components/layout/AppShell'
import Loading from '@/components/ui/Loading'
import ErrorDisplay from '@/components/ui/ErrorDisplay'
import type { Alert } from '@/api/client'
import { getAlerts } from '@/api/client'

const severityColors: Record<string, string> = {
  critical: 'text-red-400 bg-red-500/10',
  high: 'text-orange-400 bg-orange-500/10',
  medium: 'text-yellow-400 bg-yellow-500/10',
  low: 'text-sentinel-400 bg-sentinel-500/10',
  info: 'text-slate-400 bg-slate-500/10',
}

const statusColors: Record<string, string> = {
  new: 'text-blue-400 bg-blue-500/10',
  investigating: 'text-yellow-400 bg-yellow-500/10',
  escalated: 'text-red-400 bg-red-500/10',
  resolved: 'text-emerald-400 bg-emerald-500/10',
  false_positive: 'text-slate-400 bg-slate-500/10',
}

export default function AlertListPage() {
  const [data, setData] = useState<{ items: Alert[]; total: number } | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [searchParams] = useSearchParams()
  const navigate = useNavigate()
  const page = parseInt(searchParams.get('page') || '1')
  const statusFilter = searchParams.get('status') || undefined

  useEffect(() => {
    const params: Record<string, string> = { page: String(page), size: '20' }
    if (statusFilter) params.status = statusFilter

    const load = () =>
      getAlerts(params)
        .then(setData)
        .catch((e) => setError(e.message))

    setLoading(true)
    load().finally(() => setLoading(false))

    // ponytail: plain poll, not setInterval-driven loader; nudges when a new alert lands.
    const timer = setInterval(() => load(), 15000)
    return () => clearInterval(timer)
  }, [page, statusFilter])

  return (
    <AppShell title="Alerts">
      <div className="flex flex-col gap-4">
        <div className="flex items-center justify-between">
          <h2 className="text-xl font-semibold text-white">Security Alerts</h2>
          <span className="text-sm text-slate-500">{data ? `${data.total} alerts` : ''}</span>
        </div>

        <div className="flex gap-2">
          {['new', 'investigating', 'escalated', 'resolved'].map((s) => (
            <button
              key={s}
              onClick={() => navigate(s === statusFilter ? '/alerts' : `/alerts?status=${s}`)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
                statusFilter === s
                  ? 'bg-slate-700 text-white'
                  : 'bg-slate-800 text-slate-400 hover:bg-slate-700 hover:text-white'
              }`}
            >
              {s.charAt(0).toUpperCase() + s.slice(1)}
            </button>
          ))}
        </div>

        {loading ? (
          <Loading />
        ) : error ? (
          <ErrorDisplay message={error} />
        ) : (
          <div className="space-y-2">
            {data?.items.map((alert) => (
              <div
                key={alert.id}
                className="cursor-pointer rounded-lg border border-slate-800 bg-slate-900 p-4 transition-colors hover:bg-slate-800/50"
                onClick={() => navigate(`/alerts/${alert.id}`)}
              >
                <div className="flex items-start justify-between">
                  <div className="flex-1">
                    <div className="flex items-center gap-2">
                      <h3 className="text-sm font-medium text-white">{alert.title}</h3>
                      <span className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium ${severityColors[alert.severity] || severityColors.medium}`}>
                        <AlertTriangle className="h-3 w-3" />
                        {alert.severity}
                      </span>
                      <span className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium ${statusColors[alert.status] || statusColors.new}`}>
                        {alert.status}
                      </span>
                    </div>
                    <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-500">
                      <span>{alert.rule_id}</span>
                      {alert.hostname && <span>Host: {alert.hostname}</span>}
                      {alert.username && (
                        <span className="flex items-center gap-1">
                          <User className="h-3 w-3" /> {alert.username}
                        </span>
                      )}
                      {alert.source_ip && <span>IP: {alert.source_ip}</span>}
                    </div>
                  </div>
                  <div className="ml-4 text-right">
                    <p className="text-sm font-medium text-white">Risk: {alert.risk_score}</p>
                    {alert.mitre_tactic && (
                      <p className="text-xs text-slate-500">{alert.mitre_tactic}</p>
                    )}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </AppShell>
  )
}
