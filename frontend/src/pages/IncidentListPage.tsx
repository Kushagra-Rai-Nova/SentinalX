import { useState, useEffect } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { AlertTriangle, FileText, User } from 'lucide-react'
import AppShell from '@/components/layout/AppShell'
import Loading from '@/components/ui/Loading'
import ErrorDisplay from '@/components/ui/ErrorDisplay'
import type { Incident } from '@/api/client'
import { getIncidents } from '@/api/client'

const severityColors: Record<string, string> = {
  critical: 'text-red-400 bg-red-500/10',
  high: 'text-orange-400 bg-orange-500/10',
  medium: 'text-yellow-400 bg-yellow-500/10',
  low: 'text-sentinel-400 bg-sentinel-500/10',
  info: 'text-slate-400 bg-slate-500/10',
}

const statusColors: Record<string, string> = {
  OPEN: 'text-blue-400 bg-blue-500/10',
  INVESTIGATING: 'text-yellow-400 bg-yellow-500/10',
  CONTAINED: 'text-orange-400 bg-orange-500/10',
  ERADICATED: 'text-purple-400 bg-purple-500/10',
  RECOVERED: 'text-cyan-400 bg-cyan-500/10',
  CLOSED: 'text-emerald-400 bg-emerald-500/10',
  FALSE_POSITIVE: 'text-slate-400 bg-slate-500/10',
}

export default function IncidentListPage() {
  const [data, setData] = useState<{ items: Incident[]; total: number } | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [searchParams] = useSearchParams()
  const navigate = useNavigate()
  const page = parseInt(searchParams.get('page') || '1')
  const statusFilter = searchParams.get('status') || undefined

  useEffect(() => {
    setLoading(true)
    const params: Record<string, string> = { page: String(page), size: '20' }
    if (statusFilter) params.status = statusFilter
    getIncidents(params)
      .then(setData)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }, [page, statusFilter])

  return (
    <AppShell title="Incidents">
      <div className="flex flex-col gap-4">
        <div className="flex items-center justify-between">
          <h2 className="text-xl font-semibold text-white">Security Incidents</h2>
          <span className="text-sm text-slate-500">{data ? `${data.total} incidents` : ''}</span>
        </div>

        <div className="flex gap-2">
          {['OPEN', 'INVESTIGATING', 'CONTAINED', 'ERADICATED', 'RECOVERED', 'CLOSED'].map((s) => (
            <button
              key={s}
              onClick={() => navigate(s === statusFilter ? '/incidents' : `/incidents?status=${s}`)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
                statusFilter === s
                  ? 'bg-slate-700 text-white'
                  : 'bg-slate-800 text-slate-400 hover:bg-slate-700 hover:text-white'
              }`}
            >
              {s.charAt(0) + s.slice(1).toLowerCase()}
            </button>
          ))}
        </div>

        {loading ? (
          <Loading />
        ) : error ? (
          <ErrorDisplay message={error} />
        ) : (
          <div className="space-y-2">
            {data?.items.map((incident) => (
              <div
                key={incident.id}
                className="cursor-pointer rounded-lg border border-slate-800 bg-slate-900 p-4 transition-colors hover:bg-slate-800/50"
                onClick={() => navigate(`/incidents/${incident.id}`)}
              >
                <div className="flex items-start justify-between">
                  <div className="flex-1">
                    <div className="flex items-center gap-2">
                      <FileText className="h-4 w-4 text-slate-500" />
                      <h3 className="text-sm font-medium text-white">
                        INC-{String(incident.incident_number).padStart(4, '0')} — {incident.title}
                      </h3>
                      <span className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium ${severityColors[incident.severity] || severityColors.medium}`}>
                        <AlertTriangle className="h-3 w-3" />
                        {incident.severity}
                      </span>
                      <span className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium ${statusColors[incident.status] || statusColors.OPEN}`}>
                        {incident.status}
                      </span>
                    </div>
                    <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-500">
                      <span>{incident.category || 'uncategorized'}</span>
                      <span>{incident.source}</span>
                      <span>{incident.alert_count} alerts</span>
                      {incident.assigned_to && (
                        <span className="flex items-center gap-1">
                          <User className="h-3 w-3" /> assigned
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="ml-4 text-right">
                    <p className="text-sm font-medium text-white">Risk: {incident.risk_score}</p>
                    <p className={`text-xs ${incident.risk_score >= 80 ? 'text-red-400' : incident.risk_score >= 60 ? 'text-orange-400' : 'text-slate-500'}`}>
                      {incident.risk_class}
                    </p>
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
