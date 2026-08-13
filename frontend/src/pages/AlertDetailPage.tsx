import { useState, useEffect } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { ArrowLeft, AlertTriangle, User } from 'lucide-react'
import AppShell from '@/components/layout/AppShell'
import Loading from '@/components/ui/Loading'
import ErrorDisplay from '@/components/ui/ErrorDisplay'
import type { Alert } from '@/api/client'
import { getAlert, updateAlert, escalateAlert } from '@/api/client'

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

export default function AlertDetailPage() {
  const { id } = useParams<{ id: string }>()
  const [alert, setAlert] = useState<Alert | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const navigate = useNavigate()

  useEffect(() => {
    if (!id) return
    setLoading(true)
    getAlert(id)
      .then(setAlert)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }, [id])

  const handleStatusChange = async (status: string) => {
    if (!alert) return
    const updated = await updateAlert(alert.id, { status })
    setAlert(updated)
  }

  const handleEscalate = async () => {
    if (!alert) return
    const updated = await escalateAlert(alert.id)
    setAlert(updated)
  }

  return (
    <AppShell title={alert?.title || 'Alert'}>
      <div className="flex flex-col gap-6">
        <button
          onClick={() => navigate('/alerts')}
          className="flex w-fit items-center gap-1 text-sm text-slate-400 transition-colors hover:text-white"
        >
          <ArrowLeft className="h-4 w-4" /> Back to Alerts
        </button>

        {loading ? (
          <Loading />
        ) : error ? (
          <ErrorDisplay message={error} />
        ) : alert ? (
          <>
            <div className="rounded-lg border border-slate-800 bg-slate-900 p-6">
              <div className="flex items-start justify-between">
                <div>
                  <h2 className="text-2xl font-semibold text-white">{alert.title}</h2>
                  <p className="mt-1 text-sm text-slate-500">{alert.rule_id}</p>
                </div>
                <div className="flex gap-2">
                  <span className={`inline-flex items-center gap-1 rounded-full px-3 py-1 text-sm font-medium ${severityColors[alert.severity] || severityColors.medium}`}>
                    <AlertTriangle className="h-4 w-4" />
                    {alert.severity}
                  </span>
                  <span className={`inline-flex items-center gap-1 rounded-full px-3 py-1 text-sm font-medium ${statusColors[alert.status] || statusColors.new}`}>
                    {alert.status}
                  </span>
                </div>
              </div>

              {alert.description && (
                <p className="mt-4 text-sm text-slate-400">{alert.description}</p>
              )}

              <div className="mt-6 grid grid-cols-2 gap-4 md:grid-cols-4">
                <div>
                  <p className="text-xs font-medium text-slate-500">Risk Score</p>
                  <p className="mt-1 text-2xl font-bold text-white">{alert.risk_score}</p>
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-500">Confidence</p>
                  <p className="mt-1 text-2xl font-bold text-white">{(alert.confidence * 100).toFixed(0)}%</p>
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-500">Source</p>
                  <p className="mt-1 text-sm text-white">{alert.source || 'N/A'}</p>
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-500">Hostname</p>
                  <p className="mt-1 text-sm text-white">{alert.hostname || 'N/A'}</p>
                </div>
              </div>

              {alert.username && (
                <div className="mt-4 flex items-center gap-2 text-sm">
                  <User className="h-4 w-4 text-slate-500" />
                  <span className="text-white">{alert.username}</span>
                  {alert.source_ip && (
                    <span className="text-slate-500">({alert.source_ip})</span>
                  )}
                </div>
              )}

              <div className="mt-4 grid grid-cols-2 gap-4 md:grid-cols-3">
                <div>
                  <p className="text-xs font-medium text-slate-500">MITRE Tactic</p>
                  <p className="mt-1 text-sm text-white">{alert.mitre_tactic || 'N/A'}</p>
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-500">MITRE Technique</p>
                  <p className="mt-1 text-sm text-white">{alert.mitre_technique || 'N/A'}</p>
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-500">Created</p>
                  <p className="mt-1 text-sm text-white">{new Date(alert.created_at).toLocaleString()}</p>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap gap-3">
              {alert.status === 'new' && (
                <button
                  onClick={() => handleStatusChange('investigating')}
                  className="flex items-center gap-2 rounded-lg bg-yellow-500/10 px-4 py-2 text-sm font-medium text-yellow-400 transition-colors hover:bg-yellow-500/20"
                >
                  Start Investigation
                </button>
              )}
              {alert.status === 'investigating' && (
                <>
                  <button
                    onClick={handleEscalate}
                    className="flex items-center gap-2 rounded-lg bg-red-500/10 px-4 py-2 text-sm font-medium text-red-400 transition-colors hover:bg-red-500/20"
                  >
                    Escalate
                  </button>
                  <button
                    onClick={() => handleStatusChange('resolved')}
                    className="flex items-center gap-2 rounded-lg bg-emerald-500/10 px-4 py-2 text-sm font-medium text-emerald-400 transition-colors hover:bg-emerald-500/20"
                  >
                    Resolve
                  </button>
                  <button
                    onClick={() => handleStatusChange('false_positive')}
                    className="flex items-center gap-2 rounded-lg bg-slate-500/10 px-4 py-2 text-sm font-medium text-slate-400 transition-colors hover:bg-slate-500/20"
                  >
                    False Positive
                  </button>
                </>
              )}
              {alert.status === 'escalated' && (
                <button
                  onClick={() => handleStatusChange('investigating')}
                  className="flex items-center gap-2 rounded-lg bg-blue-500/10 px-4 py-2 text-sm font-medium text-blue-400 transition-colors hover:bg-blue-500/20"
                >
                  Reopen
                </button>
              )}
            </div>
          </>
        ) : null}
      </div>
    </AppShell>
  )
}
