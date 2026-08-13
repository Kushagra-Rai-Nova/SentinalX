import { useState, useEffect, useCallback } from 'react'
import { Zap, RefreshCw, Loader2 } from 'lucide-react'
import AppShell from '@/components/layout/AppShell'
import Loading from '@/components/ui/Loading'
import ErrorDisplay from '@/components/ui/ErrorDisplay'
import ResponseActionsList from '@/components/response/ResponseActionsList'
import { useAuth } from '@/hooks/useAuth'
import type { ResponseActionType, AuditLogEntry } from '@/api/client'
import {
  getResponseActions,
  requestResponseAction,
  getAuditLogs,
} from '@/api/client'

const actionTypes: ResponseActionType[] = [
  'BLOCK_IP',
  'DISABLE_USER',
  'ISOLATE_HOST',
  'RESET_PASSWORD',
  'CREATE_TICKET',
  'SEND_NOTIFICATION',
  'ADD_IOC_BLOCKLIST',
]

const ADVANCED: ResponseActionType[] = [
  'BLOCK_IP',
  'DISABLE_USER',
  'ISOLATE_HOST',
  'RESET_PASSWORD',
]

function formatTime(value: string): string {
  const d = new Date(value)
  return isNaN(d.getTime()) ? value : d.toLocaleString()
}

export default function ResponsePage() {
  const { user } = useAuth()
  const [actions, setActions] = useState<Awaited<ReturnType<typeof getResponseActions>> | null>(null)
  const [audit, setAudit] = useState<AuditLogEntry[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const [incidentId, setIncidentId] = useState('')
  const [actionType, setActionType] = useState<ResponseActionType>('BLOCK_IP')
  const [target, setTarget] = useState('')
  const [simulation, setSimulation] = useState(true)
  const [submitting, setSubmitting] = useState(false)

  const canRequestAdvanced =
    user?.role === 'ADMIN' || user?.role === 'SOC_MANAGER' || user?.role === 'SOC_L2'

  const load = useCallback(async () => {
    try {
      const [acts, logs] = await Promise.all([getResponseActions(), getAuditLogs(undefined, 50)])
      setActions(acts)
      setAudit(logs)
      setError(null)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const handleRequest = async () => {
    if (!incidentId.trim() || !target.trim()) return
    setSubmitting(true)
    setError(null)
    try {
      await requestResponseAction({
        incident_id: incidentId.trim(),
        action_type: actionType,
        target: target.trim(),
        simulation_mode: simulation,
      })
      setTarget('')
      await load()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <AppShell title="Controlled Response">
      <div className="flex flex-col gap-6">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-xl font-semibold text-white">Response Actions</h2>
            <p className="mt-1 text-sm text-slate-500">
              Request, approve and execute containment actions. Simulation is the default — nothing
              is applied to real infrastructure unless a real provider is wired in.
            </p>
          </div>
          <button
            onClick={load}
            className="inline-flex items-center gap-2 rounded-md border border-slate-700 px-3 py-1.5 text-sm text-slate-300 hover:bg-slate-800"
          >
            <RefreshCw className="h-4 w-4" />
            Refresh
          </button>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
          <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
            <Zap className="h-4 w-4 text-sentinel-400" />
            Request Action
          </h3>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-4">
            <input
              value={incidentId}
              onChange={(e) => setIncidentId(e.target.value)}
              placeholder="Incident ID"
              className="rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-200 placeholder-slate-600 focus:border-sentinel-500 focus:outline-none"
            />
            <select
              value={actionType}
              onChange={(e) => setActionType(e.target.value as ResponseActionType)}
              className="rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-200 focus:border-sentinel-500 focus:outline-none"
            >
              {actionTypes.map((t) => (
                <option key={t} value={t}>
                  {t}
                  {ADVANCED.includes(t) ? ' (advanced)' : ''}
                </option>
              ))}
            </select>
            <input
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="Target (IP, host, user…)"
              className="rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-200 placeholder-slate-600 focus:border-sentinel-500 focus:outline-none"
            />
            <div className="flex items-center gap-4">
              <label className="flex items-center gap-2 text-sm text-slate-300">
                <input
                  type="checkbox"
                  checked={simulation}
                  onChange={(e) => setSimulation(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-600 bg-slate-800 text-sentinel-600"
                />
                Simulation
              </label>
              <button
                onClick={handleRequest}
                disabled={submitting || !incidentId.trim() || !target.trim()}
                className="inline-flex items-center gap-2 rounded-md bg-sentinel-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-sentinel-500 disabled:opacity-50"
              >
                {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <Zap className="h-4 w-4" />}
                Request
              </button>
            </div>
          </div>
          {!canRequestAdvanced && (
            <p className="mt-2 text-xs text-slate-500">
              Advanced actions (block, disable, isolate, reset) require SOC_L2 or higher.
            </p>
          )}
        </div>

        {error && <ErrorDisplay message={error} onRetry={load} />}

        {loading ? (
          <Loading />
        ) : (
          <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
            <h3 className="mb-3 text-sm font-semibold text-white">
              All Actions {actions ? `(${actions.total})` : ''}
            </h3>
            <ResponseActionsList
              actions={actions?.items ?? []}
              onChanged={load}
              onError={(m) => setError(m)}
            />
          </div>
        )}

        <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
          <h3 className="mb-3 text-sm font-semibold text-white">Recent Audit Trail</h3>
          {audit.length === 0 ? (
            <p className="text-sm text-slate-500">No audit entries yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-slate-800 text-left text-xs text-slate-500">
                    <th className="px-2 py-2 font-medium">When</th>
                    <th className="px-2 py-2 font-medium">Action</th>
                    <th className="px-2 py-2 font-medium">Entity</th>
                    <th className="px-2 py-2 font-medium">User</th>
                    <th className="px-2 py-2 font-medium">Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {audit.map((entry) => (
                    <tr key={entry.id} className="border-b border-slate-800/60">
                      <td className="whitespace-nowrap px-2 py-2 text-xs text-slate-400">
                        {formatTime(entry.created_at)}
                      </td>
                      <td className="px-2 py-2 font-mono text-xs text-slate-300">{entry.action}</td>
                      <td className="px-2 py-2 text-xs text-slate-400">
                        {entry.entity_type}
                        {entry.entity_id ? ` · ${entry.entity_id.slice(0, 8)}` : ''}
                      </td>
                      <td className="px-2 py-2 text-xs text-slate-400">
                        {entry.user_id ? entry.user_id.slice(0, 8) : '—'}
                      </td>
                      <td className="px-2 py-2">
                        <span
                          className={`rounded-full px-2 py-0.5 text-xs font-medium ${
                            entry.success
                              ? 'bg-emerald-500/10 text-emerald-400'
                              : 'bg-red-500/10 text-red-400'
                          }`}
                        >
                          {entry.success ? 'success' : 'failed'}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </AppShell>
  )
}
