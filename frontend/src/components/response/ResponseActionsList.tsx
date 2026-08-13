import { useState } from 'react'
import {
  ShieldCheck,
  XCircle,
  Play,
  Loader2,
  CheckCircle2,
  AlertCircle,
  Clock,
} from 'lucide-react'
import { useAuth } from '@/hooks/useAuth'
import type { ResponseAction } from '@/api/client'
import {
  approveResponseAction,
  rejectResponseAction,
  executeResponseAction,
} from '@/api/client'

const statusColors: Record<string, string> = {
  REQUESTED: 'text-blue-400 bg-blue-500/10',
  APPROVED: 'text-yellow-400 bg-yellow-500/10',
  REJECTED: 'text-slate-400 bg-slate-500/10',
  EXECUTED: 'text-emerald-400 bg-emerald-500/10',
  FAILED: 'text-red-400 bg-red-500/10',
  CANCELLED: 'text-slate-400 bg-slate-500/10',
}

function formatTime(value: string | null): string {
  if (!value) return '—'
  const d = new Date(value)
  return isNaN(d.getTime()) ? value : d.toLocaleString()
}

export default function ResponseActionsList({
  actions,
  onChanged,
  onError,
}: {
  actions: ResponseAction[]
  onChanged: () => void
  onError: (message: string) => void
}) {
  const { user } = useAuth()
  const [busy, setBusy] = useState<string | null>(null)
  const [rejecting, setRejecting] = useState<string | null>(null)
  const [reason, setReason] = useState('')

  const isManager = user?.role === 'ADMIN' || user?.role === 'SOC_MANAGER'
  const canExecute = user?.role === 'ADMIN' || user?.role === 'SOC_MANAGER' || user?.role === 'SOC_L2'

  const act = async (id: string, fn: (id: string) => Promise<ResponseAction>) => {
    setBusy(id)
    try {
      await fn(id)
      onChanged()
    } catch (e) {
      onError((e as Error).message || 'Action failed')
    } finally {
      setBusy(null)
    }
  }

  if (actions.length === 0) {
    return <p className="text-sm text-slate-500">No response actions yet.</p>
  }

  return (
    <div className="flex flex-col gap-3">
      {actions.map((action) => (
        <div key={action.id} className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded-md bg-slate-800 px-2 py-1 text-xs font-semibold text-white">
                {action.action_type}
              </span>
              <span className="font-mono text-sm text-slate-300">{action.target}</span>
              <span
                className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ${
                  statusColors[action.status] || statusColors.REQUESTED
                }`}
              >
                {action.status}
              </span>
              {action.simulation_mode && (
                <span className="rounded-full border border-cyan-500/40 bg-cyan-500/10 px-2 py-0.5 text-xs text-cyan-400">
                  simulation
                </span>
              )}
            </div>
            <div className="flex items-center gap-1.5">
              {action.status === 'REQUESTED' && isManager && (
                <>
                  <button
                    onClick={() => act(action.id, approveResponseAction)}
                    disabled={busy === action.id}
                    className="inline-flex items-center gap-1 rounded-md bg-emerald-500/10 px-2 py-1 text-xs font-medium text-emerald-400 hover:bg-emerald-500/20 disabled:opacity-50"
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    Approve
                  </button>
                  <button
                    onClick={() => setRejecting(rejecting === action.id ? null : action.id)}
                    className="inline-flex items-center gap-1 rounded-md bg-slate-800 px-2 py-1 text-xs text-slate-300 hover:bg-slate-700"
                  >
                    <XCircle className="h-3.5 w-3.5" />
                    Reject
                  </button>
                </>
              )}
              {action.status === 'APPROVED' && canExecute && (
                <button
                  onClick={() => act(action.id, executeResponseAction)}
                  disabled={busy === action.id}
                  className="inline-flex items-center gap-1 rounded-md bg-sentinel-600 px-2 py-1 text-xs font-medium text-white hover:bg-sentinel-500 disabled:opacity-50"
                >
                  {busy === action.id ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Play className="h-3.5 w-3.5" />
                  )}
                  Execute
                </button>
              )}
              {busy === action.id && <Loader2 className="h-4 w-4 animate-spin text-slate-500" />}
            </div>
          </div>

          {rejecting === action.id && (
            <div className="mt-3 flex gap-2">
              <input
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder="Rejection reason (optional)"
                className="w-full rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-200 placeholder-slate-600 focus:border-sentinel-500 focus:outline-none"
              />
              <button
                onClick={() => act(action.id, (id) => rejectResponseAction(id, reason))}
                disabled={busy === action.id}
                className="shrink-0 rounded-md bg-red-500/10 px-3 py-1 text-xs font-medium text-red-400 hover:bg-red-500/20 disabled:opacity-50"
              >
                Confirm
              </button>
            </div>
          )}

          <div className="mt-3 flex flex-wrap gap-x-6 gap-y-1 text-xs text-slate-500">
            <span>Requested: <span className="text-slate-300">{formatTime(action.created_at)}</span></span>
            {action.approved_by && (
              <span>Approved by: <span className="text-slate-300">{action.approved_by.slice(0, 8)}</span></span>
            )}
            {action.executed_at && (
              <span>Executed: <span className="text-slate-300">{formatTime(action.executed_at)}</span></span>
            )}
          </div>

          {action.result && (
            <div className="mt-2 flex items-start gap-1.5 rounded-md bg-slate-900/60 p-2">
              {action.status === 'FAILED' ? (
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-400" />
              ) : (
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
              )}
              <pre className="min-w-0 flex-1 whitespace-pre-wrap break-all font-mono text-[11px] text-slate-400">
                {JSON.stringify(action.result)}
              </pre>
            </div>
          )}
        </div>
      ))}
      <p className="flex items-center gap-1 text-xs text-slate-600">
        <Clock className="h-3 w-3" /> Every transition is recorded in the audit log.
      </p>
    </div>
  )
}
