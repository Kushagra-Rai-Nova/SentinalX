import { useState, useEffect, useCallback } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import {
  ArrowLeft,
  AlertTriangle,
  User,
  Clock,
  Activity,
  Network,
  Crosshair,
  Globe,
  Bot,
  ShieldCheck,
  FileText,
  History,
  Loader2,
} from 'lucide-react'
import AppShell from '@/components/layout/AppShell'
import Loading from '@/components/ui/Loading'
import ErrorDisplay from '@/components/ui/ErrorDisplay'
import type {
  Incident,
  TimelineEntry,
  AttackGraphNode,
  Alert,
  AiAnalysis,
  ResponseAction,
  ResponseActionType,
  AuditLogEntry,
} from '@/api/client'
import {
  getIncident,
  updateIncident,
  closeIncident,
  getIncidentTimeline,
  getIncidentAttackGraph,
  getAlert,
  investigateIncident,
  getResponseActions,
  requestResponseAction,
  getAuditLogs,
} from '@/api/client'
import ResponseActionsList from '@/components/response/ResponseActionsList'
import { useAuth } from '@/hooks/useAuth'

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

const nodeColors: Record<string, string> = {
  incident: 'text-red-400 border-red-500/40',
  alert: 'text-orange-400 border-orange-500/40',
  user: 'text-blue-400 border-blue-500/40',
  host: 'text-emerald-400 border-emerald-500/40',
  ip: 'text-purple-400 border-purple-500/40',
  process: 'text-yellow-400 border-yellow-500/40',
}

const tabs = [
  { id: 'overview', label: 'Overview', icon: ShieldCheck },
  { id: 'timeline', label: 'Timeline', icon: Clock },
  { id: 'alerts', label: 'Alerts', icon: Activity },
  { id: 'entities', label: 'Entities', icon: User },
  { id: 'mitre', label: 'MITRE', icon: Crosshair },
  { id: 'intel', label: 'Threat Intelligence', icon: Globe },
  { id: 'ai', label: 'AI Investigation', icon: Bot },
  { id: 'graph', label: 'Attack Graph', icon: Network },
  { id: 'response', label: 'Response', icon: AlertTriangle },
  { id: 'notes', label: 'Notes', icon: FileText },
  { id: 'audit', label: 'Audit', icon: History },
]

function OverviewTab({ incident }: { incident: Incident }) {
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
        <div>
          <p className="text-xs font-medium text-slate-500">Risk Score</p>
          <p className="mt-1 text-3xl font-bold text-white">{incident.risk_score}</p>
          <p className="text-xs text-slate-500">{incident.risk_class}</p>
        </div>
        <div>
          <p className="text-xs font-medium text-slate-500">Severity</p>
          <p className="mt-1 text-2xl font-semibold text-white capitalize">{incident.severity}</p>
        </div>
        <div>
          <p className="text-xs font-medium text-slate-500">Status</p>
          <p className="mt-1 text-2xl font-semibold text-white">{incident.status}</p>
        </div>
        <div>
          <p className="text-xs font-medium text-slate-500">Alerts</p>
          <p className="mt-1 text-2xl font-bold text-white">{incident.alert_count}</p>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-x-8 gap-y-3 text-sm md:grid-cols-3">
        <div>
          <p className="text-xs font-medium text-slate-500">Category</p>
          <p className="mt-0.5 text-white">{incident.category || 'N/A'}</p>
        </div>
        <div>
          <p className="text-xs font-medium text-slate-500">Source</p>
          <p className="mt-0.5 text-white">{incident.source || 'N/A'}</p>
        </div>
        <div>
          <p className="text-xs font-medium text-slate-500">Confidence</p>
          <p className="mt-0.5 text-white">{incident.confidence != null ? `${(incident.confidence * 100).toFixed(0)}%` : 'N/A'}</p>
        </div>
        <div>
          <p className="text-xs font-medium text-slate-500">Assigned To</p>
          <p className="mt-0.5 text-white">{incident.assigned_to || 'Unassigned'}</p>
        </div>
        <div>
          <p className="text-xs font-medium text-slate-500">Created</p>
          <p className="mt-0.5 text-white">{new Date(incident.created_at).toLocaleString()}</p>
        </div>
        <div>
          <p className="text-xs font-medium text-slate-500">Resolved</p>
          <p className="mt-0.5 text-white">{incident.resolved_at ? new Date(incident.resolved_at).toLocaleString() : '—'}</p>
        </div>
      </div>

      {incident.risk_factors && (
        <div>
          <p className="text-sm font-medium text-white">Risk Factor Breakdown</p>
          <div className="mt-3 space-y-2">
            {Object.entries(incident.risk_factors).map(([factor, value]) => (
              <div key={factor} className="flex items-center gap-3">
                <span className="w-40 text-xs text-slate-400">{factor}</span>
                <div className="h-2 flex-1 rounded bg-slate-800">
                  <div
                    className="h-2 rounded bg-sentinel-500"
                    style={{ width: `${Math.min(100, (value / 40) * 100)}%` }}
                  />
                </div>
                <span className="w-8 text-right text-xs text-white">{value}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}

function TimelineTab({ entries }: { entries: TimelineEntry[] }) {
  return (
    <div className="space-y-3">
      {entries.length === 0 && <p className="text-sm text-slate-500">No events recorded.</p>}
      {entries.map((entry, i) => (
        <div key={`${entry.ts}-${i}`} className="flex gap-3 rounded-lg border border-slate-800 bg-slate-900 p-3">
          <span className={`mt-1 h-2 w-2 shrink-0 rounded-full ${entry.kind === 'alert' ? 'bg-red-500' : 'bg-slate-500'}`} />
          <div className="min-w-0">
            <p className="text-sm font-medium text-white">{entry.title}</p>
            {entry.detail && <p className="mt-0.5 text-xs text-slate-400">{entry.detail}</p>}
            <p className="mt-1 text-xs text-slate-500">{new Date(entry.ts).toLocaleString()}</p>
          </div>
        </div>
      ))}
    </div>
  )
}

function AlertsTab({ entries }: { entries: TimelineEntry[] }) {
  const alerts = entries.filter((e) => e.kind === 'alert')
  return (
    <div className="space-y-2">
      {alerts.length === 0 && <p className="text-sm text-slate-500">No alerts in this incident.</p>}
      {alerts.map((entry, i) => (
        <div key={`${entry.alert_id}-${i}`} className="rounded-lg border border-slate-800 bg-slate-900 p-4">
          <p className="text-sm font-medium text-white">{entry.title}</p>
          <p className="mt-1 text-xs text-slate-400">{entry.detail}</p>
          <p className="mt-1 text-xs text-slate-500">
            {new Date(entry.ts).toLocaleString()} · {entry.alert_id?.slice(0, 8)}
          </p>
        </div>
      ))}
    </div>
  )
}

function EntitiesTab({ nodes }: { nodes: AttackGraphNode[] }) {
  const byType = new Map<string, AttackGraphNode[]>()
  for (const node of nodes) {
    if (node.type === 'incident' || node.type === 'alert') continue
    const bucket = byType.get(node.type) || []
    bucket.push(node)
    byType.set(node.type, bucket)
  }
  return (
    <div className="space-y-4">
      {byType.size === 0 && <p className="text-sm text-slate-500">No entities extracted yet.</p>}
      {[...byType.entries()].map(([type, items]) => (
        <div key={type}>
          <p className="mb-2 text-sm font-medium text-slate-400 capitalize">{type}s</p>
          <div className="flex flex-wrap gap-2">
            {items.map((node) => (
              <span key={node.id} className="rounded-md border border-slate-700 bg-slate-800 px-3 py-1 text-xs text-white">
                {node.label}
              </span>
            ))}
          </div>
        </div>
      ))}
    </div>
  )
}

function MitreTab({ alerts }: { alerts: Alert[] }) {
  return (
    <div className="space-y-2">
      {alerts.length === 0 && <p className="text-sm text-slate-500">No MITRE mapping available.</p>}
      {alerts.map((alert) => (
        <div key={alert.id} className="rounded-lg border border-slate-800 bg-slate-900 p-4">
          <p className="text-sm font-medium text-white">{alert.title}</p>
          <div className="mt-2 flex flex-wrap gap-2 text-xs">
            {alert.mitre_tactic && (
              <span className="rounded-full bg-blue-500/10 px-2 py-0.5 text-blue-400">{alert.mitre_tactic}</span>
            )}
            {alert.mitre_technique && (
              <span className="rounded-full bg-purple-500/10 px-2 py-0.5 text-purple-400">{alert.mitre_technique}</span>
            )}
            {!alert.mitre_tactic && !alert.mitre_technique && (
              <span className="text-slate-500">Not mapped</span>
            )}
          </div>
        </div>
      ))}
    </div>
  )
}

function AttackGraphTab({ nodes, edges }: { nodes: AttackGraphNode[]; edges: { source: string; target: string; relationship: string }[] }) {
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-2">
        {nodes.map((node) => (
          <span
            key={node.id}
            className={`rounded-md border bg-slate-900 px-3 py-1 text-xs ${nodeColors[node.type] || 'text-slate-400 border-slate-700'}`}
          >
            {node.label}
            <span className="ml-1 text-[10px] uppercase opacity-60">{node.type}</span>
          </span>
        ))}
      </div>
      <div>
        <p className="mb-2 text-sm font-medium text-slate-400">Relationships</p>
        <div className="space-y-1">
          {edges.map((edge, i) => (
            <p key={i} className="font-mono text-xs text-slate-500">
              {edge.source.slice(0, 8)} —[{edge.relationship}]→ {edge.target.slice(0, 8)}
            </p>
          ))}
        </div>
      </div>
    </div>
  )
}

function IncidentResponseActions({ incidentId }: { incidentId: string }) {
  const { user } = useAuth()
  const [actions, setActions] = useState<ResponseAction[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [actionType, setActionType] = useState<ResponseActionType>('CREATE_TICKET')
  const [target, setTarget] = useState('')
  const [submitting, setSubmitting] = useState(false)

  const canRequestAdvanced =
    user?.role === 'ADMIN' || user?.role === 'SOC_MANAGER' || user?.role === 'SOC_L2'

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await getResponseActions(incidentId)
      setActions(res.items)
      setError(null)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [incidentId])

  useEffect(() => {
    load()
  }, [load])

  const handleRequest = async () => {
    if (!target.trim()) return
    setSubmitting(true)
    setError(null)
    try {
      await requestResponseAction({ incident_id: incidentId, action_type: actionType, target: target.trim() })
      setTarget('')
      await load()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900 p-4">
      <p className="mb-3 text-xs font-medium text-slate-500">Response Actions (simulation default)</p>
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <select
          value={actionType}
          onChange={(e) => setActionType(e.target.value as ResponseActionType)}
          className="rounded-md border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200 focus:border-sentinel-500 focus:outline-none"
        >
          {(['CREATE_TICKET', 'SEND_NOTIFICATION', 'ADD_IOC_BLOCKLIST', 'BLOCK_IP', 'DISABLE_USER', 'ISOLATE_HOST', 'RESET_PASSWORD'] as ResponseActionType[]).map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </select>
        <input
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder="Target (IP, host, user…)"
          className="w-64 rounded-md border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200 placeholder-slate-600 focus:border-sentinel-500 focus:outline-none"
        />
        <button
          onClick={handleRequest}
          disabled={submitting || !target.trim()}
          className="inline-flex items-center gap-1 rounded-md bg-sentinel-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sentinel-500 disabled:opacity-50"
        >
          {submitting && <Loader2 className="h-3 w-3 animate-spin" />}
          Request
        </button>
        {!canRequestAdvanced && (
          <span className="text-[11px] text-slate-500">Advanced actions require SOC_L2+</span>
        )}
      </div>
      {error && <p className="mb-3 text-xs text-red-400">{error}</p>}
      {loading ? (
        <p className="text-sm text-slate-500">Loading actions…</p>
      ) : (
        <ResponseActionsList actions={actions} onChanged={load} onError={(m) => setError(m)} />
      )}
    </div>
  )
}

function AuditLogsTab({ incidentId }: { incidentId: string }) {
  const [entries, setEntries] = useState<AuditLogEntry[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      setEntries(await getAuditLogs(incidentId, 100))
      setError(null)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [incidentId])

  useEffect(() => {
    load()
  }, [load])

  if (loading) return <p className="text-sm text-slate-500">Loading audit trail…</p>
  if (error) return <p className="text-sm text-red-400">{error}</p>
  if (entries.length === 0) return <p className="text-sm text-slate-500">No audit entries for this incident.</p>

  return (
    <div className="flex flex-col gap-2">
      {entries.map((entry) => (
        <div key={entry.id} className="rounded-lg border border-slate-800 bg-slate-900 p-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-xs text-slate-300">{entry.action}</span>
            <span
              className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                entry.success ? 'bg-emerald-500/10 text-emerald-400' : 'bg-red-500/10 text-red-400'
              }`}
            >
              {entry.success ? 'success' : 'failed'}
            </span>
            <span className="text-[10px] text-slate-600">{new Date(entry.created_at).toLocaleString()}</span>
            {entry.user_id && <span className="text-[10px] text-slate-600">by {entry.user_id.slice(0, 8)}</span>}
          </div>
          {entry.details && (
            <pre className="mt-1 whitespace-pre-wrap break-all font-mono text-[11px] text-slate-500">
              {JSON.stringify(entry.details)}
            </pre>
          )}
        </div>
      ))}
    </div>
  )
}

function ResponseTab({
  incident,
  onUpdate,
  onClose,
}: {
  incident: Incident
  onUpdate: (data: Partial<Incident>) => void
  onClose: () => void
}) {
  const [assignee, setAssignee] = useState('')
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        {(['containment_status', 'eradication_status', 'recovery_status'] as const).map((key) => (
          <div key={key} className="rounded-lg border border-slate-800 bg-slate-900 p-4">
            <p className="text-xs font-medium text-slate-500">{key.replace('_', ' ')}</p>
            <div className="mt-2 flex gap-2">
              {['NOT_STARTED', 'IN_PROGRESS', 'COMPLETED'].map((s) => (
                <button
                  key={s}
                  onClick={() => onUpdate({ [key]: s })}
                  className={`rounded px-2 py-1 text-xs ${incident[key] === s ? 'bg-sentinel-600 text-white' : 'bg-slate-800 text-slate-400 hover:bg-slate-700'}`}
                >
                  {s.replace('_', ' ')}
                </button>
              ))}
            </div>
          </div>
        ))}
      </div>

      <div className="rounded-lg border border-slate-800 bg-slate-900 p-4">
        <p className="text-xs font-medium text-slate-500">Assignee</p>
        <div className="mt-2 flex gap-2">
          <input
            value={assignee}
            onChange={(e) => setAssignee(e.target.value)}
            placeholder="user id"
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-sm text-white placeholder-slate-500 focus:border-sentinel-500 focus:outline-none"
          />
          <button
            onClick={() => assignee && onUpdate({ assigned_to: assignee })}
            className="rounded-lg bg-blue-500/10 px-4 py-1.5 text-sm text-blue-400 hover:bg-blue-500/20"
          >
            Assign
          </button>
        </div>
      </div>

      {incident.status !== 'CLOSED' && incident.status !== 'FALSE_POSITIVE' && (
        <div className="flex gap-3">
          <button
            onClick={() => onUpdate({ status: 'CONTAINED' })}
            className="rounded-lg bg-orange-500/10 px-4 py-2 text-sm font-medium text-orange-400 hover:bg-orange-500/20"
          >
            Mark Contained
          </button>
          <button
            onClick={() => onUpdate({ status: 'ERADICATED' })}
            className="rounded-lg bg-purple-500/10 px-4 py-2 text-sm font-medium text-purple-400 hover:bg-purple-500/20"
          >
            Mark Eradicated
          </button>
          <button
            onClick={() => onUpdate({ status: 'RECOVERED' })}
            className="rounded-lg bg-cyan-500/10 px-4 py-2 text-sm font-medium text-cyan-400 hover:bg-cyan-500/20"
          >
            Mark Recovered
          </button>
          <button
            onClick={onClose}
            className="rounded-lg bg-emerald-500/10 px-4 py-2 text-sm font-medium text-emerald-400 hover:bg-emerald-500/20"
          >
            Close Incident
          </button>
        </div>
      )}
    </div>
  )
}

function NotesTab({ incident, onSaveDescription }: { incident: Incident; onSaveDescription: (text: string) => void }) {
  const [text, setText] = useState(incident.description || '')
  return (
    <div className="space-y-3">
      <textarea
        value={text}
        onChange={(e) => setText(e.target.value)}
        rows={10}
        placeholder="Investigation notes..."
        className="w-full rounded-lg border border-slate-700 bg-slate-900 p-3 text-sm text-white placeholder-slate-500 focus:border-sentinel-500 focus:outline-none"
      />
      <button
        onClick={() => onSaveDescription(text)}
        className="rounded-lg bg-sentinel-600 px-4 py-2 text-sm font-medium text-white hover:bg-sentinel-500"
      >
        Save Notes
      </button>
    </div>
  )
}

const classificationColors: Record<string, string> = {
  OBSERVED: 'text-emerald-400 bg-emerald-500/10',
  INFERRED: 'text-yellow-400 bg-yellow-500/10',
  RECOMMENDED: 'text-blue-400 bg-blue-500/10',
}

function AITab({ incidentId }: { incidentId: string }) {
  const [analysis, setAnalysis] = useState<AiAnalysis | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const run = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const result = await investigateIncident(incidentId)
      setAnalysis(result)
    } catch (e) {
      setError((e as Error).message || 'AI investigation failed')
    } finally {
      setLoading(false)
    }
  }, [incidentId])

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <button
          onClick={run}
          disabled={loading}
          className="rounded-lg bg-sentinel-600 px-4 py-2 text-sm font-medium text-white hover:bg-sentinel-500 disabled:opacity-50"
        >
          {loading ? 'Analyzing…' : 'Run AI Investigation'}
        </button>
        <span className="inline-flex items-center gap-1 rounded-full border border-purple-500/40 bg-purple-500/10 px-3 py-1 text-xs font-medium text-purple-400">
          <Bot className="h-3.5 w-3.5" />
          AI-assisted analysis
        </span>
      </div>

      {error && <p className="text-sm text-red-400">{error}</p>}

      {loading && <p className="text-sm text-slate-500">Building an evidence-grounded analysis…</p>}

      {!loading && !analysis && !error && (
        <p className="text-sm text-slate-500">
          Generate an AI-assisted analysis grounded in this incident's alerts, events, IOCs and
          MITRE mappings. All output is data only — nothing is executed.
        </p>
      )}

      {analysis && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-xs text-slate-400">
            <span>Provider: <span className="text-white">{analysis.provider}</span></span>
            <span>Model: <span className="text-white">{analysis.model}</span></span>
            <span>Generated: <span className="text-white">{new Date(analysis.generated_at).toLocaleString()}</span></span>
            <span>Confidence: <span className="text-white">{Math.round(analysis.confidence * 100)}%</span></span>
          </div>
          <div className="h-2 w-full rounded bg-slate-800">
            <div
              className="h-2 rounded bg-sentinel-500"
              style={{ width: `${Math.round(analysis.confidence * 100)}%` }}
            />
          </div>
          {analysis.fallback && (
            <p className="text-xs text-yellow-400">
              No live AI model was available — this analysis was generated deterministically from
              the incident's evidence.
            </p>
          )}

          <div className="rounded-lg border border-slate-800 bg-slate-900 p-4">
            <p className="text-xs font-medium text-slate-500">Summary</p>
            <p className="mt-1 text-sm text-white">{analysis.result.summary}</p>
            {analysis.result.severity_assessment && (
              <p className="mt-2 text-sm text-slate-300">{analysis.result.severity_assessment}</p>
            )}
          </div>

          {analysis.result.evidence.length > 0 && (
            <div>
              <p className="mb-2 text-sm font-medium text-white">Evidence</p>
              <div className="space-y-2">
                {analysis.result.evidence.map((item, i) => (
                  <div key={i} className="flex items-start gap-2 rounded-lg border border-slate-800 bg-slate-900 p-3">
                    <span className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${classificationColors[item.classification] || 'text-slate-400 bg-slate-500/10'}`}>
                      {item.classification}
                    </span>
                    <div className="min-w-0">
                      <p className="text-sm text-white">{item.label}</p>
                      <p className="text-xs text-slate-400">{item.description}</p>
                      {item.id && <p className="mt-0.5 font-mono text-[10px] text-slate-600">{item.type} · {item.id.slice(0, 8)}</p>}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {analysis.result.timeline.length > 0 && (
            <div>
              <p className="mb-2 text-sm font-medium text-white">Timeline</p>
              <div className="space-y-2">
                {analysis.result.timeline.map((entry, i) => (
                  <div key={i} className="flex gap-3 rounded-lg border border-slate-800 bg-slate-900 p-3">
                    <span className={`mt-1 h-2 w-2 shrink-0 rounded-full ${entry.kind === 'alert' ? 'bg-red-500' : 'bg-slate-500'}`} />
                    <div className="min-w-0">
                      <p className="text-sm text-white">{entry.title}</p>
                      <p className="text-xs text-slate-400">{entry.description}</p>
                      <p className="mt-0.5 text-[10px] text-slate-600">{entry.ts ? new Date(entry.ts).toLocaleString() : ''}</p>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {analysis.result.mitre_analysis.length > 0 && (
            <div>
              <p className="mb-2 text-sm font-medium text-white">MITRE Analysis</p>
              <div className="flex flex-wrap gap-2">
                {analysis.result.mitre_analysis.map((m, i) => (
                  <span key={i} className="rounded-md border border-purple-500/30 bg-purple-500/10 px-2 py-1 text-xs text-purple-300">
                    {m.technique} · {m.name}
                  </span>
                ))}
              </div>
            </div>
          )}

          {analysis.result.possible_attack_path.length > 0 && (
            <div>
              <p className="mb-2 text-sm font-medium text-white">Possible Attack Path</p>
              <div className="space-y-1.5">
                {analysis.result.possible_attack_path.map((step) => (
                  <p key={step.step} className="text-sm text-slate-300">
                    <span className="mr-2 inline-flex h-5 w-5 items-center justify-center rounded-full bg-sentinel-600 text-[11px] text-white">
                      {step.step}
                    </span>
                    {step.description}
                    <span className={`ml-2 rounded-full px-2 py-0.5 text-[10px] font-medium ${classificationColors[step.classification] || ''}`}>
                      {step.classification}
                    </span>
                  </p>
                ))}
              </div>
            </div>
          )}

          <div>
            <p className="mb-2 text-sm font-medium text-white">Recommended Actions</p>
            <div className="space-y-2">
              {analysis.result.recommended_actions.map((rec, i) => (
                <div key={i} className="flex items-start gap-2 rounded-lg border border-slate-800 bg-slate-900 p-3">
                  <span className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${classificationColors[rec.classification] || ''}`}>
                    {rec.classification}
                  </span>
                  <p className="text-sm text-slate-300">{rec.action}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

export default function IncidentDetailPage() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const [incident, setIncident] = useState<Incident | null>(null)
  const [timeline, setTimeline] = useState<TimelineEntry[]>([])
  const [nodes, setNodes] = useState<AttackGraphNode[]>([])
  const [edges, setEdges] = useState<{ source: string; target: string; relationship: string }[]>([])
  const [mitreAlerts, setMitreAlerts] = useState<Alert[]>([])
  const [activeTab, setActiveTab] = useState('overview')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!id) return
    setLoading(true)
    Promise.all([getIncident(id), getIncidentTimeline(id), getIncidentAttackGraph(id)])
      .then(([inc, tl, graph]) => {
        setIncident(inc)
        setTimeline(tl.items)
        setNodes(graph.nodes)
        setEdges(graph.edges)
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }, [id])

  useEffect(() => {
    if (!id || activeTab !== 'mitre') return
    const alertIds = timeline.filter((e) => e.kind === 'alert').map((e) => e.alert_id).filter(Boolean) as string[]
    if (alertIds.length === 0) return
    Promise.all(alertIds.map((alertId) => getAlert(alertId)))
      .then(setMitreAlerts)
      .catch(() => {})
  }, [activeTab, id, timeline])

  const handleUpdate = useCallback(async (data: Partial<Incident>) => {
    if (!incident) return
    const updated = await updateIncident(incident.id, data)
    setIncident(updated)
  }, [incident])

  const handleClose = useCallback(async () => {
    if (!incident) return
    const updated = await closeIncident(incident.id)
    setIncident(updated)
  }, [incident])

  return (
    <AppShell title={incident ? `INC-${String(incident.incident_number).padStart(4, '0')}` : 'Incident'}>
      <div className="flex flex-col gap-6">
        <button
          onClick={() => navigate('/incidents')}
          className="flex w-fit items-center gap-1 text-sm text-slate-400 transition-colors hover:text-white"
        >
          <ArrowLeft className="h-4 w-4" /> Back to Incidents
        </button>

        {loading ? (
          <Loading />
        ) : error ? (
          <ErrorDisplay message={error} />
        ) : incident ? (
          <>
            <div className="rounded-lg border border-slate-800 bg-slate-900 p-6">
              <div className="flex items-start justify-between">
                <div>
                  <h2 className="text-2xl font-semibold text-white">{incident.title}</h2>
                  <p className="mt-1 text-sm text-slate-500">
                    INC-{String(incident.incident_number).padStart(4, '0')} · {incident.source}
                  </p>
                </div>
                <div className="flex gap-2">
                  <span className={`inline-flex items-center gap-1 rounded-full px-3 py-1 text-sm font-medium ${severityColors[incident.severity] || severityColors.medium}`}>
                    <AlertTriangle className="h-4 w-4" />
                    {incident.severity}
                  </span>
                  <span className={`inline-flex items-center gap-1 rounded-full px-3 py-1 text-sm font-medium ${statusColors[incident.status] || statusColors.OPEN}`}>
                    {incident.status}
                  </span>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap gap-1 border-b border-slate-800">
              {tabs.map((tab) => {
                const Icon = tab.icon
                return (
                  <button
                    key={tab.id}
                    onClick={() => setActiveTab(tab.id)}
                    className={`flex items-center gap-1.5 rounded-t-lg px-3 py-2.5 text-xs font-medium transition-colors ${
                      activeTab === tab.id
                        ? 'border-b-2 border-sentinel-500 text-white'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    <Icon className="h-3.5 w-3.5" />
                    {tab.label}
                  </button>
                )
              })}
            </div>

            <div className="py-4">
              {activeTab === 'overview' && <OverviewTab incident={incident} />}
              {activeTab === 'timeline' && <TimelineTab entries={timeline} />}
              {activeTab === 'alerts' && <AlertsTab entries={timeline} />}
              {activeTab === 'entities' && <EntitiesTab nodes={nodes} />}
              {activeTab === 'mitre' && <MitreTab alerts={mitreAlerts} />}
              {activeTab === 'intel' && (
                <p className="text-sm text-slate-500">
                  No threat intelligence feed is currently connected. Enrichment of incident entities
                  against IOC sources will appear here once a feed is configured.
                </p>
              )}
              {activeTab === 'ai' && <AITab incidentId={incident.id} />}
              {activeTab === 'graph' && <AttackGraphTab nodes={nodes} edges={edges} />}
              {activeTab === 'response' && (
                <>
                  <ResponseTab incident={incident} onUpdate={handleUpdate} onClose={handleClose} />
                  <IncidentResponseActions incidentId={incident.id} />
                </>
              )}
              {activeTab === 'notes' && (
                <NotesTab incident={incident} onSaveDescription={(text) => handleUpdate({ description: text })} />
              )}
              {activeTab === 'audit' && <AuditLogsTab incidentId={incident.id} />}
            </div>
          </>
        ) : null}
      </div>
    </AppShell>
  )
}
