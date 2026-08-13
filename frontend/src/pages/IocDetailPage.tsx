import { useState, useEffect } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import {
  ArrowLeft,
  Fingerprint,
  ShieldAlert,
  ShieldCheck,
  Activity,
  FileText,
  Monitor,
  Globe,
  RefreshCw,
} from 'lucide-react'
import AppShell from '@/components/layout/AppShell'
import Loading from '@/components/ui/Loading'
import ErrorDisplay from '@/components/ui/ErrorDisplay'
import type { IocDetail } from '@/api/client'
import { getIoc, enrichIoc } from '@/api/client'

const severityColors: Record<string, string> = {
  critical: 'text-red-400 bg-red-500/10',
  high: 'text-orange-400 bg-orange-500/10',
  medium: 'text-yellow-400 bg-yellow-500/10',
  low: 'text-sentinel-400 bg-sentinel-500/10',
  info: 'text-slate-400 bg-slate-500/10',
}

export default function IocDetailPage() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const [ioc, setIoc] = useState<IocDetail | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [enriching, setEnriching] = useState(false)

  const load = () => {
    if (!id) return
    setLoading(true)
    getIoc(id)
      .then(setIoc)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }

  useEffect(load, [id])

  const handleEnrich = async () => {
    if (!ioc) return
    setEnriching(true)
    try {
      setIoc(await enrichIoc(ioc.type, ioc.value).then(() => getIoc(ioc.id)))
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setEnriching(false)
    }
  }

  return (
    <AppShell title="IOC Detail">
      <div className="flex flex-col gap-6">
        <button
          onClick={() => navigate('/iocs')}
          className="flex w-fit items-center gap-1 text-sm text-slate-400 transition-colors hover:text-white"
        >
          <ArrowLeft className="h-4 w-4" /> Back to IOCs
        </button>

        {loading ? (
          <Loading />
        ) : error ? (
          <ErrorDisplay message={error} />
        ) : ioc ? (
          <>
            <div className="rounded-lg border border-slate-800 bg-slate-900 p-6">
              <div className="flex items-start justify-between gap-4">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <Fingerprint className="h-5 w-5 shrink-0 text-slate-500" />
                    <span className="rounded-full bg-slate-700 px-2 py-0.5 text-xs font-medium text-white">
                      {ioc.type}
                    </span>
                    <h2 className="truncate font-mono text-xl font-semibold text-white">{ioc.value}</h2>
                  </div>
                  <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-500">
                    <span className={`capitalize ${severityColors[ioc.severity] || 'text-slate-500'}`}>
                      {ioc.severity}
                    </span>
                    <span>source: {ioc.source}</span>
                    <span>confidence: {(ioc.confidence * 100).toFixed(0)}%</span>
                  </div>
                </div>
                <div className="flex shrink-0 flex-col items-end gap-2">
                  <span className={`inline-flex items-center gap-1 rounded-full px-3 py-1 text-sm font-medium ${
                    ioc.is_malicious ? 'bg-red-500/10 text-red-400' : 'bg-emerald-500/10 text-emerald-400'
                  }`}>
                    {ioc.is_malicious ? <ShieldAlert className="h-4 w-4" /> : <ShieldCheck className="h-4 w-4" />}
                    {ioc.is_malicious ? 'malicious' : 'benign'}
                  </span>
                  <button
                    onClick={handleEnrich}
                    disabled={enriching}
                    className="flex items-center gap-1 rounded-lg bg-sentinel-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sentinel-500 disabled:opacity-50"
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${enriching ? 'animate-spin' : ''}`} />
                    Re-enrich
                  </button>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-x-8 gap-y-3 rounded-lg border border-slate-800 bg-slate-900 p-6 text-sm md:grid-cols-3">
              <div>
                <p className="text-xs font-medium text-slate-500">First Seen</p>
                <p className="mt-0.5 text-white">{new Date(ioc.first_seen).toLocaleString()}</p>
              </div>
              <div>
                <p className="text-xs font-medium text-slate-500">Last Seen</p>
                <p className="mt-0.5 text-white">{new Date(ioc.last_seen).toLocaleString()}</p>
              </div>
              <div>
                <p className="text-xs font-medium text-slate-500">Malware Family</p>
                <p className="mt-0.5 text-white">{ioc.malware_family || 'N/A'}</p>
              </div>
              <div>
                <p className="text-xs font-medium text-slate-500">Threat Actor</p>
                <p className="mt-0.5 text-white">{ioc.threat_actor || 'N/A'}</p>
              </div>
              <div className="col-span-2">
                <p className="text-xs font-medium text-slate-500">Tags</p>
                <p className="mt-0.5 text-white">
                  {ioc.tags && ioc.tags.length > 0 ? ioc.tags.join(', ') : 'N/A'}
                </p>
              </div>
            </div>

            {ioc.description && (
              <div className="rounded-lg border border-slate-800 bg-slate-900 p-6">
                <p className="text-xs font-medium text-slate-500">Description</p>
                <p className="mt-0.5 text-sm text-white">{ioc.description}</p>
              </div>
            )}

            <div className="rounded-lg border border-slate-800 bg-slate-900 p-6">
              <p className="flex items-center gap-1.5 text-sm font-medium text-white">
                <Activity className="h-4 w-4 text-slate-500" /> Related Alerts
              </p>
              <div className="mt-3 space-y-2">
                {ioc.related_alerts.length === 0 && (
                  <p className="text-sm text-slate-500">No alerts have been associated with this IOC yet.</p>
                )}
                {ioc.related_alerts.map((alert) => (
                  <div
                    key={alert.id}
                    className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900 p-3"
                  >
                    <div className="min-w-0">
                      <p className="truncate text-sm font-medium text-white">{alert.title}</p>
                      <p className="mt-0.5 text-xs text-slate-500">
                        {alert.rule_id} · {alert.hostname || 'no host'} · {alert.username || 'no user'}
                      </p>
                    </div>
                    <div className="ml-4 flex shrink-0 items-center gap-3 text-xs">
                      <span className="capitalize text-slate-400">{alert.severity}</span>
                      <span className="text-slate-500">risk {alert.risk_score}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
              <div className="rounded-lg border border-slate-800 bg-slate-900 p-6">
                <p className="flex items-center gap-1.5 text-sm font-medium text-white">
                  <FileText className="h-4 w-4 text-slate-500" /> Related Incidents
                </p>
                <div className="mt-3 space-y-2">
                  {ioc.related_incidents.length === 0 && (
                    <p className="text-sm text-slate-500">Not linked to any incident.</p>
                  )}
                  {ioc.related_incidents.map((incident) => (
                    <div
                      key={incident.id}
                      className="cursor-pointer rounded-lg border border-slate-800 bg-slate-900 p-3 hover:bg-slate-800/50"
                      onClick={() => navigate(`/incidents/${incident.id}`)}
                    >
                      <p className="text-sm font-medium text-white">
                        INC-{String(incident.incident_number).padStart(4, '0')} — {incident.title}
                      </p>
                      <p className="mt-0.5 text-xs text-slate-500">
                        {incident.status} · risk {incident.risk_score}
                      </p>
                    </div>
                  ))}
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-slate-900 p-6">
                <p className="flex items-center gap-1.5 text-sm font-medium text-white">
                  <Monitor className="h-4 w-4 text-slate-500" /> Affected Hosts
                </p>
                <div className="mt-3 flex flex-wrap gap-2">
                  {ioc.related_hosts.length === 0 && (
                    <p className="text-sm text-slate-500">No hosts observed.</p>
                  )}
                  {ioc.related_hosts.map((host) => (
                    <span key={host} className="rounded-md border border-slate-700 bg-slate-800 px-3 py-1 text-xs text-white">
                      {host}
                    </span>
                  ))}
                </div>
              </div>
            </div>

            <div className="rounded-lg border border-slate-800 bg-slate-900 p-6">
              <p className="flex items-center gap-1.5 text-sm font-medium text-white">
                <Globe className="h-4 w-4 text-slate-500" /> Observation Timeline
              </p>
              <div className="mt-3 space-y-3">
                {ioc.timeline.length === 0 && (
                  <p className="text-sm text-slate-500">No enrichment events recorded.</p>
                )}
                {ioc.timeline.map((entry, i) => (
                  <div key={`${entry.ts}-${i}`} className="flex gap-3">
                    <span className={`mt-1 h-2 w-2 shrink-0 rounded-full ${entry.kind === 'enrichment' ? 'bg-sentinel-500' : 'bg-red-500'}`} />
                    <div className="min-w-0">
                      <p className="text-sm font-medium text-white">{entry.title}</p>
                      {entry.detail && <p className="mt-0.5 text-xs text-slate-400">{entry.detail}</p>}
                      <p className="mt-1 text-xs text-slate-500">
                        {new Date(entry.ts).toLocaleString()} · {entry.source || 'system'}
                        {entry.alert_id ? ` · alert ${entry.alert_id.slice(0, 8)}` : ''}
                      </p>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </>
        ) : null}
      </div>
    </AppShell>
  )
}
