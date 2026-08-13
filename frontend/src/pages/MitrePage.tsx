import { useState, useEffect } from 'react'
import {
  Crosshair,
  Shield,
  Activity,
  FileText,
  ChevronRight,
} from 'lucide-react'
import AppShell from '@/components/layout/AppShell'
import Loading from '@/components/ui/Loading'
import ErrorDisplay from '@/components/ui/ErrorDisplay'
import type {
  MitreTactic,
  MitreTechnique,
  MitreTechniqueDetail,
  MitreCoverage,
} from '@/api/client'
import { getMitreTactics, getMitreTechniques, getMitreTechnique, getMitreCoverage } from '@/api/client'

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

export default function MitrePage() {
  const [tactics, setTactics] = useState<MitreTactic[] | null>(null)
  const [coverage, setCoverage] = useState<MitreCoverage | null>(null)
  const [techniques, setTechniques] = useState<MitreTechnique[] | null>(null)
  const [detail, setDetail] = useState<MitreTechniqueDetail | null>(null)
  const [selectedTactic, setSelectedTactic] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    Promise.all([getMitreTactics(), getMitreCoverage()])
      .then(([t, c]) => {
        setTactics(t.items)
        setCoverage(c)
      })
      .catch((e) => setError(e.message))
  }, [])

  useEffect(() => {
    setLoading(true)
    getMitreTechniques(selectedTactic || undefined)
      .then((res) => setTechniques(res.items))
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }, [selectedTactic])

  const selectTechnique = (id: string) => {
    getMitreTechnique(id)
      .then(setDetail)
      .catch((e) => setError(e.message))
  }

  const pct = coverage?.coverage_percentage ?? 0
  const pctColor = pct >= 80 ? 'text-emerald-400' : pct >= 50 ? 'text-sentinel-400' : 'text-red-400'

  return (
    <AppShell title="MITRE ATT&CK">
      <div className="flex flex-col gap-6">
        <div className="flex items-center justify-between">
          <h2 className="text-xl font-semibold text-white">MITRE ATT&CK Coverage</h2>
          <span className="text-sm text-slate-500">
            {coverage ? `${coverage.covered_techniques} of ${coverage.selected_techniques} techniques covered` : ''}
          </span>
        </div>

        {error && <ErrorDisplay message={error} />}

        <div className="rounded-lg border border-slate-800 bg-slate-900 p-6">
          <div className="flex items-center gap-6">
            <div className="text-center">
              <p className={`text-4xl font-bold ${pctColor}`}>{pct}%</p>
              <p className="mt-1 text-xs text-slate-500">coverage</p>
            </div>
            <div className="flex-1 space-y-3">
              {coverage?.by_tactic.map((tc) => (
                <div key={tc.tactic_id} className="flex items-center gap-3">
                  <span className="w-44 truncate text-xs text-slate-400">{tc.tactic_name}</span>
                  <div className="h-2 flex-1 rounded bg-slate-800">
                    <div
                      className="h-2 rounded bg-sentinel-500"
                      style={{ width: `${tc.coverage_percentage}%` }}
                    />
                  </div>
                  <span className="w-16 text-right text-xs text-slate-500">
                    {tc.covered}/{tc.selected}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {detail && (
          <div className="rounded-lg border border-slate-800 bg-slate-900 p-6">
            <div className="flex items-start justify-between">
              <div>
                <div className="flex items-center gap-2">
                  <Crosshair className="h-4 w-4 text-sentinel-400" />
                  <span className="font-mono text-xs text-slate-500">{detail.id}</span>
                  <h3 className="text-lg font-semibold text-white">{detail.name}</h3>
                </div>
                {detail.description && (
                  <p className="mt-2 max-w-3xl text-sm text-slate-400">{detail.description}</p>
                )}
                <div className="mt-3 flex gap-4 text-xs text-slate-500">
                  <span className="flex items-center gap-1"><Shield className="h-3 w-3" /> {detail.detection_count} detections</span>
                  <span className="flex items-center gap-1"><Activity className="h-3 w-3" /> {detail.alert_count} alerts</span>
                  <span className="flex items-center gap-1"><FileText className="h-3 w-3" /> {detail.incident_count} incidents</span>
                </div>
              </div>
              <button
                onClick={() => setDetail(null)}
                className="rounded-lg bg-slate-800 px-3 py-1.5 text-xs text-slate-400 hover:bg-slate-700 hover:text-white"
              >
                Close
              </button>
            </div>

            {detail.sub_techniques.length > 0 && (
              <div className="mt-4">
                <p className="mb-2 text-xs font-medium text-slate-500">Sub-techniques</p>
                <div className="space-y-2">
                  {detail.sub_techniques.map((st) => (
                    <div key={st.id} className="flex items-center gap-3 rounded-lg border border-slate-800 bg-slate-900 p-3">
                      <div className="flex-1">
                        <p className="text-sm font-medium text-white">{st.id} — {st.name}</p>
                        {st.description && <p className="mt-0.5 text-xs text-slate-500">{st.description}</p>}
                      </div>
                      <div className="flex gap-3 text-xs text-slate-500">
                        <span>{st.detection_count} detections</span>
                        <span>{st.alert_count} alerts</span>
                        <span>{st.incident_count} incidents</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-3">
              <div className="rounded-lg border border-slate-800 bg-slate-900 p-4">
                <p className="mb-2 text-xs font-medium text-slate-500">Detections</p>
                <div className="space-y-2">
                  {detail.detections.length === 0 && <p className="text-sm text-slate-500">No detections mapped.</p>}
                  {detail.detections.map((d) => (
                    <div key={d.id} className="rounded-md border border-slate-800 bg-slate-900 p-2">
                      <p className="text-xs font-medium text-white">{d.rule_id}</p>
                      <p className="mt-0.5 truncate text-xs text-slate-500">{d.name}</p>
                      <span className={`mt-1 inline-block rounded-full px-2 py-0.5 text-[10px] font-medium ${severityColors[d.severity] || severityColors.medium}`}>
                        {d.severity}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-slate-900 p-4">
                <p className="mb-2 text-xs font-medium text-slate-500">Alerts</p>
                <div className="space-y-2">
                  {detail.alerts.length === 0 && <p className="text-sm text-slate-500">No alerts observed.</p>}
                  {detail.alerts.slice(0, 20).map((a) => (
                    <div key={a.id} className="rounded-md border border-slate-800 bg-slate-900 p-2">
                      <p className="truncate text-xs font-medium text-white">{a.title}</p>
                      <p className="mt-0.5 text-[10px] text-slate-500">
                        {new Date(a.created_at).toLocaleString()} · risk {a.risk_score}
                      </p>
                    </div>
                  ))}
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-slate-900 p-4">
                <p className="mb-2 text-xs font-medium text-slate-500">Incidents</p>
                <div className="space-y-2">
                  {detail.incidents.length === 0 && <p className="text-sm text-slate-500">No incidents observed.</p>}
                  {detail.incidents.slice(0, 20).map((inc) => (
                    <div key={inc.id} className="rounded-md border border-slate-800 bg-slate-900 p-2">
                      <p className="text-xs font-medium text-white">
                        INC-{String(inc.incident_number).padStart(4, '0')}
                      </p>
                      <p className="mt-0.5 truncate text-xs text-slate-500">{inc.title}</p>
                      <span className={`mt-1 inline-block rounded-full px-2 py-0.5 text-[10px] font-medium ${statusColors[inc.status] || statusColors.OPEN}`}>
                        {inc.status}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}

        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => setSelectedTactic(null)}
            className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
              selectedTactic === null
                ? 'bg-slate-700 text-white'
                : 'bg-slate-800 text-slate-400 hover:bg-slate-700 hover:text-white'
            }`}
          >
            All
          </button>
          {tactics?.map((t) => (
            <button
              key={t.id}
              onClick={() => setSelectedTactic(t.id)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
                selectedTactic === t.id
                  ? 'bg-slate-700 text-white'
                  : 'bg-slate-800 text-slate-400 hover:bg-slate-700 hover:text-white'
              }`}
            >
              {t.id} · {t.name}
            </button>
          ))}
        </div>

        {loading ? (
          <Loading />
        ) : (
          <div className="space-y-2">
            {techniques?.map((technique) => (
              <div
                key={technique.id}
                className="cursor-pointer rounded-lg border border-slate-800 bg-slate-900 p-4 transition-colors hover:bg-slate-800/50"
                onClick={() => selectTechnique(technique.id)}
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-3 min-w-0">
                    <Crosshair className="h-4 w-4 shrink-0 text-slate-500" />
                    <span className="font-mono text-xs text-slate-500">{technique.id}</span>
                    <h3 className="truncate text-sm font-medium text-white">{technique.name}</h3>
                    {technique.sub_techniques.length > 0 && (
                      <span className="shrink-0 text-xs text-slate-500">
                        {technique.sub_techniques.length} sub-technique{technique.sub_techniques.length > 1 ? 's' : ''}
                      </span>
                    )}
                  </div>
                  <div className="ml-4 flex shrink-0 items-center gap-4 text-xs text-slate-500">
                    <span className="flex items-center gap-1"><Shield className="h-3 w-3" /> {technique.detection_count}</span>
                    <span className="flex items-center gap-1"><Activity className="h-3 w-3" /> {technique.alert_count}</span>
                    <span className="flex items-center gap-1"><FileText className="h-3 w-3" /> {technique.incident_count}</span>
                    <ChevronRight className="h-4 w-4 text-slate-600" />
                  </div>
                </div>
                {technique.sub_techniques.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-2">
                    {technique.sub_techniques.map((st) => (
                      <span key={st.id} className="rounded-md border border-slate-700 bg-slate-800 px-2 py-0.5 text-[11px] text-slate-400">
                        {st.id} {st.name}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </AppShell>
  )
}
