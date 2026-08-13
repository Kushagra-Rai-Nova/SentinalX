import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { Search, Save, Download, FileSearch, FilePlus2, Trash2, Play, Loader2 } from 'lucide-react'
import AppShell from '@/components/layout/AppShell'
import Loading from '@/components/ui/Loading'
import ErrorDisplay from '@/components/ui/ErrorDisplay'
import { useAuth } from '@/hooks/useAuth'
import type { EventDetail, HuntResult, HuntQueryResponse, SavedHunt, HuntHistoryEntry } from '@/api/client'
import {
  runHunt,
  saveHunt,
  getSavedHunts,
  deleteSavedHunt,
  getHuntHistory,
  createDetectionFromHunt,
  getEvent,
  runHuntExport,
} from '@/api/client'

const severityColors: Record<string, string> = {
  critical: 'text-red-400 bg-red-500/10',
  high: 'text-orange-400 bg-orange-500/10',
  medium: 'text-yellow-400 bg-yellow-500/10',
  low: 'text-sentinel-400 bg-sentinel-500/10',
  info: 'text-slate-400 bg-slate-500/10',
}

function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(url)
}

function formatTime(value: string | null): string {
  if (!value) return '—'
  const d = new Date(value)
  return isNaN(d.getTime()) ? value : d.toLocaleString()
}

export default function HuntingPage() {
  const { user } = useAuth()
  const navigate = useNavigate()

  const [query, setQuery] = useState('process_name contains "powershell"')
  const [results, setResults] = useState<HuntQueryResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const [savedHunts, setSavedHunts] = useState<SavedHunt[]>([])
  const [history, setHistory] = useState<HuntHistoryEntry[]>([])
  const [sideError, setSideError] = useState<string | null>(null)

  const [saving, setSaving] = useState(false)
  const [saveName, setSaveName] = useState('')
  const [showSave, setShowSave] = useState(false)

  const [investigate, setInvestigate] = useState<EventDetail | null>(null)
  const [busyHunt, setBusyHunt] = useState<string | null>(null)

  const isAdmin = user?.role === 'ADMIN'

  const loadSaved = () =>
    getSavedHunts()
      .then((r) => setSavedHunts(r.items))
      .catch((e) => setSideError(e.message))
  const loadHistory = () =>
    getHuntHistory(10)
      .then((r) => setHistory(r.items))
      .catch(() => undefined)

  useEffect(() => {
    loadSaved()
    loadHistory()
  }, [])

  const run = async () => {
    if (!query.trim()) return
    setLoading(true)
    setError(null)
    try {
      const result = await runHunt({ query, size: 50 })
      setResults(result)
      loadHistory()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  const handleSave = async () => {
    if (!query.trim() || !saveName.trim()) return
    setSaving(true)
    try {
      await saveHunt({ name: saveName.trim(), query })
      setSaveName('')
      setShowSave(false)
      await loadSaved()
    } catch (e) {
      setSideError((e as Error).message)
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async (id: string) => {
    await deleteSavedHunt(id)
    await loadSaved()
  }

  const handleCreateDetection = async (hunt: SavedHunt) => {
    setBusyHunt(hunt.id)
    setSideError(null)
    try {
      const rule = await createDetectionFromHunt(hunt.id, {
        name: hunt.name,
        mitre_tactic: undefined,
        mitre_techniques: undefined,
      })
      navigate(`/detections/${rule.rule_id}`)
    } catch (e) {
      setSideError((e as Error).message)
    } finally {
      setBusyHunt(null)
    }
  }

  const handleExport = async (format: 'csv' | 'json') => {
    if (!query.trim()) return
    try {
      const blob = await runHuntExport(query, format)
      downloadBlob(blob, format === 'csv' ? 'hunt-results.csv' : 'hunt-results.json')
    } catch (e) {
      setError((e as Error).message)
    }
  }

  const investigateEvent = async (id: string | null) => {
    if (!id) return
    try {
      const event = await getEvent(id)
      setInvestigate(event)
    } catch (e) {
      setError((e as Error).message)
    }
  }

  return (
    <AppShell title="Threat Hunting">
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-[320px_1fr]">
        <div className="flex flex-col gap-6">
          <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
            <h3 className="mb-3 text-sm font-semibold text-white">Query</h3>
            <textarea
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => {
                if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') run()
              }}
              rows={4}
              spellCheck={false}
              placeholder={'event_type = "process_creation" AND process_name contains "powershell"'}
              className="w-full resize-none rounded-md border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-200 placeholder-slate-600 focus:border-sentinel-500 focus:outline-none"
            />
            <div className="mt-3 flex flex-wrap gap-2">
              <button
                onClick={run}
                disabled={loading || !query.trim()}
                className="inline-flex items-center gap-2 rounded-md bg-sentinel-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-sentinel-500 disabled:opacity-50"
              >
                <Play className="h-4 w-4" />
                Run Hunt
              </button>
              <button
                onClick={() => setShowSave(!showSave)}
                className="inline-flex items-center gap-2 rounded-md border border-slate-700 px-3 py-1.5 text-sm text-slate-300 hover:bg-slate-800"
              >
                <Save className="h-4 w-4" />
                Save Query
              </button>
              <button
                onClick={() => handleExport('csv')}
                className="inline-flex items-center gap-2 rounded-md border border-slate-700 px-3 py-1.5 text-sm text-slate-300 hover:bg-slate-800"
              >
                <Download className="h-4 w-4" />
                Export CSV
              </button>
              <button
                onClick={() => handleExport('json')}
                className="inline-flex items-center gap-2 rounded-md border border-slate-700 px-3 py-1.5 text-sm text-slate-300 hover:bg-slate-800"
              >
                <Download className="h-4 w-4" />
                Export JSON
              </button>
            </div>
            {showSave && (
              <div className="mt-3 flex gap-2">
                <input
                  value={saveName}
                  onChange={(e) => setSaveName(e.target.value)}
                  placeholder="Saved hunt name"
                  className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-200 placeholder-slate-600 focus:border-sentinel-500 focus:outline-none"
                />
                <button
                  onClick={handleSave}
                  disabled={saving || !saveName.trim()}
                  className="shrink-0 rounded-md bg-slate-700 px-3 py-1.5 text-sm text-white hover:bg-slate-600 disabled:opacity-50"
                >
                  Save
                </button>
              </div>
            )}
            {isAdmin && (
              <p className="mt-3 text-xs text-slate-500">
                Admin: use the “Create Detection” action on a saved hunt below to convert it into a
                disabled detection rule.
              </p>
            )}
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
            <h3 className="mb-3 text-sm font-semibold text-white">Saved Hunts</h3>
            {sideError && <p className="mb-2 text-xs text-red-400">{sideError}</p>}
            {savedHunts.length === 0 ? (
              <p className="text-xs text-slate-500">No saved hunts yet.</p>
            ) : (
              <ul className="flex flex-col gap-2">
                {savedHunts.map((hunt) => (
                  <li key={hunt.id} className="rounded-md border border-slate-800 bg-slate-950/60 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <button
                        onClick={() => {
                          setQuery(hunt.query)
                          setResults(null)
                        }}
                        className="min-w-0 text-left text-sm font-medium text-slate-200 hover:text-sentinel-400"
                      >
                        {hunt.name}
                      </button>
                      <div className="flex shrink-0 items-center gap-1">
                        <button
                          onClick={() => {
                            setQuery(hunt.query)
                            setResults(null)
                          }}
                          title="Load query"
                          className="rounded p-1 text-slate-400 hover:text-slate-200"
                        >
                          <FileSearch className="h-3.5 w-3.5" />
                        </button>
                        <button
                          onClick={() => handleDelete(hunt.id)}
                          title="Delete"
                          className="rounded p-1 text-slate-400 hover:text-red-400"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </div>
                    <div className="mt-2 flex items-center justify-between gap-2">
                      <code className="truncate text-xs text-slate-500">{hunt.query}</code>
                      {isAdmin && (
                        <button
                          onClick={() => handleCreateDetection(hunt)}
                          disabled={busyHunt === hunt.id}
                          className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-700 px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-50"
                        >
                          {busyHunt === hunt.id ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <FilePlus2 className="h-3 w-3" />
                          )}
                          Create Detection
                        </button>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
            <h3 className="mb-3 text-sm font-semibold text-white">Recent Queries</h3>
            {history.length === 0 ? (
              <p className="text-xs text-slate-500">No hunt history yet.</p>
            ) : (
              <ul className="flex flex-col gap-1.5">
                {history.map((h) => (
                  <li key={h.id}>
                    <button
                      onClick={() => setQuery(h.query)}
                      className="flex w-full items-center justify-between gap-2 text-left"
                      title="Load into editor"
                    >
                      <code className="truncate text-xs text-slate-400 hover:text-sentinel-400">
                        {h.query}
                      </code>
                      <span className="shrink-0 text-xs text-slate-600">{h.result_count}</span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>

        <div className="flex flex-col gap-4">
          <div className="flex items-center justify-between">
            <h2 className="text-xl font-semibold text-white">Results</h2>
            <span className="text-sm text-slate-500">
              {results ? `${results.total} matching events` : ''}
            </span>
          </div>

          {loading ? (
            <Loading />
          ) : error ? (
            <ErrorDisplay message={error} onRetry={run} />
          ) : !results ? (
            <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-slate-800 py-20 text-slate-600">
              <Search className="mb-2 h-8 w-8" />
              <p className="text-sm">Run a hunt to search events.</p>
            </div>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-slate-800">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-slate-800 bg-slate-900/50">
                    <th className="px-4 py-3 text-left font-medium text-slate-400">Timestamp</th>
                    <th className="px-4 py-3 text-left font-medium text-slate-400">Host</th>
                    <th className="px-4 py-3 text-left font-medium text-slate-400">User</th>
                    <th className="px-4 py-3 text-left font-medium text-slate-400">Source IP</th>
                    <th className="px-4 py-3 text-left font-medium text-slate-400">Event</th>
                    <th className="px-4 py-3 text-left font-medium text-slate-400">Process</th>
                    <th className="px-4 py-3 text-left font-medium text-slate-400">Command</th>
                    <th className="px-4 py-3 text-left font-medium text-slate-400">Severity</th>
                  </tr>
                </thead>
                <tbody>
                  {results.items.map((row) => (
                    <HuntRow key={row.id} row={row} onInvestigate={investigateEvent} />
                  ))}
                </tbody>
              </table>
              {results.items.length === 0 && (
                <div className="py-10 text-center text-sm text-slate-500">
                  No events matched this query.
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {investigate && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-6"
          onClick={() => setInvestigate(null)}
        >
          <div
            className="max-h-[85vh] w-full max-w-3xl overflow-y-auto rounded-lg border border-slate-700 bg-slate-900 p-6"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-lg font-semibold text-white">Event Investigation</h3>
              <button
                onClick={() => setInvestigate(null)}
                className="rounded-md border border-slate-700 px-3 py-1 text-sm text-slate-300 hover:bg-slate-800"
              >
                Close
              </button>
            </div>
            <pre className="whitespace-pre-wrap break-all rounded-md bg-slate-950 p-4 text-xs text-slate-300">
              {JSON.stringify(investigate, null, 2)}
            </pre>
          </div>
        </div>
      )}
    </AppShell>
  )
}

function HuntRow({
  row,
  onInvestigate,
}: {
  row: HuntResult
  onInvestigate: (id: string | null) => void
}) {
  const rowKey = row.id ?? `${row.timestamp}-${row.source_ip}-${row.event_type}`
  return (
    <tr
      key={rowKey}
      className="cursor-pointer border-b border-slate-800 transition-colors hover:bg-slate-800/50"
      onClick={() => onInvestigate(row.id)}
    >
      <td className="whitespace-nowrap px-4 py-3 text-slate-400">{formatTime(row.timestamp)}</td>
      <td className="px-4 py-3 text-slate-300">{row.host || '—'}</td>
      <td className="px-4 py-3 text-slate-300">{row.user || '—'}</td>
      <td className="px-4 py-3 text-slate-300">{row.source_ip || '—'}</td>
      <td className="px-4 py-3 text-slate-300">{row.event_type || '—'}</td>
      <td className="px-4 py-3 text-slate-300">{row.process || '—'}</td>
      <td className="max-w-[260px] truncate px-4 py-3 font-mono text-xs text-slate-400">
        {row.command || '—'}
      </td>
      <td className="px-4 py-3">
        {row.severity ? (
          <span
            className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ${
              severityColors[row.severity] || severityColors.medium
            }`}
          >
            {row.severity}
          </span>
        ) : (
          <span className="text-slate-600">—</span>
        )}
      </td>
    </tr>
  )
}
