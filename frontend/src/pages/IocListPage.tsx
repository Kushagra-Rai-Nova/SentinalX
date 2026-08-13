import { useState, useEffect } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { Fingerprint, ShieldAlert, ShieldCheck } from 'lucide-react'
import AppShell from '@/components/layout/AppShell'
import Loading from '@/components/ui/Loading'
import ErrorDisplay from '@/components/ui/ErrorDisplay'
import type { Ioc } from '@/api/client'
import { getIocs } from '@/api/client'

const typeColors: Record<string, string> = {
  IP: 'text-purple-400 bg-purple-500/10',
  DOMAIN: 'text-blue-400 bg-blue-500/10',
  URL: 'text-cyan-400 bg-cyan-500/10',
  HASH_MD5: 'text-orange-400 bg-orange-500/10',
  HASH_SHA1: 'text-orange-400 bg-orange-500/10',
  HASH_SHA256: 'text-orange-400 bg-orange-500/10',
  EMAIL: 'text-emerald-400 bg-emerald-500/10',
  FILE: 'text-pink-400 bg-pink-500/10',
}

const severityColors: Record<string, string> = {
  critical: 'text-red-400 bg-red-500/10',
  high: 'text-orange-400 bg-orange-500/10',
  medium: 'text-yellow-400 bg-yellow-500/10',
  low: 'text-sentinel-400 bg-sentinel-500/10',
  info: 'text-slate-400 bg-slate-500/10',
}

const iocTypes = ['IP', 'DOMAIN', 'URL', 'HASH_MD5', 'HASH_SHA1', 'HASH_SHA256', 'EMAIL', 'FILE']
const iocSeverities = ['info', 'low', 'medium', 'high', 'critical']

export default function IocListPage() {
  const [data, setData] = useState<{ items: Ioc[]; total: number } | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [searchParams, setSearchParams] = useSearchParams()
  const navigate = useNavigate()
  const page = parseInt(searchParams.get('page') || '1')
  const typeFilter = searchParams.get('type') || undefined
  const severityFilter = searchParams.get('severity') || undefined
  const maliciousFilter = searchParams.get('is_malicious') || undefined
  const q = searchParams.get('q') || undefined
  const [query, setQuery] = useState(q || '')

  useEffect(() => {
    setLoading(true)
    const params: Record<string, string> = { page: String(page), size: '20' }
    if (typeFilter) params.type = typeFilter
    if (severityFilter) params.severity = severityFilter
    if (maliciousFilter) params.is_malicious = maliciousFilter
    if (q) params.q = q
    getIocs(params)
      .then(setData)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }, [page, typeFilter, severityFilter, maliciousFilter, q])

  const updateParams = (patch: Record<string, string | undefined>) => {
    const next = new URLSearchParams(searchParams)
    for (const [key, value] of Object.entries(patch)) {
      if (value) next.set(key, value)
      else next.delete(key)
    }
    if (patch.page === undefined || patch.page === '1') next.delete('page')
    setSearchParams(next)
  }

  return (
    <AppShell title="IOCs">
      <div className="flex flex-col gap-4">
        <div className="flex items-center justify-between">
          <h2 className="text-xl font-semibold text-white">Indicators of Compromise</h2>
          <span className="text-sm text-slate-500">{data ? `${data.total} IOCs` : ''}</span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') updateParams({ q: query || undefined })
            }}
            placeholder="Search IOCs..."
            className="w-64 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-sm text-white placeholder-slate-500 focus:border-sentinel-500 focus:outline-none"
          />
          <select
            value={typeFilter || ''}
            onChange={(e) => updateParams({ type: e.target.value || undefined })}
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-sm text-white focus:border-sentinel-500 focus:outline-none"
          >
            <option value="">All types</option>
            {iocTypes.map((t) => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>
          <select
            value={severityFilter || ''}
            onChange={(e) => updateParams({ severity: e.target.value || undefined })}
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-sm text-white focus:border-sentinel-500 focus:outline-none"
          >
            <option value="">All severities</option>
            {iocSeverities.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
          <button
            onClick={() => updateParams({ is_malicious: maliciousFilter ? undefined : 'true' })}
            className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
              maliciousFilter === 'true'
                ? 'bg-red-500/20 text-red-400'
                : 'bg-slate-800 text-slate-400 hover:bg-slate-700 hover:text-white'
            }`}
          >
            Malicious only
          </button>
        </div>

        {loading ? (
          <Loading />
        ) : error ? (
          <ErrorDisplay message={error} />
        ) : (
          <div className="space-y-2">
            {data?.items.map((ioc) => (
              <div
                key={ioc.id}
                className="cursor-pointer rounded-lg border border-slate-800 bg-slate-900 p-4 transition-colors hover:bg-slate-800/50"
                onClick={() => navigate(`/iocs/${ioc.id}`)}
              >
                <div className="flex items-start justify-between">
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2">
                      <Fingerprint className="h-4 w-4 shrink-0 text-slate-500" />
                      <span className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ${typeColors[ioc.type] || 'text-slate-400 bg-slate-500/10'}`}>
                        {ioc.type}
                      </span>
                      <h3 className="truncate font-mono text-sm font-medium text-white">{ioc.value}</h3>
                      {ioc.is_malicious ? (
                        <span className="inline-flex items-center gap-1 rounded-full bg-red-500/10 px-2 py-0.5 text-xs font-medium text-red-400">
                          <ShieldAlert className="h-3 w-3" /> malicious
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/10 px-2 py-0.5 text-xs font-medium text-emerald-400">
                          <ShieldCheck className="h-3 w-3" /> benign
                        </span>
                      )}
                    </div>
                    <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-500">
                      <span className={`capitalize ${severityColors[ioc.severity] || 'text-slate-500'}`}>
                        {ioc.severity}
                      </span>
                      <span>source: {ioc.source}</span>
                      <span>confidence: {(ioc.confidence * 100).toFixed(0)}%</span>
                      {ioc.malware_family && <span>family: {ioc.malware_family}</span>}
                      {ioc.threat_actor && <span>actor: {ioc.threat_actor}</span>}
                    </div>
                  </div>
                  <div className="ml-4 text-right text-xs text-slate-500">
                    <p>seen {new Date(ioc.last_seen).toLocaleDateString()}</p>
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
