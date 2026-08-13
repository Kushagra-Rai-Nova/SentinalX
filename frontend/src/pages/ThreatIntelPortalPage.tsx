import { useState } from 'react'
import { Radar, ShieldAlert, ShieldCheck, Loader, Fingerprint } from 'lucide-react'
import AppShell from '@/components/layout/AppShell'
import ErrorDisplay from '@/components/ui/ErrorDisplay'
import type { ThreatIntelReport } from '@/api/client'
import { getThreatIntelReport } from '@/api/client'

const iocTypes = ['IP', 'DOMAIN', 'URL', 'EMAIL', 'HASH_MD5', 'HASH_SHA1', 'HASH_SHA256']

const severityColors: Record<string, { dot: string; text: string; badge: string }> = {
  high: { dot: 'bg-red-500', text: 'text-red-400', badge: 'bg-red-500/10 text-red-400' },
  medium: {
    dot: 'bg-orange-500',
    text: 'text-orange-400',
    badge: 'bg-orange-500/10 text-orange-400',
  },
  low: {
    dot: 'bg-emerald-500',
    text: 'text-emerald-400',
    badge: 'bg-emerald-500/10 text-emerald-400',
  },
}

const DEFAULT_SEV = {
  dot: 'bg-emerald-500',
  text: 'text-emerald-400',
  badge: 'bg-emerald-500/10 text-emerald-400',
}

export default function ThreatIntelPortalPage() {
  const [type, setType] = useState('IP')
  const [value, setValue] = useState('')
  const [report, setReport] = useState<ThreatIntelReport | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const lookup = (e: React.FormEvent) => {
    e.preventDefault()
    if (!value.trim()) return
    setLoading(true)
    setError(null)
    setReport(null)
    getThreatIntelReport(type, value.trim())
      .then(setReport)
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false))
  }

  return (
    <AppShell title="Threat Intel">
      <div className="flex items-center gap-2">
        <Radar className="h-5 w-5 text-sentinel-400" />
        <h2 className="text-xl font-semibold text-white">Internal Threat Intelligence Portal</h2>
      </div>
      <p className="mt-1 text-sm text-slate-500">
        Self-hosted indicator scanner. Aggregate reputations across the configured provider chain —
        AbuseIPDB / VirusTotal reports, hosted internally.
      </p>

      <form onSubmit={lookup} className="mt-4 flex flex-wrap items-end gap-3">
        <div className="flex flex-col gap-1">
          <label className="text-xs text-slate-500">Type</label>
          <select
            value={type}
            onChange={(e) => setType(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-sm text-white focus:border-sentinel-500 focus:outline-none"
          >
            {iocTypes.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
        </div>
        <div className="flex flex-1 flex-col gap-1">
          <label className="text-xs text-slate-500">Indicator</label>
          <input
            value={value}
            onChange={(e) => setValue(e.target.value)}
            required
            placeholder="192.168.0.1 · evil.com · 44d88612fea8a8f36de82e1278abb02f…"
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 font-mono text-sm text-white placeholder-slate-500 focus:border-sentinel-500 focus:outline-none"
          />
        </div>
        <button
          type="submit"
          disabled={loading}
          className="flex items-center gap-2 rounded-lg bg-sentinel-600 px-4 py-2 text-sm font-medium text-white hover:bg-sentinel-500 disabled:opacity-60"
        >
          {loading ? <Loader className="h-4 w-4 animate-spin" /> : <Radar className="h-4 w-4" />}
          Analyze
        </button>
      </form>

      {error && (
        <div className="mt-4">
          <ErrorDisplay message={error} />
        </div>
      )}

      {report && (
        <div className="mt-6 flex flex-col gap-4">
          <div className="rounded-lg border border-slate-800 bg-slate-900 p-6">
            <div className="flex items-start justify-between gap-4">
              <div className="flex items-center gap-3">
                <Fingerprint className="h-6 w-6 text-sentinel-400" />
                <div>
                  <div className="flex items-center gap-2">
                    <span className="rounded-full bg-slate-800 px-2 py-0.5 text-xs font-medium text-slate-400">
                      {report.ioc_type}
                    </span>
                    <span className="break-all font-mono text-lg text-white">{report.value}</span>
                  </div>
                  <p className="mt-1 text-xs text-slate-500">
                    {report.malicious_count}/{report.total_count} providers flagged this indicator
                  </p>
                </div>
              </div>
              <div
                className={`flex shrink-0 items-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold ${
                  report.is_malicious
                    ? 'bg-red-500/15 text-red-400'
                    : 'bg-emerald-500/15 text-emerald-400'
                }`}
              >
                {report.is_malicious ? (
                  <ShieldAlert className="h-5 w-5" />
                ) : (
                  <ShieldCheck className="h-5 w-5" />
                )}
                {report.is_malicious ? 'Malicious' : 'Clean'}
              </div>
            </div>

            <div className="mt-5 overflow-hidden rounded-lg border border-slate-800">
              <table className="w-full text-left text-sm">
                <thead className="bg-slate-800/60">
                  <tr>
                    <th className="px-4 py-2.5 font-medium text-slate-400">Provider</th>
                    <th className="px-4 py-2.5 font-medium text-slate-400">Result</th>
                    <th className="px-4 py-2.5 font-medium text-slate-400">Category</th>
                    <th className="px-4 py-2.5 font-medium text-slate-400">Severity</th>
                    <th className="px-4 py-2.5 font-medium text-slate-400">Confidence</th>
                    <th className="px-4 py-2.5 font-medium text-slate-400">Tags</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800 bg-slate-900">
                  {report.verdicts.length === 0 && (
                    <tr>
                      <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                        No provider returned a verdict for this indicator.
                      </td>
                    </tr>
                  )}
                  {report.verdicts.map((v, i) => {
                    const sev = severityColors[v.severity || 'low'] ?? DEFAULT_SEV
                    return (
                      <tr key={i} className="hover:bg-slate-800/40">
                        <td className="px-4 py-3 font-medium text-white">{v.source}</td>
                        <td className="px-4 py-3">
                          {v.is_malicious === true ? (
                            <span className="inline-flex items-center gap-1.5 rounded-full bg-red-500/10 px-2 py-0.5 text-xs font-medium text-red-400">
                              <span className="h-1.5 w-1.5 rounded-full bg-red-500" /> malicious
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/10 px-2 py-0.5 text-xs font-medium text-emerald-400">
                              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" /> clean
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-3 text-xs text-slate-400">{v.category || '—'}</td>
                        <td className="px-4 py-3">
                          <span
                            className={`inline-flex items-center gap-1.5 text-xs font-medium ${sev.text}`}
                          >
                            <span className={`h-1.5 w-1.5 rounded-full ${sev.dot}`} />{' '}
                            {v.severity || '—'}
                          </span>
                        </td>
                        <td className="px-4 py-3 text-xs text-slate-400">
                          {v.confidence != null ? `${(v.confidence * 100).toFixed(0)}%` : '—'}
                        </td>
                        <td className="px-4 py-3">
                          <div className="flex flex-wrap gap-1">
                            {v.tags && v.tags.length > 0
                              ? v.tags.map((t) => (
                                  <span
                                    key={t}
                                    className="rounded-md bg-slate-800 px-1.5 py-0.5 text-[11px] text-slate-400"
                                  >
                                    {t}
                                  </span>
                                ))
                              : '—'}
                          </div>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>

            {report.verdicts.some((v) => v.threat_actor || v.malware_family) && (
              <div className="mt-4 flex flex-wrap gap-4 text-sm">
                {report.verdicts.find((v) => v.threat_actor)?.threat_actor && (
                  <span className="rounded-md border border-orange-800 bg-orange-500/10 px-2 py-1 text-xs font-medium text-orange-300">
                    threat actor: {report.verdicts.find((v) => v.threat_actor)!.threat_actor}
                  </span>
                )}
                {report.verdicts.find((v) => v.malware_family)?.malware_family && (
                  <span className="rounded-md border border-orange-800 bg-orange-500/10 px-2 py-1 text-xs font-medium text-orange-300">
                    family: {report.verdicts.find((v) => v.malware_family)!.malware_family}
                  </span>
                )}
              </div>
            )}

            {report.verdicts[0]?.description && (
              <p className="mt-4 text-sm text-slate-400">{report.verdicts[0].description}</p>
            )}
          </div>
        </div>
      )}

      {!report && !loading && !error && (
        <div className="mt-16 text-center text-sm text-slate-600">
          Enter an IP, domain, URL, email or hash to pull an aggregated report.
        </div>
      )}
    </AppShell>
  )
}
