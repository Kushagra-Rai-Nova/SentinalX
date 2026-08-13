import { useState } from 'react'
import { Globe, ShieldAlert, ShieldCheck, Search, ArrowRight, Loader } from 'lucide-react'
import AppShell from '@/components/layout/AppShell'
import ErrorDisplay from '@/components/ui/ErrorDisplay'
import type { ThreatIntelVerdict, AiAnalysis } from '@/api/client'
import { lookupThreatIntel, getAiHuntSuggestions } from '@/api/client'

const iocTypes = ['IP', 'DOMAIN', 'URL', 'EMAIL', 'HASH_MD5', 'HASH_SHA1', 'HASH_SHA256']

const verdictColors: Record<string, string> = {
  high: 'text-red-400 bg-red-500/10',
  medium: 'text-orange-400 bg-orange-500/10',
  low: 'text-emerald-400 bg-emerald-500/10',
}

export default function IntelligencePage() {
  const [type, setType] = useState('IP')
  const [value, setValue] = useState('')
  const [verdict, setVerdict] = useState<ThreatIntelVerdict | null>(null)
  const [lookupLoading, setLookupLoading] = useState(false)
  const [lookupError, setLookupError] = useState<string | null>(null)

  const [suggestions, setSuggestions] = useState<AiAnalysis | null>(null)
  const [sugLoading, setSugLoading] = useState(false)
  const [sugError, setSugError] = useState<string | null>(null)

  const doLookup = (e: React.FormEvent) => {
    e.preventDefault()
    setLookupLoading(true)
    setLookupError(null)
    lookupThreatIntel(type, value.trim())
      .then((v) => {
        setVerdict(v)
        if (!v) setLookupError('No provider has an opinion on this indicator.')
      })
      .catch((err) => setLookupError(err.message))
      .finally(() => setLookupLoading(false))
  }

  const runSuggestions = () => {
    setSugLoading(true)
    setSugError(null)
    getAiHuntSuggestions()
      .then(setSuggestions)
      .catch((err) => setSugError(err.message))
      .finally(() => setSugLoading(false))
  }

  const verdictClass =
    verdict?.is_malicious === false
      ? 'border-emerald-500/30'
      : verdict?.is_malicious
        ? 'border-red-500/30'
        : 'border-slate-700'

  return (
    <AppShell title="Intelligence">
      <div className="flex flex-col gap-6">
        <div className="flex items-center justify-between">
          <h2 className="text-xl font-semibold text-white">Threat Intelligence</h2>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900 p-6">
          <div className="mb-4 flex items-center gap-2">
            <Globe className="h-5 w-5 text-sentinel-400" />
            <h3 className="font-semibold text-white">Indicator Reputation Lookup</h3>
          </div>
          <form onSubmit={doLookup} className="flex flex-wrap items-end gap-3">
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
              <label className="text-xs text-slate-500">Value</label>
              <input
                value={value}
                onChange={(e) => setValue(e.target.value)}
                required
                placeholder="ip, domain, email or hash…"
                className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-sm text-white placeholder-slate-500 focus:border-sentinel-500 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={lookupLoading}
              className="flex items-center gap-2 rounded-lg bg-sentinel-600 px-4 py-2 text-sm font-medium text-white hover:bg-sentinel-500 disabled:opacity-50"
            >
              {lookupLoading ? (
                <Loader className="h-4 w-4 animate-spin" />
              ) : (
                <Search className="h-4 w-4" />
              )}
              Lookup
            </button>
          </form>

          {lookupError && (
            <div className="mt-4">
              <ErrorDisplay message={lookupError} />
            </div>
          )}

          {verdict && (
            <div className={`mt-4 rounded-lg border p-4 ${verdictClass}`}>
              <div className="flex items-center justify-between">
                <span className="font-mono text-sm text-white">{value}</span>
                {verdict.is_malicious === true ? (
                  <span className="flex items-center gap-1 rounded-full bg-red-500/10 px-3 py-1 text-xs font-medium text-red-400">
                    <ShieldAlert className="h-3.5 w-3.5" /> Malicious
                  </span>
                ) : verdict.is_malicious === false ? (
                  <span className="flex items-center gap-1 rounded-full bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-400">
                    <ShieldCheck className="h-3.5 w-3.5" /> Not flagged
                  </span>
                ) : (
                  <span className="rounded-full bg-slate-500/10 px-3 py-1 text-xs font-medium text-slate-400">
                    Unknown
                  </span>
                )}
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
                <span className="text-slate-500">source</span>
                <span className="text-slate-300">{verdict.source}</span>
                {verdict.severity && (
                  <span
                    className={`rounded-full px-2 py-0.5 font-medium ${verdictColors[verdict.severity] || 'bg-slate-500/10 text-slate-400'}`}
                  >
                    {verdict.severity}
                  </span>
                )}
                {verdict.confidence != null && (
                  <span className="text-slate-400">
                    confidence {(verdict.confidence * 100).toFixed(0)}%
                  </span>
                )}
                {verdict.category && (
                  <span className="rounded-full bg-slate-800 px-2 py-0.5 text-slate-400">
                    {verdict.category}
                  </span>
                )}
                {verdict.threat_actor && (
                  <span className="text-orange-400">actor {verdict.threat_actor}</span>
                )}
                {verdict.malware_family && (
                  <span className="text-orange-300">family {verdict.malware_family}</span>
                )}
              </div>
              {verdict.description && (
                <p className="mt-2 text-sm text-slate-400">{verdict.description}</p>
              )}
              {verdict.tags.length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {verdict.tags.map((t) => (
                    <span
                      key={t}
                      className="rounded-md border border-slate-700 bg-slate-800 px-2 py-0.5 text-[11px] text-slate-400"
                    >
                      {t}
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900 p-6">
          <div className="mb-4 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Search className="h-5 w-5 text-sentinel-400" />
              <h3 className="font-semibold text-white">AI Hunt Suggestions</h3>
            </div>
            <button
              onClick={runSuggestions}
              disabled={sugLoading}
              className="flex items-center gap-2 rounded-lg bg-slate-800 px-4 py-2 text-sm font-medium text-white hover:bg-slate-700 disabled:opacity-50"
            >
              {sugLoading ? (
                <Loader className="h-4 w-4 animate-spin" />
              ) : (
                <ArrowRight className="h-4 w-4" />
              )}
              {suggestions ? 'Regenerate' : 'Generate'}
            </button>
          </div>

          {sugError && <ErrorDisplay message={sugError} />}

          {suggestions ? (
            <div className="flex flex-col gap-3">
              <p className="text-sm text-slate-400">{suggestions.result.summary}</p>
              <div className="flex flex-col gap-2">
                {suggestions.result.recommended_actions.map((ra, i) => (
                  <div
                    key={i}
                    className="rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-sentinel-300"
                  >
                    {ra.action}
                  </div>
                ))}
              </div>
              {suggestions.confidence > 0 && (
                <p className="text-xs text-slate-500">
                  confidence {(suggestions.confidence * 100).toFixed(0)}% · {suggestions.provider} ·{' '}
                  {suggestions.model}
                </p>
              )}
            </div>
          ) : (
            <p className="text-sm text-slate-500">
              Generate data-driven hunting queries derived from the most recent alerts and hunt
              history.
            </p>
          )}
        </div>
      </div>
    </AppShell>
  )
}
