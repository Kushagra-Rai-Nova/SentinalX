import { useState, useEffect } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { Shield, AlertTriangle } from 'lucide-react'
import AppShell from '@/components/layout/AppShell'
import Loading from '@/components/ui/Loading'
import ErrorDisplay from '@/components/ui/ErrorDisplay'
import type { DetectionRule } from '@/api/client'
import { getDetections } from '@/api/client'

const severityColors: Record<string, string> = {
  critical: 'text-red-400 bg-red-500/10',
  high: 'text-orange-400 bg-orange-500/10',
  medium: 'text-yellow-400 bg-yellow-500/10',
  low: 'text-sentinel-400 bg-sentinel-500/10',
  info: 'text-slate-400 bg-slate-500/10',
}

export default function DetectionListPage() {
  const [data, setData] = useState<{ items: DetectionRule[]; total: number } | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [searchParams] = useSearchParams()
  const navigate = useNavigate()
  const page = parseInt(searchParams.get('page') || '1')

  useEffect(() => {
    setLoading(true)
    getDetections({ page: String(page), size: '20' })
      .then(setData)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }, [page])

  return (
    <AppShell title="Detections">
      <div className="flex flex-col gap-4">
        <div className="flex items-center justify-between">
          <h2 className="text-xl font-semibold text-white">Detection Rules</h2>
          <span className="text-sm text-slate-500">{data ? `${data.total} rules` : ''}</span>
        </div>

        {loading ? (
          <Loading />
        ) : error ? (
          <ErrorDisplay message={error} />
        ) : (
          <div className="overflow-x-auto rounded-lg border border-slate-800">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-900/50">
                  <th className="px-4 py-3 text-left font-medium text-slate-400">Rule ID</th>
                  <th className="px-4 py-3 text-left font-medium text-slate-400">Name</th>
                  <th className="px-4 py-3 text-left font-medium text-slate-400">Severity</th>
                  <th className="px-4 py-3 text-left font-medium text-slate-400">Status</th>
                  <th className="px-4 py-3 text-left font-medium text-slate-400">Enabled</th>
                </tr>
              </thead>
              <tbody>
                {data?.items.map((rule) => (
                  <tr
                    key={rule.id}
                    className="cursor-pointer border-b border-slate-800 transition-colors hover:bg-slate-800/50"
                    onClick={() => navigate(`/detections/${rule.rule_id}`)}
                  >
                    <td className="px-4 py-3 text-slate-300">{rule.rule_id}</td>
                    <td className="px-4 py-3 text-white">{rule.name}</td>
                    <td className="px-4 py-3">
                      <span className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium ${severityColors[rule.severity] || severityColors.medium}`}>
                        <AlertTriangle className="h-3 w-3" />
                        {rule.severity}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-slate-400">{rule.status}</td>
                    <td className="px-4 py-3">
                      <span className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium ${rule.enabled ? 'text-emerald-400 bg-emerald-500/10' : 'text-slate-500 bg-slate-500/10'}`}>
                        <Shield className="h-3 w-3" />
                        {rule.enabled ? 'Enabled' : 'Disabled'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </AppShell>
  )
}
