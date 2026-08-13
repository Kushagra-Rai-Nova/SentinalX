import { useState, useEffect } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { ArrowLeft, Shield, AlertTriangle, FileText } from 'lucide-react'
import AppShell from '@/components/layout/AppShell'
import Loading from '@/components/ui/Loading'
import ErrorDisplay from '@/components/ui/ErrorDisplay'
import type { DetectionRule } from '@/api/client'
import { getDetection, updateDetectionStatus, testDetection } from '@/api/client'
import type { DetectionTestResult } from '@/api/client'

const severityColors: Record<string, string> = {
  critical: 'text-red-400 bg-red-500/10',
  high: 'text-orange-400 bg-orange-500/10',
  medium: 'text-yellow-400 bg-yellow-500/10',
  low: 'text-sentinel-400 bg-sentinel-500/10',
  info: 'text-slate-400 bg-slate-500/10',
}

export default function DetectionDetailPage() {
  const { id } = useParams<{ id: string }>()
  const [rule, setRule] = useState<DetectionRule | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [testResults, setTestResults] = useState<DetectionTestResult[] | null>(null)
  const [testing, setTesting] = useState(false)
  const navigate = useNavigate()

  useEffect(() => {
    if (!id) return
    setLoading(true)
    getDetection(id)
      .then(setRule)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }, [id])

  const handleToggleStatus = async () => {
    if (!rule) return
    const newStatus = rule.enabled ? 'disabled' : 'enabled'
    const resp = await updateDetectionStatus(rule.rule_id, newStatus)
    setRule({ ...rule, enabled: !rule.enabled, status: resp.status })
  }

  const handleTest = async () => {
    if (!rule) return
    setTesting(true)
    try {
      const results = await testDetection(rule.rule_id)
      setTestResults(results)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setTesting(false)
    }
  }

  return (
    <AppShell title={rule?.name || 'Detection Rule'}>
      <div className="flex flex-col gap-6">
        <button
          onClick={() => navigate('/detections')}
          className="flex w-fit items-center gap-1 text-sm text-slate-400 transition-colors hover:text-white"
        >
          <ArrowLeft className="h-4 w-4" /> Back to Detections
        </button>

        {loading ? (
          <Loading />
        ) : error ? (
          <ErrorDisplay message={error} />
        ) : rule ? (
          <>
            <div className="rounded-lg border border-slate-800 bg-slate-900 p-6">
              <div className="flex items-start justify-between">
                <div>
                  <h2 className="text-2xl font-semibold text-white">{rule.name}</h2>
                  <p className="mt-1 text-sm text-slate-500">{rule.rule_id}</p>
                </div>
                <span className={`inline-flex items-center gap-1 rounded-full px-3 py-1 text-sm font-medium ${severityColors[rule.severity] || severityColors.medium}`}>
                  <AlertTriangle className="h-4 w-4" />
                  {rule.severity}
                </span>
              </div>

              {rule.description && (
                <p className="mt-4 text-sm text-slate-400">{rule.description}</p>
              )}

              <div className="mt-6 grid grid-cols-2 gap-4 md:grid-cols-4">
                <div>
                  <p className="text-xs font-medium text-slate-500">Status</p>
                  <p className="mt-1 text-sm text-white">{rule.status}</p>
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-500">Enabled</p>
                  <p className="mt-1 text-sm text-white">{rule.enabled ? 'Yes' : 'No'}</p>
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-500">Author</p>
                  <p className="mt-1 text-sm text-white">{rule.author || 'N/A'}</p>
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-500">Version</p>
                  <p className="mt-1 text-sm text-white">{rule.version}</p>
                </div>
              </div>

              {rule.mitre_techniques && (
                <div className="mt-4">
                  <p className="text-xs font-medium text-slate-500">MITRE Techniques</p>
                  <p className="mt-1 text-sm text-white">{rule.mitre_techniques}</p>
                </div>
              )}

              {rule.tags && (
                <div className="mt-4 flex flex-wrap gap-2">
                  {rule.tags.split(',').map((tag) => (
                    <span key={tag} className="rounded-full bg-slate-800 px-2 py-0.5 text-xs text-slate-400">
                      {tag.trim()}
                    </span>
                  ))}
                </div>
              )}
            </div>

            <div className="flex gap-3">
              <button
                onClick={handleToggleStatus}
                className={`flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium transition-colors ${
                  rule.enabled
                    ? 'bg-red-500/10 text-red-400 hover:bg-red-500/20'
                    : 'bg-emerald-500/10 text-emerald-400 hover:bg-emerald-500/20'
                }`}
              >
                <Shield className="h-4 w-4" />
                {rule.enabled ? 'Disable Rule' : 'Enable Rule'}
              </button>
              <button
                onClick={handleTest}
                disabled={testing}
                className="flex items-center gap-2 rounded-lg bg-sentinel-500/10 px-4 py-2 text-sm font-medium text-sentinel-400 transition-colors hover:bg-sentinel-500/20 disabled:opacity-50"
              >
                <FileText className="h-4 w-4" />
                {testing ? 'Testing...' : 'Run Tests'}
              </button>
            </div>

            {testResults && (
              <div className="rounded-lg border border-slate-800 bg-slate-900 p-6">
                <h3 className="mb-4 text-lg font-semibold text-white">Test Results</h3>
                <div className="space-y-2">
                  {testResults.map((r, i) => (
                    <div
                      key={i}
                      className={`flex items-center justify-between rounded-lg border px-4 py-3 ${
                        r.passed ? 'border-emerald-800 bg-emerald-500/5' : 'border-red-800 bg-red-500/5'
                      }`}
                    >
                      <div>
                        <p className="text-sm font-medium text-white">{r.details || `Test ${i + 1}`}</p>
                        <p className="text-xs text-slate-500">Expected: {r.expected} / Actual: {r.actual}</p>
                      </div>
                      <span className={`text-sm font-medium ${r.passed ? 'text-emerald-400' : 'text-red-400'}`}>
                        {r.passed ? 'PASS' : 'FAIL'}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </>
        ) : null}
      </div>
    </AppShell>
  )
}
