import { useState, useEffect } from 'react'
import { Settings as SettingsIcon, Save } from 'lucide-react'
import AppShell from '@/components/layout/AppShell'
import Loading from '@/components/ui/Loading'
import ErrorDisplay from '@/components/ui/ErrorDisplay'
import type { PlatformSetting } from '@/api/client'
import { getSettings, updateSetting } from '@/api/client'

// Definition of each editable knob: display label, description and how to
// control it. Unknown settings render as plain text.
const DEFINITIONS: Record<
  string,
  { label: string; description: string; control: 'bool' | 'text' }
> = {
  SIMULATION_MODE: {
    label: 'Simulation mode',
    description: 'Run SOAR response actions in simulation instead of executing them.',
    control: 'bool',
  },
  AI_PROVIDER: {
    label: 'AI provider',
    description: 'LLM provider for AI-assisted investigation.',
    control: 'text',
  },
  AI_MODEL: {
    label: 'AI model',
    description: 'Model name used by the configured provider.',
    control: 'text',
  },
  THREAT_INTEL_EXTERNAL: {
    label: 'External threat intel',
    description: 'Enable external reputation providers in the lookup chain.',
    control: 'bool',
  },
  NOTIFICATION_WEBHOOK_URL: {
    label: 'Notification webhook',
    description: 'URL for SEND_NOTIFICATION response actions.',
    control: 'text',
  },
}

export default function SettingsPage() {
  const [settings, setSettings] = useState<PlatformSetting[] | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState<string | null>(null)

  useEffect(() => {
    getSettings()
      .then(setSettings)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }, [])

  const setValue = (key: string, value: string) =>
    setSettings((prev) => prev?.map((s) => (s.key === key ? { ...s, value } : s)) ?? null)

  const save = (key: string) => {
    const row = settings?.find((s) => s.key === key)
    if (!row) return
    setSaving(key)
    updateSetting(key, row.value)
      .then((updated) =>
        setSettings((prev) => prev?.map((s) => (s.key === key ? updated : s)) ?? null),
      )
      .catch((e) => setError(e.message))
      .finally(() => setSaving(null))
  }

  return (
    <AppShell title="Settings">
      <div className="flex items-center gap-2">
        <SettingsIcon className="h-5 w-5 text-sentinel-400" />
        <h2 className="text-xl font-semibold text-white">Platform Settings</h2>
      </div>

      {error && (
        <div className="mt-4">
          <ErrorDisplay message={error} />
        </div>
      )}

      {loading ? (
        <Loading />
      ) : (
        <div className="mt-4 flex max-w-3xl flex-col gap-3">
          {settings?.map((s) => {
            const def = DEFINITIONS[s.key]
            const isBool = def?.control === 'bool'
            return (
              <div key={s.key} className="rounded-lg border border-slate-800 bg-slate-900 p-4">
                <div className="flex items-center justify-between gap-4">
                  <div>
                    <p className="font-mono text-sm font-medium text-white">{s.key}</p>
                    <p className="text-xs text-slate-500">
                      {def ? def.description : 'Editable platform setting.'}
                    </p>
                  </div>
                  {isBool ? (
                    <label className="relative inline-flex cursor-pointer items-center">
                      <input
                        type="checkbox"
                        checked={s.value === 'true'}
                        onChange={(e) => {
                          setValue(s.key, String(e.target.checked))
                          save(s.key)
                        }}
                        className="peer sr-only"
                      />
                      <div className="h-6 w-11 rounded-full bg-slate-700 after:absolute after:left-0.5 after:top-0.5 after:h-5 after:w-5 after:rounded-full after:bg-white after:transition-all peer-checked:bg-sentinel-600 peer-checked:after:translate-x-5" />
                    </label>
                  ) : (
                    <div className="flex items-center gap-2">
                      <input
                        value={s.value}
                        onChange={(e) => setValue(s.key, e.target.value)}
                        className="w-72 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-sm text-white focus:border-sentinel-500 focus:outline-none"
                      />
                      <button
                        onClick={() => save(s.key)}
                        disabled={saving === s.key}
                        className="flex items-center gap-1.5 rounded-md bg-sentinel-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sentinel-500 disabled:opacity-50"
                      >
                        <Save className="h-3.5 w-3.5" /> {saving === s.key ? 'Saving…' : 'Save'}
                      </button>
                    </div>
                  )}
                </div>
              </div>
            )
          })}
        </div>
      )}
    </AppShell>
  )
}
