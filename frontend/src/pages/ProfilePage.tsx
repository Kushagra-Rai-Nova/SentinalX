import { useState } from 'react'
import { UserCog, Save, KeyRound } from 'lucide-react'
import AppShell from '@/components/layout/AppShell'
import { useAuth } from '@/hooks/useAuth'
import { updateProfile } from '@/api/client'

export default function ProfilePage() {
  const { user, setUser } = useAuth()

  const [fullName, setFullName] = useState(user?.full_name || '')
  const [email, setEmail] = useState(user?.email || '')
  const [username, setUsername] = useState(user?.username || '')
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [saved, setSaved] = useState(false)

  if (!user) return null

  const save = async (e: React.FormEvent) => {
    e.preventDefault()
    setSaving(true)
    setError(null)
    setSaved(false)
    try {
      const updated = await updateProfile({
        full_name: fullName,
        email,
        username,
        current_password: currentPassword || undefined,
        new_password: newPassword || undefined,
      })
      setUser(updated)
      setCurrentPassword('')
      setNewPassword('')
      setSaved(true)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update profile')
    } finally {
      setSaving(false)
    }
  }

  const input =
    'rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-sentinel-500 focus:outline-none'

  return (
    <AppShell title="My Profile">
      <div className="flex items-center gap-2">
        <UserCog className="h-5 w-5 text-sentinel-400" />
        <h2 className="text-xl font-semibold text-white">My Profile</h2>
      </div>
      <p className="mt-1 text-sm text-slate-500">
        Edit your account details. Updating your email, username or password requires your current
        password.
      </p>

      {error && (
        <div className="mt-4 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-400">
          {error}
        </div>
      )}
      {saved && (
        <div className="mt-4 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm text-emerald-400">
          Profile updated.
        </div>
      )}

      <form onSubmit={save} className="mt-6 flex max-w-xl flex-col gap-4">
        <div className="rounded-lg border border-slate-800 bg-slate-900 p-5">
          <div className="flex flex-col gap-4">
            <div>
              <label className="mb-1 block text-xs text-slate-500">Full name</label>
              <input
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                className={input}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-500">Email</label>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className={input}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-500">Username</label>
              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className={input}
              />
            </div>
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900 p-5">
          <div className="mb-3 flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-sentinel-400" />
            <h3 className="text-sm font-semibold text-white">Change password</h3>
          </div>
          <div className="flex flex-col gap-4">
            <div>
              <label className="mb-1 block text-xs text-slate-500">Current password</label>
              <input
                type="password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className={input}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-500">New password</label>
              <input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className={input}
              />
            </div>
          </div>
        </div>

        <div className="flex items-center justify-end gap-3">
          <span className="text-xs text-slate-500">
            Role: <span className="text-slate-300">{user.role}</span> · Active
          </span>
          <button
            type="submit"
            disabled={saving}
            className="flex items-center gap-2 rounded-lg bg-sentinel-600 px-5 py-2 text-sm font-medium text-white hover:bg-sentinel-500 disabled:opacity-60"
          >
            <Save className="h-4 w-4" /> {saving ? 'Saving…' : 'Save changes'}
          </button>
        </div>
      </form>
    </AppShell>
  )
}
