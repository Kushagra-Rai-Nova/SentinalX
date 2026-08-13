import { useState, useEffect } from 'react'
import { ShieldCheck, UserPlus, Ban } from 'lucide-react'
import AppShell from '@/components/layout/AppShell'
import Loading from '@/components/ui/Loading'
import ErrorDisplay from '@/components/ui/ErrorDisplay'
import type { User, UserRole } from '@/types/auth'
import type { CreateUserRequest } from '@/api/client'
import { getUsers, createUser, deactivateUser } from '@/api/client'

const roles: UserRole[] = ['ADMIN', 'SOC_MANAGER', 'SOC_L2', 'SOC_L1', 'VIEWER']

const roleColors: Record<UserRole, string> = {
  ADMIN: 'text-red-400 bg-red-500/10',
  SOC_MANAGER: 'text-orange-400 bg-orange-500/10',
  SOC_L2: 'text-sentinel-400 bg-sentinel-500/10',
  SOC_L1: 'text-blue-400 bg-blue-500/10',
  VIEWER: 'text-slate-400 bg-slate-500/10',
}

export default function UsersPage() {
  const [users, setUsers] = useState<User[] | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [showCreate, setShowCreate] = useState(false)

  const load = () => {
    setLoading(true)
    getUsers()
      .then(setUsers)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }

  useEffect(load, [])

  const onDeactivate = (user: User) => {
    if (!window.confirm(`Deactivate ${user.username}?`)) return
    deactivateUser(user.id)
      .then(() => load())
      .catch((e) => setError(e.message))
  }

  const activeCount = users?.filter((u) => u.is_active).length ?? 0

  return (
    <AppShell title="Users">
      <div className="flex flex-col gap-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-xl font-semibold text-white">Users</h2>
            <p className="text-sm text-slate-500">
              {users ? `${users.length} users · ${activeCount} active` : ''}
            </p>
          </div>
          <button
            onClick={() => setShowCreate(true)}
            className="flex items-center gap-2 rounded-lg bg-sentinel-600 px-4 py-2 text-sm font-medium text-white hover:bg-sentinel-500"
          >
            <UserPlus className="h-4 w-4" /> Add User
          </button>
        </div>

        {error && <ErrorDisplay message={error} />}

        {loading ? (
          <Loading />
        ) : (
          <div className="overflow-x-auto rounded-lg border border-slate-800">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 bg-slate-900">
                <tr>
                  <th className="px-4 py-3 font-medium text-slate-400">Name</th>
                  <th className="px-4 py-3 font-medium text-slate-400">Username</th>
                  <th className="px-4 py-3 font-medium text-slate-400">Email</th>
                  <th className="px-4 py-3 font-medium text-slate-400">Role</th>
                  <th className="px-4 py-3 font-medium text-slate-400">Status</th>
                  <th className="px-4 py-3 font-medium text-slate-400">Created</th>
                  <th className="px-4 py-3" />
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800 bg-slate-900/50">
                {users?.map((u) => (
                  <tr key={u.id} className="hover:bg-slate-800/40">
                    <td className="flex items-center gap-2 px-4 py-3 font-medium text-white">
                      <ShieldCheck className="h-4 w-4 text-sentinel-400" />
                      {u.full_name || u.username}
                    </td>
                    <td className="px-4 py-3 text-slate-300">{u.username}</td>
                    <td className="px-4 py-3 text-slate-400">{u.email}</td>
                    <td className="px-4 py-3">
                      <span
                        className={`inline-block rounded-full px-2.5 py-0.5 text-xs font-medium ${roleColors[u.role]}`}
                      >
                        {u.role}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`inline-block rounded-full px-2.5 py-0.5 text-xs font-medium ${
                          u.is_active
                            ? 'bg-emerald-500/10 text-emerald-400'
                            : 'bg-slate-500/10 text-slate-400'
                        }`}
                      >
                        {u.is_active ? 'Active' : 'Inactive'}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-500">
                      {new Date(u.created_at).toLocaleDateString()}
                    </td>
                    <td className="px-4 py-3">
                      {u.is_active && (
                        <button
                          onClick={() => onDeactivate(u)}
                          className="flex items-center gap-1 rounded-md px-2 py-1 text-xs text-slate-400 hover:bg-red-500/10 hover:text-red-400"
                        >
                          <Ban className="h-3.5 w-3.5" /> Deactivate
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {showCreate && (
        <CreateUserModal
          onClose={() => setShowCreate(false)}
          onCreated={() => {
            setShowCreate(false)
            load()
          }}
          onError={setError}
        />
      )}
    </AppShell>
  )
}

function CreateUserModal({
  onClose,
  onCreated,
  onError,
}: {
  onClose: () => void
  onCreated: () => void
  onError: (msg: string) => void
}) {
  const [form, setForm] = useState<CreateUserRequest>({
    email: '',
    username: '',
    password: '',
    full_name: '',
    role: 'VIEWER',
    is_active: true,
  })

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    createUser(form)
      .then(onCreated)
      .catch((err) => onError(err.message))
  }

  const set = (key: keyof CreateUserRequest, value: string | boolean) =>
    setForm((f) => ({ ...f, [key]: value }))

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-6"
      onClick={onClose}
    >
      <div
        className="w-full max-w-md rounded-lg border border-slate-700 bg-slate-900 p-6"
        onClick={(e) => e.stopPropagation()}
      >
        <h3 className="mb-4 text-lg font-semibold text-white">Add User</h3>
        <form onSubmit={submit} className="flex flex-col gap-3">
          <input
            value={form.email}
            onChange={(e) => set('email', e.target.value)}
            type="email"
            required
            placeholder="Email"
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-sm text-white placeholder-slate-500 focus:border-sentinel-500 focus:outline-none"
          />
          <input
            value={form.username}
            onChange={(e) => set('username', e.target.value)}
            required
            placeholder="Username"
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-sm text-white placeholder-slate-500 focus:border-sentinel-500 focus:outline-none"
          />
          <input
            value={form.full_name || ''}
            onChange={(e) => set('full_name', e.target.value)}
            placeholder="Full name"
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-sm text-white placeholder-slate-500 focus:border-sentinel-500 focus:outline-none"
          />
          <input
            value={form.password}
            onChange={(e) => set('password', e.target.value)}
            type="password"
            required
            placeholder="Password"
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-sm text-white placeholder-slate-500 focus:border-sentinel-500 focus:outline-none"
          />
          <select
            value={form.role}
            onChange={(e) => set('role', e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-sm text-white placeholder-slate-500 focus:border-sentinel-500 focus:outline-none"
          >
            {roles.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>
          <div className="mt-2 flex justify-end gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-md border border-slate-700 px-4 py-2 text-sm text-slate-300 hover:bg-slate-800"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="rounded-md bg-sentinel-600 px-4 py-2 text-sm font-medium text-white hover:bg-sentinel-500"
            >
              Create
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}
