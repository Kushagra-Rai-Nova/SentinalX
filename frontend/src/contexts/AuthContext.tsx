import { createContext, useState, useEffect, useCallback, type ReactNode } from 'react'
import type { AuthState, User } from '@/types/auth'
import * as client from '@/api/client'
import { getAccessToken, getRefreshToken, setTokens, clearTokens } from '@/utils/token'

interface AuthContextType extends AuthState {
  login: (email: string, password: string) => Promise<void>
  logout: () => Promise<void>
  refreshAuth: () => Promise<void>
  setUser: (user: User) => void
}

export const AuthContext = createContext<AuthContextType | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>({
    user: null,
    accessToken: null,
    isAuthenticated: false,
    isLoading: true,
  })

  const refreshAuth = useCallback(async () => {
    const rt = getRefreshToken()
    if (!rt) {
      setState((s) => ({ ...s, isLoading: false }))
      return
    }
    try {
      const tokens = await client.refreshToken(rt)
      setTokens(tokens.access_token, tokens.refresh_token)
      const user = await client.getCurrentUser()
      setState({ user, accessToken: tokens.access_token, isAuthenticated: true, isLoading: false })
    } catch {
      clearTokens()
      setState({ user: null, accessToken: null, isAuthenticated: false, isLoading: false })
    }
  }, [])

  useEffect(() => {
    const init = async () => {
      const token = getAccessToken()
      if (token) {
        try {
          const user = await client.getCurrentUser()
          setState({ user, accessToken: token, isAuthenticated: true, isLoading: false })
        } catch {
          await refreshAuth()
        }
      } else {
        setState((s) => ({ ...s, isLoading: false }))
      }
    }
    init()
  }, [refreshAuth])

  const login = useCallback(async (email: string, password: string) => {
    const tokens = await client.login({ email, password })
    setTokens(tokens.access_token, tokens.refresh_token)
    const user = await client.getCurrentUser()
    setState({ user, accessToken: tokens.access_token, isAuthenticated: true, isLoading: false })
  }, [])

  const logout = useCallback(async () => {
    try {
      await client.logout()
      clearTokens()
    } catch {
      clearTokens()
    }
    setState({ user: null, accessToken: null, isAuthenticated: false, isLoading: false })
  }, [])

  const setUser = useCallback((user: User) => {
    setState((s) => ({ ...s, user }))
  }, [])

  return (
    <AuthContext.Provider value={{ ...state, login, logout, refreshAuth, setUser }}>
      {children}
    </AuthContext.Provider>
  )
}
