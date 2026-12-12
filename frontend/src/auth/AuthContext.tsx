import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { api, ApiError, SESSION_EXPIRED_EVENT } from '../lib/api'
import type { CurrentUser } from '../lib/types'

type Status = 'loading' | 'authenticated' | 'anonymous'

interface AuthContextValue {
  status: Status
  user: CurrentUser | null
  /** Message shown on the sign-in page after an involuntary sign-out. */
  notice: string | null
  login: (username: string, password: string) => Promise<CurrentUser>
  logout: () => Promise<void>
  setUser: (user: CurrentUser) => void
  refresh: () => Promise<void>
  hasPermission: (permission: string) => boolean
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<Status>('loading')
  const [user, setUserState] = useState<CurrentUser | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const refresh = useCallback(async () => {
    try {
      const me = await api.me()
      setUserState(me)
      setStatus('authenticated')
    } catch (err) {
      if (!(err instanceof ApiError) || err.status !== 401) {
        setNotice(err instanceof Error ? err.message : 'Unable to verify your session.')
      }
      setUserState(null)
      setStatus('anonymous')
    }
  }, [])

  useEffect(() => {
    void refresh()
  }, [refresh])

  useEffect(() => {
    const onExpired = () => {
      setUserState(null)
      setStatus('anonymous')
      setNotice('Your session has ended. Sign in again to continue.')
    }
    window.addEventListener(SESSION_EXPIRED_EVENT, onExpired)
    return () => window.removeEventListener(SESSION_EXPIRED_EVENT, onExpired)
  }, [])

  const login = useCallback(async (username: string, password: string) => {
    const me = await api.login(username, password)
    setNotice(null)
    setUserState(me)
    setStatus('authenticated')
    return me
  }, [])

  const logout = useCallback(async () => {
    try {
      await api.logout()
    } finally {
      setUserState(null)
      setStatus('anonymous')
      setNotice('You have signed out.')
    }
  }, [])

  const setUser = useCallback((u: CurrentUser) => setUserState(u), [])
  const hasPermission = useCallback((p: string) => !!user?.permissions.includes(p), [user])

  const value = useMemo(
    () => ({ status, user, notice, login, logout, setUser, refresh, hasPermission }),
    [status, user, notice, login, logout, setUser, refresh, hasPermission],
  )
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used within AuthProvider')
  return ctx
}
