import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react'

const STORAGE_KEY = 'cds.guide'

interface GuideState {
  enabled: boolean
  toggle: () => void
}

// Outside the provider (e.g. isolated component tests) the guide is off.
const GuideContext = createContext<GuideState>({ enabled: false, toggle: () => {} })

function readStored(): boolean {
  try {
    return window.localStorage.getItem(STORAGE_KEY) !== 'off'
  } catch {
    return true
  }
}

/** Beginner guide ("Bələdçi") switch, on by default and remembered in this browser. */
export function GuideProvider({ children }: { children: ReactNode }) {
  const [enabled, setEnabled] = useState(readStored)
  const toggle = useCallback(() => {
    setEnabled((prev) => {
      const next = !prev
      try {
        window.localStorage.setItem(STORAGE_KEY, next ? 'on' : 'off')
      } catch {
        // Storage unavailable (private mode): the choice lasts for this page load only.
      }
      return next
    })
  }, [])
  const value = useMemo(() => ({ enabled, toggle }), [enabled, toggle])
  return <GuideContext.Provider value={value}>{children}</GuideContext.Provider>
}

export function useGuide(): GuideState {
  return useContext(GuideContext)
}
