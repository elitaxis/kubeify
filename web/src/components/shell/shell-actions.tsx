"use client"

import { createContext, use, useEffect, useRef, useState, type ReactNode } from "react"

// What the current page lends the shell: the approvals indicator's count and toggle (A) and the
// Canvas/Table switch (V). Without them A goes to the approvals inbox and V does nothing.
export interface PageApprovals {
  count: number
  open: boolean
  toggle: () => void
}

export interface PageView {
  mode: "canvas" | "table"
  toggle: () => void
}

interface ShellActions {
  approvals: PageApprovals | null
  view: PageView | null
}

type Setters = {
  setApprovals: (value: PageApprovals | null) => void
  setView: (value: PageView | null) => void
}

const ValueContext = createContext<ShellActions>({ approvals: null, view: null })
const SetterContext = createContext<Setters | null>(null)

export function ShellActionsProvider({ children }: { children: ReactNode }) {
  const [approvals, setApprovals] = useState<PageApprovals | null>(null)
  const [view, setView] = useState<PageView | null>(null)
  const [setters] = useState<Setters>(() => ({ setApprovals, setView }))
  return (
    <SetterContext value={setters}>
      <ValueContext value={{ approvals, view }}>{children}</ValueContext>
    </SetterContext>
  )
}

export function useShellActions(): ShellActions {
  return use(ValueContext)
}

// The page keeps its handlers fresh in a ref; the shell only re-renders when what it shows changes.
export function usePageApprovals(count: number, open: boolean, toggle: () => void, enabled = true) {
  const setters = use(SetterContext)
  const latest = useRef(toggle)
  useEffect(() => {
    latest.current = toggle
  })
  useEffect(() => {
    if (!setters || !enabled) return
    setters.setApprovals({ count, open, toggle: () => latest.current() })
    return () => setters.setApprovals(null)
  }, [setters, count, open, enabled])
}

export function usePageView(mode: "canvas" | "table", toggle: () => void, enabled = true) {
  const setters = use(SetterContext)
  const latest = useRef(toggle)
  useEffect(() => {
    latest.current = toggle
  })
  useEffect(() => {
    if (!setters || !enabled) return
    setters.setView({ mode, toggle: () => latest.current() })
    return () => setters.setView(null)
  }, [setters, mode, enabled])
}
