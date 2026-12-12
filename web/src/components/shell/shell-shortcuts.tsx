"use client"

import { useShortcut } from "@ui-sdk/react/shortcuts"
import { History } from "lucide-react"
import type { Route } from "next"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useEffect, useRef, useState } from "react"
import { useSingleKeyShortcuts } from "@/components/theme/shortcut-keys-switch"
import { StatusDot } from "@/components/ui/status"
import { isPhone } from "@/lib/media"
import { chordLabel, navItems } from "./nav-items"
import { useShellActions } from "./shell-actions"
import { SIDEBAR_KEY, toggleSidebar } from "./sidebar-state"
import type { Workspace } from "./workspace"
import styles from "./shell.module.css"

const CHORD_MS = 1500

// Only shortcuts that work are registered: G then O/P/S/B/C/comma always; [ to collapse or expand the sidebar (not
// on phones, which have none); A while the indicator shows; V while the page has a Canvas/Table switch (not on
// phones, where there's only the list).
export function ShellShortcuts({ workspace }: { workspace?: Workspace }) {
  const router = useRouter()
  const { approvals, view } = useShellActions()
  const [chord, setChord] = useState(false)
  const timer = useRef<number | undefined>(undefined)
  const inbox = workspace?.approvals && workspace.approvals.count > 0 ? workspace.approvals.href : null
  // Single-key shortcuts can be turned off in Settings → Appearance; Cmd/Ctrl+K (the search button) stays.
  const keys = useSingleKeyShortcuts()

  useShortcut(keys ? "g" : null, () => {
    window.clearTimeout(timer.current)
    setChord(true)
    timer.current = window.setTimeout(() => setChord(false), CHORD_MS)
  }, { description: "Go to…" })

  // Turning single-key shortcuts off clears a pending G (turning them back on doesn't bring it back): the
  // next key is just a key. Done while rendering, when the preference is seen to change.
  const [keysSeen, setKeysSeen] = useState(keys)
  if (keysSeen !== keys) {
    setKeysSeen(keys)
    if (!keys && chord) setChord(false)
  }
  const armed = chord && keys
  useEffect(() => {
    if (!armed) return
    const onKey = (event: KeyboardEvent) => {
      if (event.metaKey || event.ctrlKey || event.altKey) return
      const target = event.target as HTMLElement | null
      if (target?.closest("input, textarea, select, [contenteditable='true']")) return
      if (event.key === "Shift") return
      window.clearTimeout(timer.current)
      setChord(false)
      const item = navItems.find((nav) => nav.chord === event.key.toLowerCase())
      if (item) {
        event.preventDefault()
        event.stopPropagation()
        router.push(item.href)
      }
    }
    window.addEventListener("keydown", onKey, true)
    return () => window.removeEventListener("keydown", onKey, true)
  }, [armed, router])

  useEffect(() => () => window.clearTimeout(timer.current), [])

  useShortcut(keys && (approvals || inbox) ? "a" : null, () => {
    if (approvals) approvals.toggle()
    else if (inbox) router.push(inbox)
  }, { description: "Approvals and activity" })

  useShortcut(keys ? SIDEBAR_KEY : null, () => {
    if (!isPhone()) toggleSidebar()
  }, { description: "Collapse or expand the sidebar" })

  useShortcut(keys && view ? "v" : null, () => {
    if (view && !isPhone()) view.toggle()
  }, { description: "Switch between canvas and table" })

  if (!armed) return null
  return (
    <div className={styles.chord} role="status">
      <kbd>G</kbd> then {navItems.map((item, index) => (
        <span key={item.href}>
          {index > 0 ? " · " : null}
          <kbd aria-label={chordLabel(item.chord)}>{item.chord.toUpperCase()}</kbd> {item.label.toLowerCase()}
        </span>
      ))}
    </div>
  )
}

// "1 waiting for approval" (A). On a project it opens the approvals and activity panel; elsewhere it
// leads to the inbox, and it only shows while something waits for the signed-in person.
export function ApprovalsIndicator({ workspace }: { workspace?: Workspace }) {
  const { approvals } = useShellActions()
  const keys = useSingleKeyShortcuts()
  if (approvals) {
    return (
      <button type="button" className={styles.approvals} aria-pressed={approvals.open} aria-keyshortcuts={keys ? "A" : undefined} onClick={approvals.toggle} data-approvals-indicator="">
        {approvals.count > 0 ? (
          <>
            <StatusDot tone="warning" />
            <span>
              <span className={styles.approvalsCount}>{approvals.count}</span> waiting<span className={styles.wide}> for approval</span>
            </span>
          </>
        ) : (
          <>
            <History aria-hidden="true" />
            <span>Activity</span>
          </>
        )}
        {keys ? (
          <kbd aria-hidden="true" data-shortcut-hint="">
            A
          </kbd>
        ) : null}
      </button>
    )
  }
  const inbox = workspace?.approvals
  if (!inbox || inbox.count === 0) return null
  return (
    <Link href={inbox.href as Route} className={styles.approvals} aria-keyshortcuts={keys ? "A" : undefined}>
      <StatusDot tone="warning" />
      <span>
        <span className={styles.approvalsCount}>{inbox.count}</span> waiting<span className={styles.wide}> for approval</span>
      </span>
      {keys ? (
          <kbd aria-hidden="true" data-shortcut-hint="">
            A
          </kbd>
        ) : null}
    </Link>
  )
}
