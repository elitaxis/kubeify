"use client"

import { createContext, use, type ReactNode } from "react"
import type { AttentionEntry } from "./attention"

const AttentionContext = createContext<readonly AttentionEntry[]>([])

// The shell's attention list for everything inside it: sub-navigation and tabs mark the items that lead to an
// entry, the Overview lists them.
export function AttentionProvider({ entries, children }: { entries: readonly AttentionEntry[] | undefined; children: ReactNode }) {
  return <AttentionContext value={entries ?? []}>{children}</AttentionContext>
}

export function useAttentionEntries(): readonly AttentionEntry[] {
  return use(AttentionContext)
}
