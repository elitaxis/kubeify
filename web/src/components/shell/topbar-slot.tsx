"use client"

import { createContext, use, useState, type ReactNode } from "react"
import { createPortal } from "react-dom"

// The shell's top bar has two places a page can fill: the crumbs after the org (start) and the actions
// before the approvals indicator and search (end). Pages render into them from wherever they are.
interface Slots {
  start: HTMLElement | null
  end: HTMLElement | null
}

const SlotContext = createContext<Slots | null>(null)

export function TopbarSlotProvider({ slots, children }: { slots: Slots | null; children: ReactNode }) {
  return <SlotContext value={slots}>{children}</SlotContext>
}

type SlotRefs = Record<keyof Slots, (element: HTMLElement | null) => void>

export function useTopbarSlots(): [Slots, SlotRefs] {
  const [slots, setSlots] = useState<Slots>({ start: null, end: null })
  // Stable callbacks: a new ref function per render would detach and reattach the slot every time.
  const [refs] = useState<SlotRefs>(() => {
    const set = (slot: keyof Slots) => (element: HTMLElement | null) => {
      if (element) setSlots((current) => (current[slot] === element ? current : { ...current, [slot]: element }))
    }
    return { start: set("start"), end: set("end") }
  })
  return [slots, refs]
}

// Inside the shell, renders into the top bar; without one, renders `fallback` in place (nothing by default).
export function TopbarPortal({ slot, children, fallback = null }: { slot: keyof Slots; children: ReactNode; fallback?: ReactNode }) {
  const slots = use(SlotContext)
  if (!slots) return fallback
  const target = slots[slot]
  return target ? createPortal(children, target) : null
}

export function useInShell(): boolean {
  return use(SlotContext) !== null
}
