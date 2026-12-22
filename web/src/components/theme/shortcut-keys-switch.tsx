"use client"

import { usePreference } from "@ui-sdk/react/preferences"
import { useSyncExternalStore } from "react"
import { SwitchField } from "@/components/ui/forms"
import { singleKeyShortcuts } from "./shortcut-keys"

const noSubscribe = () => () => {}

// On until hydration, like the server render (which can't read the saved choice), so the first client render
// matches it; CSS on <html data-single-key-shortcuts="off"> hides the hints ([data-shortcut-hint]) from first
// paint, before this turns false.
export function useSingleKeyShortcuts(): boolean {
  const on = usePreference(singleKeyShortcuts).value === "on"
  const hydrated = useSyncExternalStore(noSubscribe, () => true, () => false)
  return hydrated ? on : true
}

export function ShortcutKeysSwitch() {
  const on = useSingleKeyShortcuts()
  // Like the theme: the server can't know the saved choice, so the switch waits for hydration.
  const hydrated = useSyncExternalStore(noSubscribe, () => true, () => false)
  return (
    <SwitchField
      label="Single-key shortcuts"
      description="A, V, N and [ on their own, and G then a letter to go to a page. Cmd/Ctrl+K works either way."
      checked={hydrated ? on : true}
      onCheckedChange={(checked: boolean) => singleKeyShortcuts.set(checked ? "on" : "off")}
    />
  )
}
