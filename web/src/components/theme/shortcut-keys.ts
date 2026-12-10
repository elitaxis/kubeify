import { createLocalStorage, createPreference } from "@ui-sdk/core"

export const SHORTCUT_KEYS_STORAGE_KEY = "kubeify-single-key-shortcuts"

// Single-key shortcuts (A, V, N, [, G then O/P/S/B/comma) can be turned off (WCAG 2.1.4); Cmd/Ctrl+K always works.
// Saved in this browser like the theme, and applied to <html> as data-single-key-shortcuts.
export const singleKeyShortcuts = createPreference({
  values: ["on", "off"],
  defaultValue: "on",
  attribute: "data-single-key-shortcuts",
  global: true,
  storage: createLocalStorage(SHORTCUT_KEYS_STORAGE_KEY),
})
