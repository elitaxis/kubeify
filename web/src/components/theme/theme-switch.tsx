"use client"

import { usePreference } from "@ui-sdk/react/preferences"
import { useSyncExternalStore } from "react"
import { Segmented } from "@/components/ui/forms"
import styles from "./theme-switch.module.css"
import { colorScheme, colorSchemeChoices, isColorSchemeChoice } from "./color-scheme"

const noSubscribe = () => () => {}

export function ThemeSwitch() {
  const { value } = usePreference(colorScheme)
  // The server can't know the saved choice; checking nothing until hydration keeps the
  // indicator from sliding from the default to the saved theme on every load.
  const hydrated = useSyncExternalStore(noSubscribe, () => true, () => false)
  return (
    <div className={styles.row}>
      <div className={styles.text}>
        <span id="theme-label" className={styles.label}>
          Theme
        </span>
        <span id="theme-description" className={styles.description}>
          System follows your device’s light or dark setting.
        </span>
      </div>
      <Segmented
        aria-labelledby="theme-label"
        aria-describedby="theme-description"
        options={colorSchemeChoices}
        value={hydrated ? value : null}
        onValueChange={(next, details) => {
          if (!isColorSchemeChoice(next)) {
            details.cancel()
            return
          }
          colorScheme.set(next)
        }}
      />
    </div>
  )
}
