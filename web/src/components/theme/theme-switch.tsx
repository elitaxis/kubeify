"use client"

import { usePreference } from "@ui-sdk/react/preferences"
import {
  SegmentedControl,
  SegmentedControlIndicator,
  SegmentedControlItem,
} from "@ui-sdk/react/segmented-control"
import { useSyncExternalStore } from "react"
import { colorScheme, colorSchemeChoices, isColorSchemeChoice } from "./color-scheme"
import styles from "./theme-switch.module.css"

const noSubscribe = () => () => {}

export function ThemeSwitch({ labelledBy, describedBy }: { labelledBy: string; describedBy?: string }) {
  const { value } = usePreference(colorScheme)
  // The server can't know the saved choice; checking nothing until hydration keeps the
  // indicator from sliding from the default to the saved theme on every load.
  const hydrated = useSyncExternalStore(noSubscribe, () => true, () => false)
  return (
    <SegmentedControl
      aria-labelledby={labelledBy}
      aria-describedby={describedBy}
      className={styles.control}
      value={hydrated ? value : null}
      onValueChange={(next, details) => {
        if (!isColorSchemeChoice(next)) {
          details.cancel()
          return
        }
        colorScheme.set(next)
      }}
    >
      <SegmentedControlIndicator className={styles.indicator} />
      {colorSchemeChoices.map((choice) => (
        <SegmentedControlItem key={choice.value} value={choice.value} className={styles.item}>
          {choice.label}
        </SegmentedControlItem>
      ))}
    </SegmentedControl>
  )
}
