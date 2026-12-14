"use client"

import { Menu, MenuContent, MenuGroupLabel, MenuItemIndicator, MenuRadioGroup, MenuRadioItem, MenuTrigger } from "@ui-sdk/react/menu"
import { Brain, Check, ChevronDown } from "lucide-react"
import type { ChatThinking } from "@/lib/api"
import styles from "./chat.module.css"

export const thinkingLevels: readonly { value: ChatThinking; label: string; hint: string }[] = [
  { value: "off", label: "Off", hint: "Answer right away" },
  { value: "low", label: "Low", hint: "A little reasoning first" },
  { value: "medium", label: "Medium", hint: "Balanced" },
  { value: "high", label: "High", hint: "Slower, more careful" },
  { value: "max", label: "Max", hint: "Slowest; not every model supports it" },
]

export function thinkingLabel(value: ChatThinking) {
  return thinkingLevels.find((level) => level.value === value)?.label ?? "Off"
}

// The composer's quick switch, next to Send. Saved to the account's model settings.
export function ThinkingPicker({ value, onChange, disabled }: { value: ChatThinking; onChange: (value: ChatThinking) => void; disabled?: boolean }) {
  return (
    <Menu>
      <MenuTrigger className={styles.picker} disabled={disabled} aria-label={`Thinking: ${thinkingLabel(value)}`}>
        <Brain aria-hidden="true" />
        <span>{value === "off" ? "Thinking off" : thinkingLabel(value)}</span>
        <ChevronDown aria-hidden="true" className={styles.pickerChevron} />
      </MenuTrigger>
      <MenuContent className={styles.pickerMenu} side="top" align="start" sideOffset={6}>
        <MenuRadioGroup
          value={value}
          onValueChange={(next) => {
            const level = thinkingLevels.find((item) => item.value === next)
            if (level && level.value !== value) onChange(level.value)
          }}
        >
          <MenuGroupLabel className={styles.pickerLabel}>Thinking</MenuGroupLabel>
          {thinkingLevels.map((level) => (
            <MenuRadioItem key={level.value} value={level.value} closeOnSelect className={styles.pickerItem} label={level.label}>
              <MenuItemIndicator keepMounted className={styles.pickerCheck}>
                {level.value === value ? <Check aria-hidden="true" /> : null}
              </MenuItemIndicator>
              <span>{level.label}</span>
              <span className={styles.pickerHint}>{level.hint}</span>
            </MenuRadioItem>
          ))}
        </MenuRadioGroup>
      </MenuContent>
    </Menu>
  )
}
