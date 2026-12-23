"use client"

import {
  Combobox,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxInput,
  ComboboxItem,
  ComboboxItemIndicator,
  ComboboxList,
  ComboboxTrigger,
} from "@ui-sdk/react/combobox"
import { Check, ChevronsUpDown } from "lucide-react"
import { useIsInCell, type Option } from "./forms"
import forms from "./forms.module.css"
import styles from "./combobox.module.css"

export interface ComboInputProps {
  options: readonly (Option & { hint?: string; keywords?: string[] })[]
  value: string | null
  onValueChange: (value: string | null) => void
  placeholder?: string
  empty?: string
  disabled?: boolean
  mono?: boolean
  // Names the input when it stands alone, outside a FormField.
  "aria-label"?: string
}

// A select you can type into: for long lists like repositories or time zones. Put it in a FormField for its label.
export function ComboInput({ options, value, onValueChange, placeholder = "Search…", empty = "No matches.", disabled, mono = false, "aria-label": ariaLabel }: ComboInputProps) {
  const inCell = useIsInCell()
  return (
    <Combobox<string, false> value={value} onValueChange={(next) => onValueChange(next ?? null)} disabled={disabled}>
      <span className={forms.comboRow}>
        <ComboboxInput className={`${forms.ctl} ${forms.control} ${forms.comboInput}`} data-mono={mono || undefined} placeholder={placeholder} aria-label={ariaLabel} spellCheck={false} autoCapitalize="off" />
        <ComboboxTrigger className={forms.comboTrigger} aria-label="Show options">
          <ChevronsUpDown aria-hidden="true" />
        </ComboboxTrigger>
      </span>
      <ComboboxContent className={forms.popup} sideOffset={inCell ? 2 : 1} alignOffset={inCell ? -1 : 0}>
        <ComboboxEmpty className={styles.empty}>{empty}</ComboboxEmpty>
        <ComboboxList>
          {options.map((option) => (
            <ComboboxItem key={option.value} value={option.value} label={option.label} keywords={option.keywords} disabled={option.disabled} className={forms.option}>
              <span className={styles.text}>
                <span className={mono ? "mono" : undefined}>{option.label}</span>
                {option.hint ? <span className={styles.hint}>{option.hint}</span> : null}
              </span>
              <ComboboxItemIndicator>
                <Check aria-hidden="true" className={forms.optionCheck} />
              </ComboboxItemIndicator>
            </ComboboxItem>
          ))}
        </ComboboxList>
      </ComboboxContent>
    </Combobox>
  )
}
