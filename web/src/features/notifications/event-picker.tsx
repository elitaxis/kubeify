"use client"

import { CheckboxField } from "@/components/ui/forms"
import type { CatalogueView, EventKindView } from "@/lib/api/types"
import { groupName, kindName } from "./model"
import styles from "./notifications.module.css"

// Event kinds grouped as in the catalogue: a group checkbox selects the whole group (indeterminate when partly chosen).
export function EventPicker({
  catalogue,
  value,
  onChange,
  available,
  label = "Events",
  disabled,
}: {
  catalogue: CatalogueView
  value: ReadonlySet<string>
  onChange: (next: Set<string>) => void
  // Only these kinds can be chosen (personal email excludes security alerts).
  available?: readonly EventKindView[]
  label?: string
  disabled?: boolean
}) {
  const kinds = available ?? catalogue.kinds
  return (
    <fieldset className={styles.picker}>
      <legend>{label}</legend>
      {catalogue.groups.map((group) => {
        const inGroup = kinds.filter((k) => k.group === group.group)
        if (inGroup.length === 0) return null
        const toggleKind = (kind: string, checked: boolean) => {
          const next = new Set(value)
          if (checked) next.add(kind)
          else next.delete(kind)
          onChange(next)
        }
        // A group of one is just that item: a group checkbox beside it would do the same thing.
        const only = inGroup.length === 1 ? inGroup[0] : undefined
        if (only) {
          return (
            <div key={group.group} className={styles.group}>
              <CheckboxField label={kindName(only)} checked={value.has(only.kind)} disabled={disabled} onCheckedChange={(checked) => toggleKind(only.kind, checked)} />
            </div>
          )
        }
        const chosen = inGroup.filter((k) => value.has(k.kind)).length
        const state = chosen === 0 ? false : chosen === inGroup.length ? true : "indeterminate"
        return (
          <div key={group.group} className={styles.group}>
            <CheckboxField
              label={groupName(group)}
              checked={state}
              disabled={disabled}
              onCheckedChange={(checked) => {
                const next = new Set(value)
                for (const k of inGroup) {
                  if (checked) next.add(k.kind)
                  else next.delete(k.kind)
                }
                onChange(next)
              }}
            />
            <div className={styles.kinds}>
              {inGroup.map((k) => (
                <CheckboxField
                  key={k.kind}
                  label={kindName(k)}
                  checked={value.has(k.kind)}
                  disabled={disabled}
                  onCheckedChange={(checked) => {
                    const next = new Set(value)
                    if (checked) next.add(k.kind)
                    else next.delete(k.kind)
                    onChange(next)
                  }}
                />
              ))}
            </div>
          </div>
        )
      })}
    </fieldset>
  )
}
