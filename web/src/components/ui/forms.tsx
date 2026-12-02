"use client"

import { Field, FieldDescription, FieldError, FieldLabel } from "@ui-sdk/react/field"
import { Input } from "@ui-sdk/react/input"
import {
  NumberInput,
  NumberInputControl,
  NumberInputDecrement,
  NumberInputGroup,
  NumberInputIncrement,
} from "@ui-sdk/react/number-input"
import {
  SegmentedControl,
  SegmentedControlIndicator,
  SegmentedControlItem,
} from "@ui-sdk/react/segmented-control"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectItemIndicator,
  SelectItemText,
  SelectTrigger,
  SelectValue,
} from "@ui-sdk/react/select"
import { Switch, SwitchThumb } from "@ui-sdk/react/switch"
import {
  TokenInput,
  TokenInputEditor,
  TokenInputToken,
  type TokenCodec,
  type TokenInputValue,
} from "@ui-sdk/react/token-input"
import {
  TriggerMenu,
  TriggerMenuContent,
  TriggerMenuEmpty,
  TriggerMenuItem,
  TriggerMenuList,
  type TriggerMenuDataItem,
} from "@ui-sdk/react/trigger-menu"
import { Check, ChevronsUpDown, Minus, Plus } from "lucide-react"
import type { ComponentProps, ReactNode } from "react"
import styles from "./forms.module.css"

export interface FormFieldProps {
  label: string
  description?: ReactNode
  error?: string
  name?: string
  disabled?: boolean
  children: ReactNode
}

// Label above, control, help text, then the error in the same place every time.
export function FormField({ label, description, error, name, disabled, children }: FormFieldProps) {
  return (
    <Field name={name} invalid={error ? true : undefined} disabled={disabled} className={styles.field}>
      <FieldLabel className={styles.label}>{label}</FieldLabel>
      {children}
      {description ? <FieldDescription className={styles.description}>{description}</FieldDescription> : null}
      <FieldError className={styles.error} match={error ? true : undefined}>
        {error}
      </FieldError>
    </Field>
  )
}

export function TextInput({ mono = false, className, ...props }: ComponentProps<typeof Input> & { mono?: boolean }) {
  return (
    <Input
      autoComplete="off"
      {...props}
      data-mono={mono || undefined}
      className={className ? `${styles.control} ${className}` : styles.control}
    />
  )
}

export function NumberField(props: ComponentProps<typeof NumberInput>) {
  return (
    <NumberInput {...props}>
      <NumberInputGroup className={styles.numberGroup}>
        <NumberInputDecrement className={styles.stepper} aria-label="Decrease">
          <Minus aria-hidden="true" />
        </NumberInputDecrement>
        <NumberInputControl />
        <NumberInputIncrement className={styles.stepper} aria-label="Increase">
          <Plus aria-hidden="true" />
        </NumberInputIncrement>
      </NumberInputGroup>
    </NumberInput>
  )
}

export interface Option {
  value: string
  label: string
  disabled?: boolean
}

export interface SelectInputProps {
  options: readonly Option[]
  placeholder?: string
  name?: string
  value?: string | null
  defaultValue?: string | null
  onValueChange?: (value: string | null) => void
  disabled?: boolean
  required?: boolean
}

export function SelectInput({ options, placeholder = "Choose…", onValueChange, ...props }: SelectInputProps) {
  return (
    <Select<string, false> placeholder={placeholder} {...props} onValueChange={(value) => onValueChange?.(value)}>
      <SelectTrigger className={styles.selectTrigger}>
        <SelectValue />
        <ChevronsUpDown aria-hidden="true" />
      </SelectTrigger>
      <SelectContent className={styles.popup} sideOffset={4}>
        {options.map((option) => (
          <SelectItem key={option.value} value={option.value} disabled={option.disabled} className={styles.option}>
            <SelectItemText>{option.label}</SelectItemText>
            <SelectItemIndicator>
              <Check aria-hidden="true" className={styles.optionCheck} />
            </SelectItemIndicator>
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  )
}

export interface SwitchFieldProps extends Omit<ComponentProps<typeof Switch>, "children"> {
  label: string
  description?: ReactNode
}

// A setting that takes effect on its own. The label is the whole hit target.
export function SwitchField({ label, description, disabled, ...props }: SwitchFieldProps) {
  return (
    <Field disabled={disabled} className={`${styles.field} ${styles.switchField}`}>
      <FieldLabel className={styles.label}>{label}</FieldLabel>
      <Switch {...props} className={styles.switch}>
        <SwitchThumb className={styles.thumb} />
      </Switch>
      {description ? <FieldDescription className={styles.description}>{description}</FieldDescription> : null}
    </Field>
  )
}

export function Segmented({
  options,
  ...props
}: Omit<ComponentProps<typeof SegmentedControl>, "children"> & { options: readonly Option[] }) {
  return (
    <SegmentedControl {...props} className={styles.segmented}>
      <SegmentedControlIndicator className={styles.segmentIndicator} />
      {options.map((option) => (
        <SegmentedControlItem key={option.value} value={option.value} disabled={option.disabled} className={styles.segment}>
          {option.label}
        </SegmentedControlItem>
      ))}
    </SegmentedControl>
  )
}

// Variable values can reference another resource's variable: ${{ service.NAME }}.
export const referenceCodec: TokenCodec = {
  format: (token) => `\${{ ${token.value} }}`,
  parse: (text) =>
    text.split(/(\$\{\{\s*[\w.-]+\s*\}\})/).map((part) => {
      const ref = /^\$\{\{\s*([\w.-]+)\s*\}\}$/.exec(part)?.[1]
      return ref ? { type: "ref", value: ref, label: ref } : part
    }),
}

export interface ReferenceInputProps {
  references: readonly TriggerMenuDataItem[]
  defaultValue?: TokenInputValue
  placeholder?: string
  onValueChange?: (value: TokenInputValue) => void
}

export function ReferenceInput({ references, defaultValue, placeholder, onValueChange }: ReferenceInputProps) {
  return (
    <TokenInput
      codec={referenceCodec}
      defaultValue={defaultValue}
      onValueChange={onValueChange}
      renderToken={(token) => (
        <TokenInputToken className={styles.token} translate="no">
          {token.label}
        </TokenInputToken>
      )}
    >
      <TokenInputEditor className={styles.tokenEditor} data-placeholder={placeholder} spellCheck={false} />
      <TriggerMenu triggers={[{ char: "$", type: "ref", items: [...references] }]}>
        <TriggerMenuContent className={styles.popup}>
          <TriggerMenuEmpty className={styles.option}>No matching variables</TriggerMenuEmpty>
          <TriggerMenuList>
            {(state) =>
              (state.items as TriggerMenuDataItem[]).map((item) => (
                <TriggerMenuItem key={item.value} value={item.value} label={item.label} className={styles.option}>
                  <span className="mono">{item.label}</span>
                </TriggerMenuItem>
              ))
            }
          </TriggerMenuList>
        </TriggerMenuContent>
      </TriggerMenu>
    </TokenInput>
  )
}
