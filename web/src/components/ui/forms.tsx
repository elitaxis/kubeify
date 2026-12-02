"use client"

import { Checkbox, CheckboxIndicator } from "@ui-sdk/react/checkbox"
import { Field, FieldDescription, FieldError, FieldLabel } from "@ui-sdk/react/field"
import { Input } from "@ui-sdk/react/input"
import {
  NumberInput,
  NumberInputControl,
  NumberInputDecrement,
  NumberInputGroup,
  NumberInputIncrement,
} from "@ui-sdk/react/number-input"
import { OTPInput, OTPInputGroup, OTPInputSlot } from "@ui-sdk/react/otp-input"
import { Radio, RadioGroup, RadioIndicator } from "@ui-sdk/react/radio"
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
import { Check, ChevronsUpDown, Minus, Plus, Search } from "lucide-react"
import type { ComponentProps, ReactNode } from "react"
import styles from "./forms.module.css"

export interface FormFieldProps {
  label: string
  // Sits at the end of the label row, like a "Forgot password?" link.
  labelAside?: ReactNode
  description?: ReactNode
  error?: string
  name?: string
  disabled?: boolean
  children: ReactNode
}

// Label above, control, help text, then the error in the same place every time.
export function FormField({ label, labelAside, description, error, name, disabled, children }: FormFieldProps) {
  return (
    <Field name={name} invalid={error ? true : undefined} disabled={disabled} className={styles.field}>
      {labelAside ? (
        <span className={styles.labelRow}>
          <FieldLabel className={styles.label}>{label}</FieldLabel>
          <span className={styles.labelAside}>{labelAside}</span>
        </span>
      ) : (
        <FieldLabel className={styles.label}>{label}</FieldLabel>
      )}
      {children}
      {description ? <FieldDescription className={styles.description}>{description}</FieldDescription> : null}
      <FieldError className={styles.error} match={error ? true : undefined}>
        {error}
      </FieldError>
    </Field>
  )
}

export type TextInputProps = ComponentProps<typeof Input> & { mono?: boolean; inputSize?: "md" | "lg" }

export function TextInput({ mono = false, inputSize = "md", className, ...props }: TextInputProps) {
  return (
    <Input
      autoComplete="off"
      {...props}
      data-mono={mono || undefined}
      data-size={inputSize === "lg" ? "lg" : undefined}
      className={className ? `${styles.control} ${className}` : styles.control}
    />
  )
}

// A filter or search box with a leading search icon; name it with aria-label.
export function SearchInput({ className, ...props }: TextInputProps) {
  return (
    <span className={className ? `${styles.iconInput} ${className}` : styles.iconInput}>
      <Search aria-hidden="true" />
      <TextInput type="search" {...props} />
    </span>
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
  // Names the trigger when the select stands alone, outside a FormField.
  "aria-label"?: string
}

export function SelectInput({ options, placeholder = "Choose…", onValueChange, "aria-label": ariaLabel, ...props }: SelectInputProps) {
  return (
    <Select<string, false> placeholder={placeholder} {...props} onValueChange={(value) => onValueChange?.(value)}>
      <SelectTrigger className={styles.selectTrigger} aria-label={ariaLabel}>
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

export interface CodeFieldProps {
  label: string
  value: string
  onValueChange: (value: string) => void
  // Runs once every digit is in, like to verify the code right away.
  onComplete?: (value: string) => void
  description?: ReactNode
  error?: string
  length?: number
  autoFocus?: boolean
  disabled?: boolean
}

// A one-time code (TOTP): one native input drawn as separate slots, so paste and autofill work.
export function CodeField({ label, value, onValueChange, onComplete, description, error, length = 6, autoFocus, disabled }: CodeFieldProps) {
  return (
    <Field invalid={error ? true : undefined} disabled={disabled} className={styles.field}>
      <FieldLabel className={styles.label}>{label}</FieldLabel>
      <OTPInput
        value={value}
        onValueChange={(next) => onValueChange(next)}
        onValueCommit={(next) => onComplete?.(next)}
        maxLength={length}
        pattern="digits"
        inputMode="numeric"
        autoComplete="one-time-code"
        autoFocus={autoFocus}
        disabled={disabled}
        textAlign="start"
        className={styles.code}
      >
        <OTPInputGroup className={styles.codeGroup}>
          {Array.from({ length }, (_, index) => (
            <OTPInputSlot key={`slot-${index}`} index={index} className={styles.codeSlot} />
          ))}
        </OTPInputGroup>
      </OTPInput>
      {description ? <FieldDescription className={styles.description}>{description}</FieldDescription> : null}
      <FieldError className={styles.error} match={error ? true : undefined}>
        {error}
      </FieldError>
    </Field>
  )
}

export interface CheckboxFieldProps {
  label: ReactNode
  description?: ReactNode
  checked: boolean | "indeterminate"
  onCheckedChange: (checked: boolean) => void
  disabled?: boolean
  mono?: boolean
}

export function CheckboxField({ label, description, checked, onCheckedChange, disabled, mono = false }: CheckboxFieldProps) {
  return (
    <Field disabled={disabled} className={styles.checkField}>
      <Checkbox checked={checked} onCheckedChange={(next) => onCheckedChange(next === true)} disabled={disabled} className={styles.checkbox}>
        <CheckboxIndicator className={styles.checkIndicator}>
          {checked === "indeterminate" ? <Minus aria-hidden="true" /> : <Check aria-hidden="true" />}
        </CheckboxIndicator>
      </Checkbox>
      <span className={styles.checkText}>
        <FieldLabel className={mono ? `${styles.checkLabel} mono` : styles.checkLabel}>{label}</FieldLabel>
        {description ? <FieldDescription className={styles.description}>{description}</FieldDescription> : null}
      </span>
    </Field>
  )
}

export interface RadioOption extends Option {
  description?: ReactNode
}

export interface RadioFieldProps {
  label: string
  options: readonly RadioOption[]
  value: string | null
  onValueChange: (value: string) => void
  disabled?: boolean
  name?: string
}

// A few options, all visible, each with a line of explanation.
export function RadioField({ label, options, value, onValueChange, disabled, name }: RadioFieldProps) {
  return (
    <Field disabled={disabled} className={styles.field}>
      <FieldLabel className={styles.label}>{label}</FieldLabel>
      <RadioGroup<string> value={value} onValueChange={(next) => (next ? onValueChange(next) : undefined)} disabled={disabled} name={name} className={styles.radioGroup}>
        {options.map((option) => (
          <Field key={option.value} className={styles.checkField} disabled={option.disabled}>
            <Radio value={option.value} disabled={option.disabled} className={styles.radio}>
              <RadioIndicator className={styles.radioIndicator} />
            </Radio>
            <span className={styles.checkText}>
              <FieldLabel className={styles.checkLabel}>{option.label}</FieldLabel>
              {option.description ? <FieldDescription className={styles.description}>{option.description}</FieldDescription> : null}
            </span>
          </Field>
        ))}
      </RadioGroup>
    </Field>
  )
}
