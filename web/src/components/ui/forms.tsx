import { Checkbox, CheckboxIndicator } from "@ui-sdk/react/checkbox"
import { Field, FieldDescription, FieldError, FieldLabel } from "@ui-sdk/react/field"
import { Input } from "@ui-sdk/react/input"
import {
  createNumberInputController,
  NumberInput,
  NumberInputControl,
  NumberInputDecrement,
  NumberInputGroup,
  NumberInputIncrement,
} from "@ui-sdk/react/number-input"
import { OTPInput, OTPInputGroup, OTPInputSlot } from "@ui-sdk/react/otp-input"
import { Radio, RadioGroup, RadioIndicator } from "@ui-sdk/react/radio"
import { SegmentedControl, SegmentedControlItem } from "@ui-sdk/react/segmented-control"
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
import { Textarea } from "@ui-sdk/react/textarea"
import {
  TokenInput,
  TokenInputEditor,
  TokenInputToken,
  TokenInputTokenRemove,
  type Token,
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
import { Check, ChevronsUpDown, Minus, Plus, Search, X } from "lucide-react"
import { createContext, useContext, useEffect, useLayoutEffect, useRef, useState, type ComponentProps, type CSSProperties, type KeyboardEvent, type MouseEvent, type PointerEvent, type ReactNode } from "react"
import { buttonClass } from "./button-class"
import styles from "./forms.module.css"

// Inside a FieldGroup a field's hint and error sit in its cell, so the cells can share their borders.
const GroupContext = createContext(false)
// Inside a FormField a select's popup sits a 1px gap below the cell, not the control.
const CellContext = createContext(false)

// Whether the control is inside a FormField's cell (popups then clear the cell's frame).
export function useIsInCell() {
  return useContext(CellContext)
}

export interface FormFieldProps {
  label: string
  // Said by assistive technology after the label, not drawn: tells apart fields that look alike in a list
  // ("Password" for ops, "Password" for user 2).
  labelDetail?: string
  // Sits at the end of the label row, like a "Forgot password?" link.
  labelAside?: ReactNode
  // Under the cell (inside it, in a FieldGroup).
  description?: ReactNode
  error?: string
  name?: string
  disabled?: boolean
  // Takes its own width in a FieldRow or a row FieldGroup instead of sharing the row.
  fit?: boolean
  children: ReactNode
}

// One cell: the label inside the frame at the top, the control under it. The hint and the error go under the cell,
// outside the frame, so cells side by side stay the same height. The whole cell focuses the control.
export function FormField({ label, labelDetail, labelAside, description, error, name, disabled, fit, children }: FormFieldProps) {
  const grouped = useContext(GroupContext)
  const detail = labelDetail ? <span className="visually-hidden"> {labelDetail}</span> : null
  const hint = description ? <FieldDescription className={styles.description}>{description}</FieldDescription> : null
  const problem = (
    <FieldError className={styles.error} match={error ? true : undefined}>
      {error}
    </FieldError>
  )
  return (
    <Field name={name} invalid={error ? true : undefined} disabled={disabled} className={styles.field} data-fit={fit ? "" : undefined} style={{ "--label-ch": label.length } as CSSProperties}>
      <CellContext.Provider value>
        <div className={styles.cell}>
          {labelAside ? (
            <span className={styles.labelRow}>
              <FieldLabel className={styles.label}>
                {label}
                {detail}
              </FieldLabel>
              <span className={styles.labelAside}>{labelAside}</span>
            </span>
          ) : (
            <FieldLabel className={styles.label}>
              {label}
              {detail}
            </FieldLabel>
          )}
          {children}
          {grouped ? (
            <div className={styles.cellNote}>
              {hint}
              {problem}
            </div>
          ) : null}
        </div>
      </CellContext.Provider>
      {grouped ? null : hint}
      {grouped ? null : problem}
    </Field>
  )
}

// Cells that share their borders: stacked (sign-in), or side by side on desktop (a host and its port).
export function FieldGroup({ direction = "stack", className, children }: { direction?: "stack" | "row"; className?: string; children: ReactNode }) {
  return (
    <GroupContext.Provider value>
      <div className={className ? `${styles.group} ${className}` : styles.group} data-direction={direction}>
        {children}
      </div>
    </GroupContext.Provider>
  )
}

// Fields in one row with their tops and bottoms aligned. A button or other action beside them lines up with the
// bottom of the cells, not their labels. Wraps on narrow screens.
export function FieldRow({ className, children }: { className?: string; children: ReactNode }) {
  return <div className={className ? `${styles.fieldRow} ${className}` : styles.fieldRow}>{children}</div>
}

// A form's fields, 16px apart.
export function FieldStack({ className, children }: { className?: string; children: ReactNode }) {
  return <div className={className ? `${styles.stack} ${className}` : styles.stack}>{children}</div>
}

export type TextInputProps = ComponentProps<typeof Input> & { mono?: boolean; inputSize?: "md" | "lg" }

export function TextInput({ mono = false, inputSize = "md", className, ...props }: TextInputProps) {
  return (
    <Input
      autoComplete="off"
      {...props}
      data-mono={mono || undefined}
      data-size={inputSize === "lg" ? "lg" : undefined}
      className={className ? `${styles.ctl} ${styles.control} ${className}` : `${styles.ctl} ${styles.control}`}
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

export type NumberFieldProps = ComponentProps<typeof NumberInput> & {
  // A quiet unit shown after the value ("MB", "cores", "seconds"), so the label doesn't need "(MB)".
  unit?: string
  // How far the + and − buttons, ArrowUp/Down and Shift or Page Up/Down move the value. Typed values then keep the
  // fine `step` (no snapping to a coarse grid), so a limit can be typed to the unit the API takes and still be
  // nudged by a useful amount. From an empty field the first press gives the first useful value (`buttonStep`, or
  // `min` when that is higher). Without it the buttons move by `step`, as before.
  buttonStep?: number
}

const REPEAT_DELAY = 400
const REPEAT_EVERY = 60

// Holding a step button: one step now, then again every 60ms after 400ms, until released.
class HoldRepeat {
  private delay: number | undefined
  private repeat: number | undefined
  start(step: () => boolean) {
    this.stop()
    if (!step()) return
    this.delay = window.setTimeout(() => {
      this.repeat = window.setInterval(() => {
        if (!step()) this.stop()
      }, REPEAT_EVERY)
    }, REPEAT_DELAY)
  }
  stop() {
    window.clearTimeout(this.delay)
    window.clearInterval(this.repeat)
  }
}

export function NumberField({ unit, buttonStep, ...props }: NumberFieldProps) {
  const unitStyle = unit ? ({ "--unit-chars": unit.length } as CSSProperties) : undefined
  const unitMark = unit ? (
    <small className={styles.unit} data-len={unit.length <= 3 ? "s" : unit.length <= 7 ? "m" : "l"} aria-hidden="true">
      {unit}
    </small>
  ) : null
  if (buttonStep === undefined) {
    return (
      <NumberInput {...props}>
        <NumberInputGroup className={styles.numberGroup} style={unitStyle}>
          {unitMark}
          <NumberInputDecrement className={styles.stepper} aria-label="Decrease">
            <Minus aria-hidden="true" />
          </NumberInputDecrement>
          <NumberInputControl className={`${styles.ctl} ${styles.control}`} />
          <NumberInputIncrement className={styles.stepper} aria-label="Increase">
            <Plus aria-hidden="true" />
          </NumberInputIncrement>
        </NumberInputGroup>
      </NumberInput>
    )
  }
  return (
    <ButtonStepNumber buttonStep={buttonStep} unitMark={unitMark} unitStyle={unitStyle} {...props} />
  )
}

// A number field whose buttons and arrow keys move by `buttonStep`. The input still parses, clamps and formats the
// typed value; the steps go through its controller as "large" steps of `buttonStep` (clamped to min and max, rounded
// to the fine step, so 0.1 + 0.2 is 0.3), and the buttons are drawn here with the same names, bounds and targets.
function ButtonStepNumber({ buttonStep, unitMark, unitStyle, ...props }: ComponentProps<typeof NumberInput> & { buttonStep: number; unitMark: ReactNode; unitStyle?: CSSProperties }) {
  const [controller] = useState(() => createNumberInputController())
  const [tracked, setTracked] = useState<number | null>(props.value !== undefined ? props.value : (props.defaultValue ?? null))
  const current = props.value !== undefined ? props.value : tracked
  const { onValueChange, ...rest } = props
  const locked = Boolean(props.disabled || props.readOnly)
  const atMax = current !== null && props.max !== undefined && current >= props.max
  const atMin = current === null || (props.min !== undefined && current <= props.min)
  const [hold] = useState(() => new HoldRepeat())
  useEffect(() => () => hold.stop(), [hold])
  const step = (direction: 1 | -1) => (direction > 0 ? controller.increment({ large: true, reason: "increment-press" }) : controller.decrement({ large: true, reason: "decrement-press" }))
  const press = (direction: 1 | -1) => (event: PointerEvent<HTMLButtonElement>) => {
    if (locked || event.button !== 0) return
    event.preventDefault()
    controller.focus()
    hold.start(() => step(direction))
  }
  const click = (direction: 1 | -1) => (event: MouseEvent<HTMLButtonElement>) => {
    // Pointer presses already stepped; this is the keyboard or a screen reader.
    if (event.detail === 0 && !locked) step(direction)
  }
  const keys = (event: KeyboardEvent<HTMLInputElement>) => {
    if ((event.key !== "ArrowUp" && event.key !== "ArrowDown") || event.altKey || event.ctrlKey || event.metaKey || locked) return
    event.preventDefault()
    event.stopPropagation()
    step(event.key === "ArrowUp" ? 1 : -1)
  }
  return (
    <NumberInput
      {...rest}
      controller={controller}
      largeStep={buttonStep}
      onValueChange={(value, details) => {
        setTracked(value)
        onValueChange?.(value, details)
      }}
    >
      <NumberInputGroup className={styles.numberGroup} style={unitStyle}>
        {unitMark}
        <button
          type="button"
          className={styles.stepper}
          aria-label="Decrease"
          disabled={locked || atMin}
          data-disabled={locked || atMin ? "" : undefined}
          onPointerDown={press(-1)}
          onPointerUp={() => hold.stop()}
          onPointerLeave={() => hold.stop()}
          onPointerCancel={() => hold.stop()}
          onBlur={() => hold.stop()}
          onClick={click(-1)}
        >
          <Minus aria-hidden="true" />
        </button>
        <NumberInputControl className={`${styles.ctl} ${styles.control}`} onKeyDownCapture={keys} />
        <button
          type="button"
          className={styles.stepper}
          aria-label="Increase"
          disabled={locked || atMax}
          data-disabled={locked || atMax ? "" : undefined}
          onPointerDown={press(1)}
          onPointerUp={() => hold.stop()}
          onPointerLeave={() => hold.stop()}
          onPointerCancel={() => hold.stop()}
          onBlur={() => hold.stop()}
          onClick={click(1)}
        >
          <Plus aria-hidden="true" />
        </button>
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
  const inCell = useContext(CellContext)
  return (
    <Select<string, false> placeholder={placeholder} {...props} onValueChange={(value) => onValueChange?.(value)}>
      <SelectTrigger className={`${styles.ctl} ${styles.selectTrigger}`} aria-label={ariaLabel}>
        <SelectValue />
        <ChevronsUpDown aria-hidden="true" />
      </SelectTrigger>
      <SelectContent className={styles.popup} sideOffset={inCell ? 2 : 1} alignOffset={inCell ? -1 : 0}>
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
  const ref = useRef<HTMLDivElement | null>(null)
  // When the options don't fit on one line they stack as full-width rows (never a ragged wrap): measured with the
  // stacked mark off, before paint, and again whenever the space around the control changes.
  const labels = options.map((option) => option.label).join("\u0000")
  useLayoutEffect(() => {
    const el = ref.current
    if (!el) return
    const fit = () => {
      el.removeAttribute("data-stacked")
      if (el.scrollWidth > el.clientWidth + 1) el.setAttribute("data-stacked", "")
    }
    fit()
    const parent = el.parentElement
    if (!parent) return
    const observer = new ResizeObserver(fit)
    observer.observe(parent)
    return () => observer.disconnect()
  }, [labels])
  return (
    <SegmentedControl {...props} ref={ref} className={styles.segmented}>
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
      <TokenInputEditor className={`${styles.ctl} ${styles.tokenEditor}`} data-placeholder={placeholder} spellCheck={false} />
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

const labelSeparator = /[\s,]+/

function labelToken(text: string): Token {
  return { id: `label:${text}`, type: "label", value: text, label: text }
}

// Labels as text: "zone=ams tier=edge". Pasting that text makes one token per label.
export const labelsCodec: TokenCodec = {
  format: (token) => `${token.value} `,
  parse: (text) =>
    text
      .split(labelSeparator)
      .filter(Boolean)
      .map((part) => labelToken(part)),
}

function splitLabels(value: TokenInputValue): { labels: string[]; pending: string } {
  const labels: string[] = []
  let text = ""
  for (const segment of value) {
    if (typeof segment === "string") text += segment
    else labels.push(segment.value)
  }
  const parts = text.split(labelSeparator)
  const pending = parts.pop() ?? ""
  labels.push(...parts.filter(Boolean))
  return { labels, pending }
}

// Later entries win, so typing zone=fra after zone=ams replaces it.
function dedupeByKey(labels: readonly string[]): string[] {
  const byKey = new Map<string, string>()
  for (const label of labels) {
    const key = label.split("=")[0] ?? label
    byKey.delete(key)
    byKey.set(key, label)
  }
  return [...byKey.values()]
}

export interface LabelsInputProps {
  // Labels as "key=value" text. Remount (change `key`) to load other labels.
  defaultValue?: readonly string[]
  // Every label, including one still being typed.
  onValueChange: (labels: string[]) => void
  placeholder?: string
  disabled?: boolean
}

// Key=value labels as tokens: a space, comma or Enter finishes one; Backspace removes the last.
export function LabelsInput({ defaultValue = [], onValueChange, placeholder, disabled }: LabelsInputProps) {
  const [state, setState] = useState(() => ({ labels: dedupeByKey(defaultValue), pending: "" }))
  const tokens: TokenInputValue = [...state.labels.map((label) => labelToken(label)), ...(state.pending ? [state.pending] : [])]
  const update = (labels: string[], pending: string) => {
    setState({ labels, pending })
    onValueChange(pending ? dedupeByKey([...labels, pending]) : labels)
  }
  return (
    <TokenInput
      value={tokens}
      codec={labelsCodec}
      copy="codec"
      disabled={disabled}
      tokenDeletion="whole"
      getTokenDescription={() => "label"}
      onValueChange={(next) => {
        const split = splitLabels(next)
        update(dedupeByKey(split.labels), split.pending)
      }}
      onSubmit={() => {
        if (state.pending) {
          update(dedupeByKey([...state.labels, state.pending]), "")
          return
        }
        const active = document.activeElement
        if (active instanceof HTMLElement) active.closest("form")?.requestSubmit()
      }}
      renderToken={(token) => (
        <TokenInputToken className={styles.token} translate="no">
          {token.label}
          <TokenInputTokenRemove className={styles.tokenRemove}>
            <X aria-hidden="true" />
          </TokenInputTokenRemove>
        </TokenInputToken>
      )}
    >
      <TokenInputEditor className={`${styles.ctl} ${styles.tokenEditor}`} placeholder={placeholder} data-placeholder={placeholder} spellCheck={false} autoCapitalize="off" />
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
      <div className={styles.cell}>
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
          data-size="lg"
        >
          <OTPInputGroup className={styles.codeGroup}>
            {Array.from({ length }, (_, index) => (
              <OTPInputSlot key={`slot-${index}`} index={index} className={styles.codeSlot} />
            ))}
          </OTPInputGroup>
        </OTPInput>
      </div>
      {description ? <FieldDescription className={styles.description}>{description}</FieldDescription> : null}
      <FieldError className={styles.error} match={error ? true : undefined}>
        {error}
      </FieldError>
    </Field>
  )
}

export type CodeEditorProps = ComponentProps<typeof Textarea> & { mono?: boolean }

// A multi-line field for code, configuration and pasted text (variables, certificates, headers): the same cell as
// every field, with the label row on top and a hairline between it and the text. Put it in a FormField, or give it
// `aria-label`. `rows` sets its starting height; it can be dragged taller.
export function CodeEditor({ mono = true, className, rows = 4, ...props }: CodeEditorProps) {
  return (
    <Textarea
      autoComplete="off"
      spellCheck={false}
      rows={rows}
      {...props}
      data-mono={mono || undefined}
      className={className ? `${styles.ctl} ${styles.codeEditor} ${className}` : `${styles.ctl} ${styles.codeEditor}`}
    />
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
  error?: string
}

// A few options, all visible, each with a line of explanation.
export function RadioField({ label, options, value, onValueChange, disabled, name, error }: RadioFieldProps) {
  return (
    <Field disabled={disabled} invalid={error ? true : undefined} className={styles.field}>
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
      <FieldError className={styles.error} match={error ? true : undefined}>
        {error}
      </FieldError>
    </Field>
  )
}

// Reads a file from the person's computer into text (a certificate, a key). Looks and behaves like a button.
export function FilePicker({ label = "Choose a file", accept, onText, disabled }: { label?: string; accept?: string; onText: (text: string) => void; disabled?: boolean }) {
  return (
    <label className={`${buttonClass({ variant: "secondary", size: "sm" })} ${styles.filePicker}`} aria-disabled={disabled || undefined}>
      <span>{label}</span>
      <input
        type="file"
        className="visually-hidden"
        accept={accept}
        disabled={disabled}
        onChange={async (event) => {
          const file = event.target.files?.[0]
          event.target.value = ""
          if (file) onText(await file.text())
        }}
      />
    </label>
  )
}
