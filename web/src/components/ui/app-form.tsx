import { createFormHook, createFormHookContexts, useSelector, type AnyFormApi } from "@tanstack/react-form"
import type { ComponentProps, FormEvent, ReactNode } from "react"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { SubmitResult } from "./dialog"
import {
  CheckboxField,
  CodeEditor,
  FormField,
  NumberField,
  RadioField,
  Segmented,
  SelectInput,
  SwitchField,
  TextInput,
  type CheckboxFieldProps,
  type CodeEditorProps,
  type FormFieldProps,
  type NumberFieldProps,
  type RadioFieldProps,
  type SelectInputProps,
  type SwitchFieldProps,
  type TextInputProps,
} from "./forms"
import { startSave } from "./save-result"
import { selectValue } from "./select-value"

// The kit's fields, bound to TanStack Form. A form names its fields like the API does, so what the API says about a
// field shows at it:
//
//   const form = useAppForm({ defaultValues: { name: "" }, onSubmit: async ({ value }) => { await api.post(…) } })
//   <form.AppField name="name">{(field) => <field.Text label="Name" required />}</form.AppField>
//
// Submit it with `submitDialog(form)` from a TaskDialog, or `saveForm(form)` on a <form> with a SaveBar.

const { fieldContext, formContext, useFieldContext } = createFormHookContexts()

// Not bound: leaving a field. TanStack Form validates then, and finding nothing wrong itself it would drop what the
// server said.
function useBound<Value>() {
  const field = useFieldContext<Value>()
  const value = useSelector(field.store, (state) => state.value)
  const error = useSelector(field.store, (state) => state.meta.errors.find((item): item is string => typeof item === "string"))
  return { value, error, change: (next: Value) => field.handleChange(() => next) }
}

// What a FormField takes besides its control. `error` stands in for the field's own (a check made while typing).
type Cell = Pick<FormFieldProps, "label" | "labelDetail" | "labelAside" | "description" | "fit" | "disabled"> & { error?: string }

function Text({ label, labelDetail, labelAside, description, fit, disabled, error: own, ...props }: Cell & Omit<TextInputProps, "value" | "defaultValue">) {
  const { value, error, change } = useBound<string>()
  return (
    <FormField {...{ label, labelDetail, labelAside, description, fit, disabled }} error={error ?? own}>
      <TextInput {...props} disabled={disabled} value={value} onValueChange={(next: string) => change(next)} />
    </FormField>
  )
}

function Num({ label, labelDetail, labelAside, description, fit, disabled, error: own, ...props }: Cell & Omit<NumberFieldProps, "value" | "defaultValue">) {
  const { value, error, change } = useBound<number | null>()
  return (
    <FormField {...{ label, labelDetail, labelAside, description, fit, disabled }} error={error ?? own}>
      <NumberField {...props} disabled={disabled} value={value} onValueChange={(next: number | null) => change(next)} />
    </FormField>
  )
}

// `fallback` is what clearing the choice means.
function Select({ label, labelDetail, labelAside, description, fit, disabled, error: own, fallback = "", ...props }: Cell & Omit<SelectInputProps, "value" | "defaultValue"> & { fallback?: string }) {
  const { value, error, change } = useBound<string>()
  return (
    <FormField {...{ label, labelDetail, labelAside, description, fit, disabled }} error={error ?? own}>
      <SelectInput {...props} disabled={disabled} value={selectValue(value, props.options)} onValueChange={(next) => change(next ?? fallback)} />
    </FormField>
  )
}

function Code({ label, labelDetail, labelAside, description, fit, disabled, error: own, ...props }: Cell & Omit<CodeEditorProps, "value" | "defaultValue">) {
  const { value, error, change } = useBound<string>()
  return (
    <FormField {...{ label, labelDetail, labelAside, description, fit, disabled }} error={error ?? own}>
      <CodeEditor {...props} disabled={disabled} value={value} onValueChange={(next: string) => change(next)} />
    </FormField>
  )
}

function Segments({ label, labelDetail, labelAside, description, fit, disabled, error: own, ...props }: Cell & Omit<ComponentProps<typeof Segmented>, "value" | "defaultValue" | "onValueChange">) {
  const { value, error, change } = useBound<string>()
  return (
    <FormField {...{ label, labelDetail, labelAside, description, fit, disabled }} error={error ?? own}>
      <Segmented aria-label={label} {...props} disabled={disabled} value={value} onValueChange={(next) => (typeof next === "string" ? change(next) : undefined)} />
    </FormField>
  )
}

function Switch(props: Omit<SwitchFieldProps, "checked" | "defaultChecked">) {
  const { value, change } = useBound<boolean>()
  return <SwitchField {...props} checked={value} onCheckedChange={(next: boolean) => change(next)} />
}

function Checkbox(props: Omit<CheckboxFieldProps, "checked" | "onCheckedChange">) {
  const { value, change } = useBound<boolean>()
  return <CheckboxField {...props} checked={value} onCheckedChange={change} />
}

function Radio(props: Omit<RadioFieldProps, "value" | "onValueChange">) {
  const { value, error, change } = useBound<string>()
  return <RadioField {...props} error={error ?? props.error} value={value} onValueChange={change} />
}

// The cell and its error around a control of the form's own (a label list, a picker).
function Box({ error: own, ...props }: Cell & { children: ReactNode }) {
  const { error } = useBound<unknown>()
  return <FormField {...props} error={error ?? own} />
}

export const { useAppForm, withForm } = createFormHook({
  fieldContext,
  formContext,
  fieldComponents: { Text, Number: Num, Select, Code, Segments, Switch, Checkbox, Radio, Box },
  formComponents: {},
})

// Toolbar values apply immediately. Keep them separate from any editable form on the same screen.
export function useFilters<T extends object>(defaultValues: T) {
  const form = useAppForm({ defaultValues })
  const values = useSelector(form.store, (state) => state.values)
  return [values, form.setFieldValue] as const
}

type FieldMessages = Readonly<Record<string, string | undefined>>

// Shows what the server said at the form's fields. Names the form doesn't have are left to the caller to say.
export function showFieldErrors(form: AnyFormApi, errors: FieldMessages): void {
  const known = Object.keys(form.state.values as object).filter((name) => errors[name])
  if (known.length > 0) form.setErrorMap({ onSubmit: { fields: Object.fromEntries(known.map((name) => [name, errors[name]])) } } as never)
}

// Server errors go before every try: TanStack Form would otherwise refuse to submit unchanged values again, and
// trying again is often all it takes.
export function clearFieldErrors(form: AnyFormApi): void {
  const stale = Object.entries(form.state.fieldMeta as Record<string, { errorMap?: { onSubmit?: unknown } } | undefined>).filter(([, meta]) => meta?.errorMap?.onSubmit)
  if (stale.length > 0) form.setErrorMap({ onSubmit: { fields: Object.fromEntries(stale.map(([name]) => [name, undefined])) } } as never)
}

// Submits: rejects with what the form's onSubmit threw, and when nothing was sent at all, which TanStack Form keeps to
// itself (a validator refused; there are none so far). For forms that show failures their own way; the rest go through
// `submitDialog` and `saveForm`.
export async function sendForm<Meta>(form: Pick<AnyFormApi, "state" | "setErrorMap"> & { handleSubmit: (meta: Meta) => Promise<void> }, meta?: Meta): Promise<void> {
  clearFieldErrors(form as unknown as AnyFormApi)
  await form.handleSubmit(meta as Meta)
  if (!form.state.isSubmitSuccessful) throw new Error("Nothing was sent.")
}

export interface SubmitOptions {
  // What to say at which field, when the API's own field names aren't it (a taken name, say).
  errorsFor?: (error: unknown) => FieldMessages
}

async function submit(form: AnyFormApi, errorsFor: (error: unknown) => FieldMessages): Promise<{ error: unknown; fields: Record<string, string> } | null> {
  try {
    await sendForm(form)
    return null
  } catch (error) {
    const fields = Object.fromEntries(Object.entries(errorsFor(error)).filter((entry): entry is [string, string] => Boolean(entry[1])))
    showFieldErrors(form, fields)
    return { error, fields }
  }
}

// `onSubmit` of a TaskDialog. The form's own onSubmit throws when it fails: errors with a field show there, any other
// above the buttons. It closes the dialog when it succeeds, unless `keepOpen` (a result step follows).
export async function submitDialog(form: AnyFormApi, { errorsFor = fieldErrors, keepOpen = false }: SubmitOptions & { keepOpen?: boolean } = {}): Promise<SubmitResult> {
  const failed = await submit(form, errorsFor)
  if (!failed) return keepOpen ? false : undefined
  if (Object.keys(failed.fields).length > 0) return { refused: failed.error }
  throw failed.error
}

// `onSubmit` of a <form> with a SaveBar: how it went is said on the row. `note` is what the page can't show, like when
// it takes effect.
export function saveForm(form: AnyFormApi, options: SaveOptions = {}): (event: FormEvent<HTMLFormElement>) => Promise<void> {
  return async (event) => {
    event.preventDefault()
    if (!form.state.isSubmitting) await saveNow(form, event, options)
  }
}

interface SaveOptions extends SubmitOptions {
  note?: string
}

// The save itself, for a form that asks something first: `source` is its element, whose row says how it went.
export async function saveNow(form: AnyFormApi, source: Parameters<typeof startSave>[0], { errorsFor = fieldErrors, note }: SaveOptions = {}): Promise<void> {
  const attempt = startSave(source)
  const failed = await submit(form, errorsFor)
  if (failed) attempt.failed(errorMessage(failed.error), failed.fields)
  else attempt.saved(note)
}
