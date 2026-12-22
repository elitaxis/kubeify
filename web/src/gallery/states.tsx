"use client"

import { Plus } from "lucide-react"
import type { CSSProperties, ReactNode } from "react"
import { Button, type ButtonVariant } from "@/components/ui/button"
import { ComboInput } from "@/components/ui/combobox"
import { CheckboxField, CodeEditor, CodeField, FormField, LabelsInput, NumberField, RadioField, SearchInput, Segmented, SelectInput, SwitchField, TextInput } from "@/components/ui/forms"
import styles from "./gallery.module.css"

// One row of states per control, so every control can be reviewed in every state on one page. Hover and focus are
// forced with data attributes that exist only for this page (data-force on a wrapper, data-force-* on a button).
function Matrix({ columns, rows, label }: { columns: readonly string[]; rows: readonly { name: string; cells: readonly ReactNode[] }[]; label: string }) {
  return (
    <div className={styles.matrixScroll} role="region" aria-label={label} tabIndex={0}>
      <div className={styles.matrix} style={{ "--cols": columns.length } as CSSProperties}>
        <span />
        {columns.map((column) => (
          <span key={column} className={styles.matrixHead}>
            {column}
          </span>
        ))}
        {rows.map((row) => (
          <div key={row.name} className={styles.matrixRow}>
            <span className={styles.matrixName}>{row.name}</span>
            {row.cells.map((cell, index) => (
              <div key={`${row.name}-${columns[index]}`} className={styles.matrixCell}>
                {cell}
              </div>
            ))}
          </div>
        ))}
      </div>
    </div>
  )
}

const BUTTON_STATES = ["Rest", "Hover", "Pressed", "Focus", "Disabled", "Pending"] as const
const buttonVariants: { variant: ButtonVariant; label: string }[] = [
  { variant: "primary", label: "Redeploy" },
  { variant: "secondary", label: "Add domain" },
  { variant: "ghost", label: "View logs" },
  { variant: "danger-secondary", label: "Delete app" },
  { variant: "danger", label: "Delete app" },
]

export function ButtonStates() {
  const rows: { name: string; cells: ReactNode[] }[] = buttonVariants.map(({ variant, label }) => ({
    name: variant,
    cells: [
      <Button key="rest" variant={variant}>{label}</Button>,
      <Button key="hover" variant={variant} data-force-hover="">{label}</Button>,
      <Button key="pressed" variant={variant} data-force-pressed="">{label}</Button>,
      <Button key="focus" variant={variant} data-force-focus="">{label}</Button>,
      <Button key="disabled" variant={variant} disabled>{label}</Button>,
      <Button key="pending" variant={variant} pending>{label}</Button>,
    ],
  }))
  rows.push({
    name: "sizes",
    cells: [
      <Button key="sm" size="sm">Small, 28</Button>,
      <Button key="md">Medium, 32</Button>,
      <Button key="lg" size="lg">Large, 40</Button>,
      <Button key="icon" iconOnly aria-label="Add">
        <Plus aria-hidden="true" />
      </Button>,
      <Button key="kbd">
        New resource <kbd>N</kbd>
      </Button>,
      <Button key="block" block variant="primary" size="lg">
        Sign in
      </Button>,
    ],
  })
  return <Matrix label="Button states" columns={BUTTON_STATES} rows={rows} />
}

const FIELD_STATES = ["Rest", "Hover", "Focus", "Filled", "Disabled", "Read-only", "Invalid", "Invalid, focus"] as const
const force = (state: (typeof FIELD_STATES)[number]) => (state === "Hover" ? "hover" : state === "Focus" ? "focus" : state === "Invalid, focus" ? "invalid-focus" : undefined)

function across(render: (state: (typeof FIELD_STATES)[number]) => ReactNode | null): ReactNode[] {
  return FIELD_STATES.map((state) => (
    <div key={state} data-force={force(state)} className={styles.matrixField}>
      {render(state) ?? <span className={styles.matrixNone}>Not applicable</span>}
    </div>
  ))
}

const regions = [
  { value: "ams", label: "Amsterdam" },
  { value: "fra", label: "Frankfurt" },
  { value: "any", label: "Any server with room" },
]

export function FieldStates() {
  const error = "Use letters and dashes only."
  const rows = [
    {
      name: "Text",
      cells: across((state) => (
        <FormField label="App name" error={state.startsWith("Invalid") ? error : undefined} disabled={state === "Disabled"}>
          <TextInput name={`t-${state}`} placeholder="my-app" defaultValue={state === "Filled" || state === "Read-only" || state === "Disabled" ? "api" : undefined} readOnly={state === "Read-only"} />
        </FormField>
      )),
    },
    {
      name: "Text, monospace",
      cells: across((state) => (
        <FormField label="Image" error={state.startsWith("Invalid") ? error : undefined} disabled={state === "Disabled"}>
          <TextInput mono name={`m-${state}`} placeholder="ghcr.io/org/app:1.0" defaultValue={state === "Filled" || state === "Read-only" || state === "Disabled" ? "ghcr.io/larchwood/api:4.12.1" : undefined} readOnly={state === "Read-only"} />
        </FormField>
      )),
    },
    {
      name: "Select",
      cells: across((state) =>
        state === "Read-only" ? null : (
          <FormField label="Region" error={state.startsWith("Invalid") ? error : undefined} disabled={state === "Disabled"}>
            <SelectInput name={`s-${state}`} options={regions} defaultValue={state === "Filled" || state === "Disabled" ? "ams" : null} />
          </FormField>
        ),
      ),
    },
    {
      name: "Combobox",
      cells: across((state) =>
        state === "Read-only" ? null : (
          <FormField label="Repository" error={state.startsWith("Invalid") ? error : undefined} disabled={state === "Disabled"}>
            <ComboInput options={regions} value={state === "Filled" || state === "Disabled" ? "fra" : null} onValueChange={() => {}} placeholder="Search…" />
          </FormField>
        ),
      ),
    },
    {
      name: "Number",
      cells: across((state) => (
        <FormField label="Copies" error={state.startsWith("Invalid") ? error : undefined} disabled={state === "Disabled"}>
          <NumberField stepper name={`n-${state}`} defaultValue={state === "Filled" || state === "Read-only" || state === "Disabled" ? 3 : undefined} readOnly={state === "Read-only"} min={0} />
        </FormField>
      )),
    },
    {
      name: "Number, with a unit",
      cells: across((state) => (
        <FormField label="Memory" error={state.startsWith("Invalid") ? error : undefined} disabled={state === "Disabled"}>
          <NumberField unit="MB" placeholder="No limit" name={`u-${state}`} defaultValue={state === "Filled" || state === "Read-only" || state === "Disabled" ? 512 : undefined} readOnly={state === "Read-only"} min={16} format={{ useGrouping: false }} />
        </FormField>
      )),
    },
    {
      name: "Labels",
      cells: across((state) =>
        state === "Read-only" ? null : (
          <FormField label="Labels" error={state.startsWith("Invalid") ? error : undefined} disabled={state === "Disabled"}>
            <LabelsInput defaultValue={state === "Filled" || state === "Disabled" ? ["zone=ams", "tier=edge"] : []} onValueChange={() => {}} placeholder="zone=ams" disabled={state === "Disabled"} />
          </FormField>
        ),
      ),
    },
    {
      name: "Code editor",
      cells: across((state) => (
        <FormField label="Variables" error={state.startsWith("Invalid") ? error : undefined} disabled={state === "Disabled"}>
          <CodeEditor rows={3} name={`c-${state}`} placeholder={"KEY=value"} defaultValue={state === "Filled" || state === "Read-only" || state === "Disabled" ? "LOG_LEVEL=info\nPORT=8080" : undefined} readOnly={state === "Read-only"} />
        </FormField>
      )),
    },
    {
      name: "One-time code",
      cells: across((state) =>
        state === "Read-only" ? null : <CodeField label="Code" value={state === "Filled" ? "123456" : ""} onValueChange={() => {}} error={state.startsWith("Invalid") ? error : undefined} disabled={state === "Disabled"} />,
      ),
    },
    {
      name: "No label (filters)",
      cells: across((state) =>
        state.startsWith("Invalid") ? (
          <TextInput aria-label="Filter" aria-invalid name={`f-${state}`} placeholder="Filter" />
        ) : state === "Read-only" ? (
          <TextInput aria-label="Filter" readOnly defaultValue="api" name="f-ro" />
        ) : (
          <SearchInput aria-label="Filter" name={`f-${state}`} placeholder="Filter" defaultValue={state === "Filled" || state === "Disabled" ? "api" : undefined} disabled={state === "Disabled"} />
        ),
      ),
    },
  ]
  return <Matrix label="Field states" columns={FIELD_STATES} rows={rows} />
}

const CHOICE_STATES = ["Rest", "Hover", "Focus", "On", "Disabled", "Disabled, on"] as const

export function ChoiceStates() {
  const cells = (render: (state: (typeof CHOICE_STATES)[number]) => ReactNode) =>
    CHOICE_STATES.map((state) => (
      <div key={state} data-force={state === "Hover" ? "hover" : state === "Focus" ? "focus" : undefined} className={styles.matrixField}>
        {render(state)}
      </div>
    ))
  const rows = [
    {
      name: "Switch",
      cells: cells((state) => <SwitchField label="Zero downtime" checked={state === "On" || state === "Disabled, on"} onCheckedChange={() => {}} disabled={state.startsWith("Disabled")} />),
    },
    {
      name: "Checkbox",
      cells: cells((state) => <CheckboxField label="Publish on the server" checked={state === "On" || state === "Disabled, on"} onCheckedChange={() => {}} disabled={state.startsWith("Disabled")} />),
    },
    {
      name: "Radio",
      cells: cells((state) => (
        <RadioField
          label="Sign-up"
          name={`radio-${state}`}
          value={state === "On" || state === "Disabled, on" ? "open" : "closed"}
          onValueChange={() => {}}
          disabled={state.startsWith("Disabled")}
          options={[
            { value: "closed", label: "Closed" },
            { value: "open", label: "Open" },
          ]}
        />
      )),
    },
    {
      name: "Segmented",
      cells: cells((state) => (
        <FormField label="Build source">
          <Segmented
            aria-label={`Build source ${state}`}
            defaultValue={state === "On" || state === "Disabled, on" ? "image" : "dockerfile"}
            disabled={state.startsWith("Disabled")}
            options={[
              { value: "dockerfile", label: "Dockerfile" },
              { value: "image", label: "Image" },
            ]}
          />
        </FormField>
      )),
    },
  ]
  return <Matrix label="Choice control states" columns={CHOICE_STATES} rows={rows} />
}
