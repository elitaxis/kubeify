import { ChangeList, DiffView, type VariableChange } from "@/components/ui/diff-view"
import styles from "./resources.module.css"

type Pair = { before?: unknown; after?: unknown }
type VariableDiff = { name: string; change: "added" | "removed" | "changed"; secret?: boolean; before?: unknown; after?: unknown }

function asObject(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {}
}

function isPair(value: unknown): value is Pair {
  const record = asObject(value)
  return "before" in record || "after" in record
}

// Flattens the server's diff into "field: before → after" pairs (spec fields, image, commit, ports, …).
function fieldPairs(diff: unknown): [string, Pair][] {
  const out: [string, Pair][] = []
  for (const [key, value] of Object.entries(asObject(diff))) {
    if (key === "variables") continue
    if (key === "spec" && !isPair(value)) {
      for (const [field, pair] of Object.entries(asObject(value))) out.push([`spec.${field}`, isPair(pair) ? pair : { after: pair }])
    } else if (isPair(value)) {
      out.push([key, value])
    }
  }
  return out
}

function variables(diff: unknown): VariableDiff[] {
  const list = asObject(diff).variables
  return Array.isArray(list) ? (list as VariableDiff[]) : []
}

export function countChanges(diff: unknown): number {
  return fieldPairs(diff).length + variables(diff).length
}

const scalar = (value: unknown) => value === null || value === undefined || ["string", "number", "boolean"].includes(typeof value)

function show(value: unknown): string {
  if (value === null || value === undefined) return "none"
  return typeof value === "string" ? value : JSON.stringify(value)
}

function pretty(value: unknown): string {
  return value === undefined ? "" : `${JSON.stringify(value, null, 2)}\n`
}

// A deployment's config diff: simple fields and variables as "old → new", structured fields as a line diff.
export function ConfigDiff({ diff, label }: { diff: unknown; label: string }) {
  const pairs = fieldPairs(diff)
  const vars = variables(diff)
  if (pairs.length === 0 && vars.length === 0) return <p className={styles.muted}>No configuration changes.</p>
  const simple: VariableChange[] = pairs
    .filter(([, pair]) => scalar(pair.before) && scalar(pair.after))
    .map(([key, pair]) => ({ key, from: show(pair.before), to: show(pair.after) }))
  const structured = pairs.filter(([, pair]) => !(scalar(pair.before) && scalar(pair.after)))
  const varChanges: VariableChange[] = vars.map((change) => ({
    key: change.name,
    from: change.change === "added" ? undefined : change.secret ? "secret" : show(change.before),
    to: change.change === "removed" ? undefined : change.secret ? "secret (new value)" : show(change.after),
  }))
  return (
    <div className={styles.usage}>
      {simple.length > 0 ? <ChangeList label={label} changes={simple} /> : null}
      {varChanges.length > 0 ? <ChangeList label={`${label}: variables`} changes={varChanges} /> : null}
      {structured.map(([key, pair]) => (
        <DiffView key={key} label={key} before={pretty(pair.before)} after={pretty(pair.after)} />
      ))}
    </div>
  )
}
