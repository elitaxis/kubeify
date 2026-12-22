"use client"

import { Menu, MenuContent, MenuItem, MenuTrigger } from "@ui-sdk/react/menu"
import { useEffect, useMemo, useState } from "react"
import { Button, buttonClass } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { DataTable, type Column } from "@/components/ui/data-table"
import { DetailList } from "@/components/ui/detail-list"
import { ComboInput } from "@/components/ui/combobox"
import { ChangeList, type VariableChange } from "@/components/ui/diff-view"
import { Segmented, SelectInput } from "@/components/ui/forms"
import { SidePanel } from "@/components/ui/side-panel"
import { actionPhrase, auditActionChoices, auditSentence, targetName, targetNames, wordsFrom } from "@/features/activity/actions"
import { LoadError } from "@/features/shared/load-error"
import { apiFetch, apiUrl } from "@/lib/api"
import type { AuditEvent, AuditPage } from "@/lib/api/types"
import { describeUserAgent, formatDateTime, formatTimestamp } from "@/lib/format"
import styles from "./audit.module.css"
import menuStyles from "@/components/ui/action-menu.module.css"

// Events nobody signed in for (a failed sign-in, say) carry the label "anonymous".
const actorName = (label: string) => (label === "anonymous" ? "Not signed in" : label)

export interface AuditActor {
  id: string
  label: string
}

const ranges = [
  { value: "24h", label: "24 hours", hours: 24 },
  { value: "7d", label: "7 days", hours: 24 * 7 },
  { value: "30d", label: "30 days", hours: 24 * 30 },
  { value: "all", label: "All time", hours: 0 },
] as const

type Range = (typeof ranges)[number]["value"]

interface Filters {
  actor: string | null
  action: string
  targetType: string
  range: Range
}

function query(filters: Filters, now: number): Record<string, string | undefined> {
  const hours = ranges.find((item) => item.value === filters.range)?.hours ?? 0
  return {
    actor_id: filters.actor ?? undefined,
    action: filters.action.trim() || undefined,
    target_type: filters.targetType.trim() || undefined,
    since: hours ? new Date(now - hours * 3_600_000).toISOString() : undefined,
  }
}

// What the pick lists offer, built once: whole groups of actions, each action by name, and the kinds of thing.
const actionChoices = auditActionChoices()
const ANYTHING = "__anything"
const actionOptions = [{ value: ANYTHING, label: "Any activity" }, ...actionChoices]
const aboutOptions = [
  { value: "", label: "About anything" },
  ...Object.entries(targetNames)
    .map(([value, label]) => ({ value, label }))
    .sort((a, b) => a.label.localeCompare(b.label)),
]

const PAGE_SIZE = 50

// The export answers with Content-Disposition: attachment, so following it downloads without leaving the page.
function download(href: string) {
  const link = document.createElement("a")
  link.href = href
  link.download = ""
  document.body.append(link)
  link.click()
  link.remove()
}

// The audit log of an org (`/orgs/{id}/audit`) or of the instance (`/instance/audit`).
export function AuditLog({ basePath, actors }: { basePath: string; actors?: readonly AuditActor[] }) {
  const [filters, setFilters] = useState<Filters>({ actor: null, action: "", targetType: "", range: "7d" })
  const [page, setPage] = useState<{ key: string; items: AuditEvent[]; cursor: string | null; error: unknown }>({ key: "", items: [], cursor: null, error: null })
  const [loadingMore, setLoadingMore] = useState(false)
  const [selected, setSelected] = useState<AuditEvent | null>(null)
  const [now] = useState(() => Date.now())

  const params = useMemo(() => query(filters, now), [filters, now])
  const key = `${basePath}?${JSON.stringify(params)}`
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    let live = true
    apiFetch<AuditPage>(basePath, { query: { ...params, limit: PAGE_SIZE } }).then(
      (result) => {
        if (live) setPage({ key, items: result.items, cursor: result.next_cursor ?? null, error: null })
      },
      (error: unknown) => {
        if (live) setPage({ key, items: [], cursor: null, error })
      },
    )
    return () => {
      live = false
    }
  }, [basePath, params, key, attempt])

  const current = page.key === key
  const items = current ? page.items : []
  const cursor = current ? page.cursor : null
  const error = current ? page.error : null
  const loading = !current

  const loadMore = async () => {
    if (!cursor) return
    setLoadingMore(true)
    try {
      const result = await apiFetch<AuditPage>(basePath, { query: { ...params, limit: PAGE_SIZE, cursor } })
      setPage((previous) => (previous.key === key ? { ...previous, items: [...previous.items, ...result.items], cursor: result.next_cursor ?? null } : previous))
    } finally {
      setLoadingMore(false)
    }
  }

  const columns: Column<AuditEvent>[] = [
    {
      key: "time",
      header: "When",
      cell: (row) => (
        <time dateTime={row.occurred_at} title={formatTimestamp(row.occurred_at)}>
          {formatDateTime(row.occurred_at)}
        </time>
      ),
      muted: true,
      width: "13rem",
    },
    { key: "what", header: "What happened", cell: (row) => <span translate="no">{auditSentence(row.action, row.target.label, row.target.type)}</span> },
    { key: "actor", header: "Done by", cell: (row) => actorName(row.actor.label), hideOnNarrow: true },
  ]

  const exportHref = (format: "ndjson" | "csv") => apiUrl(`${basePath}/export`, { ...params, format })

  return (
    <div>
      <div className={styles.filters}>
        <span className={styles.actionFilter}>
          <ComboInput
            aria-label="Filter by what happened"
            options={actionOptions}
            value={filters.action || ANYTHING}
            onValueChange={(value) => setFilters((current) => ({ ...current, action: !value || value === ANYTHING ? "" : value }))}
            placeholder="What happened"
            empty="Nothing by that name."
          />
        </span>
        {actors && actors.length > 0 ? (
          <span className={styles.actor}>
            <SelectInput
              options={[{ value: "", label: "Anyone" }, ...actors.map((actor) => ({ value: actor.id, label: actor.label }))]}
              value={filters.actor ?? ""}
              onValueChange={(value) => setFilters((current) => ({ ...current, actor: value || null }))}
              name="audit-actor"
              aria-label="Filter by who did it"
            />
          </span>
        ) : null}
        <span className={styles.typeFilter}>
          <SelectInput
            options={aboutOptions}
            value={filters.targetType}
            onValueChange={(value) => setFilters((current) => ({ ...current, targetType: value ?? "" }))}
            name="audit-target"
            aria-label="Filter by what it’s about"
          />
        </span>
        <Segmented
          aria-label="Time range"
          value={filters.range}
          onValueChange={(value) => setFilters((current) => ({ ...current, range: (ranges.find((item) => item.value === value)?.value ?? "7d") as Range }))}
          options={ranges.map((item) => ({ value: item.value, label: item.label }))}
        />
        <Menu onAction={(value) => (value === "csv" || value === "ndjson" ? download(exportHref(value)) : undefined)}>
          <MenuTrigger className={`${buttonClass({ variant: "secondary" })} ${styles.export}`}>Export</MenuTrigger>
          <MenuContent className={menuStyles.menu} sideOffset={4} align="end">
            <MenuItem value="csv" className={menuStyles.item}>
              CSV (spreadsheet)
            </MenuItem>
            <MenuItem value="ndjson" className={menuStyles.item}>
              NDJSON (one entry per line)
            </MenuItem>
          </MenuContent>
        </Menu>
      </div>
      {error && items.length === 0 ? (
        <LoadError error={error} onRetry={() => setAttempt((n) => n + 1)} what="the audit log" />
      ) : (
        <DataTable
          label="Audit log"
          columns={columns}
          rows={items}
          rowKey={(row) => row.id}
          loading={loading && items.length === 0}
          onRowSelect={setSelected}
          virtualize={false}
          empty={filters.action || filters.actor || filters.targetType ? "No entries match these filters." : "Nothing was recorded in this time range."}
          footer={
            cursor ? (
              <Button size="sm" onClick={loadMore} pending={loadingMore}>
                Show older
              </Button>
            ) : items.length > 0 ? (
              <span className={styles.end}>{items.length === 1 ? "That’s the only entry." : `That’s all ${items.length} entries.`}</span>
            ) : undefined
          }
        />
      )}
      <SidePanel
        open={selected !== null}
        onOpenChange={(open) => (open ? undefined : setSelected(null))}
        title={selected ? <span translate="no">{auditSentence(selected.action, selected.target.label, selected.target.type)}</span> : "Entry"}
        description={selected ? formatDateTime(selected.occurred_at) : undefined}
      >
        {selected ? <AuditDetail event={selected} /> : null}
      </SidePanel>
    </div>
  )
}

type Changes = Record<string, { before?: unknown; after?: unknown }>

function asChanges(value: unknown): Changes | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null
  return value as Changes
}

// A value as a person reads it: yes and no for switches, nothing for empty, the text as it is, JSON only for lists and objects.
function say(value: unknown): string | undefined {
  if (value === undefined || value === null || value === "") return undefined
  if (typeof value === "boolean") return value ? "yes" : "no"
  if (typeof value === "string" || typeof value === "number") return String(value)
  const json = JSON.stringify(value)
  return json.length > 160 ? `${json.slice(0, 157)}…` : json
}

function changeRows(changes: Changes): VariableChange[] {
  return Object.entries(changes).flatMap(([field, change]) => {
    if (!change || typeof change !== "object") return []
    const from = say(change.before)
    const to = say(change.after)
    if (from === undefined && to === undefined) return []
    return [{ key: wordsFrom(field), from, to }]
  })
}

function metadataItems(metadata: unknown): { term: string; value: string }[] {
  if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) return []
  return Object.entries(metadata).flatMap(([key, value]) => {
    const text = say(value)
    return text === undefined ? [] : [{ term: wordsFrom(key), value: text }]
  })
}

function AuditDetail({ event }: { event: AuditEvent }) {
  const changes = asChanges(event.changes)
  const rows = changes ? changeRows(changes) : []
  const more = metadataItems(event.metadata)
  const sentence = actionPhrase(event.action)
  return (
    <>
      <DetailList
        label="Entry"
        termWidth="7.5rem"
        items={[
          { term: "Done by", value: `${actorName(event.actor.label)}${event.actor.type === "api_token" ? " (API token)" : event.actor.type === "system" ? " (Kubeify itself)" : ""}` },
          { term: "When", value: <time dateTime={event.occurred_at}>{formatTimestamp(event.occurred_at)}</time> },
          ...(sentence.bare ? [] : [{ term: targetName(event.target.type), value: <span translate="no">{event.target.label || "—"}</span> }]),
          { term: "IP address", value: event.ip ? <span className="mono">{event.ip}</span> : "—" },
          { term: "Device", value: event.user_agent ? <span title={event.user_agent}>{describeUserAgent(event.user_agent)}</span> : "—" },
        ]}
      />
      {rows.length > 0 ? (
        <section className={styles.block} aria-labelledby="audit-changes">
          <h3 id="audit-changes" className={styles.blockTitle}>
            What changed
          </h3>
          <ChangeList label={`Changes to ${event.target.label || targetName(event.target.type).toLowerCase()}`} changes={rows} />
        </section>
      ) : null}
      <section className={styles.block} aria-labelledby="audit-details">
        <h3 id="audit-details" className={styles.blockTitle}>
          Details
        </h3>
        <DetailList
          label="Details"
          termWidth="7.5rem"
          items={[
            { term: "Action", value: <span className="mono">{event.action}</span> },
            ...more,
            { term: "Request ID", value: event.request_id ? <Copyable value={event.request_id} display={event.request_id.slice(0, 18)} label="request ID" /> : "—" },
            { term: "Entry ID", value: <Copyable value={event.id} display={event.id.slice(0, 18)} label="entry ID" /> },
          ]}
        />
      </section>
    </>
  )
}
