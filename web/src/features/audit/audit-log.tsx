"use client"

import { Menu, MenuContent, MenuItem, MenuTrigger } from "@ui-sdk/react/menu"
import { ChevronDown, Download } from "lucide-react"
import { useEffect, useMemo, useState } from "react"
import { Button, buttonClass } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { DataTable, type Column } from "@/components/ui/data-table"
import { DetailList } from "@/components/ui/detail-list"
import { DiffView } from "@/components/ui/diff-view"
import { SearchInput, Segmented, SelectInput, TextInput } from "@/components/ui/forms"
import { SidePanel } from "@/components/ui/side-panel"
import { LoadError } from "@/features/shared/load-error"
import { apiFetch, apiUrl } from "@/lib/api"
import type { AuditEvent, AuditPage } from "@/lib/api/types"
import { describeUserAgent, formatTimestamp } from "@/lib/format"
import styles from "./audit.module.css"
import menuStyles from "@/components/ui/action-menu.module.css"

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

function useDebounced<T>(value: T, ms: number): T {
  const [debounced, setDebounced] = useState(value)
  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(value), ms)
    return () => window.clearTimeout(timer)
  }, [value, ms])
  return debounced
}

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
  const debounced = useDebounced(filters, 300)
  const [page, setPage] = useState<{ key: string; items: AuditEvent[]; cursor: string | null; error: unknown }>({ key: "", items: [], cursor: null, error: null })
  const [loadingMore, setLoadingMore] = useState(false)
  const [selected, setSelected] = useState<AuditEvent | null>(null)
  const [now] = useState(() => Date.now())

  const params = useMemo(() => query(debounced, now), [debounced, now])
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
    { key: "time", header: "Time", cell: (row) => formatTimestamp(row.occurred_at), mono: true, muted: true, width: "13rem" },
    { key: "action", header: "Action", cell: (row) => <span className="mono">{row.action}</span> },
    { key: "actor", header: "Actor", cell: (row) => row.actor.label, hideOnNarrow: true },
    {
      key: "target",
      header: "Target",
      cell: (row) => (
        <span className={styles.target}>
          <span className={styles.targetType}>{row.target.type}</span> <span translate="no">{row.target.label}</span>
        </span>
      ),
      hideOnNarrow: true,
    },
  ]

  const exportHref = (format: "ndjson" | "csv") => apiUrl(`${basePath}/export`, { ...params, format })

  return (
    <div>
      <div className={styles.filters}>
        <SearchInput
          className={styles.actionFilter}
          aria-label="Filter by action"
          placeholder="Action, like member.* or project.create"
          name="audit-action"
          value={filters.action}
          onValueChange={(value: string) => setFilters((current) => ({ ...current, action: value }))}
          spellCheck={false}
          autoCapitalize="off"
        />
        {actors && actors.length > 0 ? (
          <span className={styles.actor}>
            <SelectInput
              options={[{ value: "", label: "Anyone" }, ...actors.map((actor) => ({ value: actor.id, label: actor.label }))]}
              value={filters.actor ?? ""}
              onValueChange={(value) => setFilters((current) => ({ ...current, actor: value || null }))}
              name="audit-actor"
              aria-label="Filter by actor"
            />
          </span>
        ) : null}
        <TextInput
          className={styles.typeFilter}
          aria-label="Filter by target type"
          placeholder="Target type"
          name="audit-target"
          value={filters.targetType}
          onValueChange={(value: string) => setFilters((current) => ({ ...current, targetType: value }))}
          spellCheck={false}
          autoCapitalize="off"
        />
        <Segmented
          aria-label="Time range"
          value={filters.range}
          onValueChange={(value) => setFilters((current) => ({ ...current, range: (ranges.find((item) => item.value === value)?.value ?? "7d") as Range }))}
          options={ranges.map((item) => ({ value: item.value, label: item.label }))}
        />
        <Menu onAction={(value) => (value === "csv" || value === "ndjson" ? download(exportHref(value)) : undefined)}>
          <MenuTrigger className={`${buttonClass({ variant: "secondary" })} ${styles.export}`}>
            <Download aria-hidden="true" />
            Export
            <ChevronDown aria-hidden="true" />
          </MenuTrigger>
          <MenuContent className={menuStyles.menu} sideOffset={4} align="end">
            <MenuItem value="csv" className={menuStyles.item}>
              CSV
            </MenuItem>
            <MenuItem value="ndjson" className={menuStyles.item}>
              NDJSON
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
          empty="No entries match these filters."
          footer={
            cursor ? (
              <Button size="sm" onClick={loadMore} disabled={loadingMore} aria-busy={loadingMore || undefined}>
                Load more
              </Button>
            ) : items.length > 0 ? (
              <span className={styles.end}>{items.length === 1 ? "1 entry" : `${items.length} entries`}. That’s all.</span>
            ) : undefined
          }
        />
      )}
      <SidePanel
        open={selected !== null}
        onOpenChange={(open) => (open ? undefined : setSelected(null))}
        title={selected ? <span className="mono">{selected.action}</span> : "Entry"}
        description={selected ? formatTimestamp(selected.occurred_at) : undefined}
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

function pretty(value: Record<string, unknown>): string {
  return Object.keys(value).length === 0 ? "" : JSON.stringify(value, null, 2)
}

function AuditDetail({ event }: { event: AuditEvent }) {
  const changes = asChanges(event.changes)
  const before: Record<string, unknown> = {}
  const after: Record<string, unknown> = {}
  if (changes) {
    for (const [field, change] of Object.entries(changes)) {
      if (change && typeof change === "object") {
        if (change.before !== undefined && change.before !== null) before[field] = change.before
        if (change.after !== undefined && change.after !== null) after[field] = change.after
      }
    }
  }
  const hasMetadata = event.metadata && typeof event.metadata === "object" && Object.keys(event.metadata).length > 0
  return (
    <>
      <DetailList
        label="Entry details"
        termWidth="7.5rem"
        items={[
          { term: "Actor", value: `${event.actor.label}${event.actor.type === "api_token" ? " (API token)" : event.actor.type === "system" ? " (system)" : ""}` },
          { term: "Target", value: <span translate="no">{`${event.target.type} ${event.target.label}`}</span> },
          { term: "IP address", value: event.ip ? <span className="mono">{event.ip}</span> : "—" },
          { term: "Client", value: event.user_agent ? <span title={event.user_agent}>{describeUserAgent(event.user_agent)}</span> : "—" },
          { term: "Request ID", value: event.request_id ? <Copyable value={event.request_id} display={event.request_id.slice(0, 18)} label="request ID" /> : "—" },
          { term: "Entry ID", value: <Copyable value={event.id} display={event.id.slice(0, 18)} label="entry ID" /> },
        ]}
      />
      {changes ? (
        <section className={styles.block} aria-labelledby="audit-changes">
          <h3 id="audit-changes" className={styles.blockTitle}>
            Changes
          </h3>
          <DiffView label={`${event.target.type} ${event.target.label}`} before={pretty(before)} after={pretty(after)} />
        </section>
      ) : (
        <p className={styles.end}>No field changes recorded.</p>
      )}
      {hasMetadata ? (
        <section className={styles.block} aria-labelledby="audit-metadata">
          <h3 id="audit-metadata" className={styles.blockTitle}>
            Details
          </h3>
          <pre className={styles.json}>{JSON.stringify(event.metadata, null, 2)}</pre>
        </section>
      ) : null}
    </>
  )
}
