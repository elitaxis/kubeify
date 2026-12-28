import { useCallback, useEffect, useMemo, useState } from "react"
import { Button } from "@/components/ui/button"
import { submitDialog, useAppForm } from "@/components/ui/app-form"
import { TaskDialog } from "@/components/ui/dialog"
import { buttonClass } from "@/components/ui/button-class"
import { SearchInput, Segmented, SelectInput } from "@/components/ui/forms"
import { LogViewer, type LogLine } from "@/components/ui/log-viewer"
import { Notice } from "@/components/ui/notice"
import { announce } from "@/components/ui/announce"
import { Hint } from "@/components/ui/tooltip"
import { apiFetch, api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { ContainerList, LogStreamMessage, LogUsage, ResourceLogPage } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { MAX_LOG_LINES, useFrameBatch } from "@/lib/frame-batch"
import { socketUrl, useHiddenAWhile, useJsonStream } from "@/lib/stream"
import { agentConnected, formatBytes, resourceLogLine } from "./model"
import { useResource } from "./resource-screen"
import styles from "./resources.module.css"


const ranges = [
  { value: "live", label: "Live" },
  { value: "15", label: "Last 15 minutes" },
  { value: "60", label: "Last hour" },
  { value: "360", label: "Last 6 hours" },
  { value: "1440", label: "Last 24 hours" },
  { value: "10080", label: "Last 7 days" },
] as const

const levels = [
  { value: "all", label: "All levels" },
  { value: "debug", label: "Debug and up" },
  { value: "info", label: "Info and up" },
  { value: "warn", label: "Warnings and errors" },
  { value: "error", label: "Errors only" },
]

interface Filters {
  q: string
  regex: boolean
  stream: string
  level: string
  replica: string
  range: string
}

function useDebounced<T>(value: T, ms: number): T {
  const [debounced, setDebounced] = useState(value)
  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(value), ms)
    return () => window.clearTimeout(timer)
  }, [value, ms])
  return debounced
}

function filterQuery(filters: Filters) {
  return {
    q: filters.q.trim() || undefined,
    regex: filters.q.trim() && filters.regex ? true : undefined,
    stream: filters.stream === "all" ? undefined : filters.stream,
    level: filters.level === "all" ? undefined : filters.level,
    replica: filters.replica === "all" ? undefined : filters.replica,
  }
}

export function LogsTab() {
  const { resource, perms } = useResource()
  if (resource.kind === "volume") return <p className={styles.later}>Storage doesn’t write logs.</p>
  if (!perms.can("log:read")) return <p className={styles.later}>You don’t have permission to read this resource’s logs. Ask an organization admin.</p>
  return <LogsPanel />
}

function LogsPanel() {
  const { resource, servers } = useResource()
  const connected = agentConnected(servers.find((server) => server.id === resource.server_id))
  const containers = useApi<ContainerList>(resource.current_deployment_id && connected ? `/resources/${resource.id}/containers` : null)
  const replicas = useMemo(() => [...new Set((containers.data?.status?.containers ?? []).map((item) => item.replica))].sort((a, b) => a - b), [containers.data])
  const [filters, setFilters] = useState<Filters>({ q: "", regex: false, stream: "all", level: "all", replica: "all", range: "live" })
  const q = useDebounced(filters.q, 400)
  const applied = useMemo(() => ({ ...filters, q }), [filters, q])
  const set = (patch: Partial<Filters>) => setFilters((current) => ({ ...current, ...patch }))
  const [feed, setFeed] = useState<Feed>({ lines: [], status: "Connecting…" })

  // The server-side filters live in the viewer's toolbar, in place of its own search: one search box. The box
  // comes first so on phones it shares a row with Follow and download, and the choices take the row below.
  const filterBar = (
    <>
      <div className={styles.logQuery}>
        <SearchInput
          aria-label="Show only lines matching"
          placeholder={filters.regex ? "Show lines that match this pattern" : "Show lines containing"}
          value={filters.q}
          onValueChange={(value: string) => set({ q: value })}
          spellCheck={false}
        />
        <Hint
          hint={filters.regex ? "Pattern matching is on (regular expression)" : "Use pattern matching (regular expression)"}
          aria-label="Use pattern matching (regular expression)"
          aria-pressed={filters.regex}
          className={`${buttonClass({ variant: "ghost", size: "sm" })} ${styles.regexToggle}`}
          onClick={() => set({ regex: !filters.regex })}
        >
          <span aria-hidden="true">.*</span>
        </Hint>
      </div>
      <div className={styles.logFilters} role="group" aria-label="Log filters">
        <Segmented
          aria-label="Kind of output"
          value={filters.stream}
          onValueChange={(value) => set({ stream: String(value) })}
          options={[
            { value: "all", label: "All" },
            { value: "stdout", label: "Output" },
            { value: "stderr", label: "Errors" },
          ]}
        />
        <div className={styles.filterSelect}>
          <SelectInput aria-label="Log level" options={levels} value={filters.level} onValueChange={(value) => set({ level: value ?? "all" })} />
        </div>
        {replicas.length > 1 ? (
          <div className={styles.filterSelect}>
            <SelectInput
              aria-label="Copy"
              options={[{ value: "all", label: "All copies" }, ...replicas.map((replica) => ({ value: String(replica), label: `Copy ${replica}` }))]}
              value={filters.replica}
              onValueChange={(value) => set({ replica: value ?? "all" })}
            />
          </div>
        ) : null}
        <div className={styles.filterSelect}>
          <SelectInput aria-label="Time range" options={ranges} value={filters.range} onValueChange={(value) => set({ range: value ?? "live" })} />
        </div>
      </div>
    </>
  )

  // One viewer for every filter: the sources below start over when the filters change (they're keyed by them),
  // while the viewer and the filter input in its toolbar stay mounted, so typing never loses focus.
  return (
    <div className={styles.logs}>
      <p className={styles.settingsNote}>Logs show messages from the app. Choose “Warnings and errors” to look for problems.</p>
      {applied.range === "live" ? (
        <LiveLogs key={JSON.stringify(applied)} filters={applied} showReplica={replicas.length > 1} onFeed={setFeed} />
      ) : (
        <HistoryLogs key={JSON.stringify(applied)} filters={applied} showReplica={replicas.length > 1} onFeed={setFeed} />
      )}
      <LogViewer
        label={`Logs of ${resource.name}`}
        lines={feed.lines}
        height="clamp(20rem, 62vh, 48rem)"
        live={feed.live}
        status={feed.status}
        fileName={`${resource.slug}-logs`}
        toolbar={filterBar}
        highlight={applied.regex ? undefined : applied.q}
      />
      {feed.more ? (
        <div>
          <Button size="sm" disabled={feed.more.loading} onClick={feed.more.load}>
            Load older lines
          </Button>
        </div>
      ) : null}
      <LogSettings />
    </div>
  )
}

// What a log source hands the viewer: its lines, the footer's status, and (history) a way to load older lines.
interface Feed {
  lines: readonly LogLine[]
  status: string
  live?: boolean
  more?: { loading: boolean; load: () => void }
}

function LiveLogs({ filters, showReplica, onFeed }: { filters: Filters; showReplica: boolean; onFeed: (feed: Feed) => void }) {
  const { resource } = useResource()
  const [lines, setLines] = useState<LogLine[]>([])
  const [skipped, setSkipped] = useState(0)
  const url = useMemo(() => socketUrl(`/resources/${resource.id}/logs/live`, { tail: 200, ...filterQuery(filters) }), [resource.id, filters])
  // Lines land once a frame, not once a message: each landing copies up to MAX_LOG_LINES lines.
  const append = useFrameBatch<LogLine>(
    useCallback((incoming: LogLine[]) => {
      setLines((current) => {
        // A reconnect replays the last lines (its tail): skip the ones already shown.
        const seen = new Set(current.slice(-incoming.length - 200).map((line) => line.id))
        const next = current.concat(incoming.filter((line) => !seen.has(line.id)))
        return next.length > MAX_LOG_LINES ? next.slice(next.length - MAX_LOG_LINES) : next
      })
    }, []),
  )
  // Hidden for a while: close the stream (it reconnects with its tail when the tab is back).
  const paused = useHiddenAWhile()
  const state = useJsonStream<LogStreamMessage>(
    paused ? null : url,
    (message) => {
      if (message.type === "gap") {
        setSkipped((current) => current + message.skipped)
        return
      }
      append(message.lines.map((line) => resourceLogLine(line, showReplica)))
    },
    { reconnect: true },
  )
  useEffect(() => {
    onFeed({ lines, live: state === "open", status: paused ? "Paused while the tab is hidden" : state === "open" ? "Following live. Times are in UTC." : state === "error" ? "Disconnected, reconnecting…" : "Connecting…" })
  }, [lines, state, paused, onFeed])
  return skipped > 0 ? (
    <Notice tone="warning" title={`Some lines were skipped (${skipped.toLocaleString("en-US")})`}>
      The stream couldn’t keep up. Choose a time range to find them in the history.
    </Notice>
  ) : null
}

function HistoryLogs({ filters, showReplica, onFeed }: { filters: Filters; showReplica: boolean; onFeed: (feed: Feed) => void }) {
  const { resource } = useResource()
  const [lines, setLines] = useState<LogLine[]>([])
  const [cursor, setCursor] = useState<string | null | undefined>(undefined)
  const [limited, setLimited] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const [loading, setLoading] = useState(false)
  const [since] = useState(() => new Date(Date.now() - Number(filters.range) * 60_000).toISOString())

  const load = useCallback(
    async (before?: string) => {
      setLoading(true)
      setError(null)
      try {
        const page = await apiFetch<ResourceLogPage>(`/resources/${resource.id}/logs`, {
          query: { ...filterQuery(filters), since, before, limit: 500 },
        })
        const older = page.items.map((line) => resourceLogLine(line, showReplica)).reverse()
        setLines((current) => (before ? [...older, ...current] : older))
        setCursor(page.next_before ?? null)
        setLimited(page.scan_limited)
      } catch (caught) {
        setError(caught)
      } finally {
        setLoading(false)
      }
    },
    [resource.id, filters, since, showReplica],
  )

  useEffect(() => {
    const timer = window.setTimeout(() => void load(), 0)
    return () => window.clearTimeout(timer)
  }, [load])

  useEffect(() => {
    onFeed({ lines, status: loading ? "Searching…" : "History. Times are in UTC.", more: cursor ? { loading, load: () => void load(cursor) } : undefined })
  }, [lines, loading, cursor, load, onFeed])

  return (
    <>
      {error ? <Notice tone="danger" title="Couldn’t search the logs">{errorMessage(error)}</Notice> : null}
      {limited ? <Notice tone="warning" title="The search stopped early">It reached its limit of lines. Load older lines to keep searching, or choose a shorter range.</Notice> : null}
    </>
  )
}

function LogSettings() {
  const { resource, perms } = useResource()
  const usage = useApi<LogUsage>(`/resources/${resource.id}/log-settings`)
  const [open, setOpen] = useState(false)
  const data = usage.data
  const form = useAppForm({
    defaultValues: {
      retention_days: data?.settings.retention_days ?? null,
      // Entered in MB.
      max_bytes: data?.settings.max_bytes ? Math.round(data.settings.max_bytes / 1024 ** 2) : null,
    },
    onSubmit: async ({ value }) => {
      await api.put(`/resources/${resource.id}/log-settings`, { retention_days: value.retention_days, max_bytes: value.max_bytes ? value.max_bytes * 1024 ** 2 : null })
      announce("Log settings saved")
      await usage.reload()
    },
  })
  if (!data) return null
  return (
    <>
    <p className={styles.note}>
      Stored {formatBytes(data.bytes)} of {formatBytes(data.effective_max_bytes)} · {data.lines.toLocaleString("en-US")} lines · kept {data.effective_retention_days} days
      {data.dropped > 0 ? <span className={styles.warning}> · {data.dropped.toLocaleString("en-US")} lines dropped because the app logged too fast</span> : null}
      {perms.can("resource:update") ? (
        <>
          {" · "}
          <button
            type="button"
            className={`link ${styles.linkButton}`}
            onClick={() => {
              form.reset()
              setOpen(true)
            }}
          >
            Change how long logs are kept
          </button>
        </>
      ) : null}
    </p>
      <TaskDialog
            open={open}
            onOpenChange={setOpen}
            title="How long to keep logs"
            description="Leave a field empty to use this Kubeify’s default."
            submitLabel="Save"
            onSubmit={() => submitDialog(form)}
          >
            <form.AppField name="retention_days">
              {(field) => <field.Number label="Keep logs for" description="From 1 to 90 days, and never longer than this Kubeify keeps logs." unit="days" min={1} max={90} />}
            </form.AppField>
            <form.AppField name="max_bytes">{(field) => <field.Number label="Size limit" unit="MB" min={1} />}</form.AppField>
          </TaskDialog>
    </>
  )
}
