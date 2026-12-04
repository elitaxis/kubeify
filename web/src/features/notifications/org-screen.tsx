"use client"

import type { Route } from "next"
import Link from "next/link"
import { useMemo, useState } from "react"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { DestructiveConfirm, DialogDone, TaskDialog } from "@/components/ui/dialog"
import { EmptyState } from "@/components/ui/empty-state"
import { FormField, Segmented, SelectInput } from "@/components/ui/forms"
import { Copyable } from "@/components/ui/copyable"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status, type Tone } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type {
  CatalogueView,
  ChannelList,
  ChannelSaved,
  ChannelView,
  NotificationDelivery,
  NotificationDeliveryList,
  NotificationRules,
  NotificationSeverity,
  NotificationTestResult,
} from "@/lib/api/types"
import { apiKey, invalidate, useApi } from "@/lib/data"
import { formatRelative, formatTimestamp } from "@/lib/format"
import { usePermissions, useWorkspace } from "@/lib/workspace"
import { ChannelDialog } from "./channel-dialog"
import { EventPicker } from "./event-picker"
import { CATALOG_KEY, channelStatus, compress, destination, expand, kindLabels, severityLabel, severityOptions, summarize } from "./model"
import styles from "./notifications.module.css"

const trail = [{ label: "Settings", href: "/settings" as Route }]

export function OrgNotificationsScreen() {
  const { org } = useWorkspace()
  const perms = usePermissions({ orgId: org?.id })
  const channels = useApi<ChannelList>(org ? `/orgs/${org.id}/notification-channels` : null)
  const catalogue = useApi<CatalogueView>(CATALOG_KEY)
  const rules = useApi<NotificationRules>(org ? `/orgs/${org.id}/notification-rules` : null)
  const canManage = perms.can("notification:manage")
  const [adding, setAdding] = useState(false)

  const reload = () => invalidate((key) => key.includes("/notification-"))

  return (
    <>
      <PageHeader
        title="Notifications"
        trail={trail}
        actions={canManage && (channels.data?.channels.length ?? 0) > 0 ? <Button variant="primary" onClick={() => setAdding(true)}>Add channel</Button> : undefined}
      />
      <SettingsBody>
        {channels.error && !channels.data ? (
          <LoadError error={channels.error} onRetry={() => channels.reload()} what="notification channels" />
        ) : !channels.data || !org || perms.loading ? (
          <SkeletonLines lines={6} label="Loading notification channels…" />
        ) : (
          <>
            <Section id="channels" title="Channels" description={String(channels.data.channels.length)}>
              {channels.data.channels.length === 0 ? (
                <EmptyState
                  id="no-channels"
                  title="No channels yet"
                  action={canManage ? { label: "Add channel", onAction: () => setAdding(true) } : { label: "Add channel", unavailableReason: "Adding channels needs notification:manage." }}
                >
                  Send deploys, approvals, backups and alerts to email, Slack, Discord, Telegram or a signed webhook.
                </EmptyState>
              ) : (
                <ChannelTable channels={channels.data.channels} canManage={canManage} onChanged={reload} />
              )}
            </Section>
            {channels.data.channels.length > 0 ? (
              <Section id="rules" title="What goes where" description="Defaults for every project; a project can choose differently for its own events.">
                {rules.error && !rules.data ? (
                  <LoadError error={rules.error} onRetry={() => rules.reload()} what="notification rules" />
                ) : !rules.data || !catalogue.data ? (
                  <SkeletonLines lines={4} label="Loading rules…" />
                ) : (
                  <RulesTable
                    path={`/orgs/${org.id}/notification-rules`}
                    channels={channels.data.channels}
                    rules={rules.data}
                    catalogue={catalogue.data}
                    canEdit={rules.data.can_edit}
                  />
                )}
              </Section>
            ) : null}
            {canManage && channels.data.channels.length > 0 ? <DeliveryLog path={`/orgs/${org.id}/notification-deliveries`} /> : null}
            {adding ? <ChannelDialog mode={{ kind: "create", orgId: org.id }} open={adding} onOpenChange={setAdding} onSaved={() => void reload()} /> : null}
          </>
        )}
      </SettingsBody>
    </>
  )
}

type RowAction = { kind: "edit" | "delete" | "rotate"; channel: ChannelView } | null

function ChannelTable({ channels, canManage, onChanged }: { channels: ChannelView[]; canManage: boolean; onChanged: () => Promise<void> }) {
  const [action, setAction] = useState<RowAction>(null)
  const [rotated, setRotated] = useState<string | null>(null)

  const test = async (c: ChannelView) => {
    try {
      const r = await api.post<NotificationTestResult>(`/notification-channels/${c.id}/test`)
      if (r.ok) notify.success(`Test sent to ${c.name}`, { description: r.message })
      else notify.error(`${c.name} didn’t accept the test`, { description: r.message })
      await onChanged()
    } catch (caught) {
      notify.error("Couldn’t send the test", { description: errorMessage(caught) })
    }
  }
  const toggle = async (c: ChannelView) => {
    try {
      await api.patch(`/notification-channels/${c.id}`, { enabled: !c.enabled })
      notify.success(c.enabled ? `${c.name} turned off` : `${c.name} turned on`)
      await onChanged()
    } catch (caught) {
      notify.error("Couldn’t change the channel", { description: errorMessage(caught) })
    }
  }

  const lastDelivered: Column<ChannelView> = {
    key: "last",
    header: "Last delivered",
    hideOnNarrow: true,
    muted: true,
    cell: (c) => (c.last_success_at ? formatRelative(c.last_success_at) : "Never"),
    sortValue: (c) => c.last_success_at ?? "",
  }
  const columns: Column<ChannelView>[] = [
    { key: "name", header: "Name", cell: (c) => <StackedCell primary={c.name} secondary={kindLabels[c.kind]} />, sortValue: (c) => c.name.toLowerCase() },
    { key: "destination", header: "Sends to", mono: true, muted: true, hideOnNarrow: true, cell: (c) => destination(c) ?? "—" },
    {
      key: "status",
      header: "Status",
      cell: (c) => {
        const s = channelStatus(c)
        return <Status tone={s.tone} label={s.label} />
      },
    },
    // Delivery health is for managers only (the API leaves it out otherwise).
    ...(canManage ? [lastDelivered] : []),
    {
      key: "actions",
      header: "",
      align: "end",
      cell: (c) =>
        canManage ? (
          <ActionMenu
            label={`Actions for ${c.name}`}
            items={[
              { id: "test", label: "Send test", onSelect: () => void test(c) },
              { id: "edit", label: "Edit", onSelect: () => setAction({ kind: "edit", channel: c }) },
              { id: "toggle", label: c.enabled ? "Turn off" : "Turn on", onSelect: () => void toggle(c) },
              ...(c.kind === "webhook" ? [{ id: "rotate", label: "Rotate signing secret", onSelect: () => setAction({ kind: "rotate", channel: c }) }] : []),
              { id: "delete", label: "Delete", danger: true, separated: true, onSelect: () => setAction({ kind: "delete", channel: c }) },
            ]}
          />
        ) : null,
    },
  ]

  return (
    <>
      <DataTable label="Notification channels" columns={columns} rows={channels} rowKey={(c) => c.id} defaultSort={{ key: "name", direction: "ascending" }} />
      {channels.some((c) => !c.enabled && c.disabled_reason && c.last_error) ? (
        <p className={styles.note}>
          Kubeify retries each message for about two hours, then turns a channel off after 5 failed deliveries in a row. Fix it, send a test, then turn it back on. Missed messages aren’t re-sent; the delivery log lists them.
        </p>
      ) : null}
      {action?.kind === "edit" ? (
        <ChannelDialog key={action.channel.id} mode={{ kind: "edit", channel: action.channel }} open onOpenChange={(open) => (open ? null : setAction(null))} onSaved={() => void onChanged()} />
      ) : null}
      {action?.kind === "delete" ? (
        <DestructiveConfirm
          trigger={false}
          open
          onOpenChange={(open) => (open ? null : setAction(null))}
          resourceName={action.channel.name}
          resourceKind="channel"
          actionLabel="Delete channel"
          consequences={["Its rules in every project are removed.", "Its delivery log is deleted.", "Stored credentials are deleted."]}
          onConfirm={async () => {
            await api.delete(`/notification-channels/${action.channel.id}`)
            notify.success(`${action.channel.name} deleted`)
            setAction(null)
            await onChanged()
          }}
        />
      ) : null}
      {action?.kind === "rotate" ? (
        <TaskDialog
          open
          onOpenChange={(open) => {
            if (!open) {
              setAction(null)
              setRotated(null)
            }
          }}
          title={rotated ? "New signing secret" : `Rotate the signing secret of ${action.channel.name}?`}
          description={rotated ? "Store it now; it isn’t shown again." : "Messages are signed with the new secret right away; update the receiver too."}
          submitLabel="Rotate"
          footer={rotated ? <DialogDone /> : undefined}
          onSubmit={async () => {
            const saved = await api.patch<ChannelSaved>(`/notification-channels/${action.channel.id}`, { rotate_signing_secret: true })
            setRotated(saved.signing_secret ?? null)
            await onChanged()
            return false
          }}
        >
          {rotated ? <Copyable value={rotated} label="signing secret" variant="block" /> : <p className={styles.note}>The old secret stops working at once.</p>}
        </TaskDialog>
      ) : null}
    </>
  )
}

function RulesTable({
  path,
  channels,
  rules,
  catalogue,
  canEdit,
}: {
  path: string
  channels: ChannelView[]
  rules: NotificationRules
  catalogue: CatalogueView
  canEdit: boolean
}) {
  const [editing, setEditing] = useState<ChannelView | null>(null)
  const byChannel = useMemo(() => new Map(rules.rules.map((r) => [r.channel_id, r])), [rules])
  const rows = channels.map((c) => ({ channel: c, rule: byChannel.get(c.id) }))

  const columns: Column<(typeof rows)[number]>[] = [
    { key: "channel", header: "Channel", cell: (r) => <StackedCell primary={r.channel.name} secondary={kindLabels[r.channel.kind]} />, sortValue: (r) => r.channel.name.toLowerCase() },
    { key: "events", header: "Events", cell: (r) => <span className={styles.summary}>{summarize(r.rule?.events ?? [], catalogue)}</span> },
    { key: "severity", header: "Severity", hideOnNarrow: true, muted: true, cell: (r) => (r.rule ? severityLabel(r.rule.min_severity) : "—") },
    {
      key: "actions",
      header: "",
      align: "end",
      cell: (r) =>
        canEdit ? (
          <Button size="sm" onClick={() => setEditing(r.channel)} aria-label={`${r.rule ? "Change" : "Choose"} events for ${r.channel.name}`}>
            {r.rule ? "Change" : "Choose events"}
          </Button>
        ) : null,
    },
  ]

  return (
    <>
      <DataTable label="What goes where" columns={columns} rows={rows} rowKey={(r) => r.channel.id} defaultSort={{ key: "channel", direction: "ascending" }} />
      {!canEdit ? <p className={styles.note}>Changing these needs notification:manage.</p> : null}
      {editing ? (
        <RuleDialog
          key={editing.id}
          channel={editing}
          catalogue={catalogue}
          initial={byChannel.get(editing.id)}
          onClose={() => setEditing(null)}
          onSave={async (events, minSeverity) => {
            const next = rules.rules
              .filter((r) => r.channel_id !== editing.id)
              .map((r) => ({ channel_id: r.channel_id, events: r.events, min_severity: r.min_severity }))
            if (events.length > 0) next.push({ channel_id: editing.id, events, min_severity: minSeverity })
            await api.put(path, { rules: next })
            notify.success(`Saved what goes to ${editing.name}`)
            await invalidate(path, (key) => key.endsWith("/notification-rules"))
          }}
        />
      ) : null}
    </>
  )
}

export function RuleDialog({
  channel,
  catalogue,
  initial,
  onClose,
  onSave,
  title,
  description,
}: {
  channel: ChannelView
  catalogue: CatalogueView
  initial: { events: string[]; min_severity: NotificationSeverity } | undefined
  onClose: () => void
  onSave: (events: string[], minSeverity: NotificationSeverity) => Promise<void>
  title?: string
  description?: string
}) {
  const [kinds, setKinds] = useState<Set<string>>(() => expand(initial?.events ?? [], catalogue))
  const [severity, setSeverity] = useState<NotificationSeverity>(initial?.min_severity ?? "info")
  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? null : onClose())}
      size="lg"
      title={title ?? `Events for ${channel.name}`}
      description={description ?? "Sent for every project unless the project chooses differently."}
      submitLabel="Save"
      onSubmit={async () => {
        await onSave(compress(kinds, catalogue), severity)
      }}
    >
      <EventPicker catalogue={catalogue} value={kinds} onChange={setKinds} />
      <FormField label="Severity">
        <SelectInput name="rule-severity" options={severityOptions} value={severity} onValueChange={(value) => setSeverity((value ?? "info") as NotificationSeverity)} />
      </FormField>
    </TaskDialog>
  )
}

const deliveryTone: Record<string, Tone> = { sent: "success", failed: "danger", pending: "progress", suppressed: "idle", skipped: "idle" }

/** The server's note on a personal email held back by the email rate limits. */
export const EMAIL_HELD_NOTE = "held back: too many emails in a minute"

function deliveryLabel(d: NotificationDelivery): string {
  switch (d.status) {
    case "sent":
      return d.attempts > 1 ? `Sent after ${d.attempts} attempts` : "Sent"
    case "failed":
      return "Failed"
    case "pending":
      return d.attempts > 0 ? `Retrying, ${d.attempts} attempts so far` : "Sending"
    case "suppressed":
      return d.last_error === EMAIL_HELD_NOTE ? "Held back (rate limit)" : "Held back (repeat)"
    default:
      return "Skipped, channel off"
  }
}

export function DeliveryLog({
  path,
  title = "Delivery log",
  description = "Every message and held-back repeat, newest first.",
  showChannel = true,
}: {
  path: string
  title?: string
  description?: string
  showChannel?: boolean
}) {
  const [filter, setFilter] = useState<"all" | "failed">("all")
  const [pages, setPages] = useState<NotificationDelivery[][]>([])
  const [next, setNext] = useState<string | null>(null)
  const first = useApi<NotificationDeliveryList>(apiKey(path, { limit: 25, status: filter === "failed" ? "failed" : undefined }))
  const rows = [...(first.data?.deliveries ?? []), ...pages.flat()]
  const cursor = pages.length > 0 ? next : (first.data?.next_before ?? null)

  const columns: Column<NotificationDelivery>[] = [
    { key: "time", header: "Time", mono: true, muted: true, cell: (d) => formatTimestamp(d.created_at), sortValue: (d) => d.created_at },
    {
      key: "event",
      header: "Event",
      cell: (d) => <StackedCell primary={d.link ? <Link href={d.link as Route} className="link">{d.title}</Link> : d.title} secondary={d.last_error ? <span className={styles.error}>{d.last_error}</span> : undefined} />,
    },
    ...(showChannel ? [{ key: "channel", header: "Channel", hideOnNarrow: true, cell: (d: NotificationDelivery) => d.channel_name ?? "Email" }] : []),
    { key: "status", header: "Status", cell: (d) => <Status tone={deliveryTone[d.status] ?? "idle"} label={deliveryLabel(d)} /> },
  ]

  return (
    <Section id="deliveries" title={title} description={description}>
      <div className={styles.toolbar}>
        <Segmented
          aria-label="Show"
          value={filter}
          onValueChange={(value) => {
            setFilter(value === "failed" ? "failed" : "all")
            setPages([])
            setNext(null)
          }}
          options={[
            { value: "all", label: "All" },
            { value: "failed", label: "Failed" },
          ]}
        />
      </div>
      {first.error && !first.data ? (
        <LoadError error={first.error} onRetry={() => first.reload()} what="the delivery log" />
      ) : (
        <DataTable
          label={title}
          columns={columns}
          rows={rows}
          rowKey={(d) => d.id}
          loading={!first.data}
          empty={filter === "failed" ? "No failed deliveries." : "Nothing sent yet."}
          defaultSort={{ key: "time", direction: "descending" }}
          dense
        />
      )}
      {cursor ? (
        <div className={styles.more}>
          <Button
            size="sm"
            onClick={async () => {
              try {
                const page = await api.get<NotificationDeliveryList>(apiKey(path, { limit: 25, before: cursor, status: filter === "failed" ? "failed" : undefined }))
                setPages((p) => [...p, page.deliveries])
                setNext(page.next_before ?? null)
              } catch (caught) {
                notify.error("Couldn’t load more", { description: errorMessage(caught) })
              }
            }}
          >
            Show older
          </Button>
        </div>
      ) : null}
    </Section>
  )
}
