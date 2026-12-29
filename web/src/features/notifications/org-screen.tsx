import { useMemo, useState } from "react"
import { submitDialog, useAppForm, useFilters } from "@/components/ui/app-form"
import { Link } from "@/components/ui/link"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { DestructiveConfirm, DialogDone, TaskDialog } from "@/components/ui/dialog"
import { EmptyState } from "@/components/ui/empty-state"
import { Segmented } from "@/components/ui/forms"
import { Copyable } from "@/components/ui/copyable"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status, type Tone } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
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
import { formatDateTime, formatRelative, timeAttrs } from "@/lib/format"
import { usePermissions, useWorkspace } from "@/lib/workspace"
import { linkFromAddress, linkTo } from "@/lib/links"
import { ChannelDialog } from "./channel-dialog"
import { EventPicker } from "./event-picker"
import { CATALOG_KEY, channelStatus, compress, deliveryError, destination, expand, kindLabels, severityLabel, severityOptions, summarize } from "./model"
import styles from "./notifications.module.css"

const trail = [{ label: "Settings", link: linkTo({ to: "/settings" }) }]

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
                  label="No channels yet"
                  action={canManage ? { label: "Add channel", onAction: () => setAdding(true) } : { label: "Add channel", unavailableReason: "Ask an organization admin to add a channel." }}
                >
                  Send deploy, backup and alert messages to email, Slack, Discord, Telegram or a webhook.
                </EmptyState>
              ) : (
                <ChannelTable channels={channels.data.channels} canManage={canManage} onChanged={reload} />
              )}
            </Section>
            {channels.data.channels.length > 0 ? (
              <Section id="rules" title="Events by channel" description="Applies to every project unless a project chooses differently.">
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
    const run = api.post<NotificationTestResult>(`/notification-channels/${c.id}/test`)
    notify.promise(run, {
      loading: `Sending a test to ${c.name}…`,
      success: (r) => (r.ok ? { title: `Test sent to ${c.name}`, description: r.message } : { title: `${c.name} didn’t accept the test`, description: r.message, type: "error" }),
      error: (caught) => ({ title: "Couldn’t send the test", description: errorMessage(caught) }),
    })
    try {
      await run
      await onChanged()
    } catch {
      // Said by the toast.
    }
  }
  const toggle = async (c: ChannelView) => {
    try {
      await api.patch(`/notification-channels/${c.id}`, { enabled: !c.enabled })
      announce(c.enabled ? `${c.name} turned off` : `${c.name} turned on`)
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
              ...(c.kind === "webhook" ? [{ id: "rotate", label: "Make a new signing secret", onSelect: () => setAction({ kind: "rotate", channel: c }) }] : []),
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
          Kubeify retries a message for about two hours and turns a channel off after 5 failed deliveries in a row. Fix the problem, send a test, then turn the channel back on. Messages missed meanwhile aren’t re-sent; the sent messages list shows them.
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
          consequences={["Its rules in every project are removed.", "Its message history is deleted.", "Saved credentials are deleted."]}
          onConfirm={async () => {
            await api.delete(`/notification-channels/${action.channel.id}`)
            announce(`${action.channel.name} deleted`)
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
          title={rotated ? "New signing secret" : `Make a new signing secret for ${action.channel.name}?`}
          description={rotated ? "Copy it now. It isn’t shown again." : "Messages are signed with the new secret straight away."}
          submitLabel="Make new secret"
          footer={rotated ? <DialogDone /> : undefined}
          onSubmit={async () => {
            const saved = await api.patch<ChannelSaved>(`/notification-channels/${action.channel.id}`, { rotate_signing_secret: true })
            setRotated(saved.signing_secret ?? null)
            await onChanged()
            return false
          }}
        >
          {rotated ? <Copyable value={rotated} label="signing secret" variant="block" /> : <p className={styles.note}>The old secret stops working at once. Update the receiver with the new one, or it will refuse every message.</p>}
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
    { key: "severity", header: "Sends", hideOnNarrow: true, muted: true, cell: (r) => (r.rule ? severityLabel(r.rule.min_severity) : "—") },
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
      <DataTable label="Events by channel" columns={columns} rows={rows} rowKey={(r) => r.channel.id} defaultSort={{ key: "channel", direction: "ascending" }} />
      {!canEdit ? <p className={styles.note}>Ask an organization admin to change these.</p> : null}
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
            announce(`Saved the events for ${editing.name}`)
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
  // Kept from when it opened: the lists behind it are read again meanwhile.
  const [defaultValues] = useState(() => ({ events: expand(initial?.events ?? [], catalogue), min_severity: initial?.min_severity ?? ("info" as NotificationSeverity) }))
  const form = useAppForm({ defaultValues, onSubmit: ({ value }) => onSave(compress(value.events, catalogue), value.min_severity) })
  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? null : onClose())}
      size="lg"
      title={title ?? `Events for ${channel.name}`}
      description={description ?? "Sent for every project unless the project chooses differently."}
      submitLabel="Save"
      onSubmit={() => submitDialog(form)}
    >
      <form.AppField name="events">{(field) => <EventPicker catalogue={catalogue} value={field.state.value} onChange={(next) => field.handleChange(() => next)} />}</form.AppField>
      <form.AppField name="min_severity">
        {(field) => <field.Select label="Minimum severity" description="Less serious events are left out." name="rule-severity" options={severityOptions} fallback="info" />}
      </form.AppField>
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
      return d.last_error === EMAIL_HELD_NOTE ? "Not sent: too many emails in a minute" : "Not sent: repeat of an earlier message"
    default:
      return "Not sent: channel is off"
  }
}

export function DeliveryLog({
  path,
  title = "Sent messages",
  description = "Newest first, including messages that were held back.",
  showChannel = true,
}: {
  path: string
  title?: string
  description?: string
  showChannel?: boolean
}) {
  const [{ status }, setFilter] = useFilters({ status: "all" })
  const [pages, setPages] = useState<NotificationDelivery[][]>([])
  const [next, setNext] = useState<string | null>(null)
  const first = useApi<NotificationDeliveryList>(apiKey(path, { limit: 25, status: status === "failed" ? "failed" : undefined }))
  const rows = [...(first.data?.deliveries ?? []), ...pages.flat()]
  const cursor = pages.length > 0 ? next : (first.data?.next_before ?? null)

  const columns: Column<NotificationDelivery>[] = [
    { key: "time", header: "Time", muted: true, hideOnNarrow: true, cell: (d) => <time className={styles.nowrap} {...timeAttrs(d.created_at)}>{formatDateTime(d.created_at)}</time>, sortValue: (d) => d.created_at },
    {
      key: "event",
      header: "Event",
      cell: (d) => (
        <>
          <StackedCell primary={d.link ? <Link {...linkFromAddress(d.link)} className="link">{d.title}</Link> : d.title} secondary={d.last_error && d.status !== "suppressed" ? <span className={styles.error}>{deliveryError(d.last_error)}</span> : undefined} />
          <time className={styles.narrowTime} {...timeAttrs(d.created_at)}>{formatDateTime(d.created_at)}</time>
        </>
      ),
    },
    ...(showChannel ? [{ key: "channel", header: "Channel", hideOnNarrow: true, cell: (d: NotificationDelivery) => d.channel_name ?? "Email" }] : []),
    { key: "status", header: "Status", cell: (d) => <Status className={styles.wrapStatus} tone={deliveryTone[d.status] ?? "idle"} label={deliveryLabel(d)} /> },
  ]

  return (
    <Section id="deliveries" title={title} description={description}>
      <div className={styles.toolbar}>
        <Segmented
          aria-label="Show"
          value={status}
          onValueChange={(value) => {
            setFilter("status", value === "failed" ? "failed" : "all")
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
        <LoadError error={first.error} onRetry={() => first.reload()} what="the sent messages" />
      ) : (
        <DataTable
          label={title}
          columns={columns}
          rows={rows}
          rowKey={(d) => d.id}
          loading={!first.data}
          empty={status === "failed" ? "No failed messages." : "Nothing sent yet."}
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
                const page = await api.get<NotificationDeliveryList>(apiKey(path, { limit: 25, before: cursor, status: status === "failed" ? "failed" : undefined }))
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
