import { useSelector } from "@tanstack/react-form"
import { useMemo, useState } from "react"
import { submitDialog, useAppForm } from "@/components/ui/app-form"
import { Link } from "@/components/ui/link"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { TaskDialog } from "@/components/ui/dialog"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { announce } from "@/components/ui/announce"
import { LoadError } from "@/features/shared/load-error"
import { api, ApiError } from "@/lib/api"
import type { CatalogueView, ChannelList, ChannelView, NotificationRule, NotificationRules, NotificationSeverity, ProjectDetail } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { linkTo } from "@/lib/links"
import { EventPicker } from "./event-picker"
import { CATALOG_KEY, compress, expand, kindLabels, notificationsLink, severityLabel, severityOptions, summarize } from "./model"
import styles from "./notifications.module.css"

export function ProjectNotificationsScreen({ projectId }: { projectId: string }) {
  const detail = useApi<ProjectDetail>(`/projects/${projectId}`)
  const project = detail.data?.project
  const rules = useApi<NotificationRules>(`/projects/${projectId}/notification-rules`)
  const channels = useApi<ChannelList>(project ? `/orgs/${project.org_id}/notification-channels` : null)
  const catalogue = useApi<CatalogueView>(CATALOG_KEY)
  const trail = [{ label: "Projects", link: linkTo({ to: "/projects" }) }, ...(project ? [{ label: project.name, link: linkTo({ to: "/projects/$projectId", params: { projectId: project.id } }) }] : [])]

  if (detail.error && !detail.data) {
    const missing = detail.error instanceof ApiError && detail.error.status === 404
    return (
      <>
        <PageHeader title="Notifications" trail={trail} />
        {missing ? <Notice title="This project doesn’t exist, or you don’t have access to it." /> : <LoadError error={detail.error} onRetry={() => detail.reload()} what="the project" />}
      </>
    )
  }
  return (
    <>
      <PageHeader title="Notifications" trail={trail} />
      <Section
        id="project-channels"
        title="Channels"
        description={
          <>
            Each channel follows the{" "}
            <Link {...notificationsLink} className="link">
              organization’s defaults
            </Link>{" "}
            unless this project chooses differently.
          </>
        }
      >
        {(rules.error && !rules.data) || (channels.error && !channels.data) ? (
          <LoadError error={rules.error ?? channels.error} onRetry={() => Promise.all([rules.reload(), channels.reload()]).then(() => undefined)} what="notification rules" />
        ) : !rules.data || !channels.data || !catalogue.data ? (
          <SkeletonLines lines={4} label="Loading notification rules…" />
        ) : channels.data.channels.length === 0 ? (
          <p className={styles.summary}>The organization has no channels yet. Add one in <Link {...notificationsLink} className="link">Settings</Link>.</p>
        ) : (
          <ProjectRules projectId={projectId} rules={rules.data} channels={channels.data.channels} catalogue={catalogue.data} />
        )}
      </Section>
    </>
  )
}

type Choice = "default" | "custom" | "none"

function describe(own: NotificationRule | undefined, fallback: NotificationRule | undefined, catalogue: CatalogueView): { primary: string; secondary: string } {
  if (own && own.events.length === 0) return { primary: "Nothing from this project", secondary: "Muted here" }
  if (own) return { primary: summarize(own.events, catalogue), secondary: `This project · ${severityLabel(own.min_severity).toLowerCase()}` }
  if (fallback) return { primary: summarize(fallback.events, catalogue), secondary: "Organization default" }
  return { primary: "Nothing", secondary: "Organization default" }
}

function ProjectRules({ projectId, rules, channels, catalogue }: { projectId: string; rules: NotificationRules; channels: ChannelView[]; catalogue: CatalogueView }) {
  const [editing, setEditing] = useState<ChannelView | null>(null)
  const own = useMemo(() => new Map(rules.rules.map((r) => [r.channel_id, r])), [rules])
  const defaults = useMemo(() => new Map(rules.org_defaults.map((r) => [r.channel_id, r])), [rules])
  const rows = channels.map((channel) => ({ channel, own: own.get(channel.id), fallback: defaults.get(channel.id) }))
  const path = `/projects/${projectId}/notification-rules`

  const columns: Column<(typeof rows)[number]>[] = [
    { key: "channel", header: "Channel", cell: (r) => <StackedCell primary={r.channel.name} secondary={kindLabels[r.channel.kind]} />, sortValue: (r) => r.channel.name.toLowerCase() },
    {
      key: "events",
      header: "Events from this project",
      cell: (r) => {
        const d = describe(r.own, r.fallback, catalogue)
        return <StackedCell primary={d.primary} secondary={d.secondary} />
      },
    },
    {
      key: "actions",
      header: "",
      align: "end",
      cell: (r) =>
        rules.can_edit ? (
          <Button size="sm" onClick={() => setEditing(r.channel)} aria-label={`Change events for ${r.channel.name}`}>
            Change
          </Button>
        ) : null,
    },
  ]

  return (
    <>
      <DataTable label="Channels for this project" columns={columns} rows={rows} rowKey={(r) => r.channel.id} defaultSort={{ key: "channel", direction: "ascending" }} />
      {!rules.can_edit ? <p className={styles.note}>Ask an organization admin to change these.</p> : null}
      {editing ? (
        <ProjectRuleDialog
          key={editing.id}
          channel={editing}
          catalogue={catalogue}
          own={own.get(editing.id)}
          fallback={defaults.get(editing.id)}
          onClose={() => setEditing(null)}
          onSave={async (choice, events, severity) => {
            const next = rules.rules.filter((r) => r.channel_id !== editing.id).map((r) => ({ channel_id: r.channel_id, events: r.events, min_severity: r.min_severity }))
            if (choice === "none") next.push({ channel_id: editing.id, events: [], min_severity: "info" })
            if (choice === "custom") next.push({ channel_id: editing.id, events, min_severity: severity })
            await api.put(path, { rules: next })
            announce(`Saved what this project sends to ${editing.name}`)
            await invalidate(path)
          }}
        />
      ) : null}
    </>
  )
}

function ProjectRuleDialog({
  channel,
  catalogue,
  own,
  fallback,
  onClose,
  onSave,
}: {
  channel: ChannelView
  catalogue: CatalogueView
  own: NotificationRule | undefined
  fallback: NotificationRule | undefined
  onClose: () => void
  onSave: (choice: Choice, events: string[], severity: NotificationSeverity) => Promise<void>
}) {
  // Kept from when it opened: the lists behind it are read again meanwhile.
  const [defaultValues] = useState(() => ({
    choice: (own ? (own.events.length === 0 ? "none" : "custom") : "default") as Choice,
    events: expand(own?.events.length ? own.events : (fallback?.events ?? []), catalogue),
    min_severity: own?.min_severity ?? fallback?.min_severity ?? ("info" as NotificationSeverity),
  }))
  const projectKinds = catalogue.kinds.filter((k) => ["deploy", "approval", "backup"].includes(k.group))
  const form = useAppForm({
    defaultValues,
    onSubmit: ({ value }) => onSave(value.choice, compress(value.events, catalogue, projectKinds), value.min_severity),
  })
  const { choice, events } = useSelector(form.store, (state) => state.values)
  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? null : onClose())}
      size="lg"
      title={`Events from this project to ${channel.name}`}
      submitLabel="Save"
      submitDisabled={choice === "custom" && events.size === 0}
      onSubmit={() => submitDialog(form)}
    >
      <form.AppField name="choice">
        {(field) => (
          <field.Radio
            label="What this project sends"
            name="project-rule-choice"
            options={[
              { value: "default", label: "Follow the organization", description: fallback ? summarize(fallback.events, catalogue) : "The organization sends nothing here." },
              { value: "custom", label: "Choose for this project" },
              { value: "none", label: "Nothing from this project" },
            ]}
          />
        )}
      </form.AppField>
      {choice === "custom" ? (
        <>
          <form.AppField name="events">
            {(field) => <EventPicker catalogue={catalogue} value={field.state.value} onChange={(next) => field.handleChange(() => next)} available={projectKinds} label="Events from this project" />}
          </form.AppField>
          <form.AppField name="min_severity">
            {(field) => <field.Select label="Minimum severity" description="Less serious events are left out." name="project-rule-severity" options={severityOptions} fallback="info" />}
          </form.AppField>
        </>
      ) : null}
    </TaskDialog>
  )
}
