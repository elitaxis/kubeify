"use client"

import type { Route } from "next"
import Link from "next/link"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { FormField, NumberField, SwitchField } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status, type Tone } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { Environment, ItemList, Preview, PreviewSettings } from "@/lib/api/types"
import { invalidate, useApi, useNow } from "@/lib/data"
import { formatRelative } from "@/lib/format"
import styles from "./github.module.css"

// Pull request preview environments are marked by the API (the "pr-" slug prefix is reserved for them).
export function isPreviewEnvironment(environment: Pick<Environment, "preview">): boolean {
  return environment.preview
}

export function PreviewSettingsSection({ environment, canEdit, canReadSecrets }: { environment: Environment; canEdit: boolean; canReadSecrets: boolean }) {
  const path = `/environments/${environment.id}/github/preview-settings`
  const settings = useApi<PreviewSettings>(isPreviewEnvironment(environment) ? null : path)
  if (isPreviewEnvironment(environment)) {
    return <Notice title="This is a preview environment.">Pull request previews are set up on the environment it was copied from.</Notice>
  }
  return (
    <>
      <Section id="previews" title="Pull request previews" layout="aside" description="Each pull request to a GitHub repository deployed here gets its own copy of this environment, removed when the pull request closes.">
        {settings.error && !settings.data ? (
          <LoadError error={settings.error} onRetry={() => settings.reload()} what="preview settings" />
        ) : !settings.data ? (
          <SkeletonLines lines={5} label="Loading preview settings…" />
        ) : (
          <PreviewForm key={JSON.stringify(settings.data)} data={settings.data} path={path} canEdit={canEdit} canReadSecrets={canReadSecrets} />
        )}
      </Section>
      <PreviewList environment={environment} />
    </>
  )
}

function PreviewForm({ data, path, canEdit, canReadSecrets }: { data: PreviewSettings; path: string; canEdit: boolean; canReadSecrets: boolean }) {
  const [draft, setDraft] = useState({
    enabled: data.enabled,
    include_secrets: Boolean(data.include_secrets),
    fork_previews: Boolean(data.fork_previews),
    max_previews: data.max_previews ?? 5,
    ttl_hours: data.ttl_hours ?? 72,
  })
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [pending, setPending] = useState(false)
  const initial = { enabled: data.enabled, include_secrets: Boolean(data.include_secrets), fork_previews: Boolean(data.fork_previews), max_previews: data.max_previews ?? 5, ttl_hours: data.ttl_hours ?? 72 }
  const dirty = JSON.stringify(draft) !== JSON.stringify(initial)
  const set = (patch: Partial<typeof draft>) => setDraft((current) => ({ ...current, ...patch }))
  const off = !canEdit || !draft.enabled

  return (
    <form
      className={styles.stack}
      aria-label="Preview settings"
      onSubmit={async (event) => {
        event.preventDefault()
        setErrors({})
        setPending(true)
        try {
          await api.put(path, draft)
          notify.success(draft.enabled ? "Pull request previews are on" : "Pull request previews are off")
          await invalidate(path)
        } catch (caught) {
          const byField = fieldErrors(caught)
          setErrors(byField)
          if (Object.keys(byField).length === 0) notify.error("Couldn’t save preview settings", { description: caught instanceof ApiError && caught.status === 409 ? "Previews can’t have previews of their own." : errorMessage(caught) })
        } finally {
          setPending(false)
        }
      }}
    >
      {!canEdit ? <p className={styles.note}>Changing previews needs settings:manage here.</p> : null}
      <SwitchField label="Preview pull requests" checked={draft.enabled} onCheckedChange={(checked: boolean) => set({ enabled: checked })} disabled={!canEdit} />
      <div className={styles.pickerRow}>
        <FormField label="Most previews at once" description="1–50." error={errors.max_previews} disabled={off}>
          <NumberField value={draft.max_previews} onValueChange={(value: number | null) => set({ max_previews: value ?? 1 })} min={1} max={50} disabled={off} />
        </FormField>
        <FormField label="Remove after (hours)" description="Without new commits. 1–720." error={errors.ttl_hours} disabled={off}>
          <NumberField value={draft.ttl_hours} onValueChange={(value: number | null) => set({ ttl_hours: value ?? 1 })} min={1} max={720} disabled={off} />
        </FormField>
      </div>
      <SwitchField
        label="Include secrets"
        description={canReadSecrets ? "Only for pull requests from this repository. Forks never get secrets." : "Needs env:read_secret. Only for pull requests from this repository; forks never get secrets."}
        checked={draft.include_secrets}
        onCheckedChange={(checked: boolean) => set({ include_secrets: checked })}
        disabled={off || (!canReadSecrets && !draft.include_secrets)}
      />
      <SwitchField
        label="Preview pull requests from forks"
        description="Fork code runs on your servers. The environment’s allowed sources must also allow fork pull requests."
        checked={draft.fork_previews}
        onCheckedChange={(checked: boolean) => set({ fork_previews: checked })}
        disabled={off}
      />
      {draft.fork_previews && draft.enabled ? <Notice tone="warning" title="Anyone who can open a pull request can run code on your servers.">Previews of forks never receive secrets.</Notice> : null}
      {(initial.enabled && !draft.enabled) || (initial.enabled && draft.enabled && initial.fork_previews && !draft.fork_previews) ? (
        <Notice tone="warning" title="Saving removes live previews these settings no longer allow.">
          {draft.enabled ? "Previews of pull requests from forks are removed with their environments." : "Every preview of this environment is removed with its environment."}
        </Notice>
      ) : null}
      {canEdit ? (
        <div className={styles.actions}>
          <Button type="submit" variant="primary" disabled={!dirty || pending} aria-busy={pending || undefined}>
            Save previews
          </Button>
        </div>
      ) : null}
    </form>
  )
}

const previewTones: Record<string, Tone> = { active: "success", closed: "idle", expired: "idle", skipped: "warning" }

function PreviewList({ environment }: { environment: Environment }) {
  const list = useApi<ItemList<Preview>>(`/environments/${environment.id}/github/previews`)
  const now = useNow(60_000)
  return (
    <Section id="preview-list" title="Previews" description={list.data ? String(list.data.items.filter((item) => item.state === "active").length) + " active" : undefined}>
      {list.error ? (
        <LoadError error={list.error} onRetry={() => list.reload()} what="previews" />
      ) : (
        <DataTable<Preview>
          label="Pull request previews"
          rows={list.data?.items ?? []}
          rowKey={(row) => row.id}
          loading={!list.data}
          empty="No pull request previews yet."
          columns={[
            {
              key: "pr",
              header: "Pull request",
              cell: (row) => (
                <StackedCell
                  primary={
                    <a className="link" href={row.pull_request_url ?? `https://github.com/${row.repository}/pull/${row.pull_request}`} target="_blank" rel="noreferrer">
                      #{row.pull_request}
                      <span className="visually-hidden"> on GitHub</span>
                    </a>
                  }
                  secondary={`${row.head_ref}${row.fork ? " (fork)" : ""}`}
                  mono
                />
              ),
            },
            {
              key: "state",
              header: "State",
              cell: (row) => <Status tone={previewTones[row.state] ?? "idle"} label={row.state.charAt(0).toUpperCase() + row.state.slice(1)} detail={row.note || undefined} />,
            },
            { key: "commit", header: "Commit", cell: (row) => row.head_sha.slice(0, 7), mono: true, muted: true, hideOnNarrow: true },
            {
              key: "open",
              header: "Environment",
              cell: (row) =>
                row.environment_id && row.state === "active" ? (
                  <span className={styles.inline}>
                    <Link href={`/projects/${environment.project_id}?environment=${row.environment_id}` as Route} className="link">
                      Open
                    </Link>
                    {row.url ? (
                      <a className="link" href={row.url} target="_blank" rel="noreferrer">
                        URL
                      </a>
                    ) : null}
                  </span>
                ) : (
                  "—"
                ),
            },
            { key: "age", header: "Age", cell: (row) => formatRelative(row.created_at, now || undefined), muted: true, align: "end", hideOnNarrow: true },
          ]}
        />
      )}
    </Section>
  )
}
