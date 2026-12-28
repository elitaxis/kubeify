import { useSelector } from "@tanstack/react-form"
import { saveForm, useAppForm } from "@/components/ui/app-form"
import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import { Link } from "@/components/ui/link"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { NumberField } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status, type Tone } from "@/components/ui/status"
import { LoadError } from "@/features/shared/load-error"
import { api, ApiError } from "@/lib/api"
import { fieldErrors } from "@/lib/api/messages"
import type { Environment, ItemList, Preview, PreviewSettings } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { formatRelative } from "@/lib/format"
import { useNow } from "@/lib/clock"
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
          <KeepDraft version={JSON.stringify(settings.data)}><PreviewForm data={settings.data} path={path} canEdit={canEdit} canReadSecrets={canReadSecrets} /></KeepDraft>
        )}
      </Section>
      <PreviewList environment={environment} />
    </>
  )
}

// A conflict names no field: the save row says what it means here.
function errorsFor(error: unknown) {
  return error instanceof ApiError && error.status === 409 ? { environment: "Previews can’t have previews of their own." } : fieldErrors(error)
}

function PreviewForm({ data, path, canEdit, canReadSecrets }: { data: PreviewSettings; path: string; canEdit: boolean; canReadSecrets: boolean }) {
  const initial = { enabled: data.enabled, include_secrets: Boolean(data.include_secrets), fork_previews: Boolean(data.fork_previews), max_previews: data.max_previews ?? 5, ttl_hours: data.ttl_hours ?? 72 }
  const form = useAppForm({
    defaultValues: initial,
    onSubmit: async ({ value }) => {
      await api.put(path, value)
      void invalidate(path)
    },
  })
  const draft = useSelector(form.store, (state) => state.values)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  const dirty = JSON.stringify(draft) !== JSON.stringify(initial)
  const off = !canEdit || !draft.enabled

  return (
    <form className={styles.stack} aria-label="Preview settings" onSubmit={saveForm(form, { errorsFor })}>
      {!canEdit ? <p className={styles.note}>Ask an organization admin to change previews.</p> : null}
      <form.AppField name="enabled">{(field) => <field.Switch label="Preview pull requests" disabled={!canEdit} />}</form.AppField>
      <div className={styles.pickerRow}>
        <form.AppField name="max_previews">
          {(field) => (
            <field.Box label="Most previews at once" description="Between 1 and 50." disabled={off}>
              <NumberField value={field.state.value} onValueChange={(value: number | null) => field.handleChange(value ?? 1)} min={1} max={50} disabled={off} />
            </field.Box>
          )}
        </form.AppField>
        <form.AppField name="ttl_hours">
          {(field) => (
            <field.Box label="Remove after" description="If there are no new commits. Between 1 and 720 hours." disabled={off}>
              <NumberField value={field.state.value} onValueChange={(value: number | null) => field.handleChange(value ?? 1)} min={1} max={720} unit="hours" disabled={off} />
            </field.Box>
          )}
        </form.AppField>
      </div>
      <form.AppField name="include_secrets">
        {(field) => (
          <field.Switch
            label="Include secrets"
            description={canReadSecrets ? "Only for pull requests from this repository. Forks never get secrets." : "Your role can’t read secrets. Only for pull requests from this repository; forks never get secrets."}
            disabled={off || (!canReadSecrets && !draft.include_secrets)}
          />
        )}
      </form.AppField>
      <form.AppField name="fork_previews">
        {(field) => (
          <field.Switch
            label="Preview pull requests from forks"
            description="Fork code runs on your servers. The environment’s allowed sources must also allow fork pull requests."
            disabled={off}
          />
        )}
      </form.AppField>
      {draft.fork_previews && draft.enabled ? <Notice tone="warning" title="Anyone who can open a pull request can run code on your servers.">Previews of forks never receive secrets.</Notice> : null}
      {(initial.enabled && !draft.enabled) || (initial.enabled && draft.enabled && initial.fork_previews && !draft.fork_previews) ? (
        <Notice tone="warning" title="Saving removes live previews these settings no longer allow.">
          {draft.enabled ? "Previews of pull requests from forks are removed with their environments." : "Every preview of this environment is removed with its environment."}
        </Notice>
      ) : null}
      <SaveBar canEdit={canEdit} dirty={dirty} pending={pending} primary saveLabel="Save previews" />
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
              header: "Status",
              cell: (row) => <Status tone={previewTones[row.state] ?? "idle"} label={row.state.charAt(0).toUpperCase() + row.state.slice(1)} detail={row.note || undefined} />,
            },
            { key: "commit", header: "Commit", cell: (row) => row.head_sha.slice(0, 7), mono: true, muted: true, hideOnNarrow: true },
            {
              key: "open",
              header: "Environment",
              cell: (row) =>
                row.environment_id && row.state === "active" ? (
                  <span className={styles.inline}>
                    <Link to="/projects/$projectId" params={{ projectId: environment.project_id }} search={{ environment: row.environment_id }} className="link">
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
