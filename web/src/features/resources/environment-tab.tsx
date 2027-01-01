import { useSelector } from "@tanstack/react-form"
import type { TokenInputValue } from "@ui-sdk/react/token-input"
import { ArrowDown, ArrowUp } from "lucide-react"
import { useMemo, useState } from "react"
import { ActionMenu } from "@/components/ui/action-menu"
import { submitDialog, useAppForm } from "@/components/ui/app-form"
import { Button } from "@/components/ui/button"
import { DataTable, type Column } from "@/components/ui/data-table"
import { ConfirmDialog, TaskDialog } from "@/components/ui/dialog"
import { ChangeList } from "@/components/ui/diff-view"
import { ReferenceInput, referenceCodec } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { SecretValue } from "@/components/ui/secret-value"
import { SidePanel } from "@/components/ui/side-panel"
import { SkeletonLines } from "@/components/ui/skeleton"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type {
  ExportResult,
  ItemList,
  ResolvedVariable,
  ResolvedVariables,
  Resource,
  RevealedVariable,
  Variable,
  VariableGroup,
  VariableHistory,
  VariableWriteResult,
} from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { formatRelative } from "@/lib/format"
import { isShortSecretWarning } from "./model"
import { useResource } from "./resource-screen"
import styles from "./resources.module.css"

const NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/

// When a variable is available: while the app is built, while it runs, or both.
function flags(variable: Pick<Variable, "build" | "runtime">): string {
  return variable.build && variable.runtime ? "During build and while running" : variable.build ? "During build" : variable.runtime ? "While running" : "Not available"
}

function tokensToText(value: TokenInputValue): string {
  return value.map((part) => (typeof part === "string" ? part : referenceCodec.format(part))).join("")
}

const revealVariable = async (id: string) => (await api.post<RevealedVariable>(`/variables/${id}/reveal`)).value

export function EnvironmentTab() {
  const { resource, perms } = useResource()
  if (resource.kind === "volume") return <p className={styles.later}>Storage has no variables.</p>
  if (!perms.can("env:read")) return <p className={styles.later}>You don’t have permission to see this resource’s variables. Ask an organization admin.</p>
  return <EnvironmentPanel />
}

function EnvironmentPanel() {
  const { resource, perms } = useResource()
  const ownKey = `/resources/${resource.id}/variables`
  const own = useApi<ItemList<Variable>>(ownKey)
  const resolved = useApi<ResolvedVariables>(`/resources/${resource.id}/variables/resolved`)
  const [editing, setEditing] = useState<Variable | "new" | null>(null)
  const [deleting, setDeleting] = useState<Variable | null>(null)
  const [dialog, setDialog] = useState<"import" | "export" | "history" | null>(null)
  const [warnings, setWarnings] = useState<string[]>([])
  const canWrite = perms.can("env:write")
  const canReveal = perms.can("env:read_secret")
  // Shared groups and the environment's variables get their own tables only when something is there.
  const groups = useGroups()
  const inherited = useApi<ItemList<Variable>>(`/environments/${resource.environment_id}/variables`)
  const inheritsNothing = groups.attached.data?.items.length === 0 && inherited.data?.items.length === 0

  const refresh = (result?: VariableWriteResult) => {
    setWarnings(result?.warnings ?? [])
    return invalidate(ownKey, `/resources/${resource.id}/variables/resolved`, `/resources/${resource.id}/deploy/preview`)
  }

  const columns: Column<Variable>[] = [
    { key: "name", header: "Name", cell: (row) => row.name, mono: true, sortValue: (row) => row.name },
    {
      key: "value",
      header: "Value",
      cell: (row) =>
        row.secret ? (
          <SecretValue label={row.name} onReveal={() => revealVariable(row.id)} canReveal={canReveal} deniedReason="Your role can’t reveal secrets." />
        ) : (
          <span className="mono" translate="no">
            {row.value}
          </span>
        ),
    },
    { key: "flags", header: "Available", cell: (row) => `${flags(row)}${row.secret ? ", secret" : ""}`, muted: true, hideOnNarrow: true },
    { key: "updated", header: "Updated", cell: (row) => formatRelative(row.updated_at), muted: true, align: "end", hideOnNarrow: true, sortValue: (row) => row.updated_at },
    ...(canWrite
      ? [
          {
            key: "actions",
            header: "",
            align: "end" as const,
            width: "3rem",
            cell: (row: Variable) => (
              <ActionMenu
                label={`Actions for ${row.name}`}
                items={[
                  { id: "edit", label: "Edit…", onSelect: () => setEditing(row) },
                  { id: "delete", label: "Delete…", danger: true, separated: true, onSelect: () => setDeleting(row) },
                ]}
              />
            ),
          },
        ]
      : []),
  ]

  const menu = [
    ...(canWrite ? [{ id: "import", label: "Import .env…", onSelect: () => setDialog("import") }] : []),
    { id: "export", label: "Export .env…", onSelect: () => setDialog("export") },
    { id: "history", label: "Change history", onSelect: () => setDialog("history") },
  ]

  return (
    <div className={styles.panel}>
      <p className={styles.settingsNote}>Variables are named settings, such as a database address or an API key. Mark sensitive values as secrets.</p>
      {warnings.length > 0 ? (
        <Notice tone="warning" title={warnings.every(isShortSecretWarning) ? "Saved, but not masked in logs" : "Saved, but a deploy would fail until this is fixed"} live>
          {warnings.join(" ")}
        </Notice>
      ) : null}
      {resolved.data?.errors.length ? (
        <Notice tone="danger" title={resolved.data.errors.length === 1 ? "1 variable points to something that doesn’t exist" : `${resolved.data.errors.length} variables point to something that doesn’t exist`}>
          {resolved.data.errors.map((problem) => problem.message).join(" ")}
        </Notice>
      ) : null}
      <Section
        id="variables"
        title="Set on this app"
        actions={
          <span className={styles.inline}>
            {canWrite ? (
              <Button size="sm" onClick={() => setEditing("new")}>
                Add variable
              </Button>
            ) : null}
            <ActionMenu label="More variable actions" items={menu} />
          </span>
        }
      >
        {own.error ? (
          <LoadError error={own.error} onRetry={() => own.reload()} what="variables" />
        ) : (
          <DataTable
            label={`Variables of ${resource.name}`}
            columns={columns}
            rows={own.data?.items ?? []}
            rowKey={(row) => row.id}
            loading={own.loading && !own.data}
            empty="No variables set on this app yet. Variables from shared groups and the environment are listed below."
          />
        )}
        <p className={styles.tableNote}>
          To use another app’s variable, type <span className="mono">{"${{ api.NAME }}"}</span> in a value, or type $ to pick one. Changes apply with the next deploy.
        </p>
        {inheritsNothing ? (
          <p className={styles.tableNote}>
            No shared groups or environment variables apply here.
            {groups.canAttach ? (
              <>
                {" "}
                <button type="button" className={`link ${styles.linkButton}`} onClick={() => groups.setPicking(true)}>
                  Attach a shared group
                </button>
              </>
            ) : null}
          </p>
        ) : null}
      </Section>
      <AttachedGroups groups={groups} visible={(groups.attached.data?.items.length ?? 0) > 0} />
      {(inherited.data?.items.length ?? 0) > 0 || inherited.error ? <Inherited vars={inherited} /> : null}
      <Effective resolved={resolved.data?.items} loading={resolved.loading && !resolved.data} error={resolved.error} onRetry={() => resolved.reload()} />
      {editing ? (
        <VariableDialog
          key={editing === "new" ? "new" : editing.id}
          variable={editing === "new" ? null : editing}
          existing={own.data?.items ?? []}
          resolved={resolved.data?.items ?? []}
          onClose={() => setEditing(null)}
          onSaved={refresh}
        />
      ) : null}
      {deleting ? (
        <ConfirmDialog
          open
          onOpenChange={(open) => (open ? undefined : setDeleting(null))}
          title={`Delete ${deleting.name}?`}
          description="It is removed from the next deploy. Variables that point to it stop working, and the change history keeps its old value (except for secrets)."
          confirmLabel="Delete variable"
          tone="danger"
          onConfirm={async () => {
            await api.delete(`/variables/${deleting.id}`)
            announce(`Deleted ${deleting.name}`)
            setDeleting(null)
            await refresh()
          }}
        />
      ) : null}
      <ImportDialog open={dialog === "import"} onOpenChange={(open) => setDialog(open ? "import" : null)} onImported={refresh} />
      <ExportDialog open={dialog === "export"} onOpenChange={(open) => setDialog(open ? "export" : null)} canReveal={canReveal} />
      <HistoryPanel open={dialog === "history"} onOpenChange={(open) => setDialog(open ? "history" : null)} />
    </div>
  )
}

function referenceItems(resolved: readonly ResolvedVariable[], resources: readonly Resource[], self: string) {
  const items = resolved.map((item) => ({
    value: item.source.kind === "environment" ? `environment.${item.name}` : item.source.kind === "group" ? `shared.${item.source.slug}.${item.name}` : item.name,
    label: item.source.kind === "environment" ? `environment.${item.name}` : item.source.kind === "group" ? `shared.${item.source.slug}.${item.name}` : item.name,
  }))
  for (const other of resources) {
    if (other.slug === self || other.kind === "volume") continue
    const names = other.kind === "database" ? ["DATABASE_URL", "KUBEIFY_HOSTNAME"] : ["KUBEIFY_HOSTNAME"]
    for (const name of names) items.push({ value: `${other.slug}.${name}`, label: `${other.slug}.${name}` })
  }
  const seen = new Set<string>()
  return items.filter((item) => {
    if (seen.has(item.value)) return false
    seen.add(item.value)
    return true
  })
}

function variableErrors(error: unknown) {
  const byField = fieldErrors(error)
  if (error instanceof ApiError && error.status === 409) byField.name ??= "A variable with this name already exists here."
  return byField
}

function VariableDialog({
  variable,
  existing,
  resolved,
  onClose,
  onSaved,
}: {
  variable: Variable | null
  existing: readonly Variable[]
  resolved: readonly ResolvedVariable[]
  onClose: () => void
  onSaved: (result: VariableWriteResult) => Promise<void>
}) {
  const { resource } = useResource()
  const siblings = useApi<ItemList<Resource>>(`/environments/${resource.environment_id}/resources`)
  const form = useAppForm({
    defaultValues: {
      name: variable?.name ?? "",
      value: variable?.secret ? "" : (variable?.value ?? ""),
      secret: variable?.secret ?? false,
      build: variable?.build ?? false,
      runtime: variable?.runtime ?? true,
    },
    onSubmit: async ({ value: { value, secret, build, runtime, ...draft } }) => {
      const name = draft.name.trim()
      const body = variable
        ? {
            ...(name !== variable.name ? { name } : {}),
            ...(variable.secret && secret && value === "" ? {} : { value }),
            secret,
            build,
            runtime,
          }
        : { name, value, secret, build, runtime }
      const result = variable
        ? await api.patch<VariableWriteResult>(`/variables/${variable.id}`, body)
        : await api.post<VariableWriteResult>(`/resources/${resource.id}/variables`, body)
      announce(variable ? `Saved ${name}` : `Added ${name}`)
      await onSaved(result)
    },
  })
  const { name, value, secret, build, runtime } = useSelector(form.store, (state) => state.values)
  const submittingOrSaved = useSelector(form.store, (state) => state.isSubmitting || state.isSubmitSuccessful)
  const references = useMemo(() => referenceItems(resolved, siblings.data?.items ?? [], resource.slug), [resolved, siblings.data, resource.slug])

  const trimmed = name.trim()
  const nameError = trimmed && !NAME_RE.test(trimmed) ? "Use letters, digits and _ only, and don’t start with a digit." : trimmed.startsWith("KUBEIFY_") ? "Names starting with KUBEIFY_ are reserved." : undefined
  const duplicate = !variable && !submittingOrSaved && existing.some((item) => item.name === trimmed) ? "A variable with this name already exists here." : undefined
  const keepSecret = Boolean(variable?.secret && secret && value === "")
  const changes = variable
    ? [
        ...(trimmed !== variable.name ? [{ key: "name", from: variable.name, to: trimmed }] : []),
        ...(!keepSecret && (variable.secret || secret ? value !== "" || secret !== variable.secret : value !== (variable.value ?? ""))
          ? [{ key: trimmed || variable.name, from: variable.secret ? "secret" : (variable.value ?? ""), to: secret ? "new secret value" : value }]
          : []),
        ...(flags({ build, runtime }) !== flags(variable) ? [{ key: "available", from: flags(variable), to: flags({ build, runtime }) }] : []),
        ...(secret !== variable.secret ? [{ key: "secret", from: variable.secret ? "yes" : "no", to: secret ? "yes" : "no" }] : []),
      ]
    : []

  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? undefined : onClose())}
      size="lg"
      title={variable ? `Edit ${variable.name}` : "Add variable"}
      description={variable?.secret ? "Leave the value empty to keep the saved secret." : undefined}
      submitLabel={variable ? "Save variable" : "Add variable"}
      submitDisabled={!trimmed || Boolean(nameError || duplicate) || (Boolean(variable) && changes.length === 0)}
      onSubmit={() => submitDialog(form, { errorsFor: variableErrors })}
    >
      <form.AppField name="name">
        {(field) => <field.Text label="Name" error={nameError ?? duplicate} mono spellCheck={false} autoCapitalize="off" autoFocus={!variable} placeholder="DATABASE_URL" name="variable-name" />}
      </form.AppField>
      <form.AppField name="value">
        {(field) =>
          secret ? (
            <field.Text label="Value" description={variable?.secret ? "Leave empty to keep the stored value." : undefined} mono type="password" autoComplete="new-password" name="variable-value" />
          ) : (
            <field.Box
              label="Value"
              description={
                <>
                  Type $ to use another variable’s value, for example <span className="mono">{"${{ other-app.NAME }}"}</span>.
                </>
              }
            >
              <ReferenceInput references={references} defaultValue={referenceCodec.parse(value)} onValueChange={(next) => field.handleChange(tokensToText(next))} placeholder="Value" />
            </field.Box>
          )
        }
      </form.AppField>
      <form.AppField name="secret">
        {(field) => <field.Switch label="Secret" description="Stored encrypted and hidden everywhere, including logs. Revealing it is recorded in the audit log." />}
      </form.AppField>
      <form.AppField name="build">{(field) => <field.Checkbox label="Available during the build" description="A secret is passed to the build as a build secret." />}</form.AppField>
      <form.AppField name="runtime">{(field) => <field.Checkbox label="Available while the app runs" />}</form.AppField>
      {changes.length > 0 ? (
        <div>
          <p className={styles.note}>What changes with the next deploy</p>
          <ChangeList label="Variable changes" changes={changes} />
        </div>
      ) : null}
    </TaskDialog>
  )
}

function ImportDialog({ open, onOpenChange, onImported }: { open: boolean; onOpenChange: (open: boolean) => void; onImported: (result: VariableWriteResult) => Promise<void> }) {
  const { resource } = useResource()
  const form = useAppForm({
    defaultValues: { dotenv: "", secret: false, overwrite: false, build: false },
    onSubmit: async ({ value }) => {
      const result = await api.post<VariableWriteResult>(`/resources/${resource.id}/variables/import`, { ...value, runtime: true })
      announce(result.items.length === 1 ? "Imported 1 variable" : `Imported ${result.items.length} variables`)
      await onImported(result)
    },
  })
  const text = useSelector(form.store, (state) => state.values.dotenv)
  const lines = text.split("\n").filter((line) => /^\s*(export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=/.test(line)).length
  return (
    <TaskDialog
      open={open}
      onOpenChange={(next) => {
        if (next) form.setFieldValue("dotenv", "")
        onOpenChange(next)
      }}
      size="lg"
      title="Import .env"
      description="One NAME=value per line. Quotes, “export” and comments are fine."
      submitLabel={lines ? `Import ${lines} ${lines === 1 ? "variable" : "variables"}` : "Import"}
      submitDisabled={lines === 0}
      onSubmit={() => submitDialog(form)}
    >
      <form.AppField name="dotenv">
        {(field) => <field.Code label="Contents" rows={10} spellCheck={false} name="dotenv" placeholder={"DATABASE_URL=postgres://…\nLOG_LEVEL=info"} />}
      </form.AppField>
      <form.AppField name="secret">{(field) => <field.Checkbox label="Store new variables as secrets" />}</form.AppField>
      <form.AppField name="build">{(field) => <field.Checkbox label="Also available during the build" />}</form.AppField>
      <form.AppField name="overwrite">{(field) => <field.Checkbox label="Replace variables that already exist" description="Otherwise they are skipped." />}</form.AppField>
    </TaskDialog>
  )
}

function ExportDialog({ open, onOpenChange, canReveal }: { open: boolean; onOpenChange: (open: boolean) => void; canReveal: boolean }) {
  const { resource } = useResource()
  const form = useAppForm({
    defaultValues: { reveal: false },
    onSubmit: async ({ value }) => {
      const result = await api.get<ExportResult>(`/resources/${resource.id}/variables/export`, { query: { reveal: value.reveal || undefined } })
      const url = URL.createObjectURL(new Blob([result.dotenv], { type: "text/plain" }))
      const link = document.createElement("a")
      link.href = url
      link.download = `${resource.slug}.env`
      link.click()
      URL.revokeObjectURL(url)
    },
  })
  return (
    <TaskDialog
      open={open}
      onOpenChange={onOpenChange}
      title="Export .env"
      description="Downloads the variables set on this app."
      submitLabel="Download"
      onSubmit={() => submitDialog(form)}
    >
      {canReveal ? (
        <form.AppField name="reveal">
          {(field) => <field.Checkbox label="Include secret values" description="Recorded in the audit log. Otherwise secrets are left empty." />}
        </form.AppField>
      ) : (
        <p className={styles.muted}>Secret values are left empty because your role can’t reveal secrets.</p>
      )}
    </TaskDialog>
  )
}

function HistoryPanel({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { resource } = useResource()
  const history = useApi<VariableHistory>(open ? `/resources/${resource.id}/variables/history` : null)
  return (
    <SidePanel open={open} onOpenChange={onOpenChange} title="Change history" description={`Variables of ${resource.name}, newest first`}>
      {history.error ? (
        <LoadError error={history.error} onRetry={() => history.reload()} what="the history" />
      ) : !history.data ? (
        <SkeletonLines lines={5} label="Loading history…" />
      ) : history.data.items.length === 0 ? (
        <p className={styles.muted}>No changes yet.</p>
      ) : (
        <DataTable
          label="Variable changes"
          dense
          rows={history.data.items}
          rowKey={(row) => String(row.id)}
          columns={[
            {
              key: "change",
              header: "Change",
              cell: (row) => (
                <span>
                  <span className="mono">{row.name}</span> {row.action === "create" ? "added" : row.action === "delete" ? "deleted" : "changed"}
                  {!row.secret && row.action === "update" && row.old_value !== row.new_value ? (
                    <span className={styles.muted}>
                      {" "}
                      {row.old_value ?? "—"} → {row.new_value ?? "—"}
                    </span>
                  ) : null}
                </span>
              ),
            },
            { key: "who", header: "Changed by", cell: (row) => row.actor_label, muted: true },
            { key: "when", header: "When", cell: (row) => formatRelative(row.at), muted: true, align: "end" },
          ]}
        />
      )}
    </SidePanel>
  )
}

function useGroups() {
  const { resource, perms } = useResource()
  const key = `/resources/${resource.id}/variable-groups`
  const attached = useApi<ItemList<VariableGroup>>(key)
  const all = useApi<ItemList<VariableGroup>>(`/orgs/${resource.org_id}/variable-groups`)
  const [picking, setPicking] = useState(false)
  const canWrite = perms.can("env:write")
  const groups = attached.data?.items ?? []
  const available = (all.data?.items ?? []).filter((group) => (!group.project_id || group.project_id === resource.project_id) && !groups.some((item) => item.id === group.id))
  return { key, attached, all, picking, setPicking, canWrite, groups, available, canAttach: canWrite && available.length > 0 }
}

function AttachedGroups({ groups: state, visible }: { groups: ReturnType<typeof useGroups>; visible: boolean }) {
  const { resource } = useResource()
  const { key, attached, all, picking, setPicking, canWrite, groups, available } = state
  const save = async (ids: string[], message: string) => {
    try {
      await api.put(key, { group_ids: ids })
      announce(message)
      await invalidate(key, `/resources/${resource.id}/variables/resolved`, `/resources/${resource.id}/deploy/preview`)
    } catch (caught) {
      notify.error("Couldn’t change the groups", { description: errorMessage(caught) })
    }
  }
  const form = useAppForm({
    defaultValues: { group_id: null as string | null },
    onSubmit: async ({ value }) => {
      if (value.group_id) await save([...groups.map((group) => group.id), value.group_id], "Group attached")
    },
  })
  const choice = useSelector(form.store, (state) => state.values.group_id)
  const move = (index: number, by: number) => {
    const ids = groups.map((group) => group.id)
    const [item] = ids.splice(index, 1)
    if (!item) return
    ids.splice(index + by, 0, item)
    void save(ids, "Order saved")
  }

  const picker = (
    <TaskDialog
      open={picking}
      onOpenChange={setPicking}
      title="Attach a shared group"
      description="Its variables apply to this app. They override the environment’s and are overridden by the app’s own."
      submitLabel="Attach"
      submitDisabled={!choice}
      onSubmit={() => submitDialog(form)}
    >
      <form.AppField name="group_id">
        {(field) => <field.Select label="Group" options={available.map((group) => ({ value: group.id, label: `${group.name} (${group.project_id ? "project" : "organization"})` }))} />}
      </form.AppField>
    </TaskDialog>
  )
  if (!visible) return picker
  return (
    <Section
      id="shared-groups"
      title="Shared groups"
      actions={
        canWrite && available.length > 0 ? (
          <Button size="sm" onClick={() => {
              form.reset()
              setPicking(true)
            }}>
            Attach group
          </Button>
        ) : undefined
      }
    >
      <DataTable
        label="Attached variable groups"
        dense
        rows={groups}
        rowKey={(row) => row.id}
        loading={attached.loading && !attached.data}
        empty={(all.data?.items.length ?? 0) === 0 ? "This organization has no shared variable groups." : "No shared groups attached. If names clash, later groups win, and this app’s own variables win over all."}
        columns={[
          { key: "name", header: "Group", cell: (row) => row.name },
          { key: "slug", header: "Reference", cell: (row) => `shared.${row.slug}.NAME`, mono: true, muted: true, hideOnNarrow: true },
          { key: "level", header: "Shared with", cell: (row) => (row.project_id ? "This project" : "The organization"), muted: true, hideOnNarrow: true },
          ...(canWrite
            ? [
                {
                  key: "actions",
                  header: "",
                  align: "end" as const,
                  cell: (row: VariableGroup) => {
                    const index = groups.findIndex((group) => group.id === row.id)
                    return (
                      <span className={styles.reorder}>
                        <Button variant="ghost" size="sm" iconOnly aria-label={`Move ${row.name} up`} disabled={index === 0} onClick={() => move(index, -1)}>
                          <ArrowUp aria-hidden="true" />
                        </Button>
                        <Button variant="ghost" size="sm" iconOnly aria-label={`Move ${row.name} down`} disabled={index === groups.length - 1} onClick={() => move(index, 1)}>
                          <ArrowDown aria-hidden="true" />
                        </Button>
                        <Button variant="ghost" size="sm" onClick={() => void save(groups.filter((group) => group.id !== row.id).map((group) => group.id), `Detached ${row.name}`)}>
                          Detach
                        </Button>
                      </span>
                    )
                  },
                },
              ]
            : []),
        ]}
      />
      {picker}
    </Section>
  )
}

function Inherited({ vars }: { vars: ReturnType<typeof useApi<ItemList<Variable>>> }) {
  const { perms } = useResource()
  const canReveal = perms.can("env:read_secret")
  return (
    <Section id="inherited" title="Set for the environment" description="Shared by every app in this environment. You can’t edit them here.">
      {vars.error ? (
        <LoadError error={vars.error} onRetry={() => vars.reload()} what="environment variables" />
      ) : (
        <DataTable
          label="Environment variables"
          dense
          rows={vars.data?.items ?? []}
          rowKey={(row) => row.id}
          loading={vars.loading && !vars.data}
          empty="The environment defines no variables."
          columns={[
            { key: "name", header: "Name", cell: (row) => row.name, mono: true },
            {
              key: "value",
              header: "Value",
              cell: (row) =>
                row.secret ? (
                  <SecretValue label={row.name} onReveal={() => revealVariable(row.id)} canReveal={canReveal} deniedReason="Your role can’t reveal secrets." />
                ) : (
                  <span className="mono">{row.value}</span>
                ),
            },
            { key: "flags", header: "Available", cell: (row) => flags(row), muted: true, hideOnNarrow: true },
          ]}
        />
      )}
    </Section>
  )
}

const sourceLabel = (item: ResolvedVariable) =>
  item.source.kind === "group" ? `Shared group ${item.source.slug}` : item.source.kind === "environment" ? "Environment" : item.source.kind === "builtin" ? "Kubeify" : "This app"

function Effective({ resolved, loading, error, onRetry }: { resolved?: ResolvedVariable[]; loading: boolean; error: unknown; onRetry: () => void }) {
  const { resource } = useResource()
  return (
    <Section id="effective" title="What the next deploy uses" description="All sources combined. If names clash, this app’s own value wins, then shared groups, then the environment.">
      {error ? (
        <LoadError error={error} onRetry={onRetry} what="the effective variables" />
      ) : (
        <DataTable
          label={`Effective variables of ${resource.name}`}
          dense
          rows={resolved ?? []}
          rowKey={(row) => row.name}
          loading={loading}
          columns={[
            { key: "name", header: "Name", cell: (row) => row.name, mono: true, sortValue: (row) => row.name },
            { key: "value", header: "Value", cell: (row) => (row.secret ? <span className={styles.faint}>Secret</span> : <span className="mono">{row.value}</span>) },
            { key: "source", header: "From", cell: sourceLabel, muted: true, sortValue: sourceLabel },
            { key: "flags", header: "Available", cell: (row) => flags(row), muted: true, hideOnNarrow: true },
          ]}
        />
      )}
    </Section>
  )
}

