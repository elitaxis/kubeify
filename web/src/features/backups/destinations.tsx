"use client"

import Link from "next/link"
import { useSearchParams } from "next/navigation"
import { useMemo, useState } from "react"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { DestructiveConfirm, DialogDone, TaskDialog } from "@/components/ui/dialog"
import { Disclosure } from "@/components/ui/disclosure"
import { EmptyState } from "@/components/ui/empty-state"
import { FormField, NumberField, SelectInput, Segmented, SwitchField, TextInput, CodeEditor } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { Server } from "@/lib/api/types"
import { invalidate, useApi, useNow } from "@/lib/data"
import { plural } from "@/lib/format"
import { useWorkspace } from "@/lib/workspace"
import { BackupsFrame } from "./frame"
import { pathErrors, type FieldErrors } from "@/features/resources/spec-fields"
import {
  backupRoutes,
  destinationsPath,
  destinationWhere,
  kindLabel,
  kindLabels,
  lastTest,
  mentionsPrivateEndpoints,
  usageWords,
  type Destination,
  type DestinationInput,
  type DestinationKind,
  type DestinationList,
  type DestinationScope,
  type TestOutcome,
} from "./model"
import styles from "./backups.module.css"

export function useDestinations(scope: DestinationScope | null) {
  return useApi<DestinationList>(scope ? destinationsPath(scope) : null)
}

export function useServers() {
  return useApi<Server[]>("/servers")
}

function serverLabel(servers: readonly Server[], id: string | null | undefined): string | undefined {
  return id ? servers.find((server) => server.id === id)?.name : undefined
}

export interface DestinationsSectionProps {
  scope: DestinationScope
  canManage: boolean
  // Instance admins get a link to the private-endpoint setting when a test is refused for it.
  instanceAdmin: boolean
  title?: string
  description?: string
  // Open the form on arrival (from "Add destination" elsewhere).
  startAdding?: boolean
  // The page head owns the primary "Add destination"; the section then shows no button of its own.
  adding?: boolean
  onAddingChange?: (adding: boolean) => void
}

export function DestinationsSection({ scope, canManage, instanceAdmin, title = "Destinations", description, startAdding = false, adding: addingProp, onAddingChange }: DestinationsSectionProps) {
  const list = useDestinations(scope)
  const servers = useServers()
  const [ownAdding, setOwnAdding] = useState(startAdding)
  const adding = addingProp ?? ownAdding
  const setAdding = (next: boolean) => {
    setOwnAdding(next)
    onAddingChange?.(next)
  }
  return (
    <Section
      id={scope.kind === "org" ? "destinations" : "instance-destinations"}
      title={title}
      description={description ?? (list.data?.items.length ? String(list.data.items.length) : undefined)}
      actions={
        canManage && addingProp === undefined && (list.data?.items.length ?? 0) > 0 ? (
          <Button size="sm" onClick={() => setAdding(true)}>
            Add destination
          </Button>
        ) : undefined
      }
    >
      {list.error ? (
        <LoadError error={list.error} onRetry={() => list.reload()} what="destinations" />
      ) : list.data && list.data.items.length === 0 ? (
        <EmptyState
          id={`${scope.kind}-destinations-empty`}
          label="No destinations yet"
          action={canManage ? { label: "Add destination", onAction: () => setAdding(true), secondary: scope.kind === "instance" } : { label: "Add destination", unavailableReason: "Ask an organization admin to add one." }}
        >
          {scope.kind === "org"
            ? "Choose where encrypted backups are stored: S3-compatible storage, SFTP, a server’s disk or another server."
            : "Kubeify’s own backups need a destination that survives this machine: S3-compatible storage, SFTP or a disk you can move."}
        </EmptyState>
      ) : (
        <DestinationsTable rows={list.data?.items ?? []} loading={list.loading && !list.data} servers={servers.data ?? []} canManage={canManage} instanceAdmin={instanceAdmin} scope={scope} />
      )}
      {adding ? <DestinationDialog scope={scope} servers={servers.data ?? []} instanceAdmin={instanceAdmin} onClose={() => setAdding(false)} /> : null}
    </Section>
  )
}

export function DestinationsTable({
  rows,
  loading,
  servers,
  canManage,
  instanceAdmin,
  scope,
}: {
  rows: readonly Destination[]
  loading: boolean
  servers: readonly Server[]
  canManage: boolean
  instanceAdmin: boolean
  scope: DestinationScope
}) {
  const now = useNow(30_000)
  const [editing, setEditing] = useState<Destination | null>(null)
  const [testing, setTesting] = useState<Destination | null>(null)
  const [deleting, setDeleting] = useState<Destination | null>(null)
  return (
    <>
      <DataTable<Destination>
        label="Destinations"
        rows={rows}
        rowKey={(row) => row.id}
        loading={loading}
        onRowSelect={canManage ? (row) => setEditing(row) : undefined}
        columns={[
          { key: "name", header: "Name", cell: (row) => <StackedCell primary={<span translate="no">{row.name}</span>} secondary={kindLabel(row.kind)} />, sortValue: (row) => row.name },
          { key: "where", header: "Where", cell: (row) => <span className={styles.mono}>{destinationWhere(row, serverLabel(servers, row.server_id))}</span>, hideOnNarrow: true },
          {
            key: "test",
            header: "Connection",
            cell: (row) => {
              const test = lastTest(row, now || undefined)
              return <Status tone={test.tone} label={test.label} detail={test.detail} />
            },
          },
          { key: "usage", header: "Used by", cell: (row) => usageWords(row), muted: true, hideOnNarrow: true },
          {
            key: "actions",
            header: "",
            align: "end",
            width: "3rem",
            cell: (row) =>
              canManage ? (
                <ActionMenu
                  label={`Actions for ${row.name}`}
                  items={[
                    { id: "test", label: "Test connection", onSelect: () => setTesting(row) },
                    { id: "edit", label: "Edit…", onSelect: () => setEditing(row) },
                    { id: "delete", label: "Delete…", danger: true, separated: true, onSelect: () => setDeleting(row) },
                  ]}
                />
              ) : null,
          },
        ]}
      />
      {editing ? <DestinationDialog key={editing.id} scope={scope} destination={editing} servers={servers} instanceAdmin={instanceAdmin} onClose={() => setEditing(null)} /> : null}
      {testing ? <TestDialog destination={testing} instanceAdmin={instanceAdmin} scope={scope} onClose={() => setTesting(null)} /> : null}
      {deleting ? (
        <DestructiveConfirm
          trigger={false}
          open
          onOpenChange={(open) => (open ? undefined : setDeleting(null))}
          resourceName={deleting.name}
          resourceKind="destination"
          actionLabel="Delete destination"
          consequences={deleteConsequences(deleting)}
          description="Kubeify forgets this destination. Here’s what happens:"
          onConfirm={async () => {
            await api.delete(`/backup-destinations/${deleting.id}`, undefined, { query: { confirm: deleting.name } })
            announce(`Deleted ${deleting.name}`)
            setDeleting(null)
            await invalidate(destinationsPath(scope), "/backups", "/resources")
          }}
        />
      ) : null}
    </>
  )
}

function deleteConsequences(destination: Destination): string[] {
  const { policies, stored_backups, schedules, self_backups } = destination.usage
  const out: string[] = []
  if (policies > 0) {
    const named = schedules.map((s) => `${s.resource_name} · ${s.name}`)
    const more = policies - named.length
    const list = named.length ? `: ${named.join(", ")}${more > 0 ? ` and ${plural(more, "more")}` : ""}` : ""
    out.push(`${plural(policies, "schedule")} stop writing here${list}. A schedule with no other destination fails until you pick one.`)
  } else out.push("No schedule writes here.")
  if (self_backups) out.push("Kubeify’s own backups stop writing here.")
  if (stored_backups > 0) out.push(`Kubeify forgets the copies of ${plural(stored_backups, "backup")} stored here; the files stay in the storage.`)
  out.push("Its credentials are deleted.")
  return out
}

interface FormState {
  name: string
  kind: DestinationKind
  serverId: string | null
  endpoint: string
  region: string
  bucket: string
  prefix: string
  pathStyle: boolean
  accessKeyId: string
  secretAccessKey: string
  caPem: string
  host: string
  port: number | null
  username: string
  auth: "password" | "key"
  password: string
  privateKey: string
  remotePath: string
  hostKey: string
  localPath: string
}

function initialState(destination?: Destination): FormState {
  const config = (destination?.config ?? {}) as Record<string, unknown>
  const text = (key: string) => (typeof config[key] === "string" ? (config[key] as string) : "")
  return {
    name: destination?.name ?? "",
    kind: (destination?.kind as DestinationKind) ?? "s3",
    serverId: destination?.server_id ?? null,
    endpoint: text("endpoint"),
    region: text("region"),
    bucket: text("bucket"),
    prefix: text("prefix"),
    pathStyle: config.path_style === true,
    accessKeyId: text("access_key_id"),
    secretAccessKey: "",
    caPem: text("ca_pem"),
    host: text("host"),
    port: typeof config.port === "number" ? config.port : 22,
    username: text("username"),
    auth: config.private_key_set === true && config.password_set !== true ? "key" : "password",
    password: "",
    privateKey: "",
    remotePath: text("path"),
    hostKey: text("host_key"),
    localPath: text("path"),
  }
}

function buildInput(state: FormState): DestinationInput {
  switch (state.kind) {
    case "s3":
      return {
        kind: "s3",
        endpoint: state.endpoint.trim(),
        region: state.region.trim(),
        bucket: state.bucket.trim(),
        prefix: state.prefix.trim(),
        path_style: state.pathStyle,
        access_key_id: state.accessKeyId.trim(),
        secret_access_key: state.secretAccessKey ? state.secretAccessKey : null,
        ca_pem: state.caPem.trim() ? state.caPem : null,
      }
    case "sftp":
      return {
        kind: "sftp",
        host: state.host.trim(),
        port: state.port ?? 22,
        username: state.username.trim(),
        path: state.remotePath.trim(),
        host_key: state.hostKey.trim() ? state.hostKey.trim() : null,
        password: state.auth === "password" && state.password ? state.password : null,
        private_key: state.auth === "key" && state.privateKey ? state.privateKey : null,
      }
    case "local":
      return { kind: "local", path: state.localPath.trim() }
    case "mesh":
      return { kind: "mesh" }
  }
}

// Quick checks before the server's; its own field errors land in the same places.
function localProblems(state: FormState, editing: boolean, secrets: Record<string, boolean>): FieldErrors {
  const out: FieldErrors = {}
  if (!state.name.trim()) out.name = "Enter a name."
  switch (state.kind) {
    case "s3":
      if (!/^https?:\/\/[^/\s]+\/?$/.test(state.endpoint.trim())) out.endpoint = "Use the storage address only, like https://s3.us-east-1.amazonaws.com."
      if (!state.region.trim()) out.region = "Enter the signing region (auto for R2)."
      if (!/^[a-z0-9][a-z0-9.-]{2,62}$/.test(state.bucket.trim())) out.bucket = "3–63 lowercase letters, digits, dots and dashes."
      if (!state.accessKeyId.trim()) out.access_key_id = "Enter the access key ID."
      if (!state.secretAccessKey && !(editing && secrets.secret_access_key_set)) out.secret_access_key = "Enter the secret access key."
      break
    case "sftp":
      if (!state.host.trim()) out.host = "Enter the host."
      if (!state.username.trim()) out.username = "Enter the user."
      if (!state.remotePath.trim()) out.path = "Enter the remote directory."
      if (state.auth === "password" && !state.password && !(editing && secrets.password_set)) out.password = "Enter the password, or use a private key."
      if (state.auth === "key" && !state.privateKey && !(editing && secrets.private_key_set)) out.private_key = "Paste an unencrypted OpenSSH private key."
      break
    case "local":
      if (!state.serverId) out.server_id = "Choose the server whose disk holds the backups."
      if (!state.localPath.trim().startsWith("/")) out.path = "Use an absolute path, like /srv/backups."
      break
    case "mesh":
      if (!state.serverId) out.server_id = "Choose the server that stores the backups."
      break
  }
  return out
}

function fieldError(errors: FieldErrors, ...keys: string[]): string | undefined {
  for (const key of keys) {
    const hit = errors[key] ?? errors[`config/${key}`]
    if (hit) return hit
  }
  return undefined
}

export function DestinationDialog({
  scope,
  destination,
  servers,
  instanceAdmin,
  onClose,
}: {
  scope: DestinationScope
  destination?: Destination
  servers: readonly Server[]
  instanceAdmin: boolean
  onClose: () => void
}) {
  const editing = Boolean(destination)
  const [state, setState] = useState<FormState>(() => initialState(destination))
  const [errors, setErrors] = useState<FieldErrors>({})
  const [saved, setSaved] = useState<Destination | null>(null)
  const [replace, setReplace] = useState<Record<string, boolean>>({})
  const secrets = useMemo(() => {
    const config = (destination?.config ?? {}) as Record<string, unknown>
    return { secret_access_key_set: config.secret_access_key_set === true, password_set: config.password_set === true, private_key_set: config.private_key_set === true }
  }, [destination])
  const set = <K extends keyof FormState>(key: K, value: FormState[K]) => setState((current) => ({ ...current, [key]: value }))
  const serverOptions = servers.filter((server) => !server.removed_at).map((server) => ({ value: server.id, label: server.name }))
  const kinds = (Object.keys(kindLabels) as DestinationKind[]).filter((kind) => scope.kind === "org" || kind !== "mesh" || editing)

  if (saved) {
    return (
      <TestDialog
        destination={saved}
        scope={scope}
        instanceAdmin={instanceAdmin}
        onClose={onClose}
        title={`${editing ? "Saved" : "Added"} ${saved.name}`}
        intro="Test the connection now: Kubeify writes, reads back and deletes a small file there."
      />
    )
  }

  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? undefined : onClose())}
      size="lg"
      title={destination ? `Edit ${destination.name}` : "Add destination"}
      description={scope.kind === "instance" ? "For Kubeify’s own backups. Choose storage that survives this machine." : "Backups are compressed and encrypted on the server before they are written here."}
      submitLabel={destination ? "Save destination" : "Add destination"}
      onSubmit={async () => {
        const problems = localProblems(state, editing, secrets)
        setErrors(problems)
        if (Object.keys(problems).length) return false
        try {
          const config = buildInput(state)
          const result = destination
            ? await api.patch<Destination>(`/backup-destinations/${destination.id}`, { name: state.name.trim(), config })
            : await api.post<Destination>(destinationsPath(scope), { name: state.name.trim(), server_id: state.kind === "local" || state.kind === "mesh" ? state.serverId : null, config })
          await invalidate(destinationsPath(scope))
          setSaved(result)
          return false
        } catch (caught) {
          const byPath = pathErrors(caught)
          setErrors(byPath)
          if (Object.keys(byPath).length) return { refused: caught }
          throw caught
        }
      }}
    >
      <FormField label="Name" error={fieldError(errors, "name")} description="The name you choose in schedules.">
        <TextInput value={state.name} onValueChange={(value: string) => set("name", value)} name="destination-name" placeholder="offsite-r2" autoFocus={!editing} />
      </FormField>
      <FormField label="Type" description={editing ? "The type can’t change. Add another destination to use a different one." : undefined}>
        <Segmented
          aria-label="Type"
          value={state.kind}
          disabled={editing}
          onValueChange={(value) => {
            setErrors({})
            set("kind", value as DestinationKind)
          }}
          options={kinds.map((kind) => ({ value: kind, label: kindLabels[kind] }))}
        />
      </FormField>

      {state.kind === "s3" ? (
        <>
          <div className={styles.formRow}>
            <FormField label="Endpoint" error={fieldError(errors, "endpoint")} description="The address your storage provider gives you, with no folder.">
              <TextInput mono value={state.endpoint} onValueChange={(value: string) => set("endpoint", value)} name="s3-endpoint" placeholder="https://s3.eu-central-1.amazonaws.com" spellCheck={false} />
            </FormField>
            <FormField label="Region" error={fieldError(errors, "region")} description="Cloudflare R2 uses auto.">
              <TextInput mono value={state.region} onValueChange={(value: string) => set("region", value)} name="s3-region" placeholder="eu-central-1" spellCheck={false} />
            </FormField>
          </div>
          <div className={styles.formRow}>
            <FormField label="Bucket" error={fieldError(errors, "bucket")}>
              <TextInput mono value={state.bucket} onValueChange={(value: string) => set("bucket", value)} name="s3-bucket" placeholder="larchwood-backups" spellCheck={false} />
            </FormField>
            <FormField label="Access key ID" error={fieldError(errors, "access_key_id")} description="Create an access key on your storage provider’s website.">
              <TextInput mono value={state.accessKeyId} onValueChange={(value: string) => set("accessKeyId", value)} name="s3-access-key" spellCheck={false} />
            </FormField>
          </div>
          <SecretField
            label="Secret access key"
            set={editing && secrets.secret_access_key_set}
            replacing={replace.secret_access_key ?? false}
            onReplace={() => setReplace((current) => ({ ...current, secret_access_key: true }))}
            value={state.secretAccessKey}
            onChange={(value) => set("secretAccessKey", value)}
            error={fieldError(errors, "secret_access_key")}
            name="s3-secret"
          />
          <Disclosure
            title="More options"
            summary="Folder, request style, certificate"
            defaultOpen={Boolean(state.prefix || state.pathStyle || state.caPem)}
            invalid={Boolean(fieldError(errors, "prefix") || fieldError(errors, "ca_pem"))}
          >
            <FormField label="Prefix" error={fieldError(errors, "prefix")} description="Optional folder inside the bucket.">
              <TextInput mono value={state.prefix} onValueChange={(value: string) => set("prefix", value)} name="s3-prefix" placeholder="kubeify/" spellCheck={false} />
            </FormField>
            <SwitchField label="Path-style requests" description="Turn on for MinIO and most self-hosted storage." checked={state.pathStyle} onCheckedChange={(checked: boolean) => set("pathStyle", checked)} />
            <FormField label="Extra CA certificate" error={fieldError(errors, "ca_pem")} description="Only for storage with its own private certificate authority. Paste it in PEM format.">
              <CodeEditor rows={3} value={state.caPem} onChange={(event) => set("caPem", event.target.value)} spellCheck={false} name="s3-ca" aria-label="Extra CA certificate" placeholder="-----BEGIN CERTIFICATE-----" />
            </FormField>
          </Disclosure>
        </>
      ) : null}

      {state.kind === "sftp" ? (
        <>
          <div className={styles.formRow}>
            <FormField label="Host" error={fieldError(errors, "host")}>
              <TextInput mono value={state.host} onValueChange={(value: string) => set("host", value)} name="sftp-host" placeholder="backup.example.net" spellCheck={false} />
            </FormField>
            <FormField label="Port" error={fieldError(errors, "port")}>
              <NumberField value={state.port} onValueChange={(value: number | null) => set("port", value)} min={1} max={65535} format={{ useGrouping: false }} />
            </FormField>
          </div>
          <div className={styles.formRow}>
            <FormField label="Username" error={fieldError(errors, "username")}>
              <TextInput mono value={state.username} onValueChange={(value: string) => set("username", value)} name="sftp-user" spellCheck={false} />
            </FormField>
            <FormField label="Remote directory" error={fieldError(errors, "path")}>
              <TextInput mono value={state.remotePath} onValueChange={(value: string) => set("remotePath", value)} name="sftp-path" placeholder="/backups/kubeify" spellCheck={false} />
            </FormField>
          </div>
          <FormField label="Sign in with">
            <Segmented
              aria-label="Sign in with"
              value={state.auth}
              onValueChange={(value) => set("auth", value as FormState["auth"])}
              options={[
                { value: "password", label: "Password" },
                { value: "key", label: "Private key" },
              ]}
            />
          </FormField>
          {state.auth === "password" ? (
            <SecretField
              label="Password"
              set={editing && secrets.password_set}
              replacing={replace.password ?? false}
              onReplace={() => setReplace((current) => ({ ...current, password: true }))}
              value={state.password}
              onChange={(value) => set("password", value)}
              error={fieldError(errors, "password")}
              name="sftp-password"
            />
          ) : editing && secrets.private_key_set && !replace.private_key ? (
            <SecretField label="Private key" set replacing={false} onReplace={() => setReplace((current) => ({ ...current, private_key: true }))} value="" onChange={() => undefined} error={fieldError(errors, "private_key")} name="sftp-key" />
          ) : (
            <FormField label="Private key" error={fieldError(errors, "private_key")} description="An OpenSSH private key without a passphrase. It’s never shown again after you save.">
              <CodeEditor rows={4} value={state.privateKey} onChange={(event) => set("privateKey", event.target.value)} spellCheck={false} name="sftp-key" aria-label="Private key" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" autoComplete="off" />
            </FormField>
          )}
          <p className={styles.note}>{state.hostKey ? "Host key pinned. Kubeify refuses the server if its key changes." : "After saving, test the connection and pin the server’s host key: Kubeify then refuses to connect if another machine answers in its place. Until then it can’t be used."}</p>
        </>
      ) : null}

      {state.kind === "local" ? (
        <>
          <div className={styles.formRow}>
            <FormField label="Server" error={fieldError(errors, "server_id")} disabled={editing}>
              <SelectInput options={serverOptions} value={state.serverId} onValueChange={(value) => set("serverId", value)} placeholder="Choose a server" disabled={editing} />
            </FormField>
            <FormField label="Directory" error={fieldError(errors, "path")}>
              <TextInput mono value={state.localPath} onValueChange={(value: string) => set("localPath", value)} name="local-path" placeholder="/srv/kubeify-backups" spellCheck={false} />
            </FormField>
          </div>
          <p className={styles.note}>Only apps on that server can back up here. Use another server to keep copies that survive losing it.</p>
        </>
      ) : null}

      {state.kind === "mesh" ? (
        <>
          <FormField label="Server" error={fieldError(errors, "server_id")} disabled={editing} description="This server keeps the backups and shares them only over the private network.">
            <SelectInput options={serverOptions} value={state.serverId} onValueChange={(value) => set("serverId", value)} placeholder="Choose a server" disabled={editing} />
          </FormField>
        </>
      ) : null}
    </TaskDialog>
  )
}

function SecretField({
  label,
  set,
  replacing,
  onReplace,
  value,
  onChange,
  error,
  name,
}: {
  label: string
  set: boolean
  replacing: boolean
  onReplace: () => void
  value: string
  onChange: (value: string) => void
  error?: string
  name: string
}) {
  if (set && !replacing) {
    return (
      <FormField label={label} error={error} description="Saved. It’s never shown again.">
        <span className={styles.secret}>
          <Status tone="success" label="Set" />
          <Button size="sm" variant="ghost" onClick={onReplace} aria-label={`Replace ${label.toLowerCase()}`}>
            Replace
          </Button>
        </span>
      </FormField>
    )
  }
  return (
    <FormField label={label} error={error} description={set ? "Leave empty to keep the saved value." : "Kubeify keeps it but never shows it again."}>
      <TextInput type="password" mono value={value} onValueChange={(next: string) => onChange(next)} name={name} autoComplete="new-password" spellCheck={false} />
    </FormField>
  )
}

// Runs the connection test and, for SFTP, offers to pin the host key the server presented.
export function TestDialog({
  destination,
  scope,
  instanceAdmin,
  onClose,
  title,
  intro,
}: {
  destination: Destination
  scope: DestinationScope
  instanceAdmin: boolean
  onClose: () => void
  title?: string
  intro?: string
}) {
  const [outcome, setOutcome] = useState<TestOutcome | null>(null)
  const [pinned, setPinned] = useState(false)
  const config = destination.config as Record<string, unknown>
  const needsPin = destination.kind === "sftp" && !config.host_key && !pinned
  const run = async () => {
    const result = await api.post<TestOutcome>(`/backup-destinations/${destination.id}/test`)
    setOutcome(result)
    await invalidate(destinationsPath(scope))
    return false as const
  }
  const pin = async () => {
    if (!outcome?.observed_host_key) return
    try {
      await api.patch(`/backup-destinations/${destination.id}`, {
        config: {
          kind: "sftp",
          host: config.host,
          port: config.port ?? 22,
          username: config.username,
          path: config.path,
          host_key: outcome.observed_host_key,
        },
      })
      setPinned(true)
      announce(`Pinned the host key of ${destination.name}`)
      setOutcome(null)
      await invalidate(destinationsPath(scope))
    } catch (caught) {
      notify.error("Couldn’t pin the key", { description: errorMessage(caught) })
    }
  }
  const privateRefused = outcome && !outcome.ok && mentionsPrivateEndpoints(outcome.message)
  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? undefined : onClose())}
      title={title ?? `Test ${destination.name}`}
      description={intro ?? "Kubeify writes, reads back and deletes a small test file there."}
      submitLabel={outcome ? "Test again" : "Test connection"}
      onSubmit={run}
      footer={
        outcome && outcome.observed_host_key && needsPin ? (
          <>
            <DialogDone label="Not now" variant="secondary" />
            <Button variant="primary" onClick={() => void pin()}>
              Pin this key
            </Button>
          </>
        ) : undefined
      }
    >
      {outcome ? (
        <div className={styles.stack} role="status">
          <Status tone={outcome.ok ? "success" : outcome.observed_host_key && needsPin ? "warning" : "danger"} label={outcome.ok ? "Connected" : outcome.observed_host_key && needsPin ? "Host key not pinned yet" : "Couldn’t connect"} detail={`${outcome.latency_ms} ms`} />
          <p className={styles.muted}>{outcome.message}</p>
          {privateRefused && instanceAdmin ? (
            <p className={styles.note}>
              Private addresses are refused unless a Kubeify admin allows them:{" "}
              <Link className="link" href={backupRoutes.privateEndpoints} onClick={onClose}>
                Private addresses
              </Link>
              .
            </p>
          ) : privateRefused ? (
            <p className={styles.note}>A Kubeify admin can allow private addresses for backup storage.</p>
          ) : null}
          {outcome.observed_host_key && needsPin ? (
            <div className={styles.hostKey}>
              <p>
                Host key fingerprint <span className={styles.mono}>{outcome.observed_host_key_fingerprint}</span>
              </p>
              <p className={styles.muted}>Compare it with the fingerprint on the server before you pin it. Run ssh-keygen -lf on the server’s host key file there.</p>
              <Copyable value={outcome.observed_host_key} label="host key" variant="block" />
            </div>
          ) : null}
        </div>
      ) : destination.kind === "sftp" && !config.host_key && !pinned ? (
        <p className={styles.muted}>The first test shows the server’s host key so you can pin it.</p>
      ) : null}
    </TaskDialog>
  )
}

// Instance admins only: whether destinations may sit on private addresses (a MinIO on the LAN).
export function PrivateEndpointsSection() {
  const settings = useApi<{ allow_private_endpoints: boolean; mesh_store_port: number }>("/instance/backup-settings")
  const [pending, setPending] = useState(false)
  if (settings.error) return <LoadError error={settings.error} onRetry={() => settings.reload()} what="backup settings" />
  return (
    <Section id="private-endpoints" title="Private addresses" description="Applies to all of Kubeify. Cloud metadata and link-local addresses are always refused." layout="aside">
      <SwitchField
        label="Allow private and loopback addresses"
        description={settings.data ? `Lets S3 and SFTP destinations sit on your local network. Servers that keep backups for others listen on port ${settings.data.mesh_store_port}.` : undefined}
        checked={settings.data?.allow_private_endpoints ?? false}
        disabled={!settings.data || pending}
        onCheckedChange={async (checked: boolean) => {
          setPending(true)
          try {
            await api.put("/instance/backup-settings", { allow_private_endpoints: checked, mesh_store_port: settings.data?.mesh_store_port })
            await settings.reload()
            announce(checked ? "Private addresses allowed for backup storage" : "Private addresses refused for backup storage")
          } catch (caught) {
            notify.error("Couldn’t change the setting", { description: errorMessage(caught) })
          } finally {
            setPending(false)
          }
        }}
      />
    </Section>
  )
}

export function NoDestinationNotice({ canManage }: { canManage: boolean }) {
  return (
    <Notice
      tone="warning"
      title="No destination yet."
      action={
        canManage ? (
          <Link className="link" href={`${backupRoutes.destinations}?new=1` as typeof backupRoutes.destinations}>
            Add destination
          </Link>
        ) : undefined
      }
    >
      Backups of files need somewhere to be stored.
    </Notice>
  )
}

export function DestinationsScreen() {
  const { org, permissions, instanceAdmin } = useWorkspace()
  const search = useSearchParams()
  const [adding, setAdding] = useState(search.get("new") === "1")
  const canManage = permissions.can("provider:manage")
  const list = useDestinations(org ? { kind: "org", orgId: org.id } : null)
  // With no destination yet the empty state holds the only "Add destination".
  const hasAny = (list.data?.items.length ?? 0) > 0
  return (
    <BackupsFrame
      tab="destinations"
      actions={
        canManage && hasAny ? (
          <Button variant="primary" onClick={() => setAdding(true)}>
            Add destination
          </Button>
        ) : undefined
      }
    >
      <div className={styles.page}>
        {org ? <DestinationsSection scope={{ kind: "org", orgId: org.id }} canManage={canManage} instanceAdmin={instanceAdmin} adding={adding} onAddingChange={setAdding} /> : <SkeletonLines lines={4} label="Loading…" />}
        {instanceAdmin ? <PrivateEndpointsSection /> : null}
      </div>
    </BackupsFrame>
  )
}
