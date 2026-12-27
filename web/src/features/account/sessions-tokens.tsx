"use client"

import { useMemo, useState } from "react"
import { Button } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { ConfirmDialog, DestructiveConfirm, DialogDone, TaskDialog } from "@/components/ui/dialog"
import { Tag } from "@/components/ui/tag"
import { EmptyState } from "@/components/ui/empty-state"
import { CheckboxField, FormField, SelectInput, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { PermissionChecklist } from "@/features/settings/permissions"
import { AccountBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { ApiTokenView, CreatedToken, MyPermissions, PermissionCatalog, SessionInfo } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { describeUserAgent, formatDate, formatRelative, plural } from "@/lib/format"
import { useSession, useSignedInUser } from "@/lib/session"
import screen from "@/features/shared/screens.module.css"
import { ReauthCancelled, useReauth } from "./reauth"
import { expiries } from "./token-expiry"

const accountTrail = [{ label: "Account", href: "/account" as const }]

const methodLabels: Record<string, string> = {
  password: "Password",
  totp: "Authenticator app",
  passkey: "Passkey",
  recovery_code: "Recovery code",
  oauth: "Linked account",
  setup_token: "Setup token",
}

export function SessionsScreen() {
  const sessions = useApi<SessionInfo[]>("/me/sessions")
  const { signOut } = useSession()
  const [confirm, setConfirm] = useState<"others" | "all" | null>(null)
  const [revokeTokens, setRevokeTokens] = useState(true)
  const list = sessions.data ?? []
  const others = list.filter((item) => !item.current).length

  const columns: Column<SessionInfo>[] = [
    {
      key: "device",
      header: "Device",
      cell: (row) => (
        <StackedCell
          primary={
            <span className={screen.inlineName}>
              {describeUserAgent(row.user_agent)}
              {row.current ? <Tag>This browser</Tag> : null}
            </span>
          }
          secondary={row.ip ?? undefined}
          mono
        />
      ),
      sortValue: (row) => (row.current ? "0" : `1${row.last_seen_at}`),
    },
    { key: "methods", header: "Signed in with", cell: (row) => row.auth_methods.map((method) => methodLabels[method] ?? method.replace(/_/g, " ")).join(" + "), muted: true, hideOnNarrow: true },
    { key: "seen", header: "Last active", cell: (row) => (row.current ? "Now" : formatRelative(row.last_seen_at)), sortValue: (row) => row.last_seen_at, muted: true },
    { key: "created", header: "Signed in", cell: (row) => formatDate(row.created_at), muted: true, hideOnNarrow: true },
    {
      key: "revoke",
      header: "",
      align: "end",
      cell: (row) =>
        row.current ? null : (
          <Button
            size="sm"
            variant="ghost"
            aria-label={`Sign out ${describeUserAgent(row.user_agent)}${row.ip ? ` at ${row.ip}` : ""}`}
            onClick={async () => {
              try {
                await api.delete(`/me/sessions/${row.id}`)
                announce("Signed out that session")
                await sessions.reload()
              } catch (caught) {
                notify.error("Couldn’t sign it out", { description: errorMessage(caught) })
              }
            }}
          >
            Sign out
          </Button>
        ),
    },
  ]

  return (
    <>
      <PageHeader
        title="Sessions"
        trail={accountTrail}
        meta={sessions.data ? <span>{plural(list.length, "active session")}</span> : undefined}
        actions={
          others > 0 ? (
            <Button variant="danger-secondary" onClick={() => setConfirm("others")}>
              Sign out other sessions
            </Button>
          ) : undefined
        }
      />
      <AccountBody>
        {sessions.error ? (
          <LoadError error={sessions.error} onRetry={() => sessions.reload()} what="sessions" />
        ) : (
          <DataTable label="Sessions" columns={columns} rows={list} rowKey={(row) => row.id} loading={!sessions.data} defaultSort={{ key: "device", direction: "ascending" }} />
        )}
        <Section id="everywhere" title="Sign out everywhere" description="Ends every session, including this one, and can also revoke your API tokens and disconnect your apps." layout="aside">
          <div>
            <Button
              variant="danger-secondary"
              onClick={() => {
                setRevokeTokens(true)
                setConfirm("all")
              }}
            >
              Sign out everywhere
            </Button>
          </div>
        </Section>
      </AccountBody>
      <ConfirmDialog
        open={confirm !== null}
        onOpenChange={(open) => (open ? undefined : setConfirm(null))}
        tone="danger"
        title={confirm === "all" ? "Sign out everywhere?" : "Sign out other sessions?"}
        description={
          confirm === "all"
            ? "Every browser, including this one, has to sign in again."
            : `${plural(others, "other session")} will have to sign in again. This browser stays signed in. API tokens and connected apps keep working.`
        }
        confirmLabel={confirm === "all" ? "Sign out everywhere" : "Sign out others"}
        onConfirm={async () => {
          const all = confirm === "all"
          const result = await api.post<{ revoked: number; tokens_revoked: number }>("/me/sessions/revoke-all", {
            keep_current: !all,
            revoke_tokens: all && revokeTokens,
          })
          if (all) {
            await signOut().catch(() => undefined)
            return
          }
          announce(result.revoked === 1 ? "Signed out 1 session" : `Signed out ${result.revoked} sessions`)
          await sessions.reload()
        }}
      >
        {confirm === "all" ? (
          <CheckboxField
            label="Also revoke all API tokens and disconnect all apps"
            description="Scripts, the command line and connected apps like AI assistants stop working. Recommended if you think someone else had access."
            checked={revokeTokens}
            onCheckedChange={setRevokeTokens}
          />
        ) : null}
      </ConfirmDialog>
    </>
  )
}

// What an API token and a connected app have in common.
const sharedColumns: Column<ApiTokenView>[] = [
  {
    key: "scopes",
    header: "Permissions",
    cell: (row) =>
      [
        plural(row.permissions.length, "permission"),
        row.instance_permissions.length ? `${row.instance_permissions.length} for all of Kubeify` : null,
        // A token limited to one resource (an app's own token for its customer domains).
        row.resource_id ? "one resource only" : null,
      ]
        .filter(Boolean)
        .join(", "),
    muted: true,
    hideOnNarrow: true,
  },
  {
    key: "status",
    header: "Status",
    cell: (row) =>
      row.status === "active" ? (
        <Status tone="success" label={`Expires ${formatDate(row.expires_at)}`} />
      ) : (
        <Status tone="idle" label={row.status === "expired" ? "Expired" : row.status === "revoked" ? (row.connected_app ? "Disconnected" : "Revoked") : row.status} />
      ),
    sortValue: (row) => row.expires_at,
  },
  { key: "used", header: "Last used", cell: (row) => (row.last_used_at ? formatRelative(row.last_used_at) : "Never"), muted: true, hideOnNarrow: true },
]

export function TokensScreen() {
  const tokens = useApi<ApiTokenView[]>("/me/tokens")
  const [creating, setCreating] = useState(false)
  const [revoking, setRevoking] = useState<ApiTokenView | null>(null)
  const all = tokens.data ?? []
  // Apps connected through the browser are API tokens to the server; people know them as apps.
  const list = all.filter((item) => !item.connected_app)
  const apps = all.filter((item) => item.connected_app)
  const active = list.filter((item) => item.status === "active")

  const columns: Column<ApiTokenView>[] = [
    { key: "name", header: "Name", cell: (row) => <StackedCell primary={row.name} secondary={`${row.prefix}…`} mono />, sortValue: (row) => row.name },
    ...sharedColumns,
    {
      key: "revoke",
      header: "",
      align: "end",
      cell: (row) =>
        row.status === "active" ? (
          <Button size="sm" variant="ghost" onClick={() => setRevoking(row)} aria-label={`Revoke ${row.name}`}>
            Revoke
          </Button>
        ) : null,
    },
  ]

  return (
    <>
      <PageHeader
        title="API tokens"
        trail={accountTrail}
        meta={tokens.data ? <span>{plural(active.length, "active token")}</span> : undefined}
        actions={
          list.length > 0 ? (
            <Button variant="primary" onClick={() => setCreating(true)}>
              Create token
            </Button>
          ) : undefined
        }
      />
      <AccountBody>
        {tokens.error ? (
          <LoadError error={tokens.error} onRetry={() => tokens.reload()} what="API tokens" />
        ) : tokens.data && list.length === 0 ? (
          <EmptyState id="tokens-empty" title="No API tokens" action={{ label: "Create token", onAction: () => setCreating(true) }}>
            Tokens let the command line and scripts act as you, limited to the permissions you pick.
          </EmptyState>
        ) : (
          <DataTable label="API tokens" columns={columns} rows={list} rowKey={(row) => row.id} loading={!tokens.data} />
        )}
        {apps.length > 0 ? <ConnectedApps apps={apps} onChanged={() => tokens.reload()} /> : null}
        <ConnectAssistant />
      </AccountBody>
      <CreateTokenDialog open={creating} onOpenChange={setCreating} onCreated={() => tokens.reload()} />
      {revoking ? (
        <DestructiveConfirm
          trigger={false}
          open
          onOpenChange={(open) => (open ? undefined : setRevoking(null))}
          resourceName={revoking.name}
          resourceKind="token"
          actionLabel="Revoke token"
          consequences={["Anything using it is refused from now on."]}
          onConfirm={async () => {
            await api.delete(`/me/tokens/${revoking.id}`)
            announce(`Revoked ${revoking.name}`)
            await tokens.reload()
          }}
        />
      ) : null}
    </>
  )
}

// Apps the person let in on the consent page (`/oauth/authorize`), like an AI assistant.
function ConnectedApps({ apps, onChanged }: { apps: readonly ApiTokenView[]; onChanged: () => Promise<void> }) {
  const [leaving, setLeaving] = useState<ApiTokenView | null>(null)
  const columns: Column<ApiTokenView>[] = [
    { key: "name", header: "App", cell: (row) => <StackedCell primary={row.name} secondary={row.connected_app?.redirect_host} mono />, sortValue: (row) => row.name },
    ...sharedColumns,
    {
      key: "disconnect",
      header: "",
      align: "end",
      cell: (row) =>
        row.status === "active" ? (
          <Button size="sm" variant="ghost" onClick={() => setLeaving(row)} aria-label={`Disconnect ${row.name}`}>
            Disconnect
          </Button>
        ) : null,
    },
  ]
  return (
    <Section id="connected-apps" title="Connected apps" description="They act as you, with the permissions you gave them.">
      <DataTable label="Connected apps" columns={columns} rows={apps} rowKey={(row) => row.id} />
      <ConfirmDialog
        open={leaving !== null}
        onOpenChange={(open) => (open ? undefined : setLeaving(null))}
        tone="danger"
        title={`Disconnect ${leaving?.name ?? "this app"}?`}
        description="It loses access right away. To use it again, connect it from the app."
        confirmLabel="Disconnect"
        onConfirm={async () => {
          if (!leaving) return
          await api.delete(`/me/tokens/${leaving.id}`)
          announce(`Disconnected ${leaving.name}`)
          await onChanged()
        }}
      />
    </Section>
  )
}

function ConnectAssistant() {
  const origin = typeof window === "undefined" ? "" : window.location.origin
  const address = `${origin}/api/mcp`
  return (
    <Section id="connect-assistant" title="Connect an AI assistant" description="It signs in through your browser, where you choose what it may do.">
      <div className={screen.formWide}>
        <FormField label="MCP address">
          <Copyable variant="block" label="MCP address" value={address} />
        </FormField>
        <FormField label="Command for Claude Code">
          <Copyable variant="block" label="command" value={`claude mcp add --transport http kubeify ${address}`} />
        </FormField>
        <p className={screen.note}>
          For a tool that can’t sign in through the browser, create an API token and send it in this header: <span className="mono">Authorization: Bearer …</span>
        </p>
      </div>
    </Section>
  )
}

function CreateTokenDialog({ open, onOpenChange, onCreated }: { open: boolean; onOpenChange: (open: boolean) => void; onCreated: () => void }) {
  const user = useSignedInUser()
  const reauth = useReauth()
  const catalog = useApi<PermissionCatalog>(open ? "/permissions" : null)
  // A token never carries more than its user holds somewhere, so only those are offered.
  const mine = useApi<MyPermissions>(open ? "/me/permissions" : null)
  const held = useMemo(() => new Set(mine.data?.held_anywhere ?? []), [mine.data])
  const grantable = useMemo(() => (catalog.data?.permissions ?? []).filter((item) => !item.owner_only && held.has(item.name)), [catalog.data, held])
  const [name, setName] = useState("")
  const [days, setDays] = useState("30")
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [instance, setInstance] = useState<Set<string>>(new Set())
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [created, setCreated] = useState<CreatedToken | null>(null)
  const instancePermissions = useMemo(
    () => (catalog.data?.instance_permissions ?? []).map((item) => ({ name: item.name, description: item.description, level: "org" as const, owner_only: false })),
    [catalog.data],
  )

  const reset = () => {
    setName("")
    setDays("30")
    setSelected(new Set())
    setInstance(new Set())
    setErrors({})
    setCreated(null)
  }

  const token = created as (CreatedToken & { token?: string }) | null

  return (
    <>
      <TaskDialog
        size="lg"
        open={open}
        onOpenChange={(next) => {
          if (!next) reset()
          onOpenChange(next)
        }}
        title={token ? "Token created" : "Create API token"}
        description={token ? undefined : "It acts as you, limited to the permissions you pick and never more than you have."}
        submitLabel="Create token"
        footer={token ? <DialogDone /> : undefined}
        onSubmit={async () => {
          setErrors({})
          if (selected.size === 0 && instance.size === 0) {
            setErrors({ permissions: "Choose at least one permission." })
            return false
          }
          try {
            // Minting a token is a credential change: the server may ask to confirm it's you.
            const result = await reauth.run((proof) =>
              api.post<CreatedToken>("/me/tokens", {
                name: name.trim(),
                permissions: [...selected].sort(),
                instance_permissions: [...instance].sort(),
                expires_in_days: Number(days),
                ...proof,
              }),
            )
            setCreated(result)
            onCreated()
            return false
          } catch (caught) {
            if (caught instanceof ReauthCancelled) return false
            const byField = fieldErrors(caught)
            for (const [key, message] of Object.entries(byField)) {
              if (key.startsWith("permissions/")) byField.permissions ??= message
            }
            setErrors(byField)
            if (Object.keys(byField).length > 0) return { refused: caught }
            throw caught
          }
        }}
      >
        {token ? (
          <>
            <Notice tone="warning" title="Copy it now. You won’t see it again." />
            <FormField label={token.name}>
              <Copyable variant="block" label="API token" value={token.token ?? ""} />
            </FormField>
            <p className={screen.note}>
              Send it in this header: <span className="mono">Authorization: Bearer …</span>. It expires {formatDate(token.expires_at)}.
            </p>
          </>
        ) : (
          <>
            <div className={screen.split}>
              <FormField label="Name" error={errors.name}>
                <TextInput name="token-name" required placeholder="ci-deploy" value={name} onValueChange={(value: string) => setName(value)} autoFocus />
              </FormField>
              <FormField label="Expires after" error={errors.expires_in_days}>
                <SelectInput options={expiries} value={days} onValueChange={(value) => setDays(value ?? "30")} name="token-expiry" />
              </FormField>
            </div>
            <div>
              <p className={screen.legend}>Permissions</p>
              {errors.permissions ? (
                <p className={screen.errorBlock} role="alert">
                  {errors.permissions}
                </p>
              ) : null}
              {catalog.error || mine.error ? (
                <LoadError error={catalog.error ?? mine.error} onRetry={() => Promise.all([catalog.reload(), mine.reload()])} what="permissions" />
              ) : catalog.data && mine.data && grantable.length === 0 ? (
                <p className={screen.note}>You don’t hold any permissions in an organization yet, so there is nothing to grant.</p>
              ) : (
                <PermissionChecklist permissions={grantable} selected={selected} onChange={setSelected} />
              )}
            </div>
            {user.instance_admin && instancePermissions.length > 0 ? (
              <div>
                <p className={screen.legend}>Permissions for all of Kubeify</p>
                <PermissionChecklist permissions={instancePermissions} selected={instance} onChange={setInstance} />
              </div>
            ) : null}
          </>
        )}
      </TaskDialog>
      {reauth.dialog}
    </>
  )
}
