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
        <Section id="everywhere" title="Sign out everywhere" description="Ends every session, including this one, and can revoke your API tokens too." layout="aside">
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
            : `${plural(others, "other session")} will have to sign in again. This browser stays signed in. API tokens keep working.`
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
            label="Also revoke all API tokens"
            description="Scripts and the command line using them stop working. Recommended if you think someone else had access."
            checked={revokeTokens}
            onCheckedChange={setRevokeTokens}
          />
        ) : null}
      </ConfirmDialog>
    </>
  )
}

export function TokensScreen() {
  const tokens = useApi<ApiTokenView[]>("/me/tokens")
  const [creating, setCreating] = useState(false)
  const [revoking, setRevoking] = useState<ApiTokenView | null>(null)
  const list = tokens.data ?? []
  const active = list.filter((item) => item.status === "active")

  const columns: Column<ApiTokenView>[] = [
    { key: "name", header: "Name", cell: (row) => <StackedCell primary={row.name} secondary={`${row.prefix}…`} mono />, sortValue: (row) => row.name },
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
          <Status tone="idle" label={row.status === "expired" ? "Expired" : row.status === "revoked" ? "Revoked" : row.status} />
        ),
      sortValue: (row) => row.expires_at,
    },
    { key: "used", header: "Last used", cell: (row) => (row.last_used_at ? formatRelative(row.last_used_at) : "Never"), muted: true, hideOnNarrow: true },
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

const expiries = [
  { value: "7", label: "7 days" },
  { value: "30", label: "30 days" },
  { value: "90", label: "90 days" },
  { value: "365", label: "1 year" },
]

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
