"use client"

import { Plus, X } from "lucide-react"
import { useState, type CSSProperties } from "react"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { EmptyState } from "@/components/ui/empty-state"
import { FormField, NumberField, SelectInput, SwitchField, TextInput } from "@/components/ui/forms"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { Middleware, MiddlewareKind, MiddlewareList } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import resourceStyles from "@/features/resources/resources.module.css"
import { KINDS, configFrom, draftFrom, emptyDraft, kindLabel, summary, type MiddlewareDraft } from "./middleware-model"

export const middlewaresPath = (orgId: string) => `/orgs/${orgId}/middlewares`

interface UserDraft {
  username: string
  password: string
  stored: boolean
}

// The organization's named middlewares (decision n61): defined once (a TinyAuth forward-auth, a shared allowlist…),
// attached to any domain from its Domains tab. Members read them; `domain:manage` at the org changes them.
export function OrgMiddlewares({ orgId, canManage }: { orgId: string; canManage: boolean }) {
  const list = useApi<MiddlewareList>(middlewaresPath(orgId))
  const [editing, setEditing] = useState<Middleware | "new" | null>(null)
  const [deleting, setDeleting] = useState<Middleware | null>(null)
  const items = list.data?.middlewares ?? []
  return (
    <Section
      id="middlewares"
      title="Middlewares"
      description="Reusable steps a domain runs before the app: forward auth, basic auth, allowlists, headers, rate limits, redirects."
      actions={
        canManage && items.length > 0 ? (
          <Button size="sm" onClick={() => setEditing("new")}>
            <Plus aria-hidden="true" />
            Add middleware
          </Button>
        ) : undefined
      }
    >
      {list.error && !list.data ? (
        <LoadError error={list.error} onRetry={() => list.reload()} what="middlewares" />
      ) : !list.data ? (
        <SkeletonLines lines={2} label="Loading middlewares…" />
      ) : items.length === 0 ? (
        <EmptyState
          id="middlewares-empty"
          title="No middlewares"
          action={canManage ? { label: "Add middleware", onAction: () => setEditing("new") } : { label: "Add middleware", unavailableReason: "Ask someone who manages domains to add one." }}
        >
          Define one, such as a TinyAuth forward-auth, and attach it to any domain from the app’s Domains tab.
        </EmptyState>
      ) : (
        <DataTable<Middleware>
          label="Middlewares"
          rows={items}
          rowKey={(row) => row.id}
          columns={[
            {
              key: "name",
              header: "Middleware",
              cell: (row) => <StackedCell primary={<span className="mono">{row.name}</span>} secondary={row.description || summary(row.config)} />,
            },
            { key: "kind", header: "Type", hideOnNarrow: true, muted: true, cell: (row) => kindLabel(row.kind) },
            {
              key: "used",
              header: "Domains",
              align: "end",
              mono: true,
              cell: (row) => String(row.domains),
            },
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
                      { id: "edit", label: "Edit…", onSelect: () => setEditing(row) },
                      {
                        id: "delete",
                        label: "Delete…",
                        danger: true,
                        separated: true,
                        disabled: row.domains > 0,
                        onSelect: () => setDeleting(row),
                      },
                    ]}
                  />
                ) : null,
            },
          ]}
        />
      )}
      {editing ? <MiddlewareDialog key={editing === "new" ? "new" : editing.id} orgId={orgId} middleware={editing === "new" ? null : editing} onClose={() => setEditing(null)} /> : null}
      {deleting ? (
        <DestructiveConfirm
          trigger={false}
          open
          onOpenChange={(open) => !open && setDeleting(null)}
          resourceName={deleting.name}
          resourceKind="middleware"
          actionLabel="Delete middleware"
          consequences={["No domain uses it; it can’t be attached again."]}
          onConfirm={async () => {
            await api.delete(`/middlewares/${deleting.id}`)
            await invalidate(middlewaresPath(orgId))
            notify.success(`Deleted ${deleting.name}`)
            setDeleting(null)
          }}
        />
      ) : null}
    </Section>
  )
}

function MiddlewareDialog({ orgId, middleware, onClose }: { orgId: string; middleware: Middleware | null; onClose: () => void }) {
  const [d, setD] = useState<MiddlewareDraft>(middleware ? draftFrom(middleware.name, middleware.description, middleware.config) : emptyDraft())
  const [users, setUsers] = useState<UserDraft[]>(
    middleware?.config.type === "basic_auth" ? (middleware.config.users ?? []).map((username) => ({ username, password: "", stored: true })) : [{ username: "", password: "", stored: false }],
  )
  const [errors, setErrors] = useState<Record<string, string>>({})
  const set = (patch: Partial<MiddlewareDraft>) => setD((current) => ({ ...current, ...patch }))
  const err = (...keys: string[]) => keys.map((k) => errors[k]).find(Boolean)
  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? undefined : onClose())}
      size="lg"
      title={middleware ? `Edit ${middleware.name}` : "Add middleware"}
      description={KINDS.find((k) => k.value === d.kind)?.hint}
      submitLabel={middleware ? "Save middleware" : "Add middleware"}
      submitDisabled={!d.name.trim()}
      onSubmit={async () => {
        setErrors({})
        const body = {
          name: d.name.trim(),
          description: d.description.trim(),
          config: configFrom(d),
          basic_auth:
            d.kind === "basic_auth"
              ? users.filter((u) => u.username.trim()).map((u) => ({ username: u.username.trim(), ...(u.password ? { password: u.password } : {}) }))
              : [],
        }
        try {
          if (middleware) await api.put(`/middlewares/${middleware.id}`, body)
          else await api.post(middlewaresPath(orgId), body)
          await invalidate(middlewaresPath(orgId))
          notify.success(middleware ? `Saved ${body.name}` : `Added ${body.name}`, {
            description: middleware && middleware.domains > 0 ? "Every domain using it picks the change up within seconds." : undefined,
          })
        } catch (caught) {
          // `config/address` → `config.address`-ish keys the fields below read.
          const byField: Record<string, string> = {}
          if (caught instanceof ApiError) {
            for (const item of caught.fieldErrors) {
              const parts = item.field.split("/")
              const key = parts[0] === "config" ? (parts[1] ?? "config") : (parts[0] ?? item.field)
              byField[key] = byField[key] ? `${byField[key]} ${item.message}` : item.message
            }
            if (caught.status === 409) byField.name ??= errorMessage(caught)
          }
          const plain = fieldErrors(caught)
          for (const [k, v] of Object.entries(plain)) byField[k] ??= v
          setErrors(byField)
          if (Object.keys(byField).length > 0) return false
          throw caught
        }
      }}
    >
      <div className={resourceStyles.listRow} style={{ "--cols": 2 } as CSSProperties}>
        <FormField label="Name" error={err("name")} description="Lowercase letters, digits and dashes.">
          <TextInput mono value={d.name} onValueChange={(name: string) => set({ name })} spellCheck={false} autoCapitalize="off" autoFocus={!middleware} placeholder="tinyauth" name="middleware-name" />
        </FormField>
        <FormField label="Type" error={err("type")} description={middleware ? "Fixed once created." : undefined}>
          <SelectInput
            aria-label="Type"
            value={d.kind}
            disabled={Boolean(middleware)}
            onValueChange={(kind) => setD((current) => ({ ...emptyDraft((kind as MiddlewareKind | null) ?? "forward_auth"), name: current.name, description: current.description }))}
            options={KINDS.map((k) => ({ value: k.value, label: k.label }))}
          />
        </FormField>
      </div>
      <FormField label="Description (optional)" error={err("description")}>
        <TextInput value={d.description} onValueChange={(description: string) => set({ description })} placeholder="TinyAuth for internal tools" />
      </FormField>
      {d.kind === "forward_auth" ? (
        <>
          <FormField
            label="Address"
            error={err("address")}
            description="The service’s Traefik endpoint, over HTTPS at a public name, e.g. https://auth.example.com/api/auth/traefik for TinyAuth. Internal names aren’t allowed: the edge runs next to other apps."
          >
            <TextInput mono value={d.address} onValueChange={(address: string) => set({ address })} spellCheck={false} placeholder="https://auth.example.com/api/auth/traefik" />
          </FormField>
          <FormField label="Headers passed to the app" error={err("auth_response_headers")} description="Copied from the service’s answer, one per line.">
            <textarea className={`${resourceStyles.code} ${resourceStyles.codeShort}`} value={d.responseHeaders} onChange={(e) => set({ responseHeaders: e.target.value })} spellCheck={false} />
          </FormField>
          <FormField label="Headers sent to the service (optional)" error={err("auth_request_headers")} description="Empty sends all of them.">
            <textarea className={`${resourceStyles.code} ${resourceStyles.codeShort}`} value={d.requestHeaders} onChange={(e) => set({ requestHeaders: e.target.value })} spellCheck={false} />
          </FormField>
          <SwitchField
            label="Trust forwarded headers"
            description="Pass the client’s X-Forwarded-* headers on (TinyAuth needs them to know the original URL)."
            checked={d.trustForwardHeader}
            onCheckedChange={(trustForwardHeader: boolean) => set({ trustForwardHeader })}
          />
        </>
      ) : null}
      {d.kind === "basic_auth" ? (
        <FormField label="Users" error={err("basic_auth", "users")} description={users.some((u) => u.stored) ? "Leave a stored user’s password empty to keep it." : "Passwords are hashed and never shown again."}>
          <div className={resourceStyles.listEditor}>
            {users.map((user, index) => (
              <div key={index} className={resourceStyles.listRow} style={{ "--cols": 2 } as CSSProperties}>
                <FormField label="User">
                  <TextInput value={user.username} onValueChange={(username: string) => setUsers(users.map((u, at) => (at === index ? { ...u, username } : u)))} autoCapitalize="off" spellCheck={false} />
                </FormField>
                <FormField label="Password">
                  <TextInput
                    type="password"
                    value={user.password}
                    onValueChange={(password: string) => setUsers(users.map((u, at) => (at === index ? { ...u, password } : u)))}
                    autoComplete="new-password"
                    placeholder={user.stored ? "Unchanged" : "8 characters or more"}
                  />
                </FormField>
                <Button variant="ghost" size="sm" iconOnly aria-label={`Remove user ${user.username || index + 1}`} onClick={() => setUsers(users.filter((_, at) => at !== index))}>
                  <X aria-hidden="true" />
                </Button>
              </div>
            ))}
            <div>
              <Button size="sm" onClick={() => setUsers([...users, { username: "", password: "", stored: false }])}>
                <Plus aria-hidden="true" />
                Add user
              </Button>
            </div>
          </div>
        </FormField>
      ) : null}
      {d.kind === "ip_allow_list" ? (
        <FormField label="Allowed client addresses" error={err("source_range")} description="IPs or ranges like 203.0.113.0/24, one per line.">
          <textarea className={`${resourceStyles.code} ${resourceStyles.codeShort}`} value={d.sourceRange} onChange={(e) => set({ sourceRange: e.target.value })} spellCheck={false} />
        </FormField>
      ) : null}
      {d.kind === "headers" ? (
        <>
          <FormField label="Request headers" error={err("request", "config")} description="Name: value, one per line. An empty value removes the header.">
            <textarea className={`${resourceStyles.code} ${resourceStyles.codeShort}`} value={d.request} onChange={(e) => set({ request: e.target.value })} spellCheck={false} />
          </FormField>
          <FormField label="Response headers" error={err("response")}>
            <textarea className={`${resourceStyles.code} ${resourceStyles.codeShort}`} value={d.response} onChange={(e) => set({ response: e.target.value })} spellCheck={false} />
          </FormField>
        </>
      ) : null}
      {d.kind === "rate_limit" ? (
        <div className={resourceStyles.listRow} style={{ "--cols": 2 } as CSSProperties}>
          <FormField label="Requests per second" error={err("config", "average")}>
            <NumberField value={d.average} onValueChange={(average: number | null) => set({ average })} min={1} max={100000} format={{ useGrouping: false }} />
          </FormField>
          <FormField label="Burst">
            <NumberField value={d.burst} onValueChange={(burst: number | null) => set({ burst })} min={1} max={100000} format={{ useGrouping: false }} />
          </FormField>
        </div>
      ) : null}
      {d.kind === "redirect_regex" ? (
        <>
          <FormField label="Match (regular expression)" error={err("regex")} description="Against the full URL, e.g. ^https://old\.example\.com/(.*)">
            <TextInput mono value={d.regex} onValueChange={(regex: string) => set({ regex })} spellCheck={false} />
          </FormField>
          <FormField label="Redirect to" error={err("replacement")} description="Capture groups as ${1}, e.g. https://example.com/${1}">
            <TextInput mono value={d.replacement} onValueChange={(replacement: string) => set({ replacement })} spellCheck={false} />
          </FormField>
          <SwitchField label="Permanent" description="301/308 instead of 302/307." checked={d.permanent} onCheckedChange={(permanent: boolean) => set({ permanent })} />
        </>
      ) : null}
    </TaskDialog>
  )
}
