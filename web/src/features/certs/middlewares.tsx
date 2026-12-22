"use client"

import { useState } from "react"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { EmptyState } from "@/components/ui/empty-state"
import { FormField, NumberField, SelectInput, SwitchField, TextInput, CodeEditor } from "@/components/ui/forms"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { Middleware, MiddlewareKind, MiddlewareList } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { PasswordUsers } from "@/features/resources/password-users"
import resourceStyles from "@/features/resources/resources.module.css"
import { KINDS, configFrom, draftFrom, emptyDraft, kindLabel, summary, type MiddlewareDraft } from "./middleware-model"

export const middlewaresPath = (orgId: string) => `/orgs/${orgId}/middlewares`

interface UserDraft {
  username: string
  password: string
  stored: boolean
}

// The organization's access rules, middlewares in the API (decision n61): defined once (a TinyAuth sign-in service, shared allowed IP addresses…),
// attached to any domain from its Domains tab. Members read them; `domain:manage` at the org changes them.
export function OrgMiddlewares({ orgId, canManage }: { orgId: string; canManage: boolean }) {
  const list = useApi<MiddlewareList>(middlewaresPath(orgId))
  const [editing, setEditing] = useState<Middleware | "new" | null>(null)
  const [deleting, setDeleting] = useState<Middleware | null>(null)
  const items = list.data?.middlewares ?? []
  return (
    <Section
      id="middlewares"
      title="Access rules"
      description="Reusable rules that run before a request reaches an app, such as a sign-in service or allowed IP addresses."
      actions={
        canManage && items.length > 0 ? (
          <Button size="sm" onClick={() => setEditing("new")}>
            Add access rule
          </Button>
        ) : undefined
      }
    >
      {list.error && !list.data ? (
        <LoadError error={list.error} onRetry={() => list.reload()} what="access rules" />
      ) : !list.data ? (
        <SkeletonLines lines={2} label="Loading access rules…" />
      ) : items.length === 0 ? (
        <EmptyState
          id="middlewares-empty"
          label="No access rules"
          action={canManage ? { label: "Add access rule", onAction: () => setEditing("new"), secondary: true } : { label: "Add access rule", secondary: true, unavailableReason: "Ask someone who manages domains to add one." }}
        >
          No access rules yet. Add one, such as a sign-in service, then attach it to any domain from an app’s Domains tab.
        </EmptyState>
      ) : (
        <DataTable<Middleware>
          label="Access rules"
          rows={items}
          rowKey={(row) => row.id}
          columns={[
            {
              key: "name",
              header: "Access rule",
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
          resourceKind="access rule"
          actionLabel="Delete access rule"
          consequences={["No domain uses it, so nothing changes for visitors.", "This can’t be undone."]}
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
      title={middleware ? `Edit ${middleware.name}` : "Add access rule"}
      description={KINDS.find((k) => k.value === d.kind)?.hint}
      submitLabel={middleware ? "Save access rule" : "Add access rule"}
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
      <div className={resourceStyles.formPair}>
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
            label="Sign-in service address"
            error={err("address")}
            description="Where the service answers, over HTTPS at a public name, like https://auth.example.com/api/auth/traefik for TinyAuth. Internal addresses aren’t allowed. The service receives the original address and the visitor’s IP address in X-Forwarded-* headers."
          >
            <TextInput mono value={d.address} onValueChange={(address: string) => set({ address })} spellCheck={false} placeholder="https://auth.example.com/api/auth/traefik" />
          </FormField>
          <FormField label="Headers passed to the app" error={err("auth_response_headers")} description="Copied from the service’s answer, one per line.">
            <CodeEditor rows={3} value={d.responseHeaders} onChange={(e) => set({ responseHeaders: e.target.value })} spellCheck={false} />
          </FormField>
          <FormField label="Headers sent to the service (optional)" error={err("auth_request_headers")} description="Leave empty to send all of them.">
            <CodeEditor rows={3} value={d.requestHeaders} onChange={(e) => set({ requestHeaders: e.target.value })} spellCheck={false} />
          </FormField>
        </>
      ) : null}
      {d.kind === "basic_auth" ? (
        <PasswordUsers id="middleware-users" title="Users" users={users} onChange={setUsers} error={err("basic_auth", "users")} />
      ) : null}
      {d.kind === "ip_allow_list" ? (
        <FormField label="Allowed IP addresses" error={err("source_range")} description="IP addresses or ranges like 203.0.113.0/24, one per line.">
          <CodeEditor rows={3} value={d.sourceRange} onChange={(e) => set({ sourceRange: e.target.value })} spellCheck={false} />
        </FormField>
      ) : null}
      {d.kind === "headers" ? (
        <>
          <FormField label="Request headers" error={err("request", "config")} description="Name: value, one per line. An empty value removes the header.">
            <CodeEditor rows={3} value={d.request} onChange={(e) => set({ request: e.target.value })} spellCheck={false} />
          </FormField>
          <FormField label="Response headers" error={err("response")}>
            <CodeEditor rows={3} value={d.response} onChange={(e) => set({ response: e.target.value })} spellCheck={false} />
          </FormField>
        </>
      ) : null}
      {d.kind === "rate_limit" ? (
        <div className={resourceStyles.formPair}>
          <FormField label="Requests per second" error={err("config", "average")}>
            <NumberField value={d.average} onValueChange={(average: number | null) => set({ average })} min={1} max={100000} format={{ useGrouping: false }} />
          </FormField>
          <FormField label="Short bursts up to">
            <NumberField value={d.burst} onValueChange={(burst: number | null) => set({ burst })} min={1} max={100000} format={{ useGrouping: false }} />
          </FormField>
        </div>
      ) : null}
      {d.kind === "redirect_regex" ? (
        <>
          <FormField label="Match (regular expression)" error={err("regex")} description="Checked against the full URL, like ^https://old\.example\.com/(.*)">
            <TextInput mono value={d.regex} onValueChange={(regex: string) => set({ regex })} spellCheck={false} />
          </FormField>
          <FormField label="Redirect to" error={err("replacement")} description="Use ${1} for the part matched in brackets, like https://example.com/${1}">
            <TextInput mono value={d.replacement} onValueChange={(replacement: string) => set({ replacement })} spellCheck={false} />
          </FormField>
          <SwitchField label="Permanent" description="Tells browsers and search engines the move is permanent." checked={d.permanent} onCheckedChange={(permanent: boolean) => set({ permanent })} />
        </>
      ) : null}
    </TaskDialog>
  )
}
