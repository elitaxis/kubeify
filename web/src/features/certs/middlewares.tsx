import { useSelector } from "@tanstack/react-form"
import { useState } from "react"
import { submitDialog, useAppForm } from "@/components/ui/app-form"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { EmptyState } from "@/components/ui/empty-state"
import { SelectInput } from "@/components/ui/forms"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { announce } from "@/components/ui/announce"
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
            announce(`Deleted ${deleting.name}`)
            setDeleting(null)
          }}
        />
      ) : null}
    </Section>
  )
}

type MiddlewareForm = MiddlewareDraft & { users: UserDraft[] }

// Where each of the API's fields is in this form (`config/address`, `basic_auth/0/username`, …).
function errorsFor(error: unknown, kind: MiddlewareKind): Partial<Record<keyof MiddlewareForm, string>> {
  const said: Record<string, string> = {}
  if (error instanceof ApiError) {
    for (const item of error.fieldErrors) {
      const parts = item.field.split("/")
      const key = parts[0] === "config" ? (parts[1] ?? "config") : (parts[0] ?? item.field)
      said[key] = said[key] ? `${said[key]} ${item.message}` : item.message
    }
    if (error.status === 409) said.name ??= errorMessage(error)
  }
  for (const [key, message] of Object.entries(fieldErrors(error))) said[key] ??= message
  return {
    name: said.name,
    kind: said.type,
    description: said.description,
    address: said.address,
    responseHeaders: said.auth_response_headers,
    requestHeaders: said.auth_request_headers,
    users: said.basic_auth ?? said.users,
    sourceRange: said.source_range,
    request: said.request ?? (kind === "headers" ? said.config : undefined),
    response: said.response,
    average: kind === "rate_limit" ? (said.config ?? said.average) : undefined,
    regex: said.regex,
    replacement: said.replacement,
  }
}

function startingValues(middleware: Middleware | null): MiddlewareForm {
  return {
    ...(middleware ? draftFrom(middleware.name, middleware.description, middleware.config) : emptyDraft()),
    users:
      middleware?.config.type === "basic_auth" ? (middleware.config.users ?? []).map((username) => ({ username, password: "", stored: true })) : [{ username: "", password: "", stored: false }],
  }
}

function MiddlewareDialog({ orgId, middleware, onClose }: { orgId: string; middleware: Middleware | null; onClose: () => void }) {
  const [defaultValues] = useState(() => startingValues(middleware))
  const form = useAppForm({
    defaultValues,
    onSubmit: async ({ value: { users, ...draft } }) => {
      const body = {
        name: draft.name.trim(),
        description: draft.description.trim(),
        config: configFrom(draft),
        basic_auth:
          draft.kind === "basic_auth"
            ? users.filter((u) => u.username.trim()).map((u) => ({ username: u.username.trim(), ...(u.password ? { password: u.password } : {}) }))
            : [],
      }
      if (middleware) await api.put(`/middlewares/${middleware.id}`, body)
      else await api.post(middlewaresPath(orgId), body)
      await invalidate(middlewaresPath(orgId))
      announce(middleware ? `Saved ${body.name}` : `Added ${body.name}`)
    },
  })
  const kind = useSelector(form.store, (state) => state.values.kind)
  const named = useSelector(form.store, (state) => state.values.name.trim() !== "")
  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? undefined : onClose())}
      size="lg"
      title={middleware ? `Edit ${middleware.name}` : "Add access rule"}
      description={KINDS.find((k) => k.value === kind)?.hint}
      submitLabel={middleware ? "Save access rule" : "Add access rule"}
      submitDisabled={!named}
      onSubmit={() => submitDialog(form, { errorsFor: (error) => errorsFor(error, form.state.values.kind) })}
    >
      <div className={resourceStyles.formPair}>
        <form.AppField name="name">
          {(field) => <field.Text label="Name" description="Lowercase letters, digits and dashes." mono spellCheck={false} autoCapitalize="off" autoFocus={!middleware} placeholder="tinyauth" name="middleware-name" />}
        </form.AppField>
        <form.AppField name="kind">
          {(field) => (
            <field.Box label="Type" description={middleware ? "Fixed once created." : undefined}>
              <SelectInput
                aria-label="Type"
                value={field.state.value}
                disabled={Boolean(middleware)}
                onValueChange={(next) => {
                  // Another type starts empty; the name and description stay.
                  const { name, description, users } = form.state.values
                  form.reset({ ...emptyDraft((next as MiddlewareKind | null) ?? "forward_auth"), name, description, users }, { keepDefaultValues: true })
                }}
                options={KINDS.map((k) => ({ value: k.value, label: k.label }))}
              />
            </field.Box>
          )}
        </form.AppField>
      </div>
      <form.AppField name="description">{(field) => <field.Text label="Description (optional)" placeholder="TinyAuth for internal tools" />}</form.AppField>
      {kind === "forward_auth" ? (
        <>
          <form.AppField name="address">
            {(field) => (
              <field.Text
                label="Sign-in service address"
                description="Where the service answers, over HTTPS at a public name, like https://auth.example.com/api/auth/traefik for TinyAuth. Internal addresses aren’t allowed. The service receives the original address and the visitor’s IP address in X-Forwarded-* headers."
                mono
                spellCheck={false}
                placeholder="https://auth.example.com/api/auth/traefik"
              />
            )}
          </form.AppField>
          <form.AppField name="responseHeaders">{(field) => <field.Code label="Headers passed to the app" description="Copied from the service’s answer, one per line." rows={3} spellCheck={false} />}</form.AppField>
          <form.AppField name="requestHeaders">{(field) => <field.Code label="Headers sent to the service (optional)" description="Leave empty to send all of them." rows={3} spellCheck={false} />}</form.AppField>
        </>
      ) : null}
      {kind === "basic_auth" ? (
        <form.AppField name="users">
          {(field) => <PasswordUsers id="middleware-users" title="Users" users={field.state.value} onChange={(next) => field.handleChange(next)} error={field.state.meta.errors.find((item) => typeof item === "string")} />}
        </form.AppField>
      ) : null}
      {kind === "ip_allow_list" ? (
        <form.AppField name="sourceRange">{(field) => <field.Code label="Allowed IP addresses" description="IP addresses or ranges like 203.0.113.0/24, one per line." rows={3} spellCheck={false} />}</form.AppField>
      ) : null}
      {kind === "headers" ? (
        <>
          <form.AppField name="request">{(field) => <field.Code label="Request headers" description="Name: value, one per line. An empty value removes the header." rows={3} spellCheck={false} />}</form.AppField>
          <form.AppField name="response">{(field) => <field.Code label="Response headers" rows={3} spellCheck={false} />}</form.AppField>
        </>
      ) : null}
      {kind === "rate_limit" ? (
        <div className={resourceStyles.formPair}>
          <form.AppField name="average">{(field) => <field.Number label="Requests per second" min={1} max={100000} format={{ useGrouping: false }} />}</form.AppField>
          <form.AppField name="burst">{(field) => <field.Number label="Short bursts up to" min={1} max={100000} format={{ useGrouping: false }} />}</form.AppField>
        </div>
      ) : null}
      {kind === "redirect_regex" ? (
        <>
          <form.AppField name="regex">
            {(field) => <field.Text label="Match (regular expression)" description="Checked against the full URL, like ^https://old\.example\.com/(.*)" mono spellCheck={false} />}
          </form.AppField>
          <form.AppField name="replacement">
            {(field) => <field.Text label="Redirect to" description="Use ${1} for the part matched in brackets, like https://example.com/${1}" mono spellCheck={false} />}
          </form.AppField>
          <form.AppField name="permanent">{(field) => <field.Switch label="Permanent" description="Tells browsers and search engines the move is permanent." />}</form.AppField>
        </>
      ) : null}
    </TaskDialog>
  )
}
