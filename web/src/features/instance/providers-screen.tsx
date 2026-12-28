import { useSelector } from "@tanstack/react-form"
import { useNavigate } from "@tanstack/react-router"
import { X } from "lucide-react"
import { useState } from "react"
import { sendForm, useAppForm } from "@/components/ui/app-form"
import { Link } from "@/components/ui/link"
import { Button, buttonClass } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { Disclosure } from "@/components/ui/disclosure"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { DestructiveConfirm } from "@/components/ui/dialog"
import { EmptyState } from "@/components/ui/empty-state"
import { FormField, SelectInput, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { providerKindLabels } from "@/features/auth/provider-button"
import { RequireInstanceAdmin } from "@/features/settings/instance-gate"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { ProviderKind, ProviderSettings, ProviderView } from "@/lib/api/types"
import { invalidate, setCached, useApi } from "@/lib/data"
import { slugify } from "@/lib/format"
import styles from "@/features/shared/screens.module.css"
import { linkTo } from "@/lib/links"
import providerStyles from "./instance.module.css"

const trail = [{ label: "Settings", link: linkTo({ to: "/settings" }) }]
const providersTrail = [...trail, { label: "Sign-in providers", link: linkTo({ to: "/settings/instance/providers" }) }]
const OIDC_KINDS: ProviderKind[] = ["google", "gitlab", "microsoft", "oidc"]
const kinds = Object.entries(providerKindLabels).map(([value, label]) => ({ value, label }))

// A provider written by a newer release can have a kind this one does not know (null).
function kindLabel(kind: ProviderKind | null): string {
  return kind ? providerKindLabels[kind] : "Unknown"
}
const claimLabels = { email: "Email address field", email_verified: "Email verified field", name: "Name field", groups: "Groups field" } as const
const mappableRoles = [
  { value: "admin", label: "Admin" },
  { value: "maintainer", label: "Maintainer" },
  { value: "deployer", label: "Deployer" },
  { value: "viewer", label: "Viewer" },
]

const UNREADABLE = "Settings can’t be read"

function providerStatus(row: ProviderView) {
  if (row.settings_unreadable) return <Status tone="danger" label={UNREADABLE} />
  return row.enabled ? <Status tone="success" label="Enabled" /> : <Status tone="idle" label="Disabled" />
}

// Removing a provider whose stored settings can't be read: the only thing it still allows.
function DeleteProvider({ view, onDeleted, triggerSize }: { view: ProviderView; onDeleted: () => void | Promise<void>; triggerSize?: "sm" }) {
  return (
    <DestructiveConfirm
      resourceName={view.slug}
      resourceKind="sign-in provider"
      actionLabel="Delete provider"
      triggerLabel={triggerSize ? "Delete" : undefined}
      triggerSize={triggerSize}
      consequences={[`“Continue with ${view.name}” disappears from the sign-in page.`, "People’s links to it are removed. They keep their accounts but must sign in another way."]}
      onConfirm={async () => {
        await api.delete(`/instance/auth/providers/${view.id}`, { confirm: view.slug })
        announce(`Deleted ${view.name}`)
        await invalidate("/instance/auth/providers", "/auth/providers")
        await onDeleted()
      }}
    />
  )
}

export function ProvidersScreen() {
  const providers = useApi<ProviderView[]>("/instance/auth/providers")
  const list = providers.data ?? []
  const unreadable = list.some((row) => row.settings_unreadable)
  const columns: Column<ProviderView>[] = [
    { key: "name", header: "Provider", cell: (row) => <StackedCell primary={row.name} secondary={row.slug} mono />, sortValue: (row) => row.name },
    { key: "kind", header: "Type", cell: (row) => kindLabel(row.kind), muted: true, hideOnNarrow: true },
    { key: "status", header: "Status", cell: providerStatus },
    ...(unreadable
      ? [
          {
            key: "actions",
            header: "",
            align: "end" as const,
            cell: (row: ProviderView) => (row.settings_unreadable ? <DeleteProvider view={row} triggerSize="sm" onDeleted={() => undefined} /> : null),
          },
        ]
      : []),
  ]
  return (
    <>
      <PageHeader
        title="Sign-in providers"
        trail={trail}
        actions={
          list.length > 0 ? (
            <Link to="/settings/instance/providers/new" className={buttonClass({ variant: "primary" })}>
              Add provider
            </Link>
          ) : undefined
        }
      />
      <SettingsBody>
        <RequireInstanceAdmin>
          {providers.error ? (
            <LoadError error={providers.error} onRetry={() => providers.reload()} what="sign-in providers" />
          ) : providers.data && list.length === 0 ? (
            <ProvidersEmpty />
          ) : (
            <DataTable
              label="Sign-in providers"
              columns={columns}
              rows={list}
              rowKey={(row) => row.id}
              loading={!providers.data}
              rowLink={(row) => (row.settings_unreadable ? undefined : (linkTo({ to: "/settings/instance/providers/$providerId", params: { providerId: row.id } })))}
            />
          )}
        </RequireInstanceAdmin>
      </SettingsBody>
    </>
  )
}

function ProvidersEmpty() {
  const navigate = useNavigate()
  return (
    <EmptyState id="providers-empty" title="No sign-in providers" action={{ label: "Add provider", onAction: () => navigate({ to: "/settings/instance/providers/new" }) }}>
      Let people sign in with GitHub, Google, GitLab, Microsoft, Discord or any OpenID Connect service.
    </EmptyState>
  )
}

interface Draft {
  kind: ProviderKind
  name: string
  slug: string
  enabled: boolean
  client_id: string
  client_secret: string
  issuer_url: string
  base_url: string
  tenant: string
  scopes: string
  claims: { email: string; email_verified: string; name: string; groups: string }
  assume_email_verified: boolean
  group_roles: { id: number; group: string; role: string }[]
}

function draftFrom(view: ProviderView | null, kind: ProviderKind = "github"): Draft {
  const settings = view?.settings ?? {}
  return {
    kind: view?.kind ?? kind,
    name: view?.name ?? "",
    slug: view?.slug ?? "",
    enabled: view?.enabled ?? true,
    client_id: view?.client_id ?? "",
    client_secret: "",
    issuer_url: settings.issuer_url ?? "",
    base_url: settings.base_url ?? "",
    tenant: settings.tenant ?? "",
    scopes: (settings.scopes ?? []).join(" "),
    claims: {
      email: settings.claims?.email ?? "",
      email_verified: settings.claims?.email_verified ?? "",
      name: settings.claims?.name ?? "",
      groups: settings.claims?.groups ?? "",
    },
    assume_email_verified: settings.assume_email_verified ?? false,
    group_roles: (settings.group_roles ?? []).map((item, index) => ({ id: index, group: item.group, role: item.role })),
  }
}

function settingsFrom(draft: Draft): ProviderSettings {
  const oidc = OIDC_KINDS.includes(draft.kind)
  const value = (text: string) => text.trim() || null
  const settings: ProviderSettings = {}
  if (draft.kind === "oidc" || draft.kind === "gitlab") settings.issuer_url = value(draft.issuer_url)
  if (draft.kind === "github") settings.base_url = value(draft.base_url)
  if (draft.kind === "microsoft") settings.tenant = value(draft.tenant)
  if (oidc) {
    const scopes = draft.scopes.split(/[\s,]+/).filter(Boolean)
    if (scopes.length) settings.scopes = scopes
    settings.claims = {
      email: value(draft.claims.email),
      email_verified: value(draft.claims.email_verified),
      name: value(draft.claims.name),
      groups: value(draft.claims.groups),
    }
    settings.assume_email_verified = draft.assume_email_verified
    settings.group_roles = draft.group_roles.filter((item) => item.group.trim()).map((item) => ({ group: item.group.trim(), role: item.role }))
  }
  return settings
}

export function ProviderScreen({ providerId }: { providerId: string | null }) {
  const creating = providerId === null
  const provider = useApi<ProviderView>(providerId ? `/instance/auth/providers/${providerId}` : null)
  const title = creating ? "Add provider" : (provider.data?.name ?? "Provider")
  return (
    <>
      <PageHeader
        title={title}
        trail={providersTrail}
        meta={
          provider.data ? (
            <>
              <span>{kindLabel(provider.data.kind)}</span>
              <span>{providerStatus(provider.data)}</span>
            </>
          ) : undefined
        }
      />
      <SettingsBody>
        <RequireInstanceAdmin>
          {provider.error ? (
            provider.error instanceof ApiError && provider.error.status === 404 ? (
              <Notice title="This provider doesn’t exist or was deleted." />
            ) : (
              <LoadError error={provider.error} onRetry={() => provider.reload()} what="this provider" />
            )
          ) : provider.data?.settings_unreadable ? (
            <UnreadableProvider view={provider.data} />
          ) : creating || provider.data ? (
            <ProviderForm key={provider.data?.updated_at ?? "new"} view={provider.data ?? null} />
          ) : (
            <SkeletonLines lines={6} label="Loading provider…" />
          )}
        </RequireInstanceAdmin>
      </SettingsBody>
    </>
  )
}

// Its stored settings can't be read (another version wrote them, or they were damaged): it can't be used or
// edited, only deleted and configured again.
function UnreadableProvider({ view }: { view: ProviderView }) {
  const navigate = useNavigate()
  return (
    <>
      <Notice tone="danger" title={UNREADABLE}>
        Kubeify can’t read this provider’s saved settings, so it can’t be used or edited. Delete it and add it again.
      </Notice>
      <Section id="delete-provider" title="Delete provider" description="People who signed in with it keep their accounts but must sign in another way." layout="aside">
        <div>
          <DeleteProvider view={view} onDeleted={() => navigate({ to: "/settings/instance/providers", replace: true })} />
        </div>
      </Section>
    </>
  )
}

// By field, and by its path for the claims and the rules (`claims/email`, `group_roles/0/group`).
function errorsOf(error: unknown): Record<string, string> {
  const byPath: Record<string, string> = {}
  if (error instanceof ApiError) {
    for (const item of error.fieldErrors) byPath[item.field.replace(/^settings\//, "")] = item.message
  }
  return { ...fieldErrors(error), ...byPath }
}

function ProviderForm({ view }: { view: ProviderView | null }) {
  const navigate = useNavigate()
  const creating = view === null
  const [replaceSecret, setReplaceSecret] = useState(creating)
  // Kept beside the form, whose own errors know only its top-level fields.
  const [refused, setRefused] = useState<unknown>(null)
  const errors = errorsOf(refused)
  const form = useAppForm({
    defaultValues: draftFrom(view),
    onSubmit: async ({ value }) => {
      if (creating) {
        const created = await api.post<ProviderView>("/instance/auth/providers", {
          kind: value.kind,
          name: value.name.trim() || null,
          slug: value.slug.trim() || null,
          enabled: value.enabled,
          client_id: value.client_id.trim(),
          client_secret: value.client_secret,
          settings: settingsFrom(value),
        })
        await invalidate("/instance/auth/providers", "/auth/providers")
        notify.success(`Added ${created.name}`, { description: "Register the redirect URI at the provider." })
        navigate({ to: "/settings/instance/providers/$providerId", params: { providerId: created.id }, replace: true })
      } else {
        const updated = await api.patch<ProviderView>(`/instance/auth/providers/${view.id}`, {
          name: value.name.trim(),
          slug: value.slug.trim(),
          enabled: value.enabled,
          client_id: value.client_id.trim(),
          ...(replaceSecret && value.client_secret ? { client_secret: value.client_secret } : {}),
          settings: settingsFrom(value),
        })
        setCached(`/instance/auth/providers/${view.id}`, updated)
        await invalidate("/instance/auth/providers", "/auth/providers")
        setReplaceSecret(false)
        form.setFieldValue("client_secret", "")
        notify.success("Provider saved")
      }
    },
  })
  const draft = useSelector(form.store, (state) => state.values)
  const saving = useSelector(form.store, (state) => state.isSubmitting)

  const oidc = OIDC_KINDS.includes(draft.kind)
  const nextId = Math.max(-1, ...draft.group_roles.map((item) => item.id)) + 1
  // Customized scopes or fields stay open, as does any of them that has an error.
  const advancedSet = Boolean(draft.scopes.trim() || Object.values(draft.claims).some((value) => value.trim()) || draft.assume_email_verified)
  const advancedInvalid = Boolean(errors.scopes || Object.keys(errors).some((key) => key.startsWith("claims")))

  return (
    <form
      onSubmit={(event) => {
        event.preventDefault()
        setRefused(null)
        sendForm(form).catch(setRefused)
      }}
    >
      {view?.redirect_uri ? (
        <Section
          id="redirect"
          title="Redirect URI"
          description="Add this at the provider as the callback URL. It uses the dashboard address once one is set, so update it at the provider when that changes."
          layout="aside"
        >
          <Copyable variant="block" label="redirect URI" value={view.redirect_uri} />
        </Section>
      ) : creating ? (
        <Section id="redirect" title="Redirect URI" description="Add it at the provider as the callback URL." layout="aside">
          <p className={styles.muted}>It appears here once you save. You can save the provider disabled first.</p>
        </Section>
      ) : null}
      <Section id="provider" title="Provider" layout="aside">
        <div className={styles.form}>
          {creating ? (
            <form.AppField name="kind">{(field) => <field.Select label="Type" options={kinds} fallback="github" name="provider-kind" />}</form.AppField>
          ) : null}
          <form.AppField name="name">
            {(field) => <field.Text label="Name" description="Shown on the sign-in button: “Continue with …”." error={errors.name} name="provider-name" placeholder={providerKindLabels[draft.kind]} />}
          </form.AppField>
          <form.AppField name="slug">
            {(field) => (
              <field.Text label="Short name" description="Part of the redirect URI." error={errors.slug} name="provider-slug" mono spellCheck={false} autoCapitalize="off" placeholder={slugify(draft.name || draft.kind)} />
            )}
          </form.AppField>
          <form.AppField name="enabled">{(field) => <field.Switch label="Enabled" description="Show it on the sign-in page." />}</form.AppField>
        </div>
      </Section>
      <Section id="credentials" title="Credentials" description="From the OAuth app you registered at the provider." layout="aside">
        <div className={styles.form}>
          <form.AppField name="client_id">{(field) => <field.Text label="Client ID" error={errors.client_id} name="client-id" mono spellCheck={false} autoCapitalize="off" required />}</form.AppField>
          {replaceSecret ? (
            <form.AppField name="client_secret">
              {(field) => (
                <field.Text
                  label="Client secret"
                  description={creating ? "Stored encrypted. It’s never shown again." : "Replaces the stored secret when you save."}
                  error={errors.client_secret}
                  type="password"
                  name="client-secret"
                  autoComplete="new-password"
                  required={creating}
                />
              )}
            </form.AppField>
          ) : (
            <div className={providerStyles.secret}>
              <span className={providerStyles.secretLabel}>Client secret</span>
              <span className={providerStyles.secretValue}>
                {view?.client_secret_set ? <Status tone="success" label="Set" /> : <Status tone="warning" label="Not set" />}
                <Button size="sm" onClick={() => setReplaceSecret(true)}>
                  {view?.client_secret_set ? "Replace" : "Set"}
                </Button>
              </span>
            </div>
          )}
          {draft.kind === "oidc" ? (
            <form.AppField name="issuer_url">
              {(field) => (
                <field.Text
                  label="Issuer or discovery URL"
                  description="Like https://id.example.com or its /.well-known/openid-configuration."
                  error={errors.issuer_url}
                  name="issuer-url"
                  type="url"
                  spellCheck={false}
                  required
                />
              )}
            </form.AppField>
          ) : null}
          {draft.kind === "gitlab" ? (
            <form.AppField name="issuer_url">
              {(field) => <field.Text label="GitLab URL" description="For self-managed GitLab. Leave empty for gitlab.com." error={errors.issuer_url} name="issuer-url" type="url" spellCheck={false} />}
            </form.AppField>
          ) : null}
          {draft.kind === "github" ? (
            <form.AppField name="base_url">
              {(field) => <field.Text label="GitHub Enterprise URL" description="Leave empty for github.com." error={errors.base_url} name="base-url" type="url" spellCheck={false} />}
            </form.AppField>
          ) : null}
          {draft.kind === "microsoft" ? (
            <form.AppField name="tenant">
              {(field) => <field.Text label="Tenant" description="common, organizations, consumers, or your tenant ID." error={errors.tenant} name="tenant" mono spellCheck={false} required />}
            </form.AppField>
          ) : null}
        {oidc ? (
          <Disclosure title="Advanced" summary={advancedSet ? "Customized" : "Standard"} defaultOpen={advancedSet} invalid={advancedInvalid}>
            <div className={styles.form}>
              <form.AppField name="scopes">
                {(field) => (
                  <field.Text
                    label="Permissions to request (scopes)"
                    description="Separate with spaces. Default: openid email profile."
                    error={errors.scopes}
                    name="scopes"
                    mono
                    spellCheck={false}
                    autoCapitalize="off"
                    placeholder="openid email profile"
                  />
                )}
              </form.AppField>
              <p className={styles.muted}>Which fields (OpenID Connect calls them claims) of the sign-in token hold the person’s details. Leave empty for the standard ones.</p>
              <div className={styles.split}>
                {(["email", "email_verified", "name", "groups"] as const).map((claim) => (
                  <form.AppField key={claim} name={`claims.${claim}`}>
                    {(field) => (
                      <field.Text label={claimLabels[claim]} error={errors[`claims/${claim}`]} name={`claim-${claim}`} mono spellCheck={false} autoCapitalize="off" placeholder={claim} />
                    )}
                  </form.AppField>
                ))}
              </div>
              <form.AppField name="assume_email_verified">
                {(field) => <field.Switch label="Trust emails as verified" description="Only for providers that check every address but don’t send the email_verified field." />}
              </form.AppField>
            </div>
          </Disclosure>
        ) : null}
        </div>
      </Section>
      {oidc ? (
        <Section id="group-roles" title="Roles from groups" description="People in these groups get the role in the default organization when they sign in. Owner can’t be granted this way." layout="aside">
          <form.AppField name="group_roles">
            {(field) => (
              <div className={styles.form}>
                {field.state.value.length > 0 ? (
                  <ul className={providerStyles.mappings} aria-label="Group to role rules">
                    {field.state.value.map((rule, index) => (
                      <li key={rule.id} className={providerStyles.mapping}>
                        <FormField label="Group" error={errors[`group_roles/${index}/group`]}>
                          <TextInput
                            name={`group-${rule.id}`}
                            mono
                            spellCheck={false}
                            value={rule.group}
                            onValueChange={(value: string) => field.handleChange((rules) => rules.map((item) => (item.id === rule.id ? { ...item, group: value } : item)))}
                          />
                        </FormField>
                        <FormField label="Role" error={errors[`group_roles/${index}/role`]}>
                          <SelectInput
                            options={mappableRoles}
                            value={rule.role}
                            onValueChange={(value) => field.handleChange((rules) => rules.map((item) => (item.id === rule.id ? { ...item, role: value ?? "viewer" } : item)))}
                            name={`role-${rule.id}`}
                          />
                        </FormField>
                        <Button
                          variant="ghost"
                          iconOnly
                          className={providerStyles.remove}
                          aria-label={`Remove rule for ${rule.group || "group"}`}
                          onClick={() => field.handleChange((rules) => rules.filter((item) => item.id !== rule.id))}
                        >
                          <X aria-hidden="true" />
                        </Button>
                      </li>
                    ))}
                  </ul>
                ) : null}
                <div>
                  <Button size="sm" onClick={() => field.handleChange((rules) => [...rules, { id: nextId, group: "", role: "viewer" }])}>
                    Add rule
                  </Button>
                </div>
              </div>
            )}
          </form.AppField>
        </Section>
      ) : null}
      <div className={providerStyles.saveRow}>
        <Button type="submit" variant="primary" pending={saving}>
          {creating ? "Add provider" : "Save"}
        </Button>
        {refused ? (
          <p className={styles.error} role="alert">
            {errorMessage(refused)}
          </p>
        ) : null}
      </div>
      {view ? (
        <Section id="delete-provider" title="Delete provider" description="People who signed in with it keep their accounts but must sign in another way." layout="aside">
          <div>
            <DeleteProvider view={view} onDeleted={() => navigate({ to: "/settings/instance/providers", replace: true })} />
          </div>
        </Section>
      ) : null}
    </form>
  )
}
